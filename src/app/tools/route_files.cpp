module;
extern "C" void nexus_register_builtin_http_fetchers() noexcept;
module cli.route_files;
import std;
import config;
import glaze;
import relay;
import rulefile;
import policy.route_files;
import rules;
import rules.rule_input;
import state.core;

namespace cli {
    namespace {
        std::atomic<ManagedRulesetFetcher> g_managed_ruleset_fetcher{nullptr};
        std::atomic<ManagedRulesetCacheProbe> g_managed_ruleset_cache_probe{nullptr};
        std::atomic<ManagedHttpPoolFactory> g_managed_http_pool_factory{nullptr};
    }

    auto register_managed_ruleset_fetcher(ManagedRulesetFetcher fetcher) noexcept -> void {
        g_managed_ruleset_fetcher.store(fetcher, std::memory_order_release);
    }

    auto register_managed_ruleset_cache_probe(ManagedRulesetCacheProbe probe) noexcept -> void {
        g_managed_ruleset_cache_probe.store(probe, std::memory_order_release);
    }

    auto register_managed_http_pool_factory(ManagedHttpPoolFactory factory) noexcept -> void {
        g_managed_http_pool_factory.store(factory, std::memory_order_release);
    }

    auto ensure_http_fetchers_registered() noexcept -> void {
        static std::once_flag once;
        std::call_once(once, []() noexcept { ::nexus_register_builtin_http_fetchers(); });
    }

    auto create_managed_http_pool() noexcept -> std::shared_ptr<void> {
        ensure_http_fetchers_registered();
        auto fn = g_managed_http_pool_factory.load(std::memory_order_acquire);
        return fn ? fn() : std::shared_ptr<void>{};
    }

    auto probe_fresh_managed_ruleset_cache(config::Config const& config, std::string_view config_source,
        config::BlockRules const& spec, std::uint64_t now_unix) -> std::optional<FreshRulesetCacheHit> {
        ensure_http_fetchers_registered();
        auto fn = g_managed_ruleset_cache_probe.load(std::memory_order_acquire);
        return fn ? fn(config, config_source, spec, now_unix) : std::nullopt;
    }

    auto fetch_managed_ruleset(config::Config const& config,std::string_view config_source,
        config::BlockRules const& spec,RulesetValidator const& previous,bool offline_fallback,std::stop_token stop,void* client_pool)
        -> std::expected<ManagedRulesetFetchResult,std::string> {
        ensure_http_fetchers_registered();
        auto fn = g_managed_ruleset_fetcher.load(std::memory_order_acquire);
        if (!fn)
            return std::unexpected("remote rule-set requires the http-client build feature");
        return fn(config,config_source,spec,previous,offline_fallback,std::move(stop),client_pool);
    }

    namespace {
        auto resolve_cli_path(std::string_view path) -> std::filesystem::path {
            std::filesystem::path resolved(path);
            if (resolved.is_relative()) if (auto wd = route_config::working_directory()) resolved = *wd / resolved;
            return resolved;
        }

        auto apply_host_override(std::string_view base_text, std::string_view override_path)
            -> std::expected<std::string, std::string> {
            constexpr auto kUnboundedConfig = std::numeric_limits<std::size_t>::max();
            auto ov_text = rulefile::read_regular_file(resolve_cli_path(override_path).string(), kUnboundedConfig);
            if (!ov_text) return std::unexpected("host-override: " + ov_text.error());
            auto base_doc = glaze::read_kdl_document(base_text);
            if (!base_doc) return std::unexpected("invalid KDL syntax in base config");
            auto ov_doc = glaze::read_kdl_document(*ov_text);
            if (!ov_doc) return std::unexpected("host-override: invalid KDL syntax");
            auto val_str = [](glaze::KdlValue const& v) -> std::string_view {
                auto* s = v.tag ? nullptr : std::get_if<std::string>(&v.data);
                return s ? std::string_view(*s) : std::string_view{};
            };
            auto is_tun = [&](glaze::KdlNode const& n) -> bool {
                return n.name == "tun" || (n.name == "inbound" &&
                    std::ranges::any_of(n.properties, [&](auto const& p) { return p.first == "type" && val_str(p.second) == "tun"; }));
            };
            auto in_name = [&](glaze::KdlNode const& n) -> std::string_view {
                if (!n.tag && n.arguments.size() == 1) return val_str(n.arguments[0]);
                if (!n.tag && n.arguments.empty() && n.name != "inbound") return n.name;
                return {};
            };
            auto canonical_in = [](glaze::KdlNode n) -> glaze::KdlNode {
                if (n.name != "inbound") {
                    if (n.arguments.empty()) n.arguments.push_back(glaze::KdlValue{n.name, {}});
                    if (!std::ranges::any_of(n.properties, [](auto const& p) { return p.first == "type"; }))
                        n.properties.push_back({"type", glaze::KdlValue{n.name, {}}});
                    n.name = "inbound";
                }
                return n;
            };
            auto is_singleton = [](std::string_view name) noexcept -> bool {
                return name == "workers" || name == "state" ||
                       name == "control" || name == "log" || name == "certificate" || name == "services" ||
                       name == "shutdown-grace-ms" || name == "sessions-per-listener" || name == "tcp-splice-pipes" || name == "ntp";
            };
            bool strip_tun = false, ov_has_tun = false, strip_inbounds = false;
            std::vector<glaze::KdlNode> ov_singletons, ov_inbounds, ov_others;
            for (auto& n : *ov_doc) {
                if (n.name == "host-override") {
                    if (n.tag || !n.arguments.empty() || !n.properties.empty())
                        return std::unexpected("host-override block takes only child directives");
                    for (auto const& c : n.children) {
                        auto* b = (!c.tag && c.arguments.size() == 1 && c.properties.empty() && c.children.empty() && !c.arguments[0].tag)
                            ? std::get_if<bool>(&c.arguments[0].data) : nullptr;
                        if (!b) return std::unexpected("invalid host-override directive: " + c.name);
                        if (c.name == "strip-tun") strip_tun = *b;
                        else if (c.name == "strip-inbounds") strip_inbounds = *b;
                        else return std::unexpected("unsupported host-override directive: " + c.name);
                    }
                } else if (n.name == "inbounds") {
                    if (n.tag || !n.arguments.empty() || !n.properties.empty()) return std::unexpected("host-override: invalid inbounds block");
                    for (auto& c : n.children) { if (is_tun(c)) ov_has_tun = true; ov_inbounds.push_back(std::move(c)); }
                } else if (is_singleton(n.name)) ov_singletons.push_back(std::move(n));
                else ov_others.push_back(std::move(n));
            }
            if (strip_inbounds) std::erase_if(*base_doc, [](auto const& n) { return n.name == "inbounds"; });
            else if (strip_tun || ov_has_tun) {
                for (auto& n : *base_doc) if (n.name == "inbounds") std::erase_if(n.children, is_tun);
            }
            for (auto& s : ov_singletons) {
                auto it = std::ranges::find(*base_doc, s.name, &glaze::KdlNode::name);
                if (it != base_doc->end()) {
                    auto name = s.name; *it = std::move(s);
                    base_doc->erase(std::remove_if(std::next(it), base_doc->end(), [&](auto const& n) { return n.name == name; }), base_doc->end());
                } else base_doc->push_back(std::move(s));
            }
            for (auto& in : ov_inbounds) {
                auto name = in_name(in); bool replaced = false;
                if (!name.empty()) for (auto& n : *base_doc) {
                    if (n.name == "inbounds") {
                        for (auto& c : n.children) if (in_name(c) == name) { c = std::move(in); replaced = true; break; }
                        if (replaced) break;
                    }
                }
                if (!replaced) {
                    auto grp = std::ranges::find(*base_doc, std::string_view("inbounds"), &glaze::KdlNode::name);
                    if (grp == base_doc->end()) {
                        base_doc->push_back(glaze::KdlNode{.name = "inbounds"});
                        grp = std::prev(base_doc->end());
                    }
                    grp->children.push_back(canonical_in(std::move(in)));
                }
            }
            std::erase_if(*base_doc, [](auto const& n) { return n.name == "inbounds" && n.children.empty(); });
            for (auto& o : ov_others) base_doc->push_back(std::move(o));
            auto merged = glaze::write_kdl_document(*base_doc);
            if (!merged) return std::unexpected("host-override: cannot serialize merged KDL");
            return std::move(*merged);
        }
    }

    auto read_config_source(std::string_view path,bool is_directory,std::string_view host_override_path) -> std::expected<std::string,std::string> {
        auto resolved = resolve_cli_path(path);
        std::string merged;
        if (!is_directory) {
            auto text = rulefile::read_regular_file(resolved.string(), std::numeric_limits<std::size_t>::max());
            if (!text) return std::unexpected(std::move(text.error()));
            merged = std::move(*text);
        } else {
            std::error_code ec;
            if (!std::filesystem::is_directory(resolved,ec) || ec)
                return std::unexpected("config directory is not accessible: "+std::string(path));
            std::optional<std::filesystem::path> override_resolved, override_canonical;
            if (!host_override_path.empty()) {
                override_resolved = resolve_cli_path(host_override_path);
                std::error_code ov_ec;
                auto canon = std::filesystem::weakly_canonical(*override_resolved, ov_ec);
                if (!ov_ec) override_canonical = std::move(canon);
            }
            auto is_explicit_override = [&](std::filesystem::path const& candidate) -> bool {
                if (!override_resolved) return false;
                std::error_code eq_ec;
                if (std::filesystem::equivalent(candidate, *override_resolved, eq_ec) && !eq_ec) return true;
                if (override_canonical) {
                    std::error_code c_ec;
                    auto canon = std::filesystem::weakly_canonical(candidate, c_ec);
                    if (!c_ec && canon == *override_canonical) return true;
                }
                return false;
            };
            std::vector<std::string> files;
            for (auto const& entry : std::filesystem::directory_iterator(resolved,ec)) {
                if (ec) return std::unexpected("cannot scan config directory: "+ec.message());
                auto name=entry.path().filename().string();
                if (!name.empty() && !name.starts_with('.') && name.ends_with(".kdl") && entry.is_regular_file(ec) && !ec) {
                    if (is_explicit_override(entry.path())) continue;
                    files.push_back(std::move(name));
                }
            }
            if (files.empty()) return std::unexpected("config directory contains no .kdl files: "+std::string(path));
            std::ranges::sort(files);
            std::map<std::string,std::string> singletons, inbounds, outbounds;
            auto const directory=(resolved/"").string();
            for (auto const& fname : files) {
                auto text=rulefile::read_regular_file(directory+fname, std::numeric_limits<std::size_t>::max());
                if (!text) return std::unexpected(fname+": "+text.error());
                auto doc=glaze::read_kdl_document(*text);
                if (!doc) return std::unexpected(fname+": invalid KDL syntax");
                auto check_named=[&](std::map<std::string,std::string>& seen,std::string_view kind,glaze::KdlNode const& n) -> std::expected<void,std::string> {
                    std::string_view tag;
                    if (n.arguments.size()==1) { if (auto* s=std::get_if<std::string>(&n.arguments[0].data)) tag=*s; }
                    else if (n.arguments.empty() && ((kind=="inbound" && n.name!="inbound") || (kind=="outbound" && (n.name=="direct" || n.name=="block")))) tag=n.name;
                    if (!tag.empty())
                        if (auto [it,ok]=seen.emplace(std::string(tag),fname); !ok)
                            return std::unexpected(std::format("duplicate {} \"{}\" in {} (already defined in {})",kind,tag,fname,it->second));
                    return {};
                };
                for (auto const& n : *doc) {
                    if (n.name=="dns" || n.name=="routing" ||
                        n.name=="log" || n.name=="state" || n.name=="workers" || n.name=="http-clients") {
                        if (auto [it,ok]=singletons.emplace(n.name,fname); !ok)
                            return std::unexpected(std::format("duplicate {} block in {} (already defined in {})",n.name,fname,it->second));
                    } else if (n.name=="inbounds" || n.name=="outbounds" || n.name=="endpoints") {
                        for (auto const& c : n.children) {
                            if (n.name=="outbounds" && (c.name=="auto-detect-interface" || c.name=="interface" ||
                                c.name=="mark" || c.name=="network-type" || c.name=="network-strategy")) continue;
                            if (auto ok=check_named(n.name=="inbounds" ? inbounds : outbounds,n.name=="inbounds" ? "inbound" : "outbound",c); !ok)
                                return std::unexpected(std::move(ok.error()));
                        }
                    }
                }
                merged.append(*text);
                if (!merged.empty() && merged.back()!='\n') merged.push_back('\n');
            }
        }
        return host_override_path.empty() ? std::expected<std::string,std::string>(std::move(merged))
                                          : apply_host_override(merged, host_override_path);
    }

    auto route_program(config::Config const& config, route_config::ProjectedRoutes const& routes) -> std::optional<relay::OrderedRuleInput> {
        if (!config.ordered_tcp) return {};
        auto const& settings=*config.ordered_tcp;
        return relay::OrderedRuleInput{routes.ordered,settings.sniff_timeout_ms,settings.skip_unknown,settings.udp,
            settings.sniff_max_packets,settings.sniff_max_bytes,settings.sniff_max_flows,settings.sniff_skip_ports};
    }

    auto compile_route_snapshot(config::Config const& config, route_config::ProjectedRoutes const& routes,
        std::string_view inbound) -> std::expected<relay::RouteSnapshot,std::string> {
        return relay::compile_routes({},routes.default_outbound,2+config.tunnel_count(),inbound,route_program(config,routes),routes.distribution);
    }
}
