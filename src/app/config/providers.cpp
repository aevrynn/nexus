module config;
import std;
import glaze;
import config.kdl_common;
import config.provider_types;
import provider.types;
import rules.regex;

namespace config {
    using namespace config::kdl;
    auto normalize_groups(g::KdlDocument&, bool, FlatNameMap<std::string>*) -> std::expected<void, std::string>;
    auto parse_dns(g::KdlNode const&, DnsRouting&) -> std::expected<void, std::string>;
    auto parse_http_clients(g::KdlNode const&) -> std::expected<std::vector<NamedHttpClient>, std::string>;
    auto parse_state_options(g::KdlNode const&) -> std::expected<StateOptions, std::string>;
    auto parse_certificate_block(g::KdlNode const&) -> std::expected<CertificateConfig, std::string>;
    auto apply_state_options(Config&) -> std::expected<void, std::string>;
    auto apply_certificate_defaults(Config&) -> std::expected<void, std::string>;
    auto parse_outbound_selector(g::KdlNode const&, std::string_view, std::string_view) -> std::expected<OutboundSelector, std::string>;
    auto parse_physical_outbound(kdl::Node&, std::string const&, std::string_view, Config&,
                                 std::optional<std::string>&, std::optional<std::string>&)
        -> std::expected<bool, std::string>;
    auto bind_endpoint_references(g::KdlDocument const&, Config&) -> std::expected<void, std::string>;
    auto append_endpoint(kdl::Node&, std::vector<NamedEndpoint>&) -> std::expected<void, std::string>;
    auto find_selector(Config const&, std::string_view) noexcept -> OutboundSelector const*;

    namespace {
        auto parse_filter_field(Node const& c, provider::ProviderFilter& f) -> std::expected<bool, std::string> {
            auto v = scalar(c);
            if (c.name == "include") {
                if (!v || v->empty() || v->size() > 4096)
                    return error("invalid provider filter include regex");
                f.include_regexes.push_back(*v);
                return true;
            }
            if (c.name == "exclude") {
                if (!v || v->empty() || v->size() > 4096)
                    return error("invalid provider filter exclude regex");
                f.exclude_regexes.push_back(*v);
                return true;
            }
            if (c.name == "tag-prefix") {
                if (!f.tag_prefix.empty() || !v || v->size() > 128)
                    return error("invalid provider filter tag-prefix");
                f.tag_prefix = *v;
                return true;
            }
            if (c.name == "detour") {
                if (!f.detour.empty() || !v || !valid_name(*v))
                    return error("invalid provider filter detour");
                f.detour = *v;
                return true;
            }
            if (c.name == "ca-file") {
                if (!f.ca_file.empty() || !v || !absolute_path(*v))
                    return error("provider ca-file must be absolute");
                f.ca_file = *v;
                return true;
            }
            return false;
        }

        auto parse_one_provider(Node const& node, std::string_view forced_type)
            -> std::expected<ProxyProviderConfig, std::string> {
            auto name = argument(node);
            if (!name || !valid_name(*name) || node.tag)
                return error("proxy-provider requires a valid name");
            ProxyProviderConfig cfg;
            cfg.name = *name;
            bool type_seen = !forced_type.empty(), fmt_seen = false, interval_seen = false, filter_block = false;
            if (!forced_type.empty()) {
                if (forced_type == "http") cfg.type = ProxyProviderType::http;
                else if (forced_type == "file") cfg.type = ProxyProviderType::file;
                else return error("unsupported proxy-provider type: ", forced_type);
            }
            auto t = text_property(node, "type");
            if (t) {
                if (type_seen) return error("duplicate proxy-provider type");
                if (*t == "http") cfg.type = ProxyProviderType::http;
                else if (*t == "file") cfg.type = ProxyProviderType::file;
                else return error("proxy-provider type must be file or http");
                type_seen = true;
            }
            if (node.properties.size() > std::size_t{bool(t)})
                return error("unsupported property on proxy-provider");

            for (auto const& c : node.children) {
                if (c.name == "filter") {
                    if (filter_block || c.tag || !c.arguments.empty() || !c.properties.empty())
                        return error("invalid proxy-provider filter block");
                    filter_block = true;
                    for (auto const& fc : c.children) {
                        auto ok = parse_filter_field(fc, cfg.filter);
                        if (!ok) return std::unexpected(std::move(ok.error()));
                        if (!*ok) return error("unsupported proxy-provider filter field: ", fc.name);
                    }
                    continue;
                }
                if (auto fk = parse_filter_field(c, cfg.filter); !fk) return std::unexpected(std::move(fk.error()));
                else if (*fk) continue;

                if (c.name == "type") {
                    auto v = scalar(c);
                    if (type_seen || !v) return error("invalid or duplicate proxy-provider type");
                    if (*v == "http") cfg.type = ProxyProviderType::http;
                    else if (*v == "file") cfg.type = ProxyProviderType::file;
                    else return error("proxy-provider type must be file or http");
                    type_seen = true;
                } else if (c.name == "path") {
                    auto v = scalar(c);
                    if (!cfg.path.empty() || !v || !absolute_path(*v) || v->size() > 1024)
                        return error("invalid proxy-provider path");
                    cfg.path = *v;
                } else if (c.name == "url") {
                    auto v = scalar(c);
                    if (!cfg.url.empty() || !v || !v->starts_with("https://") || v->size() > 2048 || v->contains('\0'))
                        return error("proxy-provider url must be https://");
                    cfg.url = *v;
                    if (!type_seen) { cfg.type = ProxyProviderType::http; type_seen = true; }
                } else if (c.name == "http-client") {
                    auto v = scalar(c);
                    if (!cfg.http_client.empty() || !v || !valid_name(*v))
                        return error("invalid proxy-provider http-client");
                    cfg.http_client = *v;
                } else if (c.name == "cache-dir") {
                    auto v = scalar(c);
                    if (!cfg.cache_dir.empty() || !v || !absolute_path(*v))
                        return error("proxy-provider cache-dir must be absolute");
                    cfg.cache_dir = *v;
                } else if (c.name == "format") {
                    auto v = scalar(c);
                    auto f = v ? provider::parse_format(*v) : std::nullopt;
                    if (fmt_seen || !f || *f == provider::ProviderFormat::ovpn)
                        return error("unsupported proxy-provider format");
                    cfg.format = *f;
                    fmt_seen = true;
                } else if (c.name == "update-interval-ms") {
                    auto iv = integer(c);
                    if (interval_seen || !iv || *iv < 1000 || *iv > 604800000)
                        return error("proxy-provider update-interval-ms must be 1000..604800000");
                    cfg.update_interval_ms = static_cast<std::uint32_t>(*iv);
                    interval_seen = true;
                } else {
                    return error("unsupported proxy-provider field: ", c.name);
                }
            }
            if (cfg.type == ProxyProviderType::file && cfg.path.empty())
                return error("file proxy-provider requires path");
            if (cfg.type == ProxyProviderType::http && cfg.url.empty())
                return error("http proxy-provider requires url");
            return cfg;
        }
    }

    static auto parse_proxy_providers(Node const& node, std::vector<ProxyProviderConfig>& providers)
        -> std::expected<void, std::string> {
        if (node.tag || !node.arguments.empty() || !node.properties.empty())
            return error("proxy-providers accepts only child provider nodes");
        if (providers.empty()) providers.reserve(node.children.size());
        for (auto const& c : node.children) {
            std::string_view forced = (c.name == "file" || c.name == "http") ? std::string_view(c.name) :
                (c.name == "provider" ? std::string_view{} : std::string_view{"?"});
            if (forced == "?") return error("proxy-providers accepts provider, file or http nodes");
            auto p = parse_one_provider(c, forced);
            if (!p) return std::unexpected(std::move(p.error()));
            providers.push_back(std::move(*p));
        }
        return {};
    }

    auto parse_provider_manifest(std::string_view input) -> std::expected<ProviderManifest, std::string> {
        auto doc = kdl::read_document(input);
        if (!doc) return std::unexpected(std::move(doc.error()));
        ProviderManifest manifest;
        auto& out = manifest.config;
        out.declares_libraries = std::ranges::contains(*doc, "libraries", &Node::name);
        if (auto norm = normalize_groups(*doc, true, nullptr); !norm) return std::unexpected(std::move(norm.error()));
        std::optional<std::string> direct, block, default_resolver;
        // Borrow names from the normalized document until all provider declarations
        // are bound. No provider references are retained by runtime selectors.
        std::vector<std::pair<std::string_view, std::string_view>> group_provider_refs;
        auto parse_manifest_outbound = [&](Node& ob, bool parse_physical) -> std::expected<void, std::string> {
            auto t = text_property(ob, "type");
            if (!t || *t == "reference") return {};
            auto n = argument(ob);
            bool const named = n && valid_name(*n);
            if (*t == "selector" || *t == "fallback" || *t == "url-test" || *t == "load-balance") {
                std::unordered_set<std::string_view> seen_group_uses;
                for (auto const& c : ob.children) {
                    if (c.name != "use") continue;
                    if (!named) return error("outbound group with use requires a valid name");
                    if (c.tag || !c.properties.empty() || !c.children.empty() || c.arguments.empty())
                        return error("use requires one or more names");
                    for (auto const& arg : c.arguments) {
                        auto pv = string(arg);
                        if (!pv) return error("use arguments must be strings");
                        if (!valid_name(*pv)) return error("invalid outbound group provider");
                        if (!seen_group_uses.insert(*pv).second)
                            return error("duplicate outbound group provider");
                        group_provider_refs.emplace_back(*n, *pv);
                    }
                }
                if (named && parse_physical && seen_group_uses.empty()) {
                    if (auto s = parse_outbound_selector(ob, *n, *t)) out.selectors.push_back(std::move(*s));
                }
                return {};
            }
            if (!named || !parse_physical) return {};
            auto parsed = parse_physical_outbound(ob, *n, *t, out, direct, block);
            if (!parsed) return std::unexpected(std::move(parsed.error()));
            // Group names and use arguments are borrowed until validation.
            // Physical entries cannot supply either and have been consumed.
            ob = {};
            return {};
        };
        std::vector<Node*> outbound_blocks, endpoint_blocks;
        for (auto& node : *doc) {
            if (node.name == "proxy-providers") {
                manifest.has_provider_block = true;
                if (auto ok = parse_proxy_providers(node, manifest.providers); !ok) return std::unexpected(std::move(ok.error()));
            } else if (node.name == "http-clients") {
                if (!out.http_clients.empty()) return error("duplicate http-clients block");
                auto clients = parse_http_clients(node);
                if (!clients) return std::unexpected(std::move(clients.error()));
                out.http_clients = std::move(*clients);
            } else if (node.name == "dns") {
                if (out.dns) return error("duplicate dns block");
                if (auto dns = parse_dns(node, out.dns.emplace()); !dns) return std::unexpected(std::move(dns.error()));
            } else if (node.name == "state") {
                if (out.state) return error("duplicate state block");
                auto st = parse_state_options(node);
                if (!st) return std::unexpected(std::move(st.error()));
                out.state = std::move(*st);
            } else if (node.name == "certificate") {
                if (out.certificate) return error("duplicate certificate block");
                auto cert = parse_certificate_block(node);
                if (!cert) return std::unexpected(std::move(cert.error()));
                out.certificate = std::move(*cert);
            } else if (node.name == "outbounds") {
                outbound_blocks.push_back(&node);
            } else if (node.name == "endpoints") {
                endpoint_blocks.push_back(&node);
            } else if (node.name == "routing") {
                for (auto const& child : node.children) {
                    if (child.name == "default-http-client") {
                        auto v = scalar(child);
                        if (!out.default_http_client.empty() || !v || !valid_name(*v))
                            return error("invalid http-clients default");
                        out.default_http_client = *v;
                    } else if (child.name == "default-domain-resolver") {
                        auto v = scalar(child);
                        if (default_resolver || !v || !valid_name(*v))
                            return error("invalid dns default resolver");
                        default_resolver = *v;
                    }
                }
            }
        }
        bool const parse_physical = !manifest.providers.empty();
        for (auto* block_node : outbound_blocks)
            for (auto& c : block_node->children)
                if (auto ok = parse_manifest_outbound(c, parse_physical); !ok) return std::unexpected(std::move(ok.error()));
        if (parse_physical) {
            for (auto* block_node : endpoint_blocks)
                for (auto& c : block_node->children) {
                    if (auto parsed = append_endpoint(c, out.endpoints); !parsed) return std::unexpected(std::move(parsed.error()));
                    c = {};
                }
            if (auto bound = bind_endpoint_references(*doc, out); !bound) return std::unexpected(std::move(bound.error()));
        }
        out.direct_outbound_name = direct.value_or("direct");
        out.block_outbound_name = block;
        if (auto ok = apply_state_options(out); !ok) return std::unexpected(std::move(ok.error()));
        if (auto ok = apply_certificate_defaults(out); !ok) return std::unexpected(std::move(ok.error()));
        // Bind only selectors whose members are all statically defined in this manifest.
        std::vector<OutboundSelector> static_selectors;
        for (auto& sel : out.selectors) {
            if (std::ranges::all_of(sel.members, [&](std::string const& m) {
                return outbound_index(out, out.direct_outbound_name, block, m).has_value();
            })) static_selectors.push_back(std::move(sel));
        }
        out.selectors = std::move(static_selectors);
        if (!out.selectors.empty()) {
            if (auto bound = bind_outbound_selectors(out, out.direct_outbound_name, block); !bound)
                return std::unexpected(std::move(bound.error()));
        }
        std::unordered_map<std::string_view, bool> http_names;
        std::unordered_set<std::string_view> seen_providers;
        seen_providers.reserve(manifest.providers.size());
        for (auto& p : manifest.providers) {
            if (!seen_providers.insert(p.name).second)
                return error("duplicate proxy-provider name: ", p.name);
            if (p.type == ProxyProviderType::http) {
                if (http_names.empty()) {
                    http_names.reserve(out.http_clients.size());
                    for (auto const& hc : out.http_clients) http_names.emplace(hc.name, false);
                }
                if (p.http_client.empty()) p.http_client = out.default_http_client;
                auto client = http_names.find(p.http_client);
                if (p.http_client.empty() || client == http_names.end())
                    return error("http proxy-provider requires http-client or http-clients default");
                client->second = true;
            }
            for (auto const& pat : p.filter.include_regexes) {
                if (!provider::compile_filter_regex(pat))
                    return error("invalid proxy-provider include regex: ", p.name);
            }
            for (auto const& pat : p.filter.exclude_regexes) {
                if (!provider::compile_filter_regex(pat))
                    return error("invalid proxy-provider exclude regex: ", p.name);
            }
        }
        for (auto const& [group, name] : group_provider_refs) {
            if (!seen_providers.contains(name))
                return error({"selector '", group, "' references unknown proxy-provider: ", name});
        }
        for (auto& client : out.http_clients) {
            if (!out.dns) return error("HTTP client requires a DNS block");
            if (client.resolver.empty() && default_resolver) client.resolver = *default_resolver;
            if (client.resolver.empty()) return error("HTTP client requires domain-resolver");
            auto r = std::ranges::find(out.dns->servers, client.resolver, &DnsServer::name);
            if (r == out.dns->servers.end()) return error("HTTP client domain-resolver not found");
            client.resolver_index = static_cast<std::size_t>(r - out.dns->servers.begin());
            auto usage = http_names.find(client.name);
            bool used_by_provider = usage != http_names.end() && usage->second;
            auto group = find_selector(out, client.outbound);
            if (group && (group->uses_probe || group->uses_balance)) {
                if (used_by_provider) return error("HTTP client requires a manual outbound group");
                client.outbound_index = 1;
                continue;
            }
            auto ob = outbound_index(out, out.direct_outbound_name, block, client.outbound);
            if (!ob || *ob == 1) {
                if (used_by_provider) return error("HTTP client outbound is not available for proxy-provider");
                client.outbound_index = 1;
                continue;
            }
            client.outbound_index = *ob;
        }
        return manifest;
    }
}
