module policy.route_files;
import std;
import config;
import rulefile;
import rules;
import rules.rule_input;
import state.core;
import encoding.hex;
import policy.tun_route_sets;
import policy.route_files_nxmm;

namespace route_config {
    namespace {
        std::mutex g_working_directory_mutex;
        std::optional<std::filesystem::path> g_working_directory;
    }

    auto set_working_directory(std::filesystem::path directory) -> void {
        std::lock_guard lock(g_working_directory_mutex);
        g_working_directory=std::move(directory);
    }

    auto restore_working_directory(std::optional<std::filesystem::path> directory) -> void {
        std::lock_guard lock(g_working_directory_mutex);
        g_working_directory=std::move(directory);
    }

    auto working_directory() -> std::optional<std::filesystem::path> {
        std::lock_guard lock(g_working_directory_mutex);
        return g_working_directory;
    }

    auto verify_remote_ruleset_sha256(config::BlockRules const& spec, std::string_view body)
        -> std::expected<void, std::string> {
        if (spec.sha256.empty()) return {};
        if (spec.sha256.size() != 64)
            return std::unexpected("remote rule-set " + spec.url + ": invalid SHA-256 pin");
        ::state::Fingerprint expected{};
        if (!encoding::hex_decode(spec.sha256, {reinterpret_cast<std::uint8_t*>(expected.data()), expected.size()}))
            return std::unexpected("remote rule-set " + spec.url + ": invalid SHA-256 pin");
        auto actual = ::state::rule_sha256(body);
        if (!actual) return std::unexpected("remote rule-set " + spec.url + ": failed computing SHA-256");
        std::uint8_t diff = 0;
        for (std::size_t i = 0; i < expected.size(); ++i)
            diff |= std::to_integer<std::uint8_t>((*actual)[i] ^ expected[i]);
        if (diff != 0)
            return std::unexpected("remote rule-set " + spec.url + ": SHA-256 does not match");
        return {};
    }

    auto outbound_names(config::Config const& config) -> std::vector<std::string> {
        std::vector<std::string> names;
        names.reserve(2 + config.tunnel_count());
        names.push_back(config.direct_outbound_name);
        names.push_back(config.block_outbound_name.value_or("block"));
        config.visit_outbound_lists([&](auto const& entries, std::string_view) {
            for (auto const& entry : entries) names.push_back(entry.name);
            return true;
        });
        for (auto const& ep : config.endpoints) if (ep.is_routable()) names.push_back(ep.name);
        return names;
    }

    auto rule_input_format(config::RuleFormat format) noexcept -> rules::InputFormat {
        using C = config::RuleFormat; using I = rules::InputFormat;
        switch (format) {
        case C::kdl: return I::kdl; case C::beve: return I::beve; case C::srs: return I::srs;
        case C::nxmm: return I::nxmm; case C::json: return I::json; case C::domain_list: return I::domain_list;
        case C::ipcidr_list: return I::ipcidr_list; case C::classical: return I::classical; case C::adguard: return I::adguard;
        }
        std::unreachable();
    }

    namespace {
        auto resolve_rule_path(std::filesystem::path const& config_path, std::string_view path)
            -> std::expected<std::filesystem::path, std::string> {
            std::filesystem::path target(path);
            if (!target.is_absolute()) {
                if (auto wd = working_directory()) return *wd / target;
                std::error_code error;
                auto base = std::filesystem::absolute(config_path, error);
                if (error) return std::unexpected("configuration path: " + error.message());
                if (!std::filesystem::is_directory(base, error)) base = base.parent_path();
                return base / target;
            }
            return target;
        }
    }

    auto resolve_global(config::Config const& cfg, std::string_view preferred)
        -> std::pair<std::size_t, std::string> {
        using Target = std::pair<std::size_t, std::string>;
        auto target = [&](std::string_view name) -> std::optional<Target> {
            if (name.empty()) return {};
            auto idx = config::distributed_outbound_index(cfg, name);
            if (!idx || *idx == 1) return {};
            return Target{*idx, name};
        };
        if (auto t = target(preferred)) return std::move(*t);
        if (auto t = target(cfg.global_outbound_name)) return std::move(*t);
        if (cfg.ordered_tcp) {
            for (auto const& rule : cfg.ordered_tcp->rules) {
                if (rule.action != config::OrderedTcpAction::route || !rule.outbound_name || rule.set_index) continue;
                auto const& predicates = rule.predicates.rules;
                if (predicates.size() != 1 || !predicates.front().children.empty() ||
                    predicates.front().type != "route-mode" || predicates.front().value != "global") continue;
                if (auto t = target(*rule.outbound_name)) return std::move(*t);
            }
        }
        if (auto t = target(cfg.default_outbound_name); t && t->first != 0) return std::move(*t);
        if (auto t = target("proxy")) return std::move(*t);
        return {0, cfg.direct_outbound_name};
    }

    auto project_routes(config::Config const& config,std::vector<rules::ProgramRule> ordered_rules) -> ProjectedRoutes {
        auto distribution=config::outbound_distribution(config);
        auto index_of=[&](std::string_view name) {return *config::distributed_outbound_index(config,name);};
        if(config.ordered_tcp) {
            auto const& program=*config.ordered_tcp;
            for(std::size_t index=0;index<ordered_rules.size();++index)
                if (auto const& name=program.rules[index].outbound_name)
                    ordered_rules[index].action.outbound=index_of(*name);
        }
        return {std::move(ordered_rules),std::move(distribution),index_of(config.default_outbound_name)};
    }

    auto RuleFileInput::read(std::string const& path) -> std::expected<std::string_view,std::string> {
        if (auto found=files_.find(path);found!=files_.end()) {
            if (auto* local=std::get_if<std::string>(&found->second)) return std::string_view(*local);
            return std::string_view(*std::get<RemoteFile>(found->second).body);
        }
        auto target = resolve_rule_path(config_path_, path);
        if (!target) return std::unexpected(std::move(target.error()));
        auto data=rulefile::read_regular_file(target->string(), rules::max_input_bytes);
        if (!data) return std::unexpected(std::move(data.error()));
        return std::string_view(std::get<std::string>(files_.emplace(path,std::move(*data)).first->second));
    }

    auto RuleFileInput::open_remote_nxmm(std::string const& url, std::size_t max_bytes)
        -> std::expected<std::shared_ptr<rules::MmapMatcher const>,std::string> {
        auto found = files_.find(url);
        if (found == files_.end()) return std::unexpected("remote NXMM body unavailable");
        auto* remote = std::get_if<RemoteFile>(&found->second);
        if (remote && remote->nxmm) {
            if (remote->nxmm->byte_size() > (max_bytes ? max_bytes : rules::max_input_bytes))
                return std::unexpected("invalid NXMM file size");
            return remote->nxmm;
        }
        // read() also permits an inline local file. Existing views into
        // that string must remain valid even when this mapping escapes.
        auto table = remote ? rules::MmapMatcher::from_shared_bytes(remote->body, max_bytes)
                            : rules::MmapMatcher::open_bytes(std::get<std::string>(found->second), max_bytes);
        if (!table) return std::unexpected(std::move(table.error()));
        auto ptr = std::make_shared<rules::MmapMatcher const>(std::move(*table));
        if (remote) remote->nxmm = ptr;
        return ptr;
    }

    auto RuleFileInput::open_mapped(std::string const& path, std::size_t max_bytes)
        -> std::expected<std::shared_ptr<rules::MmapMatcher const>,std::string> {
        if (auto found=mmaps_.find(path); found!=mmaps_.end()) return found->second;
        auto target = resolve_rule_path(config_path_, path);
        if (!target) return std::unexpected(std::move(target.error()));
        auto mm = rules::MmapMatcher::open_file(target->string(), max_bytes);
        if (!mm) return std::unexpected(std::move(mm.error()));
        auto ptr = std::make_shared<rules::MmapMatcher const>(std::move(*mm));
        return mmaps_.emplace(path, ptr).first->second;
    }

    auto RuleFileInput::map_srs(std::string_view data, bool match_source, config::StateOptions const& state)
        -> std::shared_ptr<rules::MmapMatcher const> {
        if (state.cache_directory.empty() || data.empty()) return {};
        auto path = nxmm_detail::sidecar_path(state.cache_directory, data, match_source);
        if (auto it = sidecars_.find(path); it != sidecars_.end()) return it->second;
        std::vector<std::filesystem::path> pinned;
        pinned.reserve(sidecars_.size());
        for (auto const& [active, _] : sidecars_) pinned.push_back(active);
        auto mapped = nxmm_detail::map_srs_at(state.cache_directory, path, data, match_source,
            state.ruleset_cache_max_bytes, pinned);
        if (mapped) sidecars_.emplace(std::move(path), mapped);
        return mapped;
    }

    auto load_route_files(config::Config const& config,RuleFileInput& input) -> std::expected<RouteFiles,std::string> {
        RouteFiles result;
        if(!config.ordered_tcp && config.route_sets.empty())return result;

        std::uint64_t nxmm_max_bytes = config.state ? config.state->ruleset_cache_max_bytes : rules::max_input_bytes;
        auto mapped_budget = static_cast<std::size_t>(std::min<std::uint64_t>(
            std::max<std::uint64_t>(rules::max_input_bytes, nxmm_max_bytes), std::numeric_limits<std::uint32_t>::max()));
        std::size_t total_inline=0, total_mapped=0;
        // RuleFileInput owns the backing bytes throughout this load. Only compiled
        // predicates and shared mappings escape the loader.
        std::vector<std::string_view> data;
        std::vector<std::shared_ptr<rules::MmapMatcher const>> data_mmaps;
        using Key = std::tuple<std::string_view,config::RuleFormat,bool,bool>;
        std::map<Key,std::size_t> keys;
        auto read=[&](config::BlockRules const& file, bool match_source) -> std::expected<std::size_t,std::string> {
            bool remote = !file.url.empty();
            auto const& path = remote ? file.url : file.path;
            std::string_view content;
            if (remote) {
                auto seeded = input.read(path);
                if (!seeded) return std::unexpected("remote rule-set "+path+": "+seeded.error());
                content = *seeded;
                // The same URL may be referenced with different integrity requirements.
                if (auto ok=verify_remote_ruleset_sha256(file,content); !ok)
                    return std::unexpected(std::move(ok.error()));
            }
            Key key{path,file.format,remote,match_source && file.format==config::RuleFormat::srs};
            if (auto previous=keys.find(key);previous!=keys.end()) return previous->second;
            std::shared_ptr<rules::MmapMatcher const> mapped;
            if (file.format == config::RuleFormat::nxmm) {
                auto mm = remote ? input.open_remote_nxmm(path, mapped_budget) : input.open_mapped(path, mapped_budget);
                if (!mm) return std::unexpected(std::move(mm.error()));
                mapped = std::move(*mm);
            } else {
                if (!remote) {
                    auto bytes=input.read(path);
                    if(!bytes)return std::unexpected(std::move(bytes.error()));
                    content=*bytes;
                }
                if (file.format==config::RuleFormat::srs && config.state)
                    mapped=input.map_srs(content,match_source,*config.state);
            }
            if (mapped) {
                total_mapped += mapped->byte_size();
                if (total_mapped > mapped_budget) return std::unexpected("mapped routing rules exceed budget");
            } else {
                total_inline += content.size();
                if (total_inline > rules::max_input_bytes) return std::unexpected("routing rules exceed 256 MiB total");
            }
            keys.emplace(std::move(key),data.size());
            data.push_back(content);
            data_mmaps.emplace_back(std::move(mapped));
            return data.size()-1;
        };

        auto has_seed=[&](std::string const& url) -> bool { return input.read(url).has_value(); };
        if (auto ok=nxmm_detail::load_route_program(config,input.allows_unfetched_remote(),
                read,has_seed,data,data_mmaps,result.ordered,result.tun_cidrs); !ok)
            return std::unexpected(std::move(ok.error()));
        return result;
    }

    auto apply_tun_route_sets(config::TunInbound& tun, RouteFiles const& files) -> std::expected<void, std::string> {
        return nxmm_detail::apply_tun_route_sets_impl(tun, files.tun_cidrs);
    }

    auto load_route_files(config::Config const& config,std::string_view config_path,bool allow_unfetched_remote) -> std::expected<RouteFiles,std::string> {
        RuleFileInput input(config_path,allow_unfetched_remote);
        return load_route_files(config,input);
    }
}
