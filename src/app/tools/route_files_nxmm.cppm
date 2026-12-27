// Automatic .srs -> .nxmm sidecar compilation cache and zero-copy ordered-program loader.
export module cli.route_files_nxmm;
import std;
import blake3;
import config;
import config.routing;
import platform.os_fs;
import rules;
import rules.rule_input;
import cli.tun_route_sets;

export namespace cli::nxmm_detail {
    inline constexpr std::uint32_t kNxmmSidecarVersion = 1u;

    [[nodiscard]] auto blake3_hex(std::string_view data) -> std::string {
        blake3::blake3_hasher hasher{};
        blake3::blake3_hasher_init(&hasher);
        blake3::blake3_hasher_update(&hasher, data.data(), data.size());
        std::array<std::uint8_t, 32> digest{};
        blake3::blake3_hasher_finalize(&hasher, digest.data(), digest.size());
        constexpr std::string_view kHex = "0123456789abcdef";
        std::string out;
        out.reserve(64);
        for (auto b : digest) {
            out.push_back(kHex[b >> 4]);
            out.push_back(kHex[b & 0x0fu]);
        }
        return out;
    }

    [[nodiscard]] auto sidecar_path(std::filesystem::path const& cache_dir,
        std::string_view srs_bytes, bool ip_cidr_match_source) -> std::filesystem::path {
        return cache_dir / "nxmm" / std::format("{}-v{}-{}.nxmm",
            blake3_hex(srs_bytes), kNxmmSidecarVersion, ip_cidr_match_source ? "src" : "dst");
    }

    [[nodiscard]] inline auto verify_mmap_usable(rules::MmapMatcher const& mm) -> bool {
        if (!mm.has_domain() && !mm.has_ip() && mm.tail_beve_bytes() == 0) return false;
        if (mm.tail_beve_bytes() > 0 && !rules::parse_beve(mm.tail_beve())) return false;
        return true;
    }

    inline auto prune_nxmm_sidecars(std::filesystem::path const& cache_dir, std::uint64_t max_bytes,
        std::span<std::filesystem::path const> pinned = {}) noexcept -> void {
        if (cache_dir.empty() || max_bytes == 0) return;
        try {
            std::error_code ec;
            auto dir = cache_dir / "nxmm";
            if (std::filesystem::is_symlink(dir, ec) || ec || !std::filesystem::is_directory(dir, ec) || ec) return;
            struct Entry {
                std::filesystem::path path;
                std::string name;
                std::uint64_t size = 0;
                std::filesystem::file_time_type mtime{};
                bool pinned = false;
            };
            std::vector<Entry> files;
            std::uint64_t total_bytes = 0;
            for (auto const& ent : std::filesystem::directory_iterator(dir, ec)) {
                if (ec) break;
                std::error_code item_ec;
                if (ent.is_symlink(item_ec) || item_ec || !ent.is_regular_file(item_ec) || item_ec) continue;
                auto name = ent.path().filename().string();
                if (!name.ends_with(".nxmm")) continue;
                auto sz = ent.file_size(item_ec);
                if (item_ec) continue;
                auto mtime = ent.last_write_time(item_ec);
                if (item_ec) mtime = std::filesystem::file_time_type::min();
                bool keep = std::ranges::any_of(pinned, [&](std::filesystem::path const& p) {
                    return p.filename().string() == name;
                });
                total_bytes += sz;
                files.push_back({ent.path(), std::move(name), sz, mtime, keep});
            }
            if (total_bytes <= max_bytes) return;
            std::ranges::sort(files, [](Entry const& a, Entry const& b) {
                return a.mtime != b.mtime ? a.mtime < b.mtime : a.name < b.name;
            });
            for (auto const& f : files) {
                if (total_bytes <= max_bytes) break;
                if (f.pinned) continue;
                std::error_code rm_ec;
                if (std::filesystem::remove(f.path, rm_ec) && !rm_ec)
                    total_bytes = total_bytes > f.size ? total_bytes - f.size : 0;
            }
        } catch (...) {}
    }

    auto write_sidecar_atomic(std::filesystem::path const& cache_dir,
        std::filesystem::path const& path, std::string_view data) noexcept -> bool {
        try {
            auto dir = path.parent_path();
            if (dir.empty()) return false;
            if (!cache_dir.empty() && !platform::ensure_private_directory(cache_dir)) return false;
            if (!platform::ensure_private_directory(dir)) return false;
            return platform::write_private_file_atomic(path, data, true).has_value();
        } catch (...) {
            return false;
        }
    }

    // Attempt to open or compile+persist a content-addressed .nxmm sidecar for an .srs blob.
    // Returns nullptr cleanly on read-only/unavailable cache dirs or compilation failure so callers
    // transparently fall back to in-memory RuleSet parsing.
    [[nodiscard]] inline auto map_srs_at(std::filesystem::path const& cache_dir, std::filesystem::path const& path,
        std::string_view srs_bytes, bool ip_cidr_match_source, std::uint64_t max_bytes,
        std::span<std::filesystem::path const> pinned) -> std::shared_ptr<rules::MmapMatcher const> {
        if (cache_dir.empty() || srs_bytes.empty()) return {};
        auto map_budget = static_cast<std::size_t>(std::min<std::uint64_t>(
            std::max<std::uint64_t>(rules::max_input_bytes, max_bytes), std::numeric_limits<std::uint32_t>::max()));
        std::vector<std::filesystem::path> keep(pinned.begin(), pinned.end());
        keep.push_back(path);
        if (auto existing = rules::MmapMatcher::open_file(path.string(), map_budget); existing && verify_mmap_usable(*existing)) {
            std::error_code ec;
            std::filesystem::last_write_time(path, std::filesystem::file_time_type::clock::now(), ec);
            prune_nxmm_sidecars(cache_dir, max_bytes, keep);
            return std::make_shared<rules::MmapMatcher const>(std::move(*existing));
        }
        auto parsed = rules::parse_rule_input(srs_bytes, rules::InputFormat::srs, ip_cidr_match_source);
        if (!parsed || parsed->rules.empty()) return {};
        auto nxmm = rules::compile_nxmm(std::move(*parsed), ip_cidr_match_source, map_budget);
        if (!nxmm) return {};
        {
            auto check = rules::MmapMatcher::open_bytes(std::move(*nxmm), map_budget);
            if (!check || !verify_mmap_usable(*check)) return {};
            if (!write_sidecar_atomic(cache_dir, path, check->bytes())) return {};
        }
        prune_nxmm_sidecars(cache_dir, max_bytes, keep);
        auto mapped = rules::MmapMatcher::open_file(path.string(), map_budget);
        if (!mapped || !verify_mmap_usable(*mapped)) return {};
        return std::make_shared<rules::MmapMatcher const>(std::move(*mapped));
    }

    [[nodiscard]] inline auto try_mmap_srs_sidecar(std::filesystem::path const& cache_dir,
        std::string_view srs_bytes, bool ip_cidr_match_source, std::uint64_t max_bytes = rules::max_input_bytes)
        -> std::shared_ptr<rules::MmapMatcher const> {
        return map_srs_at(cache_dir, sidecar_path(cache_dir, srs_bytes, ip_cidr_match_source),
            srs_bytes, ip_cidr_match_source, max_bytes, {});
    }

    inline auto prewarm_srs_sidecar(std::filesystem::path const& cache_dir, std::string_view srs_bytes,
        std::uint64_t max_bytes = rules::max_input_bytes) noexcept -> void {
        try { (void)try_mmap_srs_sidecar(cache_dir, srs_bytes, false, max_bytes); } catch (...) {}
    }

    inline auto action_for_rule(config::OrderedTcpRule const& rule) noexcept -> rules::ProgramActionKind {
        using A = config::OrderedTcpAction; using K = rules::ProgramActionKind;
        switch (rule.action) {
        case A::sniff: return K::sniff; case A::resolve: return K::resolve; case A::route: return K::route;
        case A::bypass: return K::bypass;
        case A::route_options: return K::route_options; case A::hijack_dns: return K::hijack_dns; case A::reject: return K::reject;
        }
        std::unreachable();
    }

    inline auto domain_source_for(config::OrderedTcpDomain domain) noexcept -> rules::DomainSource {
        using D = config::OrderedTcpDomain; using S = rules::DomainSource;
        switch (domain) {
        case D::explicit_target: return S::explicit_target; case D::sniffed: return S::sniffed;
        case D::fakeip: return S::fakeip; case D::reverse_dns: return S::reverse_dns;
        }
        std::unreachable();
    }

    inline auto input_format_for(config::RuleFormat format) noexcept -> rules::InputFormat {
        using C = config::RuleFormat; using I = rules::InputFormat;
        switch (format) {
        case C::kdl: return I::kdl; case C::beve: return I::beve; case C::srs: return I::srs;
        case C::nxmm: return I::nxmm; case C::json: return I::json; case C::domain_list: return I::domain_list;
        case C::ipcidr_list: return I::ipcidr_list; case C::classical: return I::classical; case C::adguard: return I::adguard;
        }
        std::unreachable();
    }

    struct TcpEligibility { bool ct = true, cf = true; };

    using MappedEligibility = std::map<std::string_view, TcpEligibility, std::less<>>;
    [[nodiscard]] inline auto rule_tcp_eligibility(rules::Rule const& r, MappedEligibility const& mapped) noexcept -> TcpEligibility {
        if (r.type == "rule-set") {
            if (auto it = mapped.find(r.value); it != mapped.end()) return it->second;
        }
        if (r.type == "network") return r.value == "tcp" ? TcpEligibility{true, false} : TcpEligibility{false, true};
        if (r.type == "protocol")
            return config::routing_detail::udp_only_protocol(r.value)
                ? TcpEligibility{false, true} : TcpEligibility{true, true};
        if (r.type == "not" && r.children.size() == 1) {
            auto c = rule_tcp_eligibility(r.children[0], mapped);
            return {c.cf, c.ct};
        }
        if (r.type == "and" || r.type == "or") {
            bool const is_and = r.type == "and";
            TcpEligibility out{is_and, !is_and};
            for (auto const& ch : r.children) {
                auto c = rule_tcp_eligibility(ch, mapped);
                out = is_and ? TcpEligibility{out.ct && c.ct, out.cf || c.cf}
                             : TcpEligibility{out.ct || c.ct, out.cf && c.cf};
            }
            return out;
        }
        return {true, true};
    }

    [[nodiscard]] inline auto ruleset_tcp_eligibility(rules::RuleSet const& set, MappedEligibility const& mapped)
        noexcept -> TcpEligibility {
        TcpEligibility out{false, true};
        for (auto const& r : set.rules) {
            auto c = rule_tcp_eligibility(r, mapped);
            out.ct |= c.ct;
            out.cf &= c.cf;
        }
        return out;
    }

    [[nodiscard]] inline auto mmap_can_match_tcp(rules::MmapMatcher const& mm) -> std::expected<bool, std::string> {
        if (mm.has_domain() || mm.has_ip()) return true;
        if (mm.tail_beve_bytes() == 0) return false;
        auto tail = rules::parse_beve(mm.tail_beve());
        if (!tail) return std::unexpected(std::move(tail.error().message));
        return ruleset_tcp_eligibility(*tail, {}).ct;
    }

    inline auto references_set(rules::Rule const& node) noexcept -> bool {
        if (node.type == "rule-set") return true;
        for (auto const& child : node.children) if (references_set(child)) return true;
        return false;
    }

    // Preserve the direct instruction for a single operand with an optional guard.
    inline auto mapped_operand(rules::Rule const& root) noexcept -> rules::Rule const* {
        if (root.type == "rule-set" && root.children.empty()) return &root;
        if (root.type != "and" || !root.value.empty() || root.children.size() < 2) return nullptr;
        rules::Rule const* operand = nullptr;
        for (auto const& child : root.children) {
            if (child.type == "rule-set" && child.children.empty() && !operand) operand = &child;
            else if (references_set(child)) return nullptr;
        }
        return operand;
    }

    template<class ReadFn, class HasSeedFn>
    inline auto load_route_program(config::Config const& config, bool allows_unfetched_remote,
        ReadFn&& read_file, HasSeedFn&& has_seed,
        std::vector<std::string_view> const& data, std::vector<std::shared_ptr<rules::MmapMatcher const>> const& data_mmaps,
        std::vector<rules::ProgramRule>& ordered,
        std::vector<std::pair<std::string, std::vector<std::string>>>& tun_cidrs) -> std::expected<void, std::string> {
        auto try_mmap = [&](config::BlockRules const& file, bool match_source = false)
            -> std::expected<std::shared_ptr<rules::MmapMatcher const>, std::string> {
            if (file.inline_rules) return std::shared_ptr<rules::MmapMatcher const>{};
            if (file.format != config::RuleFormat::nxmm && file.format != config::RuleFormat::srs)
                return std::shared_ptr<rules::MmapMatcher const>{};
            if (!file.url.empty() && allows_unfetched_remote && !has_seed(file.url))
                return std::shared_ptr<rules::MmapMatcher const>{};
            auto index = read_file(file, match_source);
            if (!index) return std::unexpected(std::move(index.error()));
            auto mm = data_mmaps[*index];
            if (mm && !mm->has_domain() && !mm->has_ip() && mm->tail_beve_bytes() == 0)
                return std::unexpected("routing rule-set must not be empty");
            return mm;
        };
        auto load = [&](config::BlockRules const& file, bool match_source = false) -> std::expected<rules::RuleSet, std::string> {
            if (file.inline_rules) {
                if (file.inline_rules->rules.empty()) return std::unexpected("routing rule-set must not be empty");
                return *file.inline_rules;
            }
            if (!file.url.empty() && allows_unfetched_remote && !has_seed(file.url)) {
                rules::RuleSet placeholder{.version = 2};
                placeholder.rules.push_back({"domain", "remote-placeholder.invalid", {}});
                return placeholder;
            }
            auto index = read_file(file, match_source);
            if (!index) return std::unexpected(std::move(index.error()));
            auto set = data_mmaps[*index]
                ? rules::nxmm_to_ruleset(*data_mmaps[*index], match_source)
                : rules::parse_rule_input(data[*index], input_format_for(file.format), match_source);
            if (!set) return std::unexpected(std::move(set.error().message));
            if (set->rules.empty()) return std::unexpected("routing rule-set must not be empty");
            return std::move(*set);
        };
        auto const& sets = config.route_sets;
        std::vector<std::uint8_t> used(sets.size());
        std::vector<rules::RuleSet const*> parsed_sets(sets.size());
        std::deque<rules::RuleSet> loaded;
        std::optional<std::string> load_error;
        std::unordered_map<std::string_view,std::size_t> by_name;
        auto find_entry = [&](std::string_view tag) -> std::optional<std::size_t> {
            if (by_name.empty()) {
                by_name.reserve(sets.size());
                for (std::size_t i=0; i<sets.size(); ++i) by_name.emplace(sets[i].name, i);
            }
            if (auto it=by_name.find(tag); it!=by_name.end()) return it->second;
            return {};
        };
        auto lookup_index = [&](std::size_t i) -> rules::RuleSet const* {
            used[i] = 1;
            if (parsed_sets[i]) return parsed_sets[i];
            auto const& file = sets[i].file;
            if (file.inline_rules && !file.inline_rules->rules.empty()) return &*file.inline_rules;
            auto parsed = load(file);
            if (!parsed) { load_error = std::move(parsed.error()); return nullptr; }
            parsed_sets[i] = &loaded.emplace_back(std::move(*parsed));
            return parsed_sets[i];
        };
        auto lookup = [&](std::string_view tag) -> rules::RuleSet const* {
            auto i = find_entry(tag);
            return i ? lookup_index(*i) : nullptr;
        };
        std::shared_ptr<rules::MappedRuleSets> mapped_sets;
        MappedEligibility eligibility;
        bool retained = false;
        auto bind_mapped = [&](std::string_view tag) -> bool {
            if (mapped_sets && mapped_sets->contains(tag)) { retained = true; return true; }
            auto index = find_entry(tag);
            if (!index || parsed_sets[*index]) return false;
            auto mm = try_mmap(sets[*index].file);
            if (!mm) { load_error = std::move(mm.error()); return false; }
            if (!*mm) return false;
            auto const& table = **mm;
            // A table containing more named references is not a leaf. Expand
            // that table as before so the full chain participates in cycle checks.
            TcpEligibility tcp{table.has_ip() || table.has_domain(), true};
            if (table.tail_beve_bytes()) {
                auto tail = rules::parse_beve(table.tail_beve());
                if (!tail) { load_error = std::move(tail.error().message); return false; }
                if (std::ranges::any_of(tail->rules, references_set)) return false;
                auto const branch = ruleset_tcp_eligibility(*tail, {});
                tcp.ct |= branch.ct;
                tcp.cf &= branch.cf;
            }
            used[*index] = 1;
            if (!mapped_sets) mapped_sets = std::make_shared<rules::MappedRuleSets>();
            mapped_sets->emplace(sets[*index].name, std::move(*mm));
            eligibility.emplace(sets[*index].name, tcp);
            retained = true;
            return true;
        };
        if (config.ordered_tcp) ordered.reserve(config.ordered_tcp->rules.size());
        if (config.ordered_tcp) for (auto const& rule : config.ordered_tcp->rules) {
            rules::ProgramAction action{action_for_rule(rule), rule.outbound, rule.connect_timeout_ms, rule.route_only,
                rule.reject_method, rule.reject_no_drop, rule.tls_record_fragment,
                rule.tls_fragment_min, rule.tls_fragment_max, rule.tcp_prefix, rule.tcp_prefix_len,
                rule.udp_timeout_ms, rule.udp_adaptive_timeout, rule.override_address,
                rule.override_port, rule.tls_fragment_fallback_delay_ms, rule.fallback_delay_ms,
                rule.extra.resolve_strategy, rule.extra.resolve_server, rule.extra.resolve_disable_cache,
                rule.extra.resolve_rewrite_ttl, rule.extra.resolve_client_subnet,
                rule.extra.sniff_protocols, rule.extra.sniff_override_destination,
                rule.extra.sniff_timeout_ms, rule.extra.udp_disable_domain_unmapping,
                rule.action == config::OrderedTcpAction::bypass && rule.outbound_name.has_value()};
            std::shared_ptr<rules::MmapMatcher const> direct_mmap;
            rules::RuleSet guard;
            bool direct_mmap_src = false;
            if (rule.set_index) {
                if (*rule.set_index >= sets.size()) return std::unexpected("unknown ordered rule-set");
                used[*rule.set_index] = 1;
                auto mm = try_mmap(sets[*rule.set_index].file, rule.ip_cidr_match_source);
                if (!mm) return std::unexpected(std::move(mm.error()));
                if (*mm) { direct_mmap = std::move(*mm); direct_mmap_src = rule.ip_cidr_match_source; }
            } else if (rule.predicates.rules.size() == 1) {
                auto const& root = rule.predicates.rules.front();
                auto const* operand = mapped_operand(root);
                if (auto found = operand ? find_entry(operand->value) : std::nullopt) {
                    auto mm = try_mmap(sets[*found].file);
                    if (!mm) return std::unexpected(std::move(mm.error()));
                    if (*mm) {
                        used[*found] = 1;
                        direct_mmap = std::move(*mm);
                        if (operand != &root) {
                            rules::Rule remaining{"and", {}, {}};
                            for (auto const& child : root.children)
                                if (&child != operand) remaining.children.push_back(child);
                            if (remaining.children.size() == 1) guard.rules.push_back(std::move(remaining.children.front()));
                            else guard.rules.push_back(std::move(remaining));
                        }
                    }
                }
            }
            if (direct_mmap) {
                if (rule.fallback_delay_ms) {
                    auto tcp_ok = mmap_can_match_tcp(*direct_mmap);
                    if (!tcp_ok) return std::unexpected(std::move(tcp_ok.error()));
                    if (!*tcp_ok || (!guard.rules.empty() && !ruleset_tcp_eligibility(guard, {}).ct))
                        return std::unexpected("fallback-delay is unsupported on non-TCP routing rules");
                }
                ordered.push_back({std::move(guard), std::move(action),
                    domain_source_for(rule.domain), std::move(direct_mmap), direct_mmap_src});
                continue;
            }
            auto source = &rule.predicates;
            std::optional<rules::RuleSet> mapped;
            if (rule.set_index) {
                if (!rule.ip_cidr_match_source) {
                    source = lookup_index(*rule.set_index);
                    if (!source) return std::unexpected(load_error.value_or("unknown ordered rule-set"));
                } else {
                    auto parsed = load(sets[*rule.set_index].file, true);
                    if (!parsed) return std::unexpected(std::move(parsed.error()));
                    mapped.emplace(std::move(*parsed));
                    source = &*mapped;
                }
            }
            std::size_t budget = rules::max_rules;
            retained = false;
            auto predicates = rules::expand_rule_sets(*source, lookup, budget, bind_mapped);
            if (load_error) return std::unexpected(std::move(*load_error));
            if (!predicates) return std::unexpected(std::move(predicates.error().message));
            if (rule.fallback_delay_ms && !predicates->rules.empty() && !ruleset_tcp_eligibility(*predicates, eligibility).ct)
                return std::unexpected("fallback-delay is unsupported on non-TCP routing rules");
            ordered.push_back({std::move(*predicates), std::move(action), domain_source_for(rule.domain)});
            if (retained) ordered.back().mapped_sets = mapped_sets;
        }
        for (auto const& in : config.inbounds) {
            if (!in.tun) continue;
            // A strict TUN is the only routed device. Other profiles can share sets across devices.
            bool v4 = !in.tun->strict_route || in.tun->inet4_address;
            bool v6 = !in.tun->strict_route || in.tun->inet6_address;
            for (auto const* list : {&in.tun->route_address_sets, &in.tun->route_exclude_address_sets}) {
                for (auto const& tag : *list) {
                    if (std::ranges::contains(tun_cidrs, tag, [](auto const& x) noexcept -> auto const& { return x.first; }))
                        continue;
                    std::vector<std::string> cidrs;
                    if (auto found = find_entry(tag)) {
                        auto mm = try_mmap(sets[*found].file);
                        if (!mm) return std::unexpected(std::move(mm.error()));
                        if (*mm) {
                            used[*found] = 1;
                            if (auto ok = detail::collect_ip_cidrs_mmap(**mm, cidrs, v4, v6); !ok)
                                return std::unexpected(std::move(ok.error()));
                            tun_cidrs.emplace_back(tag, std::move(cidrs));
                            continue;
                        }
                    }
                    auto const* src = lookup(tag);
                    if (!src) return std::unexpected(load_error.value_or("unknown TUN rule-set: " + tag));
                    detail::collect_ip_cidrs(*src, cidrs, v4, v6);
                    tun_cidrs.emplace_back(tag, std::move(cidrs));
                }
            }
        }
        for (std::size_t i=0; i<sets.size(); ++i)
            if (!used[i]) return std::unexpected("unreferenced rule-set: " + sets[i].name);
        return {};
    }

    inline auto apply_tun_route_sets_impl(config::TunInbound& tun,
        std::vector<std::pair<std::string, std::vector<std::string>>> const& tun_cidrs)
        -> std::expected<void, std::string> {
        auto add_from = [&](std::vector<std::string> const& tags, std::vector<std::string>& dst, std::size_t cap)
            -> std::expected<void, std::string> {
            if (tags.empty()) return {};
            std::unordered_set<std::string> seen(dst.begin(), dst.end());
            for (auto const& tag : tags) {
                auto it = std::ranges::find(tun_cidrs, tag, [](auto const& x) noexcept -> auto const& { return x.first; });
                if (it == tun_cidrs.end()) return std::unexpected("TUN rule-set not loaded: " + tag);
                for (auto const& cidr : it->second) {
                    if (!(cidr.contains(':') ? tun.inet6_address : tun.inet4_address)) continue;
                    if (!seen.insert(cidr).second) continue;
                    if (dst.size() >= cap) return std::unexpected("TUN route-set CIDR limit exceeded: " + tag);
                    dst.push_back(cidr);
                }
            }
            return {};
        };
        if (auto ok = add_from(tun.route_address_sets, tun.route_includes, detail::max_tun_route_cidrs); !ok) return ok;
        if (auto ok = add_from(tun.route_exclude_address_sets, tun.route_excludes, detail::max_tun_route_cidrs); !ok) return ok;
        return {};
    }
}
