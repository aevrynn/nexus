module tailscale.dns_transport;
import std;
import encoding.hex;
import platform.ip_address;
import tailscale.magic_dns;
import tailscale.map_session;
import tailscale.snapshot;

namespace tailscale::dns_transport {
    namespace {
        namespace md = magic_dns;

        auto count_labels(std::string_view name) noexcept -> std::size_t {
            if (name.empty()) return 0;
            return static_cast<std::size_t>(std::ranges::count(name, '.')) + 1u;
        }

        auto suffix_match(std::string_view name, std::string_view suffix) noexcept -> bool {
            if (suffix.empty()) return true;
            if (name.size() < suffix.size()) return false;
            if (name == suffix) return true;
            return name.ends_with(suffix) && name[name.size() - suffix.size() - 1] == '.';
        }

        auto raw_key_v4(std::span<std::uint8_t const, 4> ip) -> std::string {
            return std::string(reinterpret_cast<char const*>(ip.data()), 4);
        }

        auto raw_key_v6(std::span<std::uint8_t const, 16> ip) -> std::string {
            return std::string(reinterpret_cast<char const*>(ip.data()), 16);
        }

        auto extract_resolver_ip(std::string_view addr) -> std::optional<std::string> {
            if (addr.starts_with("http://") || addr.starts_with("https://") || addr.starts_with("tls://")) {
                auto rest = addr.substr(addr.find("://") + 3);
                auto slash = rest.find('/');
                auto auth = (slash == std::string_view::npos) ? rest : rest.substr(0, slash);
                if (auth.empty()) return std::nullopt;
                if (auth.front() == '[') {
                    auto close = auth.find(']');
                    if (close == std::string_view::npos) return std::nullopt;
                    auth = auth.substr(1, close - 1);
                } else if (auto colon = auth.rfind(':'); colon != std::string_view::npos && auth.find(':') == colon) {
                    auth = auth.substr(0, colon);
                }
                if (platform::parse_ip_address(auth)) return std::string(auth);
                return std::nullopt;
            }
            if (platform::parse_ip_address(addr)) return std::string(addr);
            return std::nullopt;
        }

        auto filter_exit_resolvers(std::vector<md::ResolverEndpoint> const& list, bool via_exit_node)
            -> std::vector<md::ResolverEndpoint> {
            if (!via_exit_node) return list;
            std::vector<md::ResolverEndpoint> out;
            for (auto const& ep : list) {
                if (ep.use_with_exit_node) out.push_back(ep);
            }
            return out.empty() ? list : out;
        }

        auto select_default_resolvers(md::DnsConfig const& cfg, bool via_exit_node)
            -> std::vector<md::ResolverEndpoint> {
            if (!cfg.resolvers.empty()) {
                if (!via_exit_node) return cfg.resolvers;
                std::vector<md::ResolverEndpoint> filtered;
                for (auto const& ep : cfg.resolvers) {
                    if (ep.use_with_exit_node) filtered.push_back(ep);
                }
                if (!filtered.empty()) return filtered;
                for (auto const& ep : cfg.fallback_resolvers) {
                    if (ep.use_with_exit_node) filtered.push_back(ep);
                }
                if (!filtered.empty()) return filtered;
                if (!cfg.fallback_resolvers.empty()) return cfg.fallback_resolvers;
                return cfg.resolvers;
            }
            if (via_exit_node) {
                std::vector<md::ResolverEndpoint> filtered;
                for (auto const& ep : cfg.fallback_resolvers) {
                    if (ep.use_with_exit_node) filtered.push_back(ep);
                }
                if (!filtered.empty()) return filtered;
            }
            return cfg.fallback_resolvers;
        }
    }

    auto parse_reverse_ip(std::string_view qname) -> std::optional<ReverseIp> {
        auto norm = md::normalize_name(qname);
        constexpr std::string_view v4_suffix = ".in-addr.arpa";
        constexpr std::string_view v6_suffix = ".ip6.arpa";

        if (norm.size() > v4_suffix.size() && norm.ends_with(v4_suffix)) {
            std::string_view body(norm.data(), norm.size() - v4_suffix.size());
            ReverseIp out{.family = 4};
            std::size_t pos = 0;
            for (int i = 3; i >= 0; --i) {
                auto dot = body.find('.', pos);
                if ((i > 0 && dot == std::string_view::npos) || (i == 0 && dot != std::string_view::npos))
                    return std::nullopt;
                auto label = (i > 0) ? body.substr(pos, dot - pos) : body.substr(pos);
                if (label.empty() || label.size() > 3 || (label.size() > 1 && label.front() == '0'))
                    return std::nullopt;
                unsigned val = 0;
                for (char c : label) {
                    if (c < '0' || c > '9') return std::nullopt;
                    val = val * 10u + static_cast<unsigned>(c - '0');
                }
                if (val > 255u) return std::nullopt;
                out.bytes[static_cast<std::size_t>(i)] = static_cast<std::uint8_t>(val);
                pos = dot + 1;
            }
            return out;
        }

        if (norm.size() == 63 + v6_suffix.size() && norm.ends_with(v6_suffix)) {
            std::string_view body(norm.data(), 63);
            ReverseIp out{.family = 6};
            for (std::size_t nib = 0; nib < 32; ++nib) {
                if (nib > 0 && body[2 * nib - 1] != '.') return std::nullopt;
                int v = encoding::hex_value(body[2 * nib]);
                if (v < 0) return std::nullopt;
                std::size_t byte_idx = 15 - (nib / 2);
                if ((nib % 2) == 0) out.bytes[byte_idx] |= static_cast<std::uint8_t>(v);
                else out.bytes[byte_idx] |= static_cast<std::uint8_t>(v << 4);
            }
            return out;
        }
        return std::nullopt;
    }

    auto is_tailscale_ip(ReverseIp const& ip) noexcept -> bool {
        if (ip.family == 4) {
            return ip.bytes[0] == 100 && (ip.bytes[1] & 0xc0u) == 64u;
        }
        if (ip.family == 6) {
            return ip.bytes[0] == 0xfd && ip.bytes[1] == 0x7a && ip.bytes[2] == 0x11 &&
                   ip.bytes[3] == 0x5c && ip.bytes[4] == 0xa1 && ip.bytes[5] == 0xe0;
        }
        return false;
    }

    auto TailscaleDnsEngine::set_options(Options options) -> void {
        std::lock_guard lock(mutex_);
        options_ = options;
    }

    auto TailscaleDnsEngine::options() const noexcept -> Options {
        std::lock_guard lock(mutex_);
        return options_;
    }

    auto TailscaleDnsEngine::snapshot_and_options() const
        -> std::pair<std::shared_ptr<Snapshot const>, Options> {
        std::lock_guard lock(mutex_);
        return {current_, options_};
    }

    auto TailscaleDnsEngine::update(md::DnsConfig config, std::span<snapshot::Peer const> peers,
                                    snapshot::Peer const* self) -> std::uint64_t {
        auto snap = std::make_shared<Snapshot>();
        snap->config = std::move(config);
        snap->config.magic_dns_suffix = md::normalize_name(snap->config.magic_dns_suffix);

        for (auto const& sd : snap->config.search_domains) {
            auto norm = md::normalize_name(sd);
            if (!norm.empty() &&
                std::ranges::find(snap->effective_search_domains, norm) == snap->effective_search_domains.end()) {
                snap->effective_search_domains.push_back(std::move(norm));
            }
        }
        if (snap->config.proxied && !snap->config.magic_dns_suffix.empty()) {
            auto suffix = md::normalize_name(snap->config.magic_dns_suffix);
            if (!suffix.empty()) {
                if (std::ranges::find(snap->effective_search_domains, suffix) == snap->effective_search_domains.end())
                    snap->effective_search_domains.push_back(suffix);
                snap->local_suffixes.push_back(std::move(suffix));
            }
        }

        auto add_server_addr = [&](md::ResolverEndpoint const& ep) {
            if (auto ip = extract_resolver_ip(ep.addr)) {
                if (std::ranges::find(snap->server_addresses, *ip) == snap->server_addresses.end())
                    snap->server_addresses.push_back(std::move(*ip));
            }
        };
        for (auto const& ep : snap->config.resolvers) add_server_addr(ep);
        for (auto const& ep : snap->config.fallback_resolvers) add_server_addr(ep);

        for (auto const& [domain, resolvers] : snap->config.split_routes) {
            auto norm = md::normalize_name(domain);
            if (norm.empty()) continue;
            if (resolvers.empty()) {
                if (std::ranges::find(snap->local_suffixes, norm) == snap->local_suffixes.end())
                    snap->local_suffixes.push_back(std::move(norm));
            } else {
                for (auto const& ep : resolvers) add_server_addr(ep);
                if (!snap->forwarded_routes.contains(norm)) snap->forwarded_suffixes.push_back(norm);
                snap->forwarded_routes.insert_or_assign(std::move(norm), resolvers);
            }
        }
        std::ranges::sort(snap->forwarded_suffixes, [](std::string const& a, std::string const& b) {
            auto la = count_labels(a), lb = count_labels(b);
            if (la != lb) return la > lb;
            if (a.size() != b.size()) return a.size() > b.size();
            return a < b;
        });

        auto add_peer = [&](snapshot::Peer const& peer) {
            if (!peer.machine_authorized || peer.expired || peer.dns_name.empty()) return;
            auto fqdn = md::normalize_name(peer.dns_name);
            if (fqdn.empty()) return;
            if (!fqdn.contains('.') && !snap->config.magic_dns_suffix.empty()) {
                fqdn.push_back('.');
                fqdn.append(snap->config.magic_dns_suffix);
            }
            HostEntry entry;
            entry.fqdn = fqdn;
            for (auto const& addr : peer.addresses) {
                if (addr.family == 4 && addr.bits == 32) {
                    std::array<std::uint8_t, 4> v4{};
                    std::copy_n(addr.address.begin(), 4, v4.begin());
                    entry.ipv4.push_back(v4);
                    snap->reverse_v4.try_emplace(raw_key_v4(v4), fqdn);
                } else if (addr.family == 6 && addr.bits == 128) {
                    entry.ipv6.push_back(addr.address);
                    snap->reverse_v6.try_emplace(raw_key_v6(addr.address), fqdn);
                }
            }
            if (!entry.ipv4.empty() || !entry.ipv6.empty()) {
                snap->hosts.insert_or_assign(fqdn, std::move(entry));
            }
        };
        if (self) add_peer(*self);
        for (auto const& peer : peers) add_peer(peer);

        for (auto const& extra : snap->config.extra_records) {
            if (!extra.type.empty() && extra.type != "A" && extra.type != "AAAA") continue;
            auto parsed = platform::parse_ip_address(extra.value);
            if (!parsed) continue;
            auto& entry = snap->hosts[extra.name];
            if (entry.fqdn.empty()) entry.fqdn = extra.name;
            if (parsed->size == 4 && (extra.type.empty() || extra.type == "A")) {
                std::array<std::uint8_t, 4> v4{};
                std::copy_n(parsed->bytes.begin(), 4, v4.begin());
                if (std::ranges::find(entry.ipv4, v4) == entry.ipv4.end()) entry.ipv4.push_back(v4);
            } else if (parsed->size == 16 && (extra.type.empty() || extra.type == "AAAA")) {
                if (std::ranges::find(entry.ipv6, parsed->bytes) == entry.ipv6.end())
                    entry.ipv6.push_back(parsed->bytes);
            }
        }

        std::lock_guard lock(mutex_);
        snap->generation = ++generation_;
        current_ = std::move(snap);
        return generation_;
    }

    auto TailscaleDnsEngine::sync_from_state(map_session::State const& state) -> std::uint64_t {
        if (!state.ready()) {
            clear();
            return 0;
        }
        md::DnsConfig cfg = state.dns_config() ? *state.dns_config() : md::DnsConfig{};
        return update(std::move(cfg), state.peers(), state.self());
    }

    auto TailscaleDnsEngine::clear() noexcept -> void {
        std::lock_guard lock(mutex_);
        current_.reset();
    }

    auto TailscaleDnsEngine::ready() const noexcept -> bool {
        std::lock_guard lock(mutex_);
        return current_ != nullptr;
    }

    auto TailscaleDnsEngine::generation() const noexcept -> std::uint64_t {
        std::lock_guard lock(mutex_);
        return current_ ? current_->generation : 0;
    }

    auto TailscaleDnsEngine::search_domains() const -> std::vector<std::string> {
        auto [snap, opts] = snapshot_and_options();
        (void)opts;
        return snap ? snap->effective_search_domains : std::vector<std::string>{};
    }

    auto TailscaleDnsEngine::server_addresses() const -> std::vector<std::string> {
        auto [snap, opts] = snapshot_and_options();
        (void)opts;
        return snap ? snap->server_addresses : std::vector<std::string>{};
    }

    auto TailscaleDnsEngine::preferred_domain(std::string_view qname) const -> bool {
        auto [snap, opts] = snapshot_and_options();
        if (!snap) return false;
        auto norm = md::normalize_name(qname);
        if (norm.empty()) return false;

        if (auto rev = parse_reverse_ip(norm)) {
            if (rev->family == 4) {
                std::array<std::uint8_t, 4> v4{};
                std::copy_n(rev->bytes.begin(), 4, v4.begin());
                if (snap->reverse_v4.contains(raw_key_v4(v4))) return true;
            } else if (rev->family == 6) {
                if (snap->reverse_v6.contains(raw_key_v6(rev->bytes))) return true;
            }
            if (snap->config.proxied && is_tailscale_ip(*rev)) return true;
        }

        auto match_route = [&](std::string_view candidate, bool& is_forwarded) -> bool {
            for (auto const& ls : snap->local_suffixes) {
                if (suffix_match(candidate, ls)) { is_forwarded = false; return true; }
            }
            for (auto const& fs : snap->forwarded_suffixes) {
                if (suffix_match(candidate, fs)) { is_forwarded = true; return true; }
            }
            return false;
        };

        bool fwd = false;
        if (match_route(norm, fwd)) return true;
        if (md::lookup_via_host(norm, snap->config.magic_dns_suffix)) return true;
        if (snap->hosts.contains(norm)) return true;

        if (!opts.accept_search_domain || norm.contains('.')) return false;
        for (auto const& sd : snap->effective_search_domains) {
            auto expanded = norm + "." + sd;
            if (snap->hosts.contains(expanded) || md::lookup_via_host(expanded, snap->config.magic_dns_suffix))
                return true;
            bool exp_fwd = false;
            if (match_route(expanded, exp_fwd) && exp_fwd) return true;
        }
        return false;
    }

    auto TailscaleDnsEngine::resolve_exact_locked(Snapshot const& snap, Options const& opts,
                                                  std::string_view norm, std::uint16_t qtype,
                                                  bool allow_default_resolvers) const -> QueryDecision {
        QueryDecision out;
        out.canonical_qname = std::string(norm);
        out.ttl_s = opts.default_ttl_s;

        // 1. Reverse DNS PTR lookup for Tailnet peers and Tailscale IP ranges.
        if (auto rev = parse_reverse_ip(norm)) {
            std::optional<std::string_view> target_fqdn;
            if (rev->family == 4) {
                std::string_view k4(reinterpret_cast<char const*>(rev->bytes.data()), 4);
                if (auto it = snap.reverse_v4.find(k4); it != snap.reverse_v4.end())
                    target_fqdn = it->second;
            } else if (rev->family == 6) {
                std::string_view k6(reinterpret_cast<char const*>(rev->bytes.data()), 16);
                if (auto it = snap.reverse_v6.find(k6); it != snap.reverse_v6.end())
                    target_fqdn = it->second;
            }
            if (target_fqdn) {
                out.action = Action::answer_local;
                out.matched_fqdn = std::string(*target_fqdn);
                if (qtype == qtype_ptr || qtype == qtype_any) {
                    out.ptr_targets.push_back(std::string(*target_fqdn) + ".");
                }
                return out;
            }
            if (snap.config.proxied && is_tailscale_ip(*rev)) {
                out.action = Action::nxdomain;
                return out;
            }
        }

        // 2. 4via6 synthetic IPv6 MagicDNS host.
        if (auto via = md::lookup_via_host(norm, snap.config.magic_dns_suffix)) {
            out.action = Action::answer_local;
            out.matched_fqdn = std::string(norm);
            if (qtype == qtype_aaaa || qtype == qtype_any) out.ipv6.push_back(*via);
            return out;
        }

        // 3. Exact MagicDNS peer or ExtraRecords host match.
        if (auto it = snap.hosts.find(norm); it != snap.hosts.end()) {
            out.action = Action::answer_local;
            out.matched_fqdn = it->second.fqdn;
            if (qtype == qtype_a || qtype == qtype_any) out.ipv4 = it->second.ipv4;
            if (qtype == qtype_aaaa || qtype == qtype_any) out.ipv6 = it->second.ipv6;
            return out;
        }

        // 4. Local (resolver-less) routes answer NXDOMAIN authoritatively without forwarding.
        for (auto const& ls : snap.local_suffixes) {
            if (suffix_match(norm, ls)) {
                out.action = Action::nxdomain;
                return out;
            }
        }

        // 5. Split-DNS forwarded routes (longest label-count suffix wins).
        for (auto const& fs : snap.forwarded_suffixes) {
            if (suffix_match(norm, fs)) {
                auto route_it = snap.forwarded_routes.find(fs);
                if (route_it != snap.forwarded_routes.end() && !route_it->second.empty()) {
                    out.action = Action::forward;
                    out.forwards.push_back(ForwardAttempt{
                        .query_name = std::string(norm),
                        .upstreams = filter_exit_resolvers(route_it->second, opts.via_exit_node),
                        .is_default_resolver = false,
                    });
                    return out;
                }
            }
        }

        // 6. Optional Tailnet default resolvers (when accept_default_resolvers is enabled).
        if (allow_default_resolvers) {
            auto defaults = select_default_resolvers(snap.config, opts.via_exit_node);
            if (!defaults.empty()) {
                out.action = Action::forward;
                out.forwards.push_back(ForwardAttempt{
                    .query_name = std::string(norm),
                    .upstreams = std::move(defaults),
                    .is_default_resolver = true,
                });
                return out;
            }
            out.action = Action::no_default_resolvers;
            return out;
        }

        out.action = Action::nxdomain;
        return out;
    }

    auto TailscaleDnsEngine::resolve_exact(std::string_view qname, std::uint16_t qtype,
                                           bool allow_default_resolvers) const -> QueryDecision {
        auto [snap, opts] = snapshot_and_options();
        if (!snap) return QueryDecision{.action = Action::not_ready, .ttl_s = opts.default_ttl_s};
        auto norm = md::normalize_name(qname);
        if (norm.empty()) return QueryDecision{.action = Action::nxdomain, .ttl_s = opts.default_ttl_s};
        return resolve_exact_locked(*snap, opts, norm, qtype, allow_default_resolvers);
    }

    auto TailscaleDnsEngine::resolve(std::string_view qname, std::uint16_t qtype) const -> QueryDecision {
        auto [snap, opts] = snapshot_and_options();
        if (!snap) return QueryDecision{.action = Action::not_ready, .ttl_s = opts.default_ttl_s};
        auto norm = md::normalize_name(qname);
        if (norm.empty()) return QueryDecision{.action = Action::nxdomain, .ttl_s = opts.default_ttl_s};

        if (opts.accept_search_domain && !norm.contains('.')) {
            auto bare = resolve_exact_locked(*snap, opts, norm, qtype, false);
            if (bare.action == Action::answer_local) return bare;

            QueryDecision combined;
            combined.canonical_qname = norm;
            combined.ttl_s = opts.default_ttl_s;
            combined.action = Action::nxdomain;

            for (auto const& sd : snap->effective_search_domains) {
                auto expanded = norm + "." + sd;
                auto step = resolve_exact_locked(*snap, opts, expanded, qtype, false);
                if (step.action == Action::answer_local) {
                    if (combined.forwards.empty()) {
                        step.canonical_qname = norm;
                        return step;
                    }
                    // Earlier search domain required forwarding; keep combined forward plan.
                    break;
                }
                if (step.action == Action::forward) {
                    combined.action = Action::forward;
                    for (auto& f : step.forwards) combined.forwards.push_back(std::move(f));
                }
            }
            return combined;
        }

        return resolve_exact_locked(*snap, opts, norm, qtype, opts.accept_default_resolvers);
    }
}
