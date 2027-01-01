export module plugin.tailscale.dns_transport;
import std;
import plugin.tailscale.services;
import plugin.tailscale.name_index;
import plugin.tailscale.magic_dns;
import plugin.tailscale.map_session;
import plugin.tailscale.snapshot;

export namespace tailscale::dns_transport {
    inline constexpr std::uint16_t qtype_a = 1;
    inline constexpr std::uint16_t qtype_ptr = 12;
    inline constexpr std::uint16_t qtype_aaaa = 28;
    inline constexpr std::uint16_t qtype_any = 255;

    struct Options {
        bool accept_default_resolvers = false;
        bool accept_search_domain = false;
        bool via_exit_node = false;
        std::uint32_t default_ttl_s = 600;
        auto operator==(Options const&) const -> bool = default;
    };

    enum class Action : std::uint8_t {
        not_ready,
        answer_local,
        nxdomain,
        forward,
        no_default_resolvers,
    };

    struct ForwardAttempt {
        std::string query_name;
        std::vector<magic_dns::ResolverEndpoint> upstreams;
        bool is_default_resolver = false;
        auto operator==(ForwardAttempt const&) const -> bool = default;
    };

    struct QueryDecision {
        Action action = Action::not_ready;
        std::string canonical_qname;
        std::string matched_fqdn;
        std::vector<std::array<std::uint8_t, 4>> ipv4;
        std::vector<std::array<std::uint8_t, 16>> ipv6;
        std::vector<std::string> ptr_targets;
        std::vector<ForwardAttempt> forwards;
        std::uint32_t ttl_s = 600;
    };

    struct ReverseIp {
        std::uint8_t family = 0; // 4 or 6
        std::array<std::uint8_t, 16> bytes{};
        auto operator==(ReverseIp const&) const -> bool = default;
    };

    // Parses an RFC 1035 / RFC 3596 reverse DNS name (*.in-addr.arpa or *.ip6.arpa).
    [[nodiscard]] auto parse_reverse_ip(std::string_view qname) -> std::optional<ReverseIp>;

    // Reports whether an IP falls in Tailscale's CGNAT (100.64.0.0/10) or ULA (fd7a:115c:a1e0::/48) space.
    [[nodiscard]] auto is_tailscale_ip(ReverseIp const& ip) noexcept -> bool;

    // Thread-safe Tailscale DNS transport engine matching sing-box v1.15 Tailscale DNSTransport semantics:
    // - Authoritative MagicDNS A / AAAA / PTR / 4via6 / ExtraRecords resolution from live MapSession snapshots
    // - Local (resolver-less) routes vs longest-suffix split-DNS forwarded routes
    // - Optional search domain expansion (accept_search_domain)
    // - Optional Tailnet global/default resolvers (accept_default_resolvers)
    class TailscaleDnsEngine {
        struct HostEntry {
            std::string fqdn;
            std::vector<std::array<std::uint8_t, 4>> ipv4;
            std::vector<std::array<std::uint8_t, 16>> ipv6;
        };

        struct Snapshot {
            magic_dns::DnsConfig config;
            std::vector<std::string> effective_search_domains;
            magic_dns::RouteIndex routes;
            NameIndex<HostEntry> hosts;
            NameIndex<std::string> reverse_v4; // 4-byte raw key -> fqdn
            NameIndex<std::string> reverse_v6; // 16-byte raw key -> fqdn
            std::vector<std::string> server_addresses;
            std::uint64_t generation = 0;
        };

        mutable std::mutex mutex_;
        Options options_;
        std::shared_ptr<Snapshot const> current_;
        std::uint64_t generation_ = 0;
        std::uint64_t metadata_generation_ = 0;

        [[nodiscard]] auto resolve_exact_locked(Snapshot const& snap, Options const& opts,
                                                std::string_view norm, std::uint16_t qtype,
                                                bool allow_default_resolvers) const -> QueryDecision;
        [[nodiscard]] auto snapshot_and_options() const
            -> std::pair<std::shared_ptr<Snapshot const>, Options>;

    public:
        explicit TailscaleDnsEngine(Options options = {}) : options_(options) {}

        auto set_options(Options options) -> void;
        [[nodiscard]] auto options() const noexcept -> Options;

        auto update(magic_dns::DnsConfig config, std::span<snapshot::Peer const> peers,
                    snapshot::Peer const* self = nullptr) -> std::uint64_t;
        auto sync_from_state(map_session::State const& state) -> std::uint64_t;
        auto clear() noexcept -> void;

        [[nodiscard]] auto ready() const noexcept -> bool;
        [[nodiscard]] auto generation() const noexcept -> std::uint64_t;
        [[nodiscard]] auto metadata_generation(this TailscaleDnsEngine const& self) noexcept -> std::uint64_t {
            std::lock_guard guard(self.mutex_);
            return self.metadata_generation_;
        }
        [[nodiscard]] auto search_domains() const -> std::vector<std::string>;
        [[nodiscard]] auto server_addresses() const -> std::vector<std::string>;

        // Matches sing-box DNSTransport::PreferredDomain(domain).
        [[nodiscard]] auto preferred_domain(std::string_view qname) const -> bool;

        // Evaluates a single exact (non-search-expanded) query against local hosts, PTR,
        // local/split routes, and optional default resolvers.
        [[nodiscard]] auto resolve_exact(std::string_view qname, std::uint16_t qtype,
                                         bool allow_default_resolvers) const -> QueryDecision;

        // Full Tailscale DNS query decision including search domain expansion when
        // accept_search_domain is enabled and qname is a single label.
        [[nodiscard]] auto resolve(std::string_view qname, std::uint16_t qtype, bool defaults, bool search) const
            -> QueryDecision;

        // Sequential search-domain exchange helper: invokes forward_fn(ForwardAttempt) for
        // forwarded candidates and stops at the first non-NXDOMAIN answer (matching sing-box
        // exchangeWithSearchDomains).
        template<class ForwardFn>
        auto exchange(std::string_view qname, std::uint16_t qtype, ForwardFn&& forward_fn) const
            -> QueryDecision {
            auto [snap, opts] = snapshot_and_options();
            if (!snap) return QueryDecision{.action = Action::not_ready, .ttl_s = opts.default_ttl_s};
            auto norm = magic_dns::normalize_name(qname);
            if (norm.empty()) return QueryDecision{.action = Action::nxdomain, .ttl_s = opts.default_ttl_s};

            if (opts.accept_search_domain && !norm.contains('.')) {
                auto bare = resolve_exact_locked(*snap, opts, norm, qtype, false);
                if (bare.action == Action::answer_local) return bare;
                QueryDecision last{.action = Action::nxdomain, .canonical_qname = norm, .ttl_s = opts.default_ttl_s};
                for (auto const& sd : snap->effective_search_domains) {
                    auto expanded = norm + "." + sd;
                    auto step = resolve_exact_locked(*snap, opts, expanded, qtype, false);
                    if (step.action == Action::answer_local) {
                        step.canonical_qname = norm;
                        return step;
                    }
                    if (step.action == Action::forward && !step.forwards.empty()) {
                        auto forwarded = forward_fn(step.forwards.front());
                        forwarded.canonical_qname = norm;
                        if (forwarded.action != Action::nxdomain) return forwarded;
                        last = std::move(forwarded);
                    }
                }
                return last;
            }
            auto decision = resolve_exact_locked(*snap, opts, norm, qtype, opts.accept_default_resolvers);
            if (decision.action == Action::forward && !decision.forwards.empty()) {
                auto forwarded = forward_fn(decision.forwards.front());
                forwarded.canonical_qname = norm;
                return forwarded;
            }
            return decision;
        }
    };
}
