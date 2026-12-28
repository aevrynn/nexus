export module rules;
import std;
import functional;
import platform.ip_intervals;
import rules.regex;
export import :mmap;
export import :types;

export namespace rules {
    [[nodiscard]] auto parse_protocol(std::string_view) noexcept -> std::optional<Protocol>;
    [[nodiscard]] auto parse_protocol_list(std::string_view) noexcept -> std::optional<std::uint32_t>;
    // Domain predicates accept ASCII hostnames, a stricter subset than DNS
    // wire labels. Metadata outside this subset remains unknown.
    [[nodiscard]] auto valid_domain(std::string_view name) -> bool;
    [[nodiscard]] auto valid_source_interface(std::string_view) noexcept -> bool;
    [[nodiscard]] auto valid_client_name(std::string_view) noexcept -> bool;
    [[nodiscard]] auto parse_source_uid(std::string_view) noexcept -> std::optional<std::uint32_t>;
    [[nodiscard]] auto is_private_address(std::span<std::uint8_t const> address) noexcept -> bool;
    [[nodiscard]] auto parse_mac(std::string_view) noexcept -> std::optional<MacAddress>;
    [[nodiscard]] auto parse_dscp(std::string_view) noexcept -> std::optional<std::uint8_t>;
    [[nodiscard]] auto parse_dscp_list(std::string_view) noexcept -> std::optional<std::uint64_t>;

    class Matcher {
    public:
        enum class Truth { no, yes, unknown };
    private:
        enum class Kind {
            suffix, domain, keyword, wildcard, inbound, auth_user, process_name, process_path,
            domain_regex, process_path_regex, package_name_regex, source_interface, ip, source_ip, ip_version,
            ip_is_private, source_private, ip_is_cgnat, source_cgnat, ip_accept_any, source_ip_accept_any,
            port, source_port, source_uid, source_gid, source_user, package_name,
            network, network_type, network_is_expensive, network_is_constrained,
            wifi_ssid, wifi_bssid, default_interface_ip, network_interface_ip,
            dns_server_address, dns_search_domain,
            query_type, protocol, client, tls_ech, dscp, source_mac, gateway_mac, route_mode,
            all, any, negate, mapped_set
        };
        struct IpPredicate { std::array<std::uint8_t, 16> address; unsigned prefix, family; };
        struct DnsServerAddrEntry { std::string server; IpPredicate ip; };
        struct NetworkInterfaceIp { std::array<std::uint8_t, 16> address; std::uint8_t prefix, family; NetworkType type; };
        struct PortPredicate { std::uint16_t first, last; };
        struct ChildRange { std::uint32_t first, count, any_index = std::numeric_limits<std::uint32_t>::max(); };
        struct Entry {
            Kind kind = Kind::suffix;
            // Only trivial payloads share storage; kind selects the active one.
            union {
                IpPredicate ip{};
                NetworkInterfaceIp net_if_ip;
                PortPredicate port;
                Network network;
                Protocol protocol;
                ChildRange children;
                std::string_view text;
                std::uint8_t ip_version;
                std::uint16_t query_type;
                std::uint32_t source_uid;
                std::uint32_t regex;
                std::uint32_t mapped_set;
                std::uint32_t dns_server_addr;
                bool offered;
                std::uint64_t dscp_mask;
                MacAddress mac;
                RouteMode route_mode;
                NetworkType network_type;
            };
        };
        struct Prepared {
            MatchInput input;
            std::array<std::uint8_t, 16> address{};
            unsigned family = 0;
            std::array<std::uint8_t, 16> source_address{};
            unsigned source_family = 0;
            bool match_mapped_ipv4 = false;
            bool domain_absent = false;
            bool domain_normalized = false;
            std::optional<std::span<ProgramAddress const>> candidates;
        };
        struct IndexedDomain { std::string_view text; std::size_t rule; };
        struct IndexedIp { std::array<std::uint8_t, 16> address; std::size_t rule; };
        struct IpGroup { unsigned prefix; std::vector<IndexedIp> entries; };
        using IpIndex = std::vector<IpGroup>;
        struct IpIntervals {
            std::vector<platform::ip::V4Interval> ipv4;
            std::vector<platform::ip::V6Interval> ipv6;
            [[nodiscard]] auto empty() const noexcept -> bool { return ipv4.empty() && ipv6.empty(); }
        };
        struct AnyIndex {
            IpIntervals destination;
            std::vector<std::uint32_t> domains, suffixes, remainder;
            std::shared_ptr<IpIntervals const> source;
        };
        struct MappedSet {
            std::shared_ptr<MmapMatcher const> table;
            std::shared_ptr<Matcher const> tail;
            bool match_source;
        };
        std::vector<MappedSet> mapped_sets_;
        bool uses_source_uid_ = false, uses_process_ = false, uses_dns_context_ = false, uses_query_type_ = false;
        bool needs_source_ = false, needs_auth_user_ = false, needs_inbound_ = false;
        std::vector<Entry> entries_;
        // Immutable after compilation. Both entries and sorted indexes borrow these bytes.
        std::shared_ptr<char const[]> text_arena_;
        std::vector<BoundedRegex> regexes_;
        std::vector<DnsServerAddrEntry> dns_server_addrs_;
        std::vector<std::uint32_t> children_;
        std::vector<std::size_t> roots_;
        std::vector<IndexedDomain> domains_, suffixes_;
        IpIndex ipv4_, ipv6_;
        std::vector<AnyIndex> any_indexes_;
        std::vector<std::size_t> unindexed_, ip_roots_, domain_roots_;
        std::shared_ptr<MmapMatcher const> mmap_;
        [[nodiscard]] static auto text_rule_kind(std::string_view type) noexcept -> std::optional<Kind>;
        [[nodiscard]] static auto parse_cidr_entry(std::string_view value) noexcept -> IpPredicate;
        [[nodiscard]] static auto parse_net_if_cidr(std::string_view value) noexcept -> NetworkInterfaceIp;
        [[nodiscard]] static auto prepare(MatchInput) -> std::expected<Prepared, Error>;
        [[nodiscard]] auto evaluate(std::size_t, Prepared const&) const noexcept -> Truth;
        [[nodiscard]] auto eval_bound_set(std::uint32_t index, Prepared const& input) const noexcept -> Truth {
            auto const& set = mapped_sets_[index];
            return eval_mmap(*set.table, set.tail.get(), input, set.match_source);
        }
        [[nodiscard]] auto eval_any_index(AnyIndex const&, Prepared const&) const noexcept -> Truth;
        [[nodiscard]] static auto eval_mmap(MmapMatcher const&, Matcher const*, Prepared const&, bool) noexcept -> Truth;
        [[nodiscard]] auto first_indexed_match(Prepared const&, std::size_t, std::size_t,
            std::uint8_t idx_mask = 0x0fu) const noexcept -> std::size_t;
        [[nodiscard]] auto first_match(Prepared const&) const noexcept -> std::optional<std::size_t>;
        [[nodiscard]] auto first_match(Prepared const&, std::size_t, std::size_t) const noexcept -> std::optional<std::size_t>;
        [[nodiscard]] static auto compile_raw(RuleSet&& set, std::span<std::uint32_t const> bindings = {}) -> std::expected<Matcher, Error>;
        // One-based group offsets for the IPv4 and IPv6 prefix lengths.
        // Only the compiler needs this scratch space.
        using PrefixGroups = std::array<std::uint8_t, 33 + 129>;
        auto index_root_range(std::size_t first, std::size_t last, PrefixGroups& groups) -> void;
        auto finalize_root_index() -> void;
        friend class RouteProgram;

    public:
        Matcher();
        Matcher(Matcher const&);
        Matcher(Matcher&&) noexcept;
        auto operator=(Matcher const&) -> Matcher&;
        auto operator=(Matcher&&) noexcept -> Matcher&;
        ~Matcher();

        [[nodiscard]] static auto compile(RuleSet const& set) -> std::expected<Matcher, Error>;
        [[nodiscard]] static auto compile(RuleSet&& set) -> std::expected<Matcher, Error>;
        using TailValidator = functional::function_ref<bool(RuleSet const&)>;
        [[nodiscard]] static auto compile_nxmm(std::shared_ptr<MmapMatcher const> mmap,
            TailValidator validate_tail = [](RuleSet const&) { return true; }) -> std::expected<Matcher, Error>;
        [[nodiscard]] auto empty() const noexcept -> bool { return roots_.empty() && !mmap_; }
        [[nodiscard]] auto uses_query_type() const noexcept -> bool { return uses_query_type_; }
        [[nodiscard]] auto match(MatchInput input) const -> std::expected<std::optional<std::size_t>, Error>;
        // Evaluate a mapped IPv6 address against both IPv6 and IPv4 predicates.
        [[nodiscard]] auto match_mapped(MatchInput input) const -> std::expected<std::optional<std::size_t>, Error>;
        // A one-root expression can expose unknown without turning NOT unknown
        // into a match. Multiple roots are not a single logical condition.
        [[nodiscard]] auto match_truth_mapped(MatchInput input,
            std::optional<std::span<ProgramAddress const>> candidates = {}) const -> std::expected<Truth, Error>;
    };

    // Callers may enable source predicates only after their routing paths
    // supply the actual source or deliberately leave it unknown.
    enum class SourceMetadata { unavailable, provided };
    enum class AuthMetadata { unavailable, provided };
    struct OutboundDistribution {
        std::size_t physical_count = 2;
        std::vector<std::vector<std::size_t>> groups;
        std::vector<std::vector<std::size_t>> udp_groups;

        [[nodiscard]] auto deterministic(std::size_t outbound, bool udp = false) const noexcept -> bool;
        [[nodiscard]] auto choose(std::size_t outbound, std::string_view host, bool udp = false) const noexcept -> std::size_t;
    };
    struct MatchedRoute {
        std::size_t outbound;
        std::optional<std::size_t> rule;
        std::optional<std::size_t> predicate;
        bool bypassed = false;
    };

    class RouteProgram {
        friend class ProgramCursor;
        static constexpr std::uint32_t no_index = std::numeric_limits<std::uint32_t>::max();
        static constexpr std::uint8_t flag_domain_idx = 1u << 0;
        static constexpr std::uint8_t flag_suffix_idx = 1u << 1;
        static constexpr std::uint8_t flag_ipv4_idx = 1u << 2;
        static constexpr std::uint8_t flag_ipv6_idx = 1u << 3;
        static constexpr std::uint8_t flag_unindexed = 1u << 4;
        static constexpr std::uint8_t flag_ip_root = 1u << 5;
        static constexpr std::uint8_t flag_domain_root = 1u << 6;
        struct Instruction {
            std::size_t first, last;
            ProgramAction action;
            DomainSource domain_source;
            std::uint32_t mapped_set = no_index;
            std::uint32_t unindexed_begin = 0, unindexed_end = 0;
            std::uint32_t local_any_index = no_index;
            std::uint32_t run_index = no_index;
            std::uint8_t flags = 0;
            std::size_t source_index = 0;
        };
        struct IndexedRun {
            std::size_t end_instr = 0;
            std::size_t root_last = 0;
            std::size_t first_ip_instr = 0, first_domain_instr = 0;
            DomainSource domain_source = DomainSource::explicit_target;
            std::uint8_t flags = 0;
        };
        // Uppercase domains borrow the storage here until the synchronous
        // scan finishes. A subsequent cursor poll always prepares new input.
        struct NormalizedDomains {
            std::array<std::array<char, 253>, 4> storage;
            std::array<std::optional<std::string_view>, 4> views{};
        };
        struct ScanResult { ProgramPreflightKind kind; std::size_t rule_index; };
        [[nodiscard]] static auto prepare_scan(ProgramInput const&, NormalizedDomains&, bool wait_unknown)
            -> std::expected<Matcher::Prepared, Error>;
        [[nodiscard]] auto scan_next(ProgramInput const&, std::size_t, Matcher::Prepared&, NormalizedDomains const&) const
            -> std::size_t;
        [[nodiscard]] auto scan_preflight(ProgramInput const&, std::size_t, Matcher::Prepared&, NormalizedDomains const&) const
            -> ScanResult;
        [[nodiscard]] auto evaluate_mapped(Instruction const&, Matcher::Prepared const&) const noexcept -> Matcher::Truth;
        Matcher matcher_;
        std::vector<Instruction> instructions_;
        std::vector<Matcher::AnyIndex> local_any_indexes_;
        std::vector<IndexedRun> runs_;
        std::vector<std::uint32_t> root_to_instr_;
        bool has_dns_hijack_ = false;
        std::size_t default_outbound_ = 0;
        std::shared_ptr<OutboundDistribution const> distribution_;
        std::shared_ptr<RuntimeRouteMode const> mode_state_;
        std::optional<std::string> inbound_;
        auto compile_predicates(std::span<ProgramRule const>, std::size_t root_count) -> std::expected<void, Error>;
    public:
        [[nodiscard]] static auto compile(std::span<ProgramRule const>, std::size_t outbound_count)
            -> std::expected<RouteProgram, Error>;
        [[nodiscard]] static auto compile_ordered(std::span<ProgramRule const> rules, std::size_t fallback,
            std::size_t outbound_count, std::uint32_t sniff_timeout_ms) -> std::expected<RouteProgram, std::string>;
        [[nodiscard]] static auto compile_policy(std::span<ProgramRule const>, std::size_t default_outbound,
            std::size_t outbound_count, SourceMetadata source = SourceMetadata::unavailable,
            std::optional<std::string_view> inbound = {}, AuthMetadata auth = AuthMetadata::unavailable)
            -> std::expected<RouteProgram, Error>;
        // Returns one action, or no result after the last instruction. Even
        // unconditional and exhausted programs validate supplied input.
        [[nodiscard]] auto next(ProgramInput const&, std::size_t start = 0) const
            -> std::expected<std::optional<ProgramStep>, Error>;
        // Unlike next(), stop on the first instruction whose predicates are
        // unknown, so the caller can supply missing context before proceeding.
        [[nodiscard]] auto preflight(ProgramInput const&, std::size_t start = 0) const -> std::expected<ProgramPreflight, Error>;
        // Stateless outbound resolution on top of the unified ordered engine.
        [[nodiscard]] auto preflight(std::string_view domain) const
            -> std::expected<std::optional<std::size_t>, Error>;
        [[nodiscard]] auto preflight(MatchInput input) const
            -> std::expected<std::optional<std::size_t>, Error>;
        [[nodiscard]] auto match(MatchInput input) const -> std::expected<std::size_t, Error> {
            return match_with_rule(input).transform([](MatchedRoute const& route) { return route.outbound; });
        }
        [[nodiscard]] auto match_with_rule(MatchInput input) const -> std::expected<MatchedRoute, Error>;

        auto set_distribution(std::shared_ptr<OutboundDistribution const> value) noexcept -> void {
            distribution_ = std::move(value);
        }
        auto set_runtime_mode(std::shared_ptr<RuntimeRouteMode const> value) noexcept -> void {
            mode_state_ = std::move(value);
        }
        [[nodiscard]] auto runtime_mode() const noexcept -> std::shared_ptr<RuntimeRouteMode const> const& {
            return mode_state_;
        }
        [[nodiscard]] auto mode_override(std::string_view host, bool udp = false) const noexcept -> std::optional<std::size_t> {
            if (!mode_state_) return {};
            auto m = mode_state_->mode.load(std::memory_order_acquire);
            if (m == RouteMode::direct) return std::size_t{0};
            if (m == RouteMode::global) return choose_outbound(mode_state_->global_outbound.load(std::memory_order_acquire), host, udp);
            return {};
        }
        [[nodiscard]] auto choose_outbound(std::size_t outbound, std::string_view host, bool udp = false) const noexcept -> std::size_t {
            return distribution_ ? distribution_->choose(outbound, host, udp) : outbound;
        }
        [[nodiscard]] auto default_outbound() const noexcept -> std::size_t { return default_outbound_; }
        [[nodiscard]] auto empty_rules() const noexcept -> bool { return instructions_.empty(); }
        [[nodiscard]] auto has_distribution() const noexcept -> bool { return static_cast<bool>(distribution_); }
        [[nodiscard]] auto distribution() const noexcept -> std::shared_ptr<OutboundDistribution const> const& {
            return distribution_;
        }
        [[nodiscard]] auto default_outbound_fast() const noexcept -> std::optional<std::size_t> {
            if (!empty_rules() || distribution_) return {};
            if (mode_state_) {
                auto m = mode_state_->mode.load(std::memory_order_acquire);
                if (m == RouteMode::direct) return std::size_t{0};
                if (m == RouteMode::global) return mode_state_->global_outbound.load(std::memory_order_acquire);
            }
            return default_outbound_;
        }
        [[nodiscard]] auto uses_source_uid() const noexcept -> bool { return matcher_.uses_source_uid_; }
        [[nodiscard]] auto uses_process() const noexcept -> bool { return matcher_.uses_process_; }
        [[nodiscard]] auto uses_dns_context() const noexcept -> bool { return matcher_.uses_dns_context_; }
        [[nodiscard]] auto needs_source() const noexcept -> bool { return matcher_.needs_source_; }
        [[nodiscard]] auto needs_auth_user() const noexcept -> bool { return matcher_.needs_auth_user_; }
        [[nodiscard]] auto inbound() const noexcept -> std::optional<std::string_view> {
            if (inbound_) return *inbound_;
            return {};
        }
        [[nodiscard]] auto size() const noexcept -> std::size_t { return instructions_.size(); }
        [[nodiscard]] auto has_dns_hijack() const noexcept -> bool { return has_dns_hijack_; }
    };
    struct ProgramRuleLocation {
        std::size_t source_index;
        DomainSource domain_source;
    };
    enum class ProgramCursorError { awaiting_action, terminal, stale_action, stale_uncertainty };
    // A single request owns this cursor. Continuing actions must be explicitly
    // acknowledged after their I/O completes; failed actions do not advance.
    class ProgramCursor {
        std::size_t index_ = 0;
        std::optional<ProgramStep> pending_;
        // An unresolved predicate and a final decision are mutually exclusive.
        std::optional<std::size_t> stopped_at_;
        RouteProgram const* program_ = nullptr;
        bool terminal_ = false;
    public:
        ProgramCursor() = default;
        ProgramCursor(ProgramCursor const&) = delete;
        auto operator=(ProgramCursor const&) -> ProgramCursor& = delete;
        [[nodiscard]] auto index() const noexcept -> std::size_t { return index_; }
        [[nodiscard]] auto terminal() const noexcept -> bool { return terminal_; }
        // The caller supplies the same live program. Never dereference a saved
        // pointer after an asynchronous request has released its snapshot.
        [[nodiscard]] auto active_rule(RouteProgram const& program) const noexcept -> std::optional<ProgramRuleLocation> {
            if (&program != program_) return {};
            auto index = pending_ ? std::optional(pending_->rule_index) : terminal_ ? stopped_at_ : std::nullopt;
            if (!index || *index >= program.instructions_.size()) return {};
            auto const& instruction = program.instructions_[*index];
            return ProgramRuleLocation{instruction.source_index, instruction.domain_source};
        }
        [[nodiscard]] auto pending() const noexcept -> std::optional<ProgramStep> const& { return pending_; }
        [[nodiscard]] auto poll(RouteProgram const&, ProgramInput const&, bool wait_unknown = true)
            -> std::expected<ProgramPreflight, Error>;
        [[nodiscard]] auto complete(ProgramStep const&) noexcept -> std::expected<void, ProgramCursorError>;
        // Skip only the uncertainty returned by the most recent poll. A later
        // poll may still pause at another rule after a continuing action.
        [[nodiscard]] auto skip_unknown(std::size_t rule_index) noexcept -> std::expected<void, ProgramCursorError>;
    };
    // The input budget applies to one decoded set. A compiled program can
    // combine many sets; its flat tables reserve UINT32_MAX as the missing index.
    inline constexpr unsigned max_rules = 4000000;
    inline constexpr std::size_t max_program_nodes = std::numeric_limits<std::uint32_t>::max() - 1u;
    inline constexpr unsigned max_rule_depth = 32;
    inline constexpr unsigned max_input_bytes = 268435456;

    // The lookup borrows the loaded sets for compilation only.
    using RuleSetLookup = functional::function_ref<RuleSet const*(std::string_view)>;
    // A bound mapped leaf is retained verbatim instead of materializing its table.
    using BindMappedSet = functional::function_ref<bool(std::string_view)>;
    [[nodiscard]] auto expand_rule_sets(RuleSet const&, RuleSetLookup, std::size_t& remaining,
        BindMappedSet bind = [](std::string_view) { return false; }) -> std::expected<RuleSet, Error>;
    [[nodiscard]] auto normalize_rule(Rule rule) -> std::expected<Rule, Error>;
    [[nodiscard]] auto normalize_set(RuleSet set) -> std::expected<RuleSet, Error>;
    [[nodiscard]] auto parse_kdl(std::string_view input) -> std::expected<RuleSet, Error>;
    [[nodiscard]] auto write_kdl(RuleSet const& set) -> std::expected<std::string, Error>;
    [[nodiscard]] auto parse_beve(std::string_view input) -> std::expected<RuleSet, Error>;
    [[nodiscard]] auto write_beve(RuleSet const& set) -> std::expected<std::string, Error>;
    [[nodiscard]] auto compile_nxmm(RuleSet set, bool ip_cidr_match_source = false,
        std::size_t max_bytes = max_input_bytes) -> std::expected<std::string, Error>;
    [[nodiscard]] auto parse_nxmm(std::string_view input, bool match_source = false) -> std::expected<RuleSet, Error>;
    [[nodiscard]] auto nxmm_to_ruleset(MmapMatcher const& matcher, bool match_source = false) -> std::expected<RuleSet, Error>;
}

export namespace policy {
    // An edge points from a consumer to a prerequisite. The returned order
    // places every prerequisite before its consumers; repeated edges are valid.
    struct DependencyEdge { std::size_t consumer, prerequisite; };
    enum class DependencyError { limit, invalid_edge, cycle };
    inline constexpr std::size_t max_dependency_nodes = 131072;
    inline constexpr std::size_t max_dependency_edges = 2097152;

    [[nodiscard]] auto validate_dependencies(std::size_t count, std::span<DependencyEdge const> edges)
        -> std::expected<void, DependencyError>;
    [[nodiscard]] auto dependency_order(std::size_t count, std::span<DependencyEdge const> edges)
        -> std::expected<std::vector<std::size_t>, DependencyError>;
}
