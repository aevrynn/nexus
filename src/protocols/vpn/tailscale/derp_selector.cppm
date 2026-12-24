export module tailscale.derp_selector;
import std;
import containers.flat_hash_map;
import tailscale.control_messages;
import tailscale.snapshot;

namespace tailscale::derp_selector {
    auto valid_ip_literal(std::string_view text, std::uint8_t expected_size) noexcept -> bool;
    auto is_valid_derp_tls_host(std::string_view host) noexcept -> bool;
}

export namespace tailscale::derp_selector {
    using Clock = std::chrono::steady_clock;

    inline constexpr std::uint16_t default_derp_port = 443;
    inline constexpr std::int32_t default_stun_port = 3478;
    inline constexpr std::size_t max_regions = 64;
    inline constexpr std::size_t max_nodes_per_region = 16;
    inline constexpr std::size_t max_total_nodes = 256;

    struct DerpNodeSpec {
        std::string name;
        std::uint16_t region_id = 0;
        std::string host_name;
        std::string cert_name;
        std::string ipv4;
        std::string ipv6;
        std::uint16_t derp_port = default_derp_port;
        std::int32_t stun_port = default_stun_port; // -1 disables STUN
        bool stun_only = false;
        bool insecure_for_tests = false;
        bool can_port_80 = false;
        std::string stun_test_ip;

        [[nodiscard]] auto can_serve_derp(bool allow_insecure_for_tests) const noexcept -> bool;
        [[nodiscard]] auto stun_enabled() const noexcept -> bool { return stun_port > 0 && stun_port <= 65535; }
        [[nodiscard]] auto pinned_cert_sha256() const noexcept -> std::optional<std::string_view>;
        [[nodiscard]] auto effective_tls_server_name() const noexcept -> std::string_view;
        auto operator==(DerpNodeSpec const&) const -> bool = default;
    };

    struct DerpRegionSpec {
        std::uint16_t region_id = 0;
        std::string region_code;
        std::string region_name;
        bool avoid = false;
        bool no_measure_no_home = false;
        std::vector<DerpNodeSpec> nodes;

        [[nodiscard]] auto can_serve_derp(bool allow_insecure_for_tests = false) const noexcept -> bool;
        [[nodiscard]] auto can_serve_home(bool allow_insecure_for_tests = false) const noexcept -> bool;
        auto operator==(DerpRegionSpec const&) const -> bool = default;
    };

    struct DerpMap {
        bool omit_default_regions = false;
        containers::FlatHashMap<std::uint16_t, double> region_scores;
        std::map<std::uint16_t, DerpRegionSpec> regions;

        [[nodiscard]] auto score_for(std::uint16_t region_id) const noexcept -> double;
        auto operator==(DerpMap const&) const -> bool = default;
    };

    struct DerpTarget {
        std::uint16_t region_id = 0;
        std::string region_code;
        std::string node_name;
        std::string host_name;
        std::string authority;
        std::string tls_server_name;
        std::optional<std::string> tls_cert_sha256;
        std::uint16_t port = default_derp_port;
        std::optional<std::string> ipv4;
        std::optional<std::string> ipv6;
        bool ipv4_disabled = false;
        bool ipv6_disabled = false;
        bool insecure_for_tests = false;
        std::optional<std::chrono::microseconds> measured_rtt;
        double effective_score_us = 0.0;

        auto operator==(DerpTarget const&) const -> bool = default;
    };

    struct StunProbeTarget {
        std::uint16_t region_id = 0;
        std::string node_name;
        std::string host_name;
        std::optional<std::string> ipv4;
        std::optional<std::string> ipv6;
        std::uint16_t stun_port = static_cast<std::uint16_t>(default_stun_port);

        std::uint64_t generation = 0;
        bool ipv4_disabled = false, ipv6_disabled = false;
        auto operator==(StunProbeTarget const&) const -> bool = default;
    };

    struct SelectorOptions {
        std::uint16_t preferred_home_region = 0;
        double home_hysteresis_ratio = 0.85;
        std::chrono::microseconds home_hysteresis_min_delta{0};
        std::chrono::seconds home_min_dwell{0};
        double rtt_ewma_alpha = 1.0;
        std::chrono::seconds failure_cooldown = std::chrono::seconds(30);
        std::chrono::seconds probe_ttl = std::chrono::seconds(120);
        bool allow_insecure_for_tests = false;
    };

    // Incrementally applies a MapResponse DERPMap JSON field onto target:
    // - Missing / null DERPMap leaves target unchanged (returns false).
    // - Present HomeParams updates region_scores (empty RegionScore resets all to 1.0).
    // - Missing / null Regions preserves existing regions; present Regions replaces them.
    // Returns true when target was modified.
    [[nodiscard]] auto apply_derp_map_delta(DerpMap& target, control_messages::JsonField field) noexcept
        -> std::expected<bool, control_messages::Failure>;

    // Thread-safe dynamic DERPMap relay selector supporting RTT ranking, home_derp
    // hysteresis, hot MapResponse delta updates, and automatic failover without static pins.
    class DerpMapSelector {
        struct NodeHealth {
            std::optional<std::chrono::microseconds> rtt;
            Clock::time_point rtt_updated{};
            Clock::time_point failed_until{};
        };

        mutable std::mutex mutex_;
        SelectorOptions options_;
        DerpMap map_;
        using KeyView = std::pair<std::uint16_t, std::string_view>;
        struct KeyLess {
            using is_transparent = void;
            auto operator()(KeyView a, KeyView b) const noexcept -> bool { return a < b; }
        };
        std::map<std::pair<std::uint16_t, std::string>, NodeHealth, KeyLess> health_;
        auto health_locked(std::uint16_t region_id, std::string_view name) -> NodeHealth&;
        std::uint16_t current_home_ = 0;
        Clock::time_point current_home_since_{};
        std::uint64_t generation_ = 0;

        // Borrows the map only while mutex_ is held. Materialize strings for the winner.
        struct Candidate {
            DerpRegionSpec const* region;
            DerpNodeSpec const* node;
            std::optional<std::chrono::microseconds> rtt;
            bool healthy;
            double score;
            auto weighted_rtt() const noexcept -> double {
                return rtt ? static_cast<double>(rtt->count()) * score : 0.0;
            }
            auto target() const -> DerpTarget;
        };
        [[nodiscard]] static auto node_key(DerpNodeSpec const& node) noexcept -> KeyView;
        [[nodiscard]] auto best_node_in_region(DerpRegionSpec const& region, Clock::time_point now) const
            -> std::optional<Candidate>;
        [[nodiscard]] auto best_home_locked(Clock::time_point now) const -> std::optional<Candidate>;
        template<class Visit> auto visit_probes_locked(Visit visit) const -> void;
        auto reconcile_health_locked(DerpMap const& previous) -> void;

    public:
        explicit DerpMapSelector(SelectorOptions options = {}) : options_(options) {
            current_home_ = options_.preferred_home_region;
        }

        auto set_options(SelectorOptions options) -> void;
        [[nodiscard]] auto options() const -> SelectorOptions;

        // Apply a MapResponse DERPMap JSON delta; optionally pass Self.HomeDERP hint.
        [[nodiscard]] auto apply_map_json(control_messages::JsonField derp_map_field,
                                          std::uint16_t self_home_derp = 0) noexcept
            -> std::expected<bool, control_messages::Failure>;

        // Replace current DERPMap snapshot directly (e.g. synced from map_session::State).
        auto apply_map(DerpMap const& map, std::uint16_t self_home_derp = 0) -> bool;

        auto clear() noexcept -> void;

        auto record_probe_rtt(std::uint16_t region_id, std::string_view node_name,
                              std::chrono::microseconds rtt, Clock::time_point now = Clock::now(),
                              std::optional<std::uint64_t> generation = {}) -> void;
        auto record_failure(std::uint16_t region_id, std::string_view node_name,
                            Clock::time_point now = Clock::now()) -> void;

        [[nodiscard]] auto probe_target_count() const -> std::size_t;
        // Probe the home region first, then rotate other targets across deadline-limited rounds.
        [[nodiscard]] auto probe_targets(std::size_t round = 0) const -> std::vector<StunProbeTarget>;

        // Selects the best live home DERP connection target (updating hysteresis anchor).
        [[nodiscard]] auto select_home(Clock::time_point now = Clock::now()) -> std::optional<DerpTarget>;

        // Selects the best live connection target for a specific peer's HomeDERP region
        // (permits Avoid / NoMeasureNoHome regions per Tailscale peer relay semantics).
        [[nodiscard]] auto select_for_region(std::uint16_t region_id,
                                             Clock::time_point now = Clock::now()) const -> std::optional<DerpTarget>;

        [[nodiscard]] auto generation() const noexcept -> std::uint64_t;
        [[nodiscard]] auto empty() const noexcept -> bool;
        [[nodiscard]] auto snapshot() const -> DerpMap;
    };
}
