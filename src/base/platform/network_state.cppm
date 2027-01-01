export module platform.network_state;
import std;
import utility;
export import :backend;

export namespace platform::network {
    using Clock = std::chrono::steady_clock;

    namespace constants {
        inline constexpr std::uint8_t af_inet = 2;
        inline constexpr std::uint8_t af_inet6 = 10;
        inline constexpr std::uint8_t rt_scope_universe = 0;
        inline constexpr std::uint32_t rt_table_main = 254;
        inline constexpr std::uint8_t rtn_unicast = 1;
        inline constexpr std::uint32_t rtnh_f_linkdown = 16;
        inline constexpr std::uint32_t iff_up = 0x1u;
        inline constexpr std::uint32_t iff_lower_up = 0x10000u;
        inline constexpr std::uint32_t ifa_f_tentative = 0x40u;
        inline constexpr std::uint32_t ifa_f_dadfailed = 0x08u;
    }

    enum class MonitorError {
        configuration,
        closed,
        protocol,
        limit,
        timeout,
        uncertain,
        sequence_exhausted,
        system,
        unsupported,
    };

    struct MonitorFailure {
        MonitorError code = MonitorError::system;
        std::error_code system{};
    };

    inline auto fail_monitor(MonitorError code, std::error_code system = {}) -> std::unexpected<MonitorFailure> {
        return std::unexpected(MonitorFailure{code, system});
    }

    struct Link {
        std::uint32_t index = 0, flags = 0;
        std::uint16_t hardware = 0;
        std::string name, kind;
        [[nodiscard]] auto up(this Link const& self) noexcept -> bool;
        [[nodiscard]] auto carrier(this Link const& self) noexcept -> bool;
    };

    struct Address {
        std::array<std::uint8_t, 16> local{};
        std::uint32_t index = 0, flags = 0;
        std::uint8_t family = 0, prefix = 0, scope = 0;
        [[nodiscard]] auto usable(this Address const& self) noexcept -> bool;
    };

    struct Route {
        std::array<std::uint8_t, 16> destination{};
        std::optional<std::array<std::uint8_t, 16>> gateway, preferred_source;
        std::uint32_t table = 0, priority = 0, index = 0, flags = 0;
        std::uint8_t family = 0, prefix = 0, source_prefix = 0, type = 0, protocol = 0, scope = 0;
        bool multiple_hops = false;
        [[nodiscard]] auto default_route(this Route const& self) noexcept -> bool {
            return self.prefix == 0 && self.source_prefix == 0;
        }
    };

    using MacAddress = std::array<std::uint8_t, 6>;
    enum class NetworkType : std::uint8_t { wifi, cellular, ethernet, other };
    [[nodiscard]] auto infer_network_type(Link const&) noexcept -> NetworkType;

    struct Neighbor {
        std::array<std::uint8_t, 16> address{};
        MacAddress mac{};
        std::uint32_t index = 0;
        std::uint8_t family = 0;
    };

    struct Snapshot {
        std::vector<Link> links;
        std::vector<Address> addresses;
        std::vector<Route> routes;
        std::vector<Neighbor> neighbors;
        std::array<std::optional<MacAddress>, 2> gateway_macs;
        std::optional<NetworkType> default_network_type{};
        std::optional<bool> network_is_expensive{};
        std::optional<bool> network_is_constrained{};
        std::optional<std::string> wifi_ssid{};
        std::optional<MacAddress> wifi_bssid{};
        std::uint32_t default_interface_index = 0;
        std::uint64_t generation = 0;
        Clock::time_point observed;
        [[nodiscard]] auto neighbor_mac(this Snapshot const&, std::span<std::uint8_t const> address,
            std::uint32_t index = 0) noexcept -> std::optional<MacAddress>;
        [[nodiscard]] auto gateway_mac(this Snapshot const& self, bool ipv6) noexcept -> std::optional<MacAddress> {
            return self.gateway_macs[ipv6];
        }
        [[nodiscard]] auto find_link(this Snapshot const& self, std::uint32_t index) noexcept -> Link const*;
        [[nodiscard]] auto default_interface_addresses(this Snapshot const& self)
            -> std::vector<std::pair<std::array<std::uint8_t, 16>, std::uint8_t>>;
    };

    // One notification can reach a shared link through several workers and
    // exits. Manual resets may reuse a snapshot, or have no monitor at all.
    // Copies of the notification keep its ID independently of the OS view.
    struct Change {
        std::shared_ptr<Snapshot const> previous, current;
        std::uint64_t id = current ? next_id() : 0;
    private:
        static auto next_id() noexcept -> std::uint64_t {
            static std::atomic<std::uint64_t> next{1};
            return next.fetch_add(1, std::memory_order_relaxed);
        }
    };

    struct EgressResetScope {
        std::string_view bind_interface{};
        bool auto_detect_interface = false;
        std::uint32_t routing_mark = 0;
        std::uint32_t interface_index = 0;
        std::string_view network_namespace{};
        auto operator==(EgressResetScope const&) const -> bool = default;
        [[nodiscard]] auto bound_to_link() const noexcept -> bool {
            return !bind_interface.empty() || interface_index != 0;
        }
        [[nodiscard]] auto watches_host() const noexcept -> bool {
            return network_namespace.empty() && (auto_detect_interface || !routing_mark || bound_to_link());
        }
    };

    struct EgressPrefix {
        std::array<std::uint8_t, 16> network{};
        std::uint8_t family = 0;
        std::uint8_t prefix = 0;
        auto operator==(EgressPrefix const&) const -> bool = default;
        auto operator<=>(EgressPrefix const&) const = default;
    };

    struct EgressFingerprint {
        std::uint32_t interface_index = 0;
        std::string interface_name;
        bool up = false;
        bool carrier = false;
        std::vector<EgressPrefix> prefixes;
        auto operator==(EgressFingerprint const&) const -> bool = default;
    };

    [[nodiscard]] inline auto compute_egress_fingerprint(Snapshot const& snap, EgressResetScope const& scope,
        std::uint8_t family = 0) -> EgressFingerprint {
        EgressFingerprint fp{};
        Link const* target = nullptr;
        if (!scope.bind_interface.empty()) {
            for (auto const& link : snap.links)
                if (link.name == scope.bind_interface) { target = &link; break; }
        } else if (scope.interface_index != 0) {
            for (auto const& link : snap.links)
                if (link.index == scope.interface_index) { target = &link; break; }
            fp.interface_index = scope.interface_index;
        } else if (snap.default_interface_index != 0) {
            for (auto const& link : snap.links)
                if (link.index == snap.default_interface_index) { target = &link; break; }
            fp.interface_index = snap.default_interface_index;
        }
        if (target) {
            fp.interface_index = target->index;
            fp.interface_name = target->name;
            fp.up = (target->flags & constants::iff_up) != 0;
            fp.carrier = (target->flags & constants::iff_lower_up) != 0;
        }
        if (!fp.interface_index) return fp;
        for (auto const& addr : snap.addresses) {
            if (addr.index != fp.interface_index || addr.scope != constants::rt_scope_universe) continue;
            if (family && addr.family != family) continue;
            if ((addr.flags & (constants::ifa_f_tentative | constants::ifa_f_dadfailed)) != 0) continue;
            if (addr.family == constants::af_inet) {
                EgressPrefix p{.family = constants::af_inet, .prefix = std::min<std::uint8_t>(addr.prefix, 32)};
                std::copy_n(addr.local.begin(), 4, p.network.begin());
                fp.prefixes.push_back(p);
            } else if (addr.family == constants::af_inet6) {
                auto const eff = std::min<std::uint8_t>(addr.prefix, 64);
                EgressPrefix p{.family = constants::af_inet6, .prefix = eff};
                std::size_t const full = eff / 8;
                for (std::size_t i = 0; i < full; ++i) p.network[i] = addr.local[i];
                if (auto const rem = eff % 8; rem != 0 && full < 16)
                    p.network[full] = static_cast<std::uint8_t>(addr.local[full] & static_cast<std::uint8_t>(0xffu << (8 - rem)));
                fp.prefixes.push_back(p);
            }
        }
        std::ranges::sort(fp.prefixes);
        auto [first, last] = std::ranges::unique(fp.prefixes);
        fp.prefixes.erase(first, last);
        return fp;
    }

    [[nodiscard]] inline auto egress_scope_changed(Snapshot const& previous, Snapshot const& current,
        EgressResetScope const& scope) -> bool {
        if (!scope.watches_host()) return false;
        return compute_egress_fingerprint(previous, scope) != compute_egress_fingerprint(current, scope);
    }

    class EgressResetTracker {
        bool initialized_ = false;
        std::uint64_t last_generation_ = 0;
        std::string last_bind_interface_;
        std::string last_network_namespace_;
        bool last_auto_detect_ = false;
        std::uint32_t last_routing_mark_ = 0;
        std::uint32_t last_interface_index_ = 0;
        EgressFingerprint last_{};
        std::shared_ptr<Snapshot const> last_snapshot_{};
    public:
        // A DNS detour may use a different physical path than the direct
        // outbound. Retain the old snapshot only on a new monitor generation.
        [[nodiscard]] auto previous_generation(Snapshot const& next) const noexcept -> std::shared_ptr<Snapshot const> {
            if (!last_snapshot_ || last_snapshot_->generation == next.generation) return {};
            return last_snapshot_;
        }

        [[nodiscard]] auto observe(Snapshot const& snap, EgressResetScope const& scope) -> bool {
            bool const scope_changed = !initialized_ || last_bind_interface_ != scope.bind_interface ||
                last_network_namespace_ != scope.network_namespace ||
                last_auto_detect_ != scope.auto_detect_interface || last_routing_mark_ != scope.routing_mark ||
                last_interface_index_ != scope.interface_index;
            if (!scope_changed && snap.generation == last_generation_) return false;
            last_generation_ = snap.generation;
            if (!scope_changed && !scope.watches_host()) return false;
            auto next = scope.watches_host() ? compute_egress_fingerprint(snap, scope) : EgressFingerprint{};
            if (scope_changed) {
                initialized_ = true;
                last_bind_interface_ = std::string(scope.bind_interface);
                last_network_namespace_ = std::string(scope.network_namespace);
                last_auto_detect_ = scope.auto_detect_interface;
                last_routing_mark_ = scope.routing_mark;
                last_interface_index_ = scope.interface_index;
                last_ = std::move(next);
                return false;
            }
            bool const changed = next != last_;
            last_ = std::move(next);
            return changed;
        }

        [[nodiscard]] auto observe_change(std::shared_ptr<Snapshot const> const& snap, EgressResetScope const& scope)
            -> std::optional<std::pair<std::shared_ptr<Snapshot const>, std::shared_ptr<Snapshot const>>> {
            if (!snap) return std::nullopt;
            if (!observe(*snap, scope)) {
                if (last_snapshot_ != snap) last_snapshot_ = snap;
                return std::nullopt;
            }
            return std::pair{std::exchange(last_snapshot_, snap), snap};
        }
    };

    inline constexpr std::size_t default_neighbor_limit = 65536;
    inline constexpr std::size_t max_neighbor_limit = 1u << 20;

    [[nodiscard]] auto valid_unicast_mac(MacAddress const& mac) noexcept -> bool;
    auto finalize_neighbors_and_gateways(Snapshot& snapshot) noexcept -> void;

    inline auto append_neighbor(Snapshot& snapshot, Neighbor neighbor, bool& overflow,
                                std::size_t limit = default_neighbor_limit) -> bool {
        if (overflow) return false;
        auto effective = std::clamp<std::size_t>(limit, 1, max_neighbor_limit);
        if (snapshot.neighbors.size() >= effective) {
            overflow = true;
            snapshot.neighbors.clear();
            return false;
        }
        snapshot.neighbors.push_back(neighbor);
        return true;
    }

    // Control-thread owner of one network state observer. Consumers retain an
    // immutable snapshot. A detected change or overrun invalidates the live
    // view until a complete, consistent readback succeeds.
    class Monitor {
        static auto next_monitor_id() noexcept -> std::uint64_t {
            static std::atomic<std::uint64_t> counter{1};
            return counter.fetch_add(1, std::memory_order_relaxed);
        }
        detail::MonitorBackend backend_{};
        utility::atomic_shared_ptr<Snapshot const> live_;
        std::uint64_t id_ = next_monitor_id();
        std::uint64_t generation_ = 0;
        std::size_t neighbor_limit_ = default_neighbor_limit;
        bool include_neighbors_ = false;

        auto invalidate() noexcept -> void { live_.store({}, std::memory_order_release); }
    public:
        explicit Monitor(bool include_neighbors = false);
        ~Monitor();
        Monitor(Monitor const&) = delete;
        auto operator=(Monitor const&) -> Monitor& = delete;

        [[nodiscard]] auto id() const noexcept -> std::uint64_t { return id_; }
        [[nodiscard]] auto version() const noexcept -> std::uint64_t {
            return live_.version(std::memory_order_acquire);
        }
        [[nodiscard]] auto started() const noexcept -> bool;
        // Hosts with their own path watcher signal monitors through the existing
        // network-change request. Native watchers continue to drive their own poll.
        template<class Backend = detail::MonitorBackend>
        [[nodiscard]] static auto notify_host_change() noexcept -> bool {
            if constexpr (requires { Backend::notify_host_change(); }) {
                Backend::notify_host_change();
                return true;
            }
            return false;
        }
        auto enable_neighbors() noexcept -> void;
        auto set_neighbor_limit(std::size_t limit) noexcept -> void {
            neighbor_limit_ = std::clamp<std::size_t>(limit, 1, max_neighbor_limit);
        }
        [[nodiscard]] auto neighbor_limit() const noexcept -> std::size_t { return neighbor_limit_; }
        [[nodiscard]] auto start(Clock::time_point deadline) -> std::expected<void, MonitorFailure>;
        [[nodiscard]] auto poll(Clock::time_point deadline) -> std::expected<bool, MonitorFailure>;
        [[nodiscard]] auto refresh(Clock::time_point deadline) -> std::expected<void, MonitorFailure>;
        [[nodiscard]] auto get() const noexcept -> std::shared_ptr<Snapshot const> {
            return live_.load(std::memory_order_acquire);
        }
        auto stop() noexcept -> void;
    };
}
