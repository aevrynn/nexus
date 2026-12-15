// Thread-safe per-tag registry exposing live Tailscale DNS, CertCoordinator, and /machine/set-dns hooks.
export module cli.tailscale_registry;
import std;
import functional;
import packet.tun_network_plan;
import platform.ip_address;
import tailscale.cert_client;
import tailscale.dns_transport;
import tailscale.map_session;

export namespace cli::tailscale_endpoint {
    namespace cert_client = tailscale::cert_client;
    namespace dns_transport = tailscale::dns_transport;

    struct PendingSetDns {
        using Clock = std::chrono::steady_clock;
        std::string domain;
        std::string txt_value;
        Clock::time_point deadline{};
        functional::move_only_function<void(std::expected<void, cert_client::Failure>)> done;
    };

    using WakeCallback = functional::copyable_function<void() noexcept>;

    namespace registry_epoch_detail {
        inline auto metadata_epoch_counter() noexcept -> std::atomic<std::uint64_t>& {
            static std::atomic<std::uint64_t> counter{1};
            return counter;
        }
        inline auto metadata_change_hook() noexcept -> std::atomic<void(*)() noexcept>& {
            static std::atomic<void(*)() noexcept> fn{nullptr};
            return fn;
        }
        inline auto bump_metadata_epoch_only() noexcept -> void {
            metadata_epoch_counter().fetch_add(1, std::memory_order_release);
        }
        inline auto notify_metadata_change() noexcept -> void {
            if (auto* fn = metadata_change_hook().load(std::memory_order_acquire)) fn();
        }
    }

    inline auto set_metadata_change_hook(void(*fn)() noexcept) noexcept -> void {
        registry_epoch_detail::metadata_change_hook().store(fn, std::memory_order_release);
    }

    class EndpointServices {
        using Clock = std::chrono::steady_clock;
        enum class StartupState : std::uint8_t { none, pending, ready, failed };
        std::string tag_;
        std::string state_dir_;
        std::shared_ptr<dns_transport::TailscaleDnsEngine> dns_;
        std::shared_ptr<cert_client::CertCoordinator> cert_;
        std::atomic<std::uint16_t> home_derp_{0};
        std::atomic<bool> key_discovered_{false};
        std::atomic<bool> control_connected_{false};
        std::atomic<bool> system_mode_{false};

        mutable std::mutex start_mu_;
        std::condition_variable start_cv_;
        StartupState startup_state_ = StartupState::none;
        std::string startup_error_;

        mutable std::mutex dns_meta_mu_;
        std::vector<std::string> last_dns_servers_;
        std::vector<std::string> last_dns_search_;

        mutable std::mutex auth_mu_;
        bool needs_login_ = false;
        std::string auth_url_;

        mutable std::mutex tun_meta_mu_;
        bool tun_ready_ = false;
        std::string tun_device_name_;
        std::vector<packet::TunCidr> tun_routes_;
        std::vector<packet::TunCidr> tun_excludes_;

        mutable std::mutex dns01_mu_;
        std::deque<PendingSetDns> dns01_queue_;
        WakeCallback wake_bridge_;
        bool accepting_dns01_ = false;
        static constexpr std::size_t kMaxPendingDns01 = 32;

        mutable std::mutex peers_mu_;
        std::vector<std::array<std::uint8_t, 32>> known_node_keys_;

    public:
        explicit EndpointServices(std::string tag, std::string state_dir = {})
            : tag_(std::move(tag)), state_dir_(std::move(state_dir)),
              dns_(std::make_shared<dns_transport::TailscaleDnsEngine>()),
              cert_(std::make_shared<cert_client::CertCoordinator>()) {}

        ~EndpointServices() { fail_pending_set_dns(cert_client::Failure{cert_client::Error::transport}); }
        EndpointServices(EndpointServices const&) = delete;
        auto operator=(EndpointServices const&) -> EndpointServices& = delete;

        [[nodiscard]] auto tag() const noexcept -> std::string_view { return tag_; }
        [[nodiscard]] auto state_dir() const noexcept -> std::string_view { return state_dir_; }
        [[nodiscard]] auto dns_engine() const noexcept -> std::shared_ptr<dns_transport::TailscaleDnsEngine> { return dns_; }
        [[nodiscard]] auto cert_coordinator() const noexcept -> std::shared_ptr<cert_client::CertCoordinator> { return cert_; }

        auto set_home_derp(std::uint16_t region) noexcept -> void { home_derp_.store(region, std::memory_order_release); }
        [[nodiscard]] auto home_derp() const noexcept -> std::uint16_t { return home_derp_.load(std::memory_order_acquire); }
        auto set_control_key_discovered(bool v) noexcept -> void { key_discovered_.store(v, std::memory_order_release); }
        [[nodiscard]] auto control_key_discovered() const noexcept -> bool { return key_discovered_.load(std::memory_order_acquire); }
        auto set_control_connected(bool v) noexcept -> void { control_connected_.store(v, std::memory_order_release); }
        [[nodiscard]] auto control_connected() const noexcept -> bool { return control_connected_.load(std::memory_order_acquire); }
        auto set_system_mode(bool v) noexcept -> void { system_mode_.store(v, std::memory_order_release); }
        [[nodiscard]] auto is_system_mode() const noexcept -> bool { return system_mode_.load(std::memory_order_acquire); }
        auto set_auth_state(bool needs_login, std::string auth_url) -> void;
        [[nodiscard]] auto auth_state() const -> std::pair<bool, std::string>;

        auto expect_startup() noexcept -> void;
        auto mark_startup_ready() noexcept -> void;
        auto mark_startup_failed(std::string reason) noexcept -> void;
        [[nodiscard]] auto startup_ready() const noexcept -> bool;
        [[nodiscard]] auto wait_startup_ready(std::chrono::milliseconds timeout) -> std::expected<void, std::string>;

        auto set_system_tun_state(bool ready, std::string device_name, std::vector<packet::TunCidr> routes,
                                  std::vector<packet::TunCidr> excludes) -> void;
        [[nodiscard]] auto is_system_tun_ready() const noexcept -> bool;
        [[nodiscard]] auto system_tun_device() const -> std::string;
        [[nodiscard]] auto system_tun_routes_ip(platform::IpAddress const& ip) const noexcept -> bool;

        auto sync_state(tailscale::map_session::State const& state) -> void;
        auto revoke_state() noexcept -> void;
        [[nodiscard]] auto has_known_node_key(std::array<std::uint8_t, 32> const& key) const noexcept -> bool;
        auto attach_dns01_wake(WakeCallback bridge) noexcept -> void;
        auto submit_set_dns(std::string domain, std::string txt_value, Clock::time_point deadline,
                            functional::move_only_function<void(std::expected<void, cert_client::Failure>)> done) -> void;
        [[nodiscard]] auto pop_set_dns() -> std::optional<PendingSetDns>;
        auto fail_pending_set_dns(cert_client::Failure failure) noexcept -> void;
        auto fail_pending_set_dns() noexcept -> void;
    };

    class EndpointRegistry {
        struct Slot {
            std::uint64_t generation = 0;
            std::shared_ptr<EndpointServices> services;
        };
        struct StagedSlot {
            std::string tag;
            std::uint64_t generation = 0;
            std::weak_ptr<EndpointServices> services;
        };
        struct ConfigGenKey {
            std::string tag;
            std::uint64_t config_generation = 0;
            auto operator<=>(ConfigGenKey const&) const = default;
        };
        struct WeakSlot {
            std::uint64_t primary_gen = 0;
            std::weak_ptr<EndpointServices> primary;
            std::vector<std::pair<std::uint64_t, std::weak_ptr<EndpointServices>>> aliases;

            [[nodiscard]] auto resolve() const -> std::shared_ptr<EndpointServices>;
            [[nodiscard]] auto empty() const noexcept -> bool { return primary_gen == 0 && aliases.empty(); }
        };
        using EntryMap = std::map<std::string, Slot, std::less<>>;
        struct StagedTx {
            std::vector<StagedSlot> slots;
            EntryMap prepared_nodes;
            bool prepared = false;
        };

        mutable std::mutex mutex_;
        std::uint64_t next_generation_ = 1;
        std::uint64_t next_staging_tx_ = 1;
        EntryMap entries_;
        std::map<ConfigGenKey, WeakSlot> by_config_gen_;
        std::map<std::uint64_t, StagedTx> staged_;

        static auto current_staging_tx() noexcept -> std::uint64_t&;
        static auto current_bypass_depth() noexcept -> std::uint32_t&;
        auto begin_staging() -> std::uint64_t;
        auto prepare_staging_commit(std::uint64_t tx) -> std::expected<void, std::string>;
        auto commit_prepared_staging(std::uint64_t tx) noexcept -> void;
        auto abort_staging(std::uint64_t tx) noexcept -> void;
        auto unregister_alias(std::string const& tag, std::uint64_t token, std::uint64_t config_generation) noexcept -> void;
        auto unregister(std::string const& tag, std::uint64_t generation, std::uint64_t config_generation) noexcept -> void;

    public:
        class ScopedBypass {
        public:
            ScopedBypass() noexcept { ++current_bypass_depth(); }
            ~ScopedBypass() { if (current_bypass_depth() > 0) --current_bypass_depth(); }
            ScopedBypass(ScopedBypass const&) = delete;
            auto operator=(ScopedBypass const&) -> ScopedBypass& = delete;
        };

        class ScopedStaging {
            EndpointRegistry* registry_ = nullptr;
            std::uint64_t tx_ = 0;
            std::uint64_t prev_tx_ = 0;
            bool prepared_ = false;
            bool committed_ = false;
        public:
            explicit ScopedStaging(EndpointRegistry& reg = EndpointRegistry::instance());
            ScopedStaging(ScopedStaging const&) = delete;
            auto operator=(ScopedStaging const&) -> ScopedStaging& = delete;
            ~ScopedStaging();
            [[nodiscard]] auto prepare_commit() -> std::expected<void, std::string>;
            auto commit_prepared() noexcept -> void;
            auto commit() -> void;
        };

        class Registration {
            EndpointRegistry* registry_ = nullptr;
            std::string tag_;
            std::uint64_t generation_ = 0;
            std::uint64_t config_generation_ = 0;
            bool alias_only_ = false;
            std::shared_ptr<EndpointServices> services_;
        public:
            Registration() = default;
            Registration(EndpointRegistry* reg, std::string tag, std::uint64_t generation,
                         std::shared_ptr<EndpointServices> svc, std::uint64_t config_generation = 0,
                         bool alias_only = false) noexcept
                : registry_(reg), tag_(std::move(tag)), generation_(generation),
                  config_generation_(config_generation), alias_only_(alias_only), services_(std::move(svc)) {}
            Registration(Registration&& o) noexcept
                : registry_(std::exchange(o.registry_, nullptr)), tag_(std::move(o.tag_)),
                  generation_(std::exchange(o.generation_, 0)), config_generation_(std::exchange(o.config_generation_, 0)),
                  alias_only_(std::exchange(o.alias_only_, false)), services_(std::move(o.services_)) {}
            auto operator=(Registration&& o) noexcept -> Registration&;
            Registration(Registration const&) = delete;
            auto operator=(Registration const&) -> Registration& = delete;
            ~Registration() { reset(); }
            auto reset() noexcept -> void;
            [[nodiscard]] auto generation() const noexcept -> std::uint64_t { return generation_; }
            [[nodiscard]] auto config_generation() const noexcept -> std::uint64_t { return config_generation_; }
            [[nodiscard]] auto services() const noexcept -> std::shared_ptr<EndpointServices> const& { return services_; }
        };

        static auto instance() -> EndpointRegistry&;
        [[nodiscard]] static auto metadata_epoch() noexcept -> std::uint64_t {
            return registry_epoch_detail::metadata_epoch_counter().load(std::memory_order_acquire);
        }

        [[nodiscard]] auto register_endpoint(std::string tag, std::shared_ptr<EndpointServices> services,
                                             std::uint64_t config_generation = 0) -> Registration;
        [[nodiscard]] auto alias_generation(std::string tag, std::uint64_t next_config_generation) -> Registration;

        template<class Fn>
        auto with_authorized_slot(std::string_view tag, std::uint64_t expected_generation, Fn&& fn) const
            -> std::invoke_result_t<Fn, std::uint64_t, std::shared_ptr<EndpointServices> const&> {
            std::lock_guard lock(mutex_);
            auto it = entries_.find(tag);
            if (it == entries_.end() || !it->second.services)
                return std::unexpected("Tailscale endpoint '" + std::string(tag) + "' is not active");
            if (expected_generation != 0 && it->second.generation != expected_generation)
                return std::unexpected("Tailscale endpoint '" + std::string(tag) + "' generation changed");
            return std::forward<Fn>(fn)(it->second.generation, it->second.services);
        }

        [[nodiscard]] auto find(std::string_view tag, std::uint64_t config_generation = 0) const
            -> std::shared_ptr<EndpointServices>;
        [[nodiscard]] auto find_generation(std::string_view tag) const -> std::uint64_t;
    };
}
