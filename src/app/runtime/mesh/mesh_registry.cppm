// Stage and publish IP endpoint configurations and their host device metadata.
module;
#include "../../../../include/nexus/protocol_mesh.h"
export module cli.mesh_registry;
import std;
import cli.mesh_endpoint;
import packet.tun_network_plan;
import platform.ip_address;
import utility;

export namespace cli::mesh_endpoint {
    inline auto text(std::string_view s) noexcept -> nx_option_text { return {s.data(),s.size()}; }
    inline auto view(nx_option_text s) noexcept -> std::string_view {
        return s.size ? std::string_view(s.data,s.size) : std::string_view{};
    }

    struct Binding {
        nx_protocol_v4 const* api;
        nx_ip_port_v1 const* ip;
        nx_mesh_v2 const* mesh;
        void* configuration;
        std::uint32_t flags;
        Binding(nx_protocol_v4 const* root,nx_ip_port_v1 const* port,nx_mesh_v2 const* control,
                void* cfg,std::uint32_t mode) noexcept
            : api(root),ip(port),mesh(control),configuration(cfg),flags(mode) {}
        Binding(Binding const&)=delete;
        auto operator=(Binding const&) -> Binding& = delete;
        ~Binding() { if (configuration) api->release(configuration); }
    };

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

    // One immutable application result drives both peer protection and DNS.
    // active_excludes is absent on backends without per-route feedback.
    struct AppliedTun {
        packet::TunRoutePlan plan;
        std::string device_name;
        std::optional<std::vector<packet::TunCidr>> active_excludes;

        enum class Path { underlay, tunnel, uncertain };
        [[nodiscard]] auto path(packet::TunCidr const& target) const noexcept -> Path;
        [[nodiscard]] auto routes_ip(platform::IpAddress const& ip) const noexcept -> bool;
    };
    using TunSnapshot = std::shared_ptr<AppliedTun const>;

    class EndpointServices {
        using Clock = std::chrono::steady_clock;
        enum class StartupState : std::uint8_t { none, pending, ready, failed };
        std::string tag_;
        std::string state_dir_;
        std::shared_ptr<Binding> binding_;
        bool persistent_;
        std::atomic<bool> system_mode_{false};
        std::atomic<bool> suspended_{false};
        bool activity_pinned_=false;
        void* activity_context_=nullptr;
        void (*activity_)(void*,bool) noexcept = nullptr;
        void* packet_context_=nullptr;
        void (*packet_wake_)(void*) noexcept = nullptr;

        std::mutex start_mu_;
        std::condition_variable start_cv_;
        StartupState startup_state_ = StartupState::none;
        std::string startup_error_;

        utility::atomic_shared_ptr<AppliedTun const> tun_;

    public:
        explicit EndpointServices(std::string tag, std::string state_dir = {}, bool ephemeral = false)
            : tag_(std::move(tag)), state_dir_(std::move(state_dir)),
              persistent_(!ephemeral && !state_dir_.empty()) {}

        EndpointServices(EndpointServices const&) = delete;
        auto operator=(EndpointServices const&) -> EndpointServices& = delete;

        [[nodiscard]] auto tag() const noexcept -> std::string_view { return tag_; }
        [[nodiscard]] auto state_dir() const noexcept -> std::string_view { return state_dir_; }
        [[nodiscard]] auto owns_identity(std::string_view directory) const noexcept -> bool {
            return persistent_ && directory == state_dir_;
        }
        auto bind(std::shared_ptr<Binding> binding) -> void;
        [[nodiscard]] auto binding() -> std::shared_ptr<Binding>;
        [[nodiscard]] auto has_known_node_key(std::array<std::uint8_t,32> const& key) noexcept -> bool;
        auto set_system_mode(bool v) noexcept -> void { system_mode_.store(v, std::memory_order_release); }
        [[nodiscard]] auto is_system_mode() const noexcept -> bool { return system_mode_.load(std::memory_order_acquire); }
        auto set_suspended(bool v) noexcept -> void { suspended_.store(v, std::memory_order_release); }
        [[nodiscard]] auto suspended() const noexcept -> bool { return suspended_.load(std::memory_order_acquire); }
        auto set_activity(void*,void (*)(void*,bool) noexcept) noexcept -> void;
        auto pin_activity(bool pinned) noexcept -> void;
        auto set_packet_wake(void*,void (*)(void*) noexcept) noexcept -> void;
        auto wake_packets() noexcept -> void;
        auto expect_startup() noexcept -> void;
        auto mark_startup_ready() noexcept -> void;
        auto mark_startup_failed(std::string reason) noexcept -> void;
        [[nodiscard]] auto wait_startup_ready() -> std::expected<void, std::string>;

        auto set_system_tun_state(TunSnapshot state) noexcept -> void {
            tun_.store(std::move(state), std::memory_order_release);
        }
        [[nodiscard]] auto system_tun_state() const noexcept -> TunSnapshot {
            return tun_.load(std::memory_order_acquire);
        }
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
        std::map<std::string,std::size_t,std::less<>> activity_pins_;
        std::map<ConfigGenKey, WeakSlot> by_config_gen_;
        std::map<std::uint64_t, StagedTx> staged_;

        static auto current_staging_tx() noexcept -> std::uint64_t&;
        static auto current_bypass_depth() noexcept -> std::uint32_t&;
        auto release_activity(std::string_view tag) noexcept -> void;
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
        [[nodiscard]] auto live_identity(std::string_view directory) const -> bool;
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
                return std::unexpected("Mesh endpoint '" + std::string(tag) + "' is not active");
            if (expected_generation != 0 && it->second.generation != expected_generation)
                return std::unexpected("Mesh endpoint '" + std::string(tag) + "' generation changed");
            return std::forward<Fn>(fn)(it->second.generation, it->second.services);
        }

        [[nodiscard]] auto find(std::string_view tag, std::uint64_t config_generation = 0) const
            -> std::shared_ptr<EndpointServices>;
        [[nodiscard]] auto find_generation(std::string_view tag) const -> std::uint64_t;
        [[nodiscard]] auto pin_activity(std::string tag) -> ActivityPin;
    };
}
