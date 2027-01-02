module;
#include <proxy/proxy_macros.h>
export module cli.mesh_endpoint;
import std;
import capy;
import corosio;
import config.service_types;
import config.endpoint_types;
import dns.corosio_query;
import functional;
import net.udp_socket;
import platform.socket_options;
import platform.wall_clock;
import proxy.v5;
import relay;

export namespace cli::mesh_endpoint {
    struct BootstrapDnsServer {
        std::array<std::uint8_t, 16> address{};
        bool ipv6 = false;
        std::uint16_t port = 53;
        bool tcp = false;
        auto operator==(BootstrapDnsServer const&) const -> bool = default;
    };

    using BootstrapLookupFn = functional::copyable_function<
        capy::task<std::expected<std::vector<corosio::endpoint>, int>>(
            corosio::io_context&, std::string_view host, std::uint16_t port, std::chrono::steady_clock::time_point deadline)>;

    class ActivityPin {
        std::string tag_;
        void (*release_)(std::string_view) noexcept = nullptr;
    public:
        ActivityPin()=default;
        ActivityPin(std::string tag,void (*release)(std::string_view) noexcept) noexcept
            : tag_(std::move(tag)),release_(release) {}
        ActivityPin(ActivityPin&& other) noexcept
            : tag_(std::move(other.tag_)),release_(std::exchange(other.release_,nullptr)) {}
        auto operator=(ActivityPin&&) -> ActivityPin& = delete;
        ~ActivityPin() { if (release_) release_(tag_); }
    };

    struct DetourRelaySlot {
        std::mutex mu;
        std::condition_variable cv;
        std::weak_ptr<relay::SharedOutbounds const> shared;
        // Registered by the outbound builder before publication. The outer
        // generation owns these joins, not the table borrowed by a detour.
        using Retire=functional::move_only_function<void() noexcept>;
        std::vector<Retire> retire;
        bool ready = false;
        auto publish(relay::SharedOutboundsHandle h) noexcept -> void {
            { std::lock_guard lk(mu); shared = std::move(h); ready = true; }
            cv.notify_all();
        }
        auto wait(std::stop_token const& stop) -> relay::SharedOutboundsHandle {
            // Serialize cancellation with the predicate-to-wait transition.
            // Register before locking, since an already stopped token runs
            // its callback inline, and release the lock before destroying it.
            std::stop_callback cb(stop, [this]() noexcept {
                std::lock_guard guard(mu);
                cv.notify_all();
            });
            std::unique_lock lk(mu);
            cv.wait(lk, [&] { return ready || stop.stop_requested(); });
            return stop.stop_requested() ? nullptr : shared.lock();
        }
    };

    struct Config {
        std::shared_ptr<platform::WallClock> wall_clock;
        config::PluginSpec spec;
        std::string tag;
        std::string name, interface, ca_file, auth_key_file, state_dir;
        std::vector<std::string> profile_ca_files;
        net::UdpEndpoint listen{4, {}, 0};
        std::uint16_t mtu = 1280;
        bool system = false, ephemeral = false;
        bool supplies_certificates = false;
        bool supplies_names = false;
        std::chrono::seconds idle_timeout{};
        std::vector<std::string> exit_nodes;
        std::optional<BootstrapDnsServer> bootstrap_server;
        std::string bootstrap_bridge;
        dns::detail::Protection bootstrap_transport;
        std::shared_ptr<BootstrapLookupFn> bootstrap_dns;
        std::shared_ptr<relay::Server> bootstrap_relay_server;
        std::optional<std::size_t> bootstrap_relay_index;
        std::optional<std::size_t> detour_index;
        std::vector<config::MeshEndpoint::ChannelDetour> channel_detours;
        std::shared_ptr<relay::Server> detour_relay_server;
        std::shared_ptr<DetourRelaySlot> detour_relay_slot;
        platform::TcpSocketOptions tcp_options{};
        std::uint64_t config_generation = 0;
        auto uses_detour() const noexcept -> bool {
            return detour_index.value_or(0)>=2 ||
                std::ranges::any_of(channel_detours,[](auto const& channel){return channel.index.value_or(0)>=2;});
        }
    };

    PRO_DEF_MEM_DISPATCH(SysSvcHealthy, healthy);
    PRO_DEF_MEM_DISPATCH(SysSvcDrained, drained);
    PRO_DEF_MEM_DISPATCH(SysSvcDeviceName, device_name);
    PRO_DEF_MEM_DISPATCH(SysSvcFailure, failure);
    PRO_DEF_MEM_DISPATCH(SysSvcStop, stop);
    PRO_DEF_MEM_DISPATCH(SysSvcNetworkChange, request_network_change);
    struct SystemServiceFacade : pro::facade_builder
        ::add_convention<SysSvcHealthy, bool() const noexcept>
        ::add_convention<SysSvcDrained, bool() const noexcept>
        ::add_convention<SysSvcDeviceName, std::string() const>
        ::add_convention<SysSvcFailure, std::optional<std::string>() const>
        ::add_convention<SysSvcStop, void() noexcept>
        ::add_convention<SysSvcNetworkChange, void(std::uint64_t) noexcept>
        ::build {};
    using SystemService = pro::proxy<SystemServiceFacade>;

    // Owned by one outbound build, never shared across reload generations.
    using ExitLinks = std::map<std::pair<std::string, std::string>, relay::MeshLink>;
    auto make_userspace(Config, ExitLinks*) -> std::expected<relay::MeshLink, std::string>;
    auto make_system_service(Config) -> std::expected<SystemService, std::string>;
}
