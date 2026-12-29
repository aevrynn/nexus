module;
#include <proxy/proxy_macros.h>
export module cli.tailscale_endpoint;
import std;
import capy;
import corosio;
import functional;
import net.udp_socket;
import platform.socket_options;
import proxy.v4;
import relay;

export namespace cli::tailscale_endpoint {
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

    struct RelayConfig {
        std::string authority, server_name, ca_file;
        std::string host;
        std::uint16_t port = 443;
        std::optional<net::UdpEndpoint> server;
        std::optional<std::array<std::uint8_t, 32>> pin;
        std::uint16_t region = 0;
    };

    struct DetourRelaySlot {
        std::mutex mu;
        std::condition_variable cv;
        relay::SharedOutboundsHandle shared;
        bool ready = false;
        auto publish(relay::SharedOutboundsHandle h) noexcept -> void {
            { std::lock_guard lk(mu); shared = std::move(h); ready = true; }
            cv.notify_all();
        }
        auto wait(std::stop_token const& stop) -> relay::SharedOutboundsHandle {
            std::unique_lock lk(mu);
            std::stop_callback cb(stop, [this]() noexcept { cv.notify_all(); });
            cv.wait(lk, [&] { return ready || stop.stop_requested(); });
            return ready ? shared : nullptr;
        }
    };

    struct Config {
        std::string tag;
        std::string name, interface, authority, server_name, ca_file, auth_key_file, state_dir;
        std::string control_url = "https://controlplane.tailscale.com";
        std::string control_host;
        std::uint16_t control_port = 443;
        std::optional<net::UdpEndpoint> control;
        net::UdpEndpoint listen{4, {0, 0, 0, 0}, 0};
        std::optional<std::array<std::uint8_t, 32>> pin;
        std::uint16_t mtu = 1280;
        bool system = false;
        bool ephemeral = false, accept_routes = false, discover_paths = false;
        bool allow_insecure_derp_for_tests = false;
        std::string exit_node_name;
        std::vector<std::string> exit_nodes;
        bool exit_node_allow_lan_access = true;
        std::vector<std::string> advertise_routes;
        std::optional<net::UdpEndpoint> stun_server;
        std::string stun_host;
        std::uint16_t stun_port = 0;
        std::optional<RelayConfig> relay;
        std::vector<RelayConfig> relay_candidates;
        std::optional<BootstrapDnsServer> bootstrap_server;
        std::shared_ptr<BootstrapLookupFn> bootstrap_dns;
        std::shared_ptr<relay::Server> bootstrap_relay_server;
        std::optional<std::size_t> bootstrap_relay_index;
        std::optional<std::size_t> detour_index;
        std::shared_ptr<relay::Server> detour_relay_server;
        std::shared_ptr<DetourRelaySlot> detour_relay_slot;
        platform::TcpSocketOptions tcp_options{};
        std::uint64_t config_generation = 0;
    };

    PRO_DEF_MEM_DISPATCH(SysSvcHealthy, healthy);
    PRO_DEF_MEM_DISPATCH(SysSvcDrained, drained);
    PRO_DEF_MEM_DISPATCH(SysSvcDeviceName, device_name);
    PRO_DEF_MEM_DISPATCH(SysSvcFailure, failure);
    PRO_DEF_MEM_DISPATCH(SysSvcStop, stop);
    struct SystemServiceFacade : pro::facade_builder
        ::add_convention<SysSvcHealthy, bool() const noexcept>
        ::add_convention<SysSvcDrained, bool() const noexcept>
        ::add_convention<SysSvcDeviceName, std::string() const>
        ::add_convention<SysSvcFailure, std::optional<std::string>() const>
        ::add_convention<SysSvcStop, void() noexcept>
        ::build {};
    using SystemService = pro::proxy<SystemServiceFacade>;

    // Owned by one outbound build, never shared across reload generations.
    using ExitLinks = std::map<std::pair<std::string, std::string>, relay::MeshLink>;
    auto make_userspace(Config, ExitLinks*) -> std::expected<relay::MeshLink, std::string>;
    auto make_system_service(Config) -> std::expected<SystemService, std::string>;
}
