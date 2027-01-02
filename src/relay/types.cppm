// Core exported types and module-private foundation helpers for proxy runtime.
module;
#include <proxy/proxy_macros.h>

export module relay:types;
import std;
import net.datagram_frame;
import proxy.v5;
import capy;
import corosio;
import functional;
import utility;
import config;
import rules;
import platform.socket_options;
export import relay.l3_port_pool;

export namespace relay {
    using TcpSocketOptions = platform::TcpSocketOptions;
    using HttpUpgradeTransport = config::HttpUpgradeTransport;
    using HttpTunnelTransport = config::HttpTunnelTransport;
    using TlsFingerprint = config::TlsFingerprint;
    using QuicEchOptions = config::QuicEchOptions;

    struct InboundTlsRuntime {
        std::shared_ptr<void> atomic_credential{};
        std::vector<std::string> alpn{};
        std::string ech_key_file{};
    };

    class Server;
#ifdef MCPP_FEATURE_HTTP_CHANNEL
    class HttpChannelListener;
#endif
    struct Session;

    struct KeyedDirectory;
    struct KeyedUser {
        std::string_view name;
        std::span<std::uint8_t const> key;
    };
    // A single read feeds both listener transports. The configuration owns
    // names until the synchronous UDP staging phase finishes.
    struct ListenerKeys {
        std::vector<std::array<std::uint8_t, 32>> storage;
        std::span<std::uint8_t const> primary;
        std::vector<KeyedUser> users;
        explicit ListenerKeys(std::size_t count) : storage(count + 1) { users.reserve(count); }
        ListenerKeys(ListenerKeys const&) = delete;
        auto operator=(ListenerKeys const&) -> ListenerKeys& = delete;
        ~ListenerKeys() { for (auto& key : storage) utility::secure_zero(std::span{key}); }
    };

    using OutboundProbeMode = config::OutboundProbeMode;
    struct OutboundProbeTarget {
        net::ProxyAddress target;
        std::string request;
        bool use_tls = false;
        std::string tls_server_name;
        OutboundProbeMode mode = OutboundProbeMode::http;
        std::string tls_ca_file;
        std::vector<config::OutboundStatusRange> expected_status;

        [[nodiscard]] auto accepts(std::uint16_t code) const noexcept -> bool {
            if (expected_status.empty()) return code >= 200 && code < 300;
            return std::ranges::any_of(expected_status, [code](auto const& range) {
                return code >= range.low && code <= range.high;
            });
        }
    };
    struct OutboundProbe {
        std::stop_source stop;
        rules::RouteProgram route;
        std::shared_ptr<OutboundProbeTarget const> plan;
        std::chrono::steady_clock::time_point deadline;
        // Zero is pending, one is failure, and success stores latency + 2 ms.
        std::atomic<std::uint32_t> result{0};
        std::atomic<std::uint16_t> status_code{0};
    };
    struct MeshNetwork {
        std::optional<std::array<std::uint8_t, 4>> ipv4;
        std::optional<std::array<std::uint8_t, 16>> ipv6;
        std::uint64_t revision;
        std::uint16_t mtu{}; // Zero means the port only publishes addresses.
    };
    struct EndpointSnapshot {
        std::vector<std::string> exits;
        std::string selected_exit;
        std::optional<MeshNetwork> network;
        std::optional<std::uint32_t> latency_ms, peers;
        bool failed = false, needs_login = false, reporting_error = false, pending = false;
    };
    struct EndpointMonitor {
        std::string name;
        functional::move_only_function<EndpointSnapshot() const> snapshot;
        std::vector<std::string_view> actions;
        functional::move_only_function<std::expected<void, std::string>(std::string_view, std::uint64_t, std::string_view) const> command;
    };
    using MeshPacket = std::span<std::uint8_t const>;
    struct MeshWorkerBinding {
        std::size_t worker_id = 0;
        std::uint16_t port_begin = 32768;
        std::uint16_t port_end = 60999;
        std::shared_ptr<L3PortPool> port_pool;
        // Optional borrowed sender. This binding is invalidated by unbind_worker.
        void* batch_context = nullptr;
        std::size_t (*send_batch)(void*, std::size_t, std::uint64_t, std::span<MeshPacket const>) = nullptr;
    };
    PRO_DEF_MEM_DISPATCH(MeshLinkNetwork, network);
    PRO_DEF_MEM_DISPATCH(MeshLinkFailed, failed);
    PRO_DEF_MEM_DISPATCH(MeshLinkNetworkChange, request_network_change);
    PRO_DEF_MEM_DISPATCH(MeshLinkActivity, activity);
    PRO_DEF_MEM_DISPATCH(MeshLinkBindWorker, bind_worker);
    PRO_DEF_MEM_DISPATCH(MeshLinkUnbindWorker, unbind_worker);
    PRO_DEF_MEM_DISPATCH(MeshLinkSend, send);
    inline constexpr std::size_t mesh_receive_budget = 32;
    // All packet views remain borrowed for the duration of one batch callback.
    using MeshPacketSink = functional::function_ref<std::size_t(std::span<MeshPacket const>,
        std::atomic<std::uint64_t> const*)>;
    PRO_DEF_MEM_DISPATCH(MeshLinkReceive, drain);
    struct MeshLinkFacade : pro::facade_builder
        ::add_convention<MeshLinkNetwork, std::optional<MeshNetwork>() const>
        ::add_convention<MeshLinkFailed, bool() const noexcept>
        ::add_convention<MeshLinkNetworkChange, void(std::uint64_t) noexcept>
        ::add_convention<MeshLinkActivity, void(bool) noexcept>
        ::add_convention<MeshLinkBindWorker, std::optional<MeshWorkerBinding>(void (*)(void*) noexcept, void*)>
        ::add_convention<MeshLinkUnbindWorker, void(std::size_t) noexcept>
        ::add_convention<MeshLinkSend, bool(std::size_t, std::uint64_t, std::span<std::uint8_t const>)>
        ::add_convention<MeshLinkReceive, std::size_t(std::size_t, std::uint64_t, MeshPacketSink)>
        ::support_copy<pro::lifetime_requirement::nothrow>
        ::build {};
    using MeshLink = pro::proxy<MeshLinkFacade>;
    enum class Inbound { request, mixed, admission, redirect, tproxy, http, fixed_tcp, fixed_udp, plugin };
    struct RoutingOnly {};
    enum class RuleFormat { kdl, beve, srs, nxmm, json, domain_list, ipcidr_list, classical, adguard };
    enum class RouteAction { direct, block, proxy };
    struct RouteRule { std::string_view data; RuleFormat format; RouteAction action; };
    struct IndexedRouteRule {
        std::string_view data; RuleFormat format; std::size_t outbound; bool ip_cidr_match_source = false;
        std::shared_ptr<rules::MmapMatcher const> mmap{};
    };
    struct OutboundDetour { std::size_t outbound, detour; };
    enum class FailureKind { accept, accept_task, worker, transparent_udp };
    struct RuntimeFailure {
        FailureKind kind;
        std::error_code system_error;
    };
    [[nodiscard]] auto describe(FailureKind kind) noexcept -> std::string_view;

    class TransparentUdp;
    class FixedUdpInbound;
    class TcpAdmission;
    class SharedOutbounds;
    using SharedOutboundsHandle = std::shared_ptr<SharedOutbounds const>;
}

namespace relay {
    struct PluginTasks;
    struct SharedOutboundContextLease;
    namespace capy = ::capy;
    namespace io = ::corosio;
    using Clock = std::chrono::steady_clock;

    inline auto valid_destination(io::endpoint const& endpoint) noexcept -> bool {
        auto address = endpoint.address();
        if (!endpoint.port() || address.is_unspecified()) return false;
        if (!address.is_v6()) return true;
        auto bytes = address.to_v6().to_bytes();
        bool mapped = std::ranges::all_of(std::span(bytes).first<10>(), [](auto b) { return b == 0; }) &&
                      bytes[10] == 255 && bytes[11] == 255;
        return !mapped || std::ranges::any_of(std::span(bytes).last<4>(), [](auto b) { return b != 0; });
    }

    struct OutboundContext;
    struct Credentials {
        std::array<std::uint8_t, 255> username{}, password{};
        std::uint8_t username_size = 0, password_size = 0;
        constexpr Credentials() noexcept = default;
        constexpr Credentials(Credentials const& rhs) noexcept
            : username_size(rhs.username_size), password_size(rhs.password_size) {
            std::ranges::copy(rhs.username, username.begin());
            std::ranges::copy(rhs.password, password.begin());
        }
        constexpr auto operator=(Credentials const& rhs) noexcept -> Credentials& {
            if (this != &rhs) {
                std::ranges::copy(rhs.username, username.begin());
                std::ranges::copy(rhs.password, password.begin());
                username_size = rhs.username_size;
                password_size = rhs.password_size;
            }
            return *this;
        }
    };
}
