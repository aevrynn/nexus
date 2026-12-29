// Core exported types and module-private foundation helpers for proxy runtime.
module;
#include <proxy/proxy_macros.h>

export module relay:types;
import std;
import proxy.v4;
import capy;
import corosio;
import functional;
import utility;
import config;
import rules;
import socks5;
import anytls.pool;
import platform.socket_options;
export import relay.l3_port_pool;

export namespace relay {
    using TcpSocketOptions = platform::TcpSocketOptions;
    using AnyTlsOptions = anytls::PoolOptions;
    using HttpUpgradeTransport = config::HttpUpgradeTransport;
    using GrpcTransport = config::GrpcTransport;
    using TlsFingerprint = config::TlsFingerprint;
    using QuicEchOptions = config::QuicEchOptions;

    enum class TlsKeyExchange { x25519, x25519_mlkem768, x25519_mlkem768_only };
    struct Reality {
        std::array<std::uint8_t, 32> public_key{};
        std::array<std::uint8_t, 8> short_id{};
        std::vector<std::uint8_t> mldsa65_verify{};
    };
    struct RealityInbound {
        std::string private_key_file, certificate_file, signing_key_file, fallback_host;
        std::uint16_t fallback_port = 0;
        std::vector<std::string> server_names;
        std::vector<std::array<std::uint8_t, 8>> short_ids;
        std::uint64_t max_time_difference_seconds = 60;
        std::optional<std::size_t> fallback_resolver;
        std::string mldsa65_seed_file{};
    };
    struct InboundTlsRuntime {
        std::shared_ptr<void> atomic_credential{};
        std::vector<std::string> alpn{};
        std::string ech_key_file{};
    };
    struct MasqueIpOptions {
        bool enabled = false;
        std::string path = "/.well-known/masque/ip/*/*/";
        std::uint16_t mtu = 1280;
        std::optional<std::array<std::uint8_t, 4>> local_v4;
        std::optional<std::array<std::uint8_t, 16>> local_v6;
        std::string protocol = "connect-ip";
        std::vector<std::pair<std::string, std::string>> headers;
    };
    struct Hysteria2DialTuning {
        bool connection_reuse = true;
        std::size_t max_streams_per_connection = 0; // 0 = auto up to QUIC carrier limit
        std::uint32_t pool_idle_timeout_ms = 60000;
        std::string_view congestion_control = "cubic";
    };

    class Server;
#ifdef MCPP_FEATURE_XHTTP_VLESS
    // The listener owns its transport, workers and credentials across restarts.
    class Xhttp3Inbound {
    public:
        virtual ~Xhttp3Inbound() = default;
        virtual auto restart_owner() -> std::shared_ptr<Xhttp3Inbound> = 0;
        virtual auto start(corosio::endpoint) -> std::expected<corosio::endpoint, std::error_code> = 0;
        virtual auto drain() noexcept -> void = 0;
        virtual auto stop() noexcept -> void = 0;
        virtual auto drained() const noexcept -> bool = 0;
    };
#endif
    struct Session;
    struct SnellReplayRegistry;
    auto create_snell_replay_registry() -> std::shared_ptr<SnellReplayRegistry>;

    struct ShadowsocksUserKey {
        std::string_view name;
        std::span<std::uint8_t const> key;
    };
    enum class ShadowsocksCipher { aes, chacha20 };

    using OutboundProbeMode = config::OutboundProbeMode;
    struct OutboundProbeTarget {
        socks5::Request target;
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
        ::add_convention<MeshLinkBindWorker, std::optional<MeshWorkerBinding>(void (*)(void*) noexcept, void*)>
        ::add_convention<MeshLinkUnbindWorker, void(std::size_t) noexcept>
        ::add_convention<MeshLinkSend, bool(std::size_t, std::uint64_t, std::span<std::uint8_t const>)>
        ::add_convention<MeshLinkReceive, std::size_t(std::size_t, std::uint64_t, MeshPacketSink)>
        ::support_copy<pro::constraint_level::nothrow>
        ::build {};
    using MeshLink = pro::proxy<MeshLinkFacade>;
    enum class Inbound { socks5, mixed, vless, shadowsocks, trojan, anytls, snell, shadowtls, redirect, tproxy, http, fixed_tcp, fixed_udp, naive, plugin };
    struct RoutingOnly {};
    enum class RuleFormat { kdl, beve, srs, nxmm, json, domain_list, ipcidr_list, classical, adguard };
    enum class RouteAction { direct, block, vless };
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
