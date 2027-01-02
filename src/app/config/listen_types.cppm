// Inbound listener socket options and inbound configuration types for config module.
export module config.listen_types;
import std;
import platform.ip_address;
import quic.receive_windows;
import xhttp.config;
import config.extra_types;
import config.kdl_common;
import config.tun_types;

export namespace config {
    struct HttpChannelProfile : xhttp::Profile {
        std::string module;
        kdl::OptionBlock options;
        auto operator==(HttpChannelProfile const&) const -> bool = default;
    };
#ifdef NEXUS_PROTOCOL_PLUGINS
    inline constexpr bool plugins_supported = true;
#else
    inline constexpr bool plugins_supported = false;
#endif
    struct ListenOptions {
        std::string bind_interface;
        std::optional<std::uint32_t> routing_mark;
        std::string netns;
        std::optional<bool> tcp_fast_open;
        std::optional<bool> multipath_tcp;
        std::optional<bool> tcp_keepalive;
        std::optional<std::uint32_t> tcp_keepalive_idle_s;
        std::optional<std::uint32_t> tcp_keepalive_interval_s;
        std::optional<std::uint32_t> tcp_keepalive_count;
        std::optional<bool> reuse_addr;
        std::optional<bool> udp_fragment;
        std::optional<std::uint32_t> udp_timeout_ms;
        std::optional<std::string> detour;
        [[nodiscard]] auto configured() const noexcept -> bool;
        [[nodiscard]] auto valid() const noexcept -> bool;
        auto operator==(ListenOptions const&) const -> bool = default;
    };

    enum class Inbound { socks5, mixed, admission, quic_app, masque, tun, redirect, tproxy, http, fixed_tcp, fixed_udp, plugin };

    struct FallbackTarget {
        std::string host;
        std::uint16_t port = 0;
        auto operator==(FallbackTarget const&) const -> bool = default;
    };
    struct PasswordAuth {
        std::string username;
        std::string password_file;
    };
    struct TransformOptions {
        std::string library;
        kdl::OptionBlock options;
        auto operator==(TransformOptions const&) const noexcept -> bool = default;
    };
    struct CarrierTransforms {
        TransformOptions tcp, udp;
        auto has_tcp() const noexcept -> bool { return bool(tcp.options); }
        auto has_udp() const noexcept -> bool { return bool(udp.options); }
        auto operator==(CarrierTransforms const&) const noexcept -> bool = default;
    };
    struct HttpUpgradeTransport {
        struct Header { std::string name, value; };
        std::string host, path = "/";
        std::vector<Header> headers;
        bool websocket = false;
        std::uint32_t max_early_data = 0;
        std::string early_data_header_name;
    };
    struct HttpTunnelTransport {
        std::string library;
        kdl::OptionBlock options;
        auto operator==(HttpTunnelTransport const&) const -> bool = default;
    };
    struct RealityServer {
        std::string private_key_file, certificate_file, signing_key_file, mldsa65_seed_file, fallback_host;
        std::uint16_t fallback_port = 0;
        std::vector<std::string> server_names;
        std::vector<std::array<std::uint8_t, 8>> short_ids;
        std::uint64_t max_time_difference_seconds = 0;
        std::optional<std::string> fallback_resolver;
        std::optional<std::size_t> fallback_resolver_index;
    };
    struct KeyedInbound {
        struct User { std::string name, key_file; };
        std::vector<User> users;
        std::optional<InboundMultiplexConfig> multiplex;
    };
    struct StreamUser { std::string name, password_file; };
    struct StreamInbound {
        std::vector<StreamUser> users;
        std::string certificate_file, private_key_file;
        std::optional<HttpUpgradeTransport> transport;
        std::optional<HttpTunnelTransport> http_tunnel;
        std::optional<InboundMultiplexConfig> multiplex;
        ListenOptions listen{};
        std::string certificate_provider, ech_key_file;
        std::vector<std::string> alpn;
        bool cert_hot_reload = false;
        std::optional<RealityServer> reality;
        std::optional<HttpChannelProfile> http_channel;
        std::optional<config::CarrierTransforms> finalmask;
        std::optional<FallbackTarget> fallback;
        std::vector<std::pair<std::string, FallbackTarget>> fallback_for_alpn;
    };
    struct Http3ListenerPlan {
        std::string listen_host, certificate_file, private_key_file;
        std::array<std::uint8_t, 16> listen_address{};
        std::uint32_t dns_timeout_ms = 5000;
        std::size_t native_bytes = 8 * 1024 * 1024;
        std::string interface_name;
        ListenOptions listen{};
        std::string certificate_provider, ech_key_file;
        bool cert_hot_reload = false;
        PluginSpec application;
    };
    struct QuicAppInbound {
        enum class Label { plugin, tuic, hysteria2 } label{};
        [[nodiscard]] auto display_name(this QuicAppInbound const& self) noexcept -> std::string_view {
            switch (self.label) {
            case Label::tuic: return "TUIC";
            case Label::hysteria2: return "Hysteria2";
            case Label::plugin: return "QUIC";
            }
            std::unreachable();
        }
        std::string listen_host, certificate_file, private_key_file;
        std::array<std::uint8_t, 16> listen_address{};
        std::string certificate_provider, ech_key_file;
        bool cert_hot_reload = false;
        ListenOptions listen{};
        std::optional<config::CarrierTransforms> finalmask;
        PluginSpec plugin;
        std::vector<std::string> principals;
    };
    struct FixedUdpInbound {
        std::string listen_host, target_host;
        std::array<std::uint8_t, 16> listen_address{};
        std::uint16_t target_port = 0;
        std::uint32_t idle_timeout_ms = 60000;
        ListenOptions listen{};
    };
    struct HttpUser {
        std::string name, username, password_file;
    };
    struct HttpInbound {
        std::optional<PluginSpec> plugin;
        std::vector<HttpUser> users;
        bool has_tls = false, http2 = true, http3 = false, connect_udp = false;
        std::string listen_host, certificate_file, private_key_file;
        std::array<std::uint8_t, 16> listen_address{};
        std::uint32_t handshake_timeout_ms = 10000, idle_timeout_ms = 60000;
        std::size_t native_bytes = 8 * 1024 * 1024;
        ListenOptions listen{};
        std::string certificate_provider, ech_key_file;
        std::vector<std::string> alpn;
        bool cert_hot_reload = false;
    };
    struct UserLimits {
        std::string name;
        std::optional<std::size_t> connections, streams;
        std::optional<std::uint64_t> byte_quota;
        std::optional<std::uint32_t> bytes_per_second, burst_bytes;
    };
    struct FixedTcpTarget { std::string host; std::uint16_t port; std::string unix_path; };
    struct InboundConfig {
        std::string name;
        std::uint16_t port = 0;
        Inbound type = Inbound::socks5;
        std::optional<PasswordAuth> password_auth;
        std::optional<KeyedInbound> keyed;
        bool listen_ipv6 = false;
        std::optional<StreamInbound> admission;
        std::optional<QuicAppInbound> quic_app;
        std::optional<Http3ListenerPlan> masque;
        std::optional<TunInbound> tun;
        std::optional<std::array<std::uint8_t, 16>> redirect_address{}, listen_address{};
        std::string redirect_host{}, listen_host{};
        bool transparent_udp = false;
        std::vector<UserLimits> user_limits;
        std::optional<FixedTcpTarget> fixed_tcp;
        std::optional<FixedUdpInbound> fixed_udp;
        std::string unix_path;
        std::optional<platform::IpAddress> udp_advertise_ip;
        std::optional<HttpInbound> http;
        std::optional<PluginSpec> plugin;
        ListenOptions listen{};
        std::optional<std::size_t> detour_index;
        [[nodiscard]] auto native_listener() const noexcept -> bool {
            return keyed && plugin && plugin->native_datagrams;
        }
    };
}
