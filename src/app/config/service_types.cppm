// Optional service configuration types for config module.
module;
#include "../../../include/nexus/protocol_identity.h"
export module config.service_types;
import std;
import utility;
import config.tls_types;
import config.kdl_common;

export namespace config {
    struct PluginQuicServer {
        std::string certificate, key, alpn, congestion;
        auto operator==(PluginQuicServer const&) const -> bool = default;
    };
    struct PluginHost {
        std::string outbound, password_file, congestion;
        std::vector<std::string> key_files;
        std::optional<std::size_t> index;
        utility::IndirectOptional<TcpProxyTls> tls, quic;
        utility::IndirectOptional<PluginQuicServer> server;
        auto operator==(PluginHost const&) const -> bool = default;
    };
    struct PluginSpec {
        std::string library, options, protocol;
        // Only opaque text lives in options. A block owns just the fields
        // passed to this role, independent of the outer configuration.
        kdl::OptionBlock structured_options;
        bool native_datagrams = false;
        utility::IndirectOptional<PluginHost> host;
        [[nodiscard]] static auto parse_options(std::string_view text) -> std::expected<kdl::OptionBlock, std::string> {
            return kdl::OptionBlock::parse(text);
        }
        static constexpr auto mixed_options_error = "plugin options cannot combine opaque text with a KDL block";
        // A credential listener uses this exact method as part of its UDP
        // replay identity. Never discard extra fields when normalizing it.
        [[nodiscard]] auto listener_method() const noexcept -> std::string_view {
            if (!structured_options) return options;
            auto fields = structured_options.nodes();
            if (!options.empty() || fields.size() != 1 || fields.front().name != "method") return {};
            auto* value = kdl::scalar(fields.front());
            return value && !value->contains('\0') ? std::string_view(*value) : std::string_view{};
        }
        // Only the mesh configuration fingerprint needs the wire
        // representation. All factories borrow option views.
        [[nodiscard]] auto option_text(std::string& storage) const -> std::expected<std::string_view, std::string> {
            if (!structured_options) return options;
            if (!options.empty()) return std::unexpected(mixed_options_error);
            auto result = structured_options.encode();
            if (!result) return std::unexpected(std::move(result.error()));
            storage = std::move(*result);
            return storage;
        }
        static auto valid_protocol_id(std::string_view id) noexcept -> bool {
            return nx_protocol_id_valid(id.data(), id.size());
        }
        static constexpr auto valid_alias(std::string_view id) noexcept -> bool {
            if (id.empty() || id.size() > 255) return false;
            for (unsigned char c : id)
                if (c <= 32 || c == 127 || c == '/' || c == '\\' || c == ':') return false;
            return true;
        }
        static constexpr auto is_field(std::string_view name) noexcept -> bool {
            return name == "library" || name == "protocol" || name == "options" ||
                   name == "host-stream" || name == "host-tls" || name == "host-quic" ||
                   name == "host-quic-server" || name == "host-password-file" || name == "host-key-file";
        }
        auto operator==(PluginSpec const&) const -> bool = default;
    };

    struct PluginService {
        std::string name;
        PluginSpec spec;
        std::vector<std::string> control_http{};
        bool users = false;

        // Mounts own an exact path and descendants at a segment boundary.
        static constexpr auto matches(std::string_view prefix, std::string_view path) noexcept -> bool {
            return !prefix.empty() && path.starts_with(prefix) &&
                   (path.size() == prefix.size() || path[prefix.size()] == '/');
        }
        static constexpr auto valid_prefix(std::string_view prefix) noexcept -> bool {
            if (!prefix.starts_with('/') || prefix.ends_with('/') ||
                matches("/v1", prefix) || matches("/metrics", prefix)) return false;
            // Only literal RFC 3986 unreserved characters are allowed in a
            // segment. The dispatcher compares the path without URL decoding.
            while (!prefix.empty()) {
                prefix.remove_prefix(1);
                auto segment = prefix.substr(0, prefix.find('/'));
                if (segment.empty() || segment == "." || segment == "..") return false;
                for (unsigned char c : segment)
                    if (!(c >= 'a' && c <= 'z') && !(c >= 'A' && c <= 'Z') &&
                        !(c >= '0' && c <= '9') && c != '-' && c != '_' && c != '.' && c != '~') return false;
                prefix.remove_prefix(segment.size());
            }
            return true;
        }
        auto operator==(PluginService const&) const -> bool = default;
    };

    struct MemoryWatchdogConfig {
        std::uint64_t soft_mb = 64;
        std::uint64_t hard_mb = 88;
        std::uint64_t emergency_mb = 104;
        std::uint32_t cooldown_ms = 5000;
        auto operator==(MemoryWatchdogConfig const&) const -> bool = default;
    };

    struct ListenerUsersConfig {
        std::string cache_path;
        std::uint32_t cache_save_interval_ms = 60000;
        auto operator==(ListenerUsersConfig const&) const -> bool = default;
    };

    struct SniDemuxRuleConfig {
        std::string host_pattern;
        std::string required_alpn;
        std::string target_upstream;
        auto operator==(SniDemuxRuleConfig const&) const -> bool = default;
    };

    struct SniDemuxConfig {
        std::string listen_host = "127.0.0.1";
        std::uint16_t listen_port = 443;
        std::string fallback_upstream = "127.0.0.1:8443";
        std::vector<SniDemuxRuleConfig> rules;
        auto operator==(SniDemuxConfig const&) const -> bool = default;
    };

    struct AcmeServiceConfig {
        std::string directory_url;
        std::vector<std::string> domains;
        std::string email;
        std::string challenge = "http-01";
        std::string state_dir;
        std::int64_t renew_before_seconds = 30 * 24 * 3600;
        std::string http_listen_host = "127.0.0.1";
        std::uint16_t http_listen_port = 0;
        std::string tls_alpn_listen_host = "127.0.0.1";
        std::uint16_t tls_alpn_listen_port = 0;
        std::string ca_file;
        std::uint32_t check_interval_ms = 3600000;
        std::string dns01_provider;
        std::string dns01_api_token_file;
        std::string dns01_access_key_id_file;
        std::string dns01_access_key_secret_file;
        std::string eab_kid;
        std::string eab_hmac_file;
        std::string key_type = "p256";
        std::string dns01_resolver;
        std::uint32_t dns01_propagation_timeout_ms = 0;
        std::uint32_t dns01_poll_interval_ms = 2000;
        auto operator==(AcmeServiceConfig const&) const -> bool = default;
    };

    struct ReverseTunnelServiceConfig {
        std::string token;
        std::size_t max_streams = 0; // 0 = unbounded
        std::uint32_t heartbeat_timeout_ms = 30000;
        std::string mode = "server";
        std::string control_host = "127.0.0.1";
        std::uint16_t control_port = 0;
        std::string expose_host = "127.0.0.1";
        std::uint16_t expose_port = 0;
        std::string target_host = "127.0.0.1";
        std::uint16_t target_port = 0;
        auto operator==(ReverseTunnelServiceConfig const&) const -> bool = default;
    };

    struct BridgeServiceConfig {
        std::string tun_interface = "nexus-tun0";
        std::string physical_interface = "eth0";
        std::uint16_t mtu = 1500;
        bool allow_ipv4 = true;
        bool allow_ipv6 = true;
        bool drop_link_local = true;
        auto operator==(BridgeServiceConfig const&) const -> bool = default;
    };

    struct ServicesConfig {
        std::vector<PluginService> plugins;
        std::optional<MemoryWatchdogConfig> memory_watchdog;
        std::optional<ListenerUsersConfig> listener_users;
        std::optional<SniDemuxConfig> sni_demux;
        std::optional<AcmeServiceConfig> acme;
        std::optional<ReverseTunnelServiceConfig> reverse_tunnel;
        std::optional<BridgeServiceConfig> bridge;
        auto operator==(ServicesConfig const&) const -> bool = default;

        [[nodiscard]] auto any_configured() const noexcept -> bool {
            return !plugins.empty() || memory_watchdog || listener_users || sni_demux ||
                   acme || reverse_tunnel || bridge;
        }
    };
}
