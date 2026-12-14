export module desktop.share_link;

import std;

export namespace desktop {
    enum class OutboundScheme {
        vless, trojan, anytls, hysteria2, tuic, snell, shadowsocks, shadowtls, ssh, naive, http_connect, tor
    };

    struct ParsedOutbound {
        OutboundScheme scheme = OutboundScheme::vless;
        std::string tag;
        std::string host;
        std::uint16_t port = 0;
        std::string secret;
        std::string username;
        std::string method;
        bool tls_enabled = true;
        std::string sni;
        std::string fingerprint;
        std::string certificate_sha256;
        std::string ssh_host_key_sha256;
        std::string flow;
        std::string vless_encryption;
        std::string reality_public_key;
        std::string reality_short_id;
        std::string reality_mldsa65_verify;
        std::string finalmask_type;
        std::string finalmask_param;
        std::string transport;
        std::string path;
        std::string host_header;
        std::string xhttp_mode;
        int snell_version = 0;
        std::string snell_mode;
        std::string snell_userkey;
        std::string obfs;
        std::string obfs_host;
        bool strict_tls13 = true;
        std::string congestion_control;
        std::string udp_relay_mode;
        std::string private_key_file;
        std::string protocol;
        std::string http_version;
        bool padding = true;
        bool udp = false;
    };

    [[nodiscard]] auto parse_share_link(std::string_view uri)
        -> std::expected<ParsedOutbound, std::string>;
}
