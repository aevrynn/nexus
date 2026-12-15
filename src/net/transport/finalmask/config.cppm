// Orthogonal Xray-compatible FinalMask configuration types (pure Layer 2, zero proxy/crypto deps).
export module net.finalmask_config;
import std;

export namespace net::finalmask {
    struct Range {
        std::uint32_t from = 0;
        std::uint32_t to = 0;
        [[nodiscard]] constexpr auto empty() const noexcept -> bool { return from == 0 && to == 0; }
        [[nodiscard]] constexpr auto valid() const noexcept -> bool { return from <= to; }
        auto operator==(Range const&) const -> bool = default;
    };

    enum class TcpMaskKind : std::uint8_t { fragment, header };

    struct TcpFragmentConfig {
        // When true, splits TLS Handshake records (0x16) into multiple valid TLS records (Xray "tlshello").
        bool tls_hello_only = false;
        // 1-based packet range [from, to] to fragment when tls_hello_only is false (0..0 means first packet).
        Range packets{1, 1};
        Range length{10, 50};
        Range interval_ms{0, 0};
        std::uint32_t max_split = 0; // 0 = unlimited
        auto operator==(TcpFragmentConfig const&) const -> bool = default;
    };

    struct TcpHeaderConfig {
        std::vector<std::uint8_t> send_prefix;
        std::vector<std::uint8_t> recv_delimiter;
        std::size_t recv_strip_bytes = 0;
        auto operator==(TcpHeaderConfig const&) const -> bool = default;

        [[nodiscard]] static auto http_request(std::string_view host, std::string_view path = "/") -> TcpHeaderConfig {
            TcpHeaderConfig cfg;
            auto req = std::format(
                "GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: Mozilla/5.0\r\nAccept: */*\r\nConnection: keep-alive\r\n\r\n",
                path.empty() ? "/" : path, host.empty() ? "www.example.com" : host);
            cfg.send_prefix.assign(req.begin(), req.end());
            constexpr std::string_view kDelim = "\r\n\r\n";
            cfg.recv_delimiter.assign(kDelim.begin(), kDelim.end());
            return cfg;
        }
        [[nodiscard]] static auto http_response() -> TcpHeaderConfig {
            TcpHeaderConfig cfg;
            constexpr std::string_view kResp =
                "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nConnection: keep-alive\r\n\r\n";
            cfg.send_prefix.assign(kResp.begin(), kResp.end());
            constexpr std::string_view kDelim = "\r\n\r\n";
            cfg.recv_delimiter.assign(kDelim.begin(), kDelim.end());
            return cfg;
        }
    };

    struct TcpMaskEntry {
        TcpMaskKind kind = TcpMaskKind::fragment;
        TcpFragmentConfig fragment{};
        TcpHeaderConfig header{};
        auto operator==(TcpMaskEntry const&) const -> bool = default;
    };

    enum class UdpMaskKind : std::uint8_t { salamander, header, noise };
    enum class UdpHeaderKind : std::uint8_t { dtls, srtp, utp, wechat_video, wireguard, dns };

    struct UdpHeaderConfig {
        UdpHeaderKind kind = UdpHeaderKind::dtls;
        std::string dns_domain{"www.baidu.com"};
        auto operator==(UdpHeaderConfig const&) const -> bool = default;
    };

    struct UdpSalamanderConfig {
        std::string password;
        std::string password_file;
        auto operator==(UdpSalamanderConfig const&) const -> bool = default;
    };

    struct UdpNoiseItem {
        std::vector<std::uint8_t> fixed;
        Range rand_len{0, 0};
        std::uint8_t byte_min = 0;
        std::uint8_t byte_max = 255;
        Range delay_ms{0, 0};
        auto operator==(UdpNoiseItem const&) const -> bool = default;
    };

    struct UdpNoiseConfig {
        std::vector<UdpNoiseItem> items;
        Range reset_seconds{0, 0};
        auto operator==(UdpNoiseConfig const&) const -> bool = default;
    };

    struct UdpMaskEntry {
        UdpMaskKind kind = UdpMaskKind::header;
        UdpHeaderConfig header{};
        UdpSalamanderConfig salamander{};
        UdpNoiseConfig noise{};
        auto operator==(UdpMaskEntry const&) const -> bool = default;
    };

    // Ordered innermost (index 0) -> outermost (index N-1), matching Xray-core finalmask.
    struct Config {
        std::vector<TcpMaskEntry> tcp;
        std::vector<UdpMaskEntry> udp;
        [[nodiscard]] auto empty() const noexcept -> bool { return tcp.empty() && udp.empty(); }
        [[nodiscard]] auto has_tcp() const noexcept -> bool { return !tcp.empty(); }
        [[nodiscard]] auto has_udp() const noexcept -> bool { return !udp.empty(); }
        auto operator==(Config const&) const -> bool = default;
    };
}
