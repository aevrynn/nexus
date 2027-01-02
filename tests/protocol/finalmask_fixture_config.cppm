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

}
