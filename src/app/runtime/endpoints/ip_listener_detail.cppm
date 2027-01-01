// Shared pure-C++ helpers and packet validation utilities for IP listeners.
export module cli.ip_listener_detail;
import std;
import config;

export namespace cli::ip_listener_detail {
    inline auto same_endpoint(config::IpListenerEndpoint const& a,
                              config::IpListenerEndpoint const& b) noexcept -> bool {
        return a == b;
    }

    inline auto validate_endpoint_spec(std::string_view name, config::IpListenerEndpoint const& ep)
        -> std::expected<void, std::string> {
        if (ep.l3.system && !ep.l3.interface_name.empty()) {
            auto const& ifname = ep.l3.interface_name;
            bool const valid = ifname.size() <= 15 && ifname != "." && ifname != ".." &&
                std::ranges::all_of(ifname, [](unsigned char c) noexcept {
                    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                           (c >= '0' && c <= '9') || c == '_' || c == '-' || c == '.';
                });
            if (!valid)
                return std::unexpected("IP listener '" + std::string(name) +
                    "' has invalid interface-name '" + ifname + "'");
        }
        if (ep.certificate_file.empty() != ep.private_key_file.empty())
            return std::unexpected("IP listener '" + std::string(name) + "' requires both certificate-file and private-key-file");
        return {};
    }

    inline auto ip_checksum(std::span<std::uint8_t const> data) noexcept -> std::uint16_t {
        std::uint32_t sum = 0;
        for (std::size_t i = 0; i + 1 < data.size(); i += 2)
            sum += static_cast<std::uint32_t>((data[i] << 8u) | data[i + 1]);
        if (data.size() & 1u) sum += static_cast<std::uint32_t>(data.back() << 8u);
        while (sum >> 16u) sum = (sum & 0xffffu) + (sum >> 16u);
        return static_cast<std::uint16_t>(~sum);
    }

    inline auto try_icmpv4_echo_reply(std::span<std::uint8_t const> pkt,
                                      std::span<std::array<std::uint8_t, 4> const> server_v4)
        -> std::optional<std::vector<std::uint8_t>> {
        if (pkt.size() < 28 || (pkt[0] >> 4u) != 4) return std::nullopt;
        std::size_t ihl = static_cast<std::size_t>(pkt[0] & 0x0fu) * 4u;
        if (ihl < 20 || pkt.size() < ihl + 8 || pkt[9] != 1) return std::nullopt;
        if (pkt[ihl] != 8 || pkt[ihl + 1] != 0) return std::nullopt;
        bool for_server = std::ranges::any_of(server_v4, [&](auto const& s) {
            return std::ranges::equal(s, pkt.subspan(16, 4));
        });
        if (!for_server) return std::nullopt;
        std::vector<std::uint8_t> reply(pkt.begin(), pkt.end());
        for (std::size_t i = 0; i < 4; ++i) std::swap(reply[12 + i], reply[16 + i]);
        reply[8] = 64;
        reply[10] = reply[11] = 0;
        auto hsum = ip_checksum(std::span(reply).first(ihl));
        reply[10] = static_cast<std::uint8_t>(hsum >> 8u);
        reply[11] = static_cast<std::uint8_t>(hsum & 0xffu);
        reply[ihl] = 0;
        reply[ihl + 2] = reply[ihl + 3] = 0;
        auto isum = ip_checksum(std::span(reply).subspan(ihl));
        reply[ihl + 2] = static_cast<std::uint8_t>(isum >> 8u);
        reply[ihl + 3] = static_cast<std::uint8_t>(isum & 0xffu);
        return reply;
    }
}
