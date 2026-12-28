// Shared pure-C++ helpers and packet validation utilities for OpenVPN server endpoints.
export module cli.openvpn_server_detail;
import std;
import containers.flat_hash_map;
import config;
import platform.ip_address;

export namespace cli::openvpn_server_detail {
    inline auto same_l3(config::EndpointL3Options const& a, config::EndpointL3Options const& b) noexcept -> bool {
        return a.system == b.system && a.interface_name == b.interface_name && a.mtu == b.mtu &&
               a.on_demand == b.on_demand && a.idle_timeout_s == b.idle_timeout_s;
    }

    inline auto same_push(config::OpenVpnServerPush const& a, config::OpenVpnServerPush const& b) noexcept -> bool {
        return a.routes == b.routes && a.dns == b.dns && a.search_domains == b.search_domains &&
               a.redirect_gateway == b.redirect_gateway && a.ping_s == b.ping_s &&
               a.ping_restart_s == b.ping_restart_s;
    }

    inline auto same_endpoint(config::OpenVpnServerEndpoint const& a,
                              config::OpenVpnServerEndpoint const& b) noexcept -> bool {
        return same_l3(a.l3, b.l3) && a.listen_host == b.listen_host &&
               a.listen_address == b.listen_address && a.listen_ipv6 == b.listen_ipv6 &&
               a.listen_port == b.listen_port && a.transport == b.transport &&
               a.max_clients == b.max_clients && a.addresses == b.addresses && a.users == b.users &&
               a.certificate_file == b.certificate_file && a.private_key_file == b.private_key_file &&
               a.certificate_provider == b.certificate_provider && a.client_ca_file == b.client_ca_file &&
               a.verify_client_certificate == b.verify_client_certificate &&
               a.static_key_file == b.static_key_file && a.tls_auth_mode == b.tls_auth_mode &&
               a.key_direction == b.key_direction && a.tls_auth_sha1 == b.tls_auth_sha1 &&
               a.data_ciphers == b.data_ciphers && same_push(a.push, b.push) &&
               a.reneg_sec == b.reneg_sec && a.mss_fix == b.mss_fix;
    }

    struct ServerPoolPrefix {
        std::uint8_t family = 0;
        std::array<std::uint8_t, 16> server_ip{};
        std::uint8_t prefix = 0;
    };

    inline auto parse_server_pools(std::span<std::string const> cidrs) -> std::vector<ServerPoolPrefix> {
        std::vector<ServerPoolPrefix> out;
        for (auto const& text : cidrs) {
            auto slash = text.find('/');
            auto ip = platform::parse_ip_address(slash == std::string::npos ? std::string_view(text)
                                                                             : std::string_view(text).substr(0, slash));
            if (!ip) continue;
            unsigned bits = ip->size * 8u;
            if (slash != std::string::npos) {
                auto ps = std::string_view(text).substr(slash + 1);
                auto [end, ec] = std::from_chars(ps.data(), ps.data() + ps.size(), bits);
                if (ec != std::errc{} || end != ps.data() + ps.size() || bits > ip->size * 8u) continue;
            }
            out.push_back(ServerPoolPrefix{static_cast<std::uint8_t>(ip->size == 4 ? 4 : 6), ip->bytes, static_cast<std::uint8_t>(bits)});
        }
        return out;
    }

    inline auto prefix_matches(std::span<std::uint8_t const> ip, std::span<std::uint8_t const> net, std::uint8_t prefix) noexcept -> bool {
        std::size_t full = prefix / 8u;
        if (!std::ranges::equal(ip.first(full), net.first(full))) return false;
        if (unsigned rem = prefix % 8u; rem != 0) {
            auto mask = static_cast<std::uint8_t>(0xffu << (8u - rem));
            return (ip[full] & mask) == (net[full] & mask);
        }
        return true;
    }

    struct PeerSourceGuard {
        std::mutex mu;
        std::vector<ServerPoolPrefix> pools;
        containers::FlatHashMap<std::uint32_t, std::array<std::uint8_t, 4>> peer_v4;
        containers::FlatHashMap<std::uint32_t, std::array<std::uint8_t, 16>> peer_v6;

        explicit PeerSourceGuard(std::vector<ServerPoolPrefix> p) : pools(std::move(p)) {}

        auto release(std::uint32_t pid) noexcept -> void {
            std::lock_guard lk(mu);
            peer_v4.erase(pid);
            peer_v6.erase(pid);
        }

        [[nodiscard]] auto allow_packet(std::uint32_t pid, std::span<std::uint8_t const> pkt) -> bool {
            if (pkt.size() < 20) return false;
            auto const ver = pkt[0] >> 4u;
            if (ver == 4) {
                std::size_t const ihl = static_cast<std::size_t>(pkt[0] & 0x0fu) * 4u;
                std::size_t const total = (static_cast<std::size_t>(pkt[2]) << 8u) | pkt[3];
                if (ihl < 20 || total < ihl || total != pkt.size()) return false;
                std::array<std::uint8_t, 4> src{};
                std::copy_n(pkt.begin() + 12, 4, src.begin());
                if ((src[0] == 0 && src[1] == 0 && src[2] == 0 && src[3] == 0) ||
                    (src[0] == 255 && src[1] == 255 && src[2] == 255 && src[3] == 255) ||
                    (src[0] >= 224 && src[0] <= 239)) return false;
                bool has_v4_pool = false, in_v4_pool = false;
                for (auto const& p : pools) {
                    if (p.family != 4) continue;
                    has_v4_pool = true;
                    if (std::ranges::equal(src, std::span(p.server_ip).first<4>())) return false;
                    if (prefix_matches(src, std::span(p.server_ip).first<4>(), p.prefix)) in_v4_pool = true;
                }
                if (has_v4_pool && !in_v4_pool) return false;
                std::lock_guard lk(mu);
                if (auto it = peer_v4.find(pid); it != peer_v4.end()) return it->second == src;
                for (auto const& [other, ip] : peer_v4) if (ip == src) return false;
                peer_v4.emplace(pid, src);
                return true;
            }
            if (ver == 6) {
                if (pkt.size() < 40) return false;
                std::size_t const payload = (static_cast<std::size_t>(pkt[4]) << 8u) | pkt[5];
                if (40u + payload != pkt.size()) return false;
                std::array<std::uint8_t, 16> src{};
                std::copy_n(pkt.begin() + 8, 16, src.begin());
                if (std::ranges::all_of(src, [](auto b) { return b == 0; }) || src[0] == 0xffu) return false;
                bool has_v6_pool = false, in_v6_pool = false;
                for (auto const& p : pools) {
                    if (p.family != 6) continue;
                    has_v6_pool = true;
                    if (src == p.server_ip) return false;
                    if (prefix_matches(src, p.server_ip, p.prefix)) in_v6_pool = true;
                }
                if (has_v6_pool && !in_v6_pool) return false;
                std::lock_guard lk(mu);
                if (auto it = peer_v6.find(pid); it != peer_v6.end()) return it->second == src;
                for (auto const& [other, ip] : peer_v6) if (ip == src) return false;
                peer_v6.emplace(pid, src);
                return true;
            }
            return false;
        }
    };

    inline auto validate_endpoint_spec(std::string_view name, config::OpenVpnServerEndpoint const& ep)
        -> std::expected<void, std::string> {
        if (ep.l3.system && !ep.l3.interface_name.empty()) {
            auto const& ifname = ep.l3.interface_name;
            bool const valid = ifname.size() <= 15 && ifname != "." && ifname != ".." &&
                std::ranges::all_of(ifname, [](unsigned char c) noexcept {
                    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                           (c >= '0' && c <= '9') || c == '_' || c == '-' || c == '.';
                });
            if (!valid)
                return std::unexpected("OpenVPN server endpoint '" + std::string(name) +
                    "' has invalid interface-name '" + ifname + "'");
        }
        if (!ep.certificate_provider.empty() && (ep.certificate_file.empty() || ep.private_key_file.empty()))
            return std::unexpected("OpenVPN server endpoint '" + std::string(name) +
                "' requires certificate-file and private-key-file; dynamic certificate-provider is unsupported");
        if (ep.certificate_file.empty() || ep.private_key_file.empty())
            return std::unexpected("OpenVPN server endpoint '" + std::string(name) +
                "' requires certificate-file and private-key-file");
        return {};
    }

    inline auto parse_server_ipv4_addrs(std::span<std::string const> cidrs)
        -> std::vector<std::array<std::uint8_t, 4>> {
        std::vector<std::array<std::uint8_t, 4>> out;
        for (auto const& text : cidrs) {
            auto slash = text.find('/');
            auto ip = platform::parse_ip_address(slash == std::string::npos ? std::string_view(text)
                                                                             : std::string_view(text).substr(0, slash));
            if (ip && ip->size == 4) {
                std::array<std::uint8_t, 4> b{};
                std::copy_n(ip->bytes.begin(), 4, b.begin());
                out.push_back(b);
            }
        }
        return out;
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
