module;
#include <nexus/protocol_ip.h>

export module plugin.openconnect.cstp;
import std;
import plugin.openconnect.types;
import plugin.openconnect.config;

namespace openconnect {
    [[nodiscard]] auto cipher(std::string_view name) noexcept -> std::optional<DtlsCipher> {
        if (equals(name, "ecdhe-rsa-aes256-gcm-sha384") || equals(name, "tls_ecdhe_rsa_with_aes_256_gcm_sha384"))
            return DtlsCipher::aes_256_gcm;
        if (equals(name, "ecdhe-rsa-aes128-gcm-sha256") || equals(name, "tls_ecdhe_rsa_with_aes_128_gcm_sha256"))
            return DtlsCipher::aes_128_gcm;
        if (equals(name, "ecdhe-rsa-chacha20-poly1305") || equals(name, "tls_ecdhe_rsa_with_chacha20_poly1305_sha256"))
            return DtlsCipher::chacha20_poly1305;
        return {};
    }

    auto domains(std::vector<nx_option_text>& out, std::string_view text) -> void {
        while (!text.empty()) {
            if (space(text.front()) || text.front() == ',') {
                text.remove_prefix(1);
                continue;
            }
            auto const name = text.substr(0, text.find_first_of(" \t\r\n,"));
            if (!std::ranges::any_of(out, [name](auto s) { return std::string_view(s.data, s.size) == name; }))
                out.push_back({name.data(), name.size()});
            text.remove_prefix(name.size());
        }
    }

    auto route(Keys const& keys, std::vector<nx_ip_route>& out, std::string_view text) -> void {
        auto cidr = prefix(keys, text, PrefixKind::route);
        if (!cidr) return;
        auto& ip = cidr->address;
        auto const full = cidr->prefix / 8u;
        auto const rem = cidr->prefix % 8u;
        if (rem) ip.bytes[full] &= static_cast<std::uint8_t>(0xffu << (8u - rem));
        std::fill(ip.bytes + full + (rem != 0), ip.bytes + address_size(ip.family), 0);
        out.push_back({.start = *cidr});
    }

    [[nodiscard]] auto timer(std::string_view value) -> std::optional<std::uint16_t> {
        if (equals(value, "disabled")) return 0;
        auto seconds = number<std::uint16_t>(value);
        if (seconds && *seconds <= 3600) return seconds;
        return {};
    }
}

export namespace openconnect {
    // Views borrow the CONNECT response through the publication of the lease.
    struct Negotiation {
        nx_ip_prefix ipv4{}, ipv6{};
        std::vector<nx_ip_route> include, exclude;
        std::vector<nx_option_text> dns, search;
        std::string_view session, app_id;
        std::optional<DtlsCipher> suite = DtlsCipher::aes_256_gcm;
        std::uint16_t mtu{}, dpd{}, keepalive{}, dtls_port{}, dtls_mtu{}, dtls_keepalive{};
        std::optional<std::uint16_t> dtls_dpd;

        [[nodiscard]] auto parse(this Negotiation& self, Profile const& profile, std::string_view headers) -> Result<void> {
            if (!ok_status(take(headers, '\n'))) return std::unexpected(Error::rejected);
            self.ipv4 = profile.ipv4;
            self.ipv6 = profile.ipv6;
            self.mtu = profile.mtu;
            self.dpd = profile.dpd;
            self.keepalive = profile.keepalive;
            std::string_view address4, address6, mask;
            while (!headers.empty()) {
                auto value = take(headers, '\n');
                if (!value.contains(':')) continue;
                auto const name = trim(take(value, ':'));
                value = trim(value);
                if (equals(name, "x-cstp-address")) address4 = value;
                else if (equals(name, "x-cstp-netmask")) mask = value;
                else if (equals(name, "x-cstp-address-ip6")) address6 = value;
                else if (equals(name, "x-dtls-session-id")) self.session = value;
                else if (equals(name, "x-dtls-app-id")) self.app_id = value;
                else if (equals(name, "x-dtls12-ciphersuite") || equals(name, "x-dtls-ciphersuite"))
                    self.suite = cipher(value);
                else if (equals(name, "x-dtls-port")) {
                    if (auto n = number<std::uint16_t>(value); n && *n) self.dtls_port = *n;
                } else if (equals(name, "x-dtls-mtu") || equals(name, "x-cstp-mtu")) {
                    auto n = number<std::uint16_t>(value);
                    if (n && *n >= 576 && *n <= 9000)
                        (equals(name, "x-dtls-mtu") ? self.dtls_mtu : self.mtu) = *n;
                } else if (equals(name, "x-dtls-dpd")) {
                    if (auto n = timer(value)) self.dtls_dpd = *n;
                } else if (equals(name, "x-dtls-keepalive")) self.dtls_keepalive = timer(value).value_or(self.dtls_keepalive);
                else if (equals(name, "x-cstp-dpd")) self.dpd = timer(value).value_or(self.dpd);
                else if (equals(name, "x-cstp-keepalive")) self.keepalive = timer(value).value_or(self.keepalive);
                else if (value.empty()) continue;
                else if (equals(name, "x-cstp-default-domain") || equals(name, "x-cstp-split-dns"))
                    domains(self.search, value);
                else if (equals(name, "x-cstp-dns")) self.dns.push_back({value.data(), value.size()});
                else if (equals(name, "x-cstp-split-include") || equals(name, "x-cstp-split-include-ip6") ||
                         equals(name, "x-cstp-split-include-ipv6")) route(profile.keys, self.include, value);
                else if (equals(name, "x-cstp-split-exclude") || equals(name, "x-cstp-split-exclude-ip6") ||
                         equals(name, "x-cstp-split-exclude-ipv6")) route(profile.keys, self.exclude, value);
            }
            if (!address4.empty()) {
                auto const addr = parse_ip(profile.keys, address4);
                if (addr.family == 4) {
                    self.ipv4 = {addr, 32};
                    if (!mask.empty()) self.ipv4.prefix = mask_length(profile.keys, mask).value_or(32);
                }
            }
            if (!address6.empty()) {
                auto const addr = parse_ip(profile.keys, take(address6, '/'));
                if (addr.family == 6) {
                    auto const p = number<std::uint8_t>(address6);
                    self.ipv6 = {addr, p && *p <= 128 ? *p : std::uint8_t{128}};
                }
            }
            return {};
        }

        [[nodiscard]] auto publish(this Negotiation const& self, nx_ip_host_v1 const& host,
                                   std::uint64_t generation, std::uint64_t revision,
                                   std::span<nx_socket_address const> peers) -> bool {
            std::array<nx_ip_prefix, 2> addresses{};
            std::size_t count = 0;
            if (self.ipv4.address.family) addresses[count++] = self.ipv4;
            if (self.ipv6.address.family) addresses[count++] = self.ipv6;
            nx_ip_network network{
                .revision = revision, .mtu = self.mtu,
                .flags = self.search.empty() && !self.dns.empty() ? NX_IP_DEFAULT_DNS : 0u,
                .addresses = addresses.data(), .address_count = count,
                .include = self.include.data(), .include_count = self.include.size(),
                .exclude = self.exclude.data(), .exclude_count = self.exclude.size(),
                .outer_peers = peers.data(), .outer_peer_count = peers.size(),
                .dns_servers = self.dns.data(), .dns_server_count = self.dns.size(),
                .search_domains = self.search.data(), .search_domain_count = self.search.size(),
            };
            return count && host.publish(host.context, generation, &network) == 0;
        }
    };

    struct Frame {
        CstpType type{};
        View payload;
    };

    [[nodiscard]] auto decode_frame(View wire) noexcept -> Result<Frame> {
        if (wire.size() < 8) return std::unexpected(Error::incomplete);
        if (std::memcmp(wire.data(), "STF\1", 4)) return std::unexpected(Error::malformed);
        if (!valid_type(wire[6])) return std::unexpected(Error::unknown_frame);
        auto const size = std::size_t{wire[4]} * 256 + wire[5];
        if (wire.size() - 8 < size) return std::unexpected(Error::incomplete);
        return Frame{static_cast<CstpType>(wire[6]), wire.subspan(8, size)};
    }

    [[nodiscard]] auto encode_frame(Bytes& out, CstpType type, View payload) -> bool {
        if (payload.size() > 65535) return false;
        out.resize(8 + payload.size());
        std::memcpy(out.data(), "STF\1", 4);
        out[4] = static_cast<std::uint8_t>(payload.size() >> 8);
        out[5] = static_cast<std::uint8_t>(payload.size());
        out[6] = static_cast<std::uint8_t>(type);
        out[7] = 0;
        if (!payload.empty()) std::memcpy(out.data() + 8, payload.data(), payload.size());
        return true;
    }

    struct CstpTimers {
        std::uint64_t tx{}, rx{}, probe{}, dpd{}, keepalive{};

        auto start(this CstpTimers& self, Negotiation const& negotiated, std::uint64_t now) noexcept -> void {
            self.tx = self.rx = self.probe = now;
            self.dpd = negotiated.dpd * 1000u;
            self.keepalive = negotiated.keepalive * 1000u;
        }

        [[nodiscard]] auto poll(this CstpTimers& self, std::uint64_t now, bool writable,
                                std::uint64_t& next) noexcept -> Result<std::optional<CstpType>> {
            auto const expiry = deadline(self.rx, self.dpd * 3);
            if (now >= expiry) return std::unexpected(Error::closed);
            next = std::min(next, expiry);
            if (!writable) return std::nullopt;
            std::optional<CstpType> action;
            if (now >= deadline(std::max(self.rx, self.probe), self.dpd)) {
                self.tx = self.probe = now;
                action = CstpType::dpd_req;
            } else if (now >= deadline(self.tx, self.keepalive)) {
                self.tx = now;
                action = CstpType::keepalive;
            }
            next = std::min({next, deadline(std::max(self.rx, self.probe), self.dpd), deadline(self.tx, self.keepalive)});
            return action;
        }
    };
}
