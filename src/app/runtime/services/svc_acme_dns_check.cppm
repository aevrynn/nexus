export module cli.svc_acme_dns_check;
import std;
import capy;
import corosio;
import crypto;
import platform.ip_address;

export namespace cli::acme_detail {
    inline auto parse_dns_resolver_endpoint(std::string_view spec) -> std::optional<corosio::endpoint> {
        if (spec.empty()) return std::nullopt;
        std::string_view host = spec;
        std::uint16_t port = 53;
        if (host.front() == '[') {
            auto rb = host.find(']');
            if (rb == host.npos || rb <= 1) return std::nullopt;
            auto rest = host.substr(rb + 1);
            host = host.substr(1, rb - 1);
            if (!rest.empty()) {
                if (rest.front() != ':') return std::nullopt;
                unsigned p = 0;
                auto ps = rest.substr(1);
                auto [e, ec] = std::from_chars(ps.data(), ps.data() + ps.size(), p);
                if (ec != std::errc{} || e != ps.data() + ps.size() || !p || p > 65535) return std::nullopt;
                port = static_cast<std::uint16_t>(p);
            }
        } else if (auto colon = host.rfind(':'); colon != host.npos && host.find(':') == colon) {
            unsigned p = 0;
            auto ps = host.substr(colon + 1);
            auto [e, ec] = std::from_chars(ps.data(), ps.data() + ps.size(), p);
            if (ec != std::errc{} || e != ps.data() + ps.size() || !p || p > 65535) return std::nullopt;
            port = static_cast<std::uint16_t>(p);
            host = host.substr(0, colon);
        }
        auto ip = platform::parse_ip_address(host);
        if (!ip) return std::nullopt;
        if (ip->size == 4) {
            corosio::ipv4_address::bytes_type b{};
            std::copy_n(ip->bytes.begin(), 4, b.begin());
            return corosio::endpoint(corosio::ipv4_address(b), port);
        }
        return corosio::endpoint(corosio::ipv6_address(ip->bytes), port);
    }

    inline auto build_txt_query(std::uint16_t id, std::string_view fqdn) -> std::optional<std::vector<std::uint8_t>> {
        std::vector<std::uint8_t> pkt(12, 0);
        pkt[0] = static_cast<std::uint8_t>(id >> 8);
        pkt[1] = static_cast<std::uint8_t>(id & 0xffu);
        pkt[2] = 0x01; // RD=1
        pkt[5] = 0x01; // QDCOUNT=1
        while (!fqdn.empty() && fqdn.back() == '.') fqdn.remove_suffix(1);
        std::size_t pos = 0;
        while (pos < fqdn.size()) {
            auto dot = fqdn.find('.', pos);
            auto label = dot == fqdn.npos ? fqdn.substr(pos) : fqdn.substr(pos, dot - pos);
            if (label.empty() || label.size() > 63) return std::nullopt;
            pkt.push_back(static_cast<std::uint8_t>(label.size()));
            pkt.insert(pkt.end(), label.begin(), label.end());
            if (dot == fqdn.npos) break;
            pos = dot + 1;
        }
        pkt.push_back(0);
        pkt.push_back(0x00); pkt.push_back(0x10); // QTYPE = TXT (16)
        pkt.push_back(0x00); pkt.push_back(0x01); // QCLASS = IN (1)
        return pkt;
    }

    inline auto skip_dns_name(std::span<std::uint8_t const> pkt, std::size_t off) noexcept -> std::optional<std::size_t> {
        std::size_t jumps = 0;
        while (off < pkt.size() && jumps < 64) {
            auto const len = pkt[off];
            if (len == 0) return off + 1;
            if ((len & 0xc0u) == 0xc0u) {
                if (off + 2 > pkt.size()) return std::nullopt;
                return off + 2;
            }
            if ((len & 0xc0u) != 0 || off + 1 + len > pkt.size()) return std::nullopt;
            off += 1 + len;
            ++jumps;
        }
        return std::nullopt;
    }

    inline auto dns_response_has_txt(std::span<std::uint8_t const> pkt, std::uint16_t expected_id,
                                     std::string_view expected_txt) -> bool {
        if (pkt.size() < 12) return false;
        std::uint16_t const id = (std::uint16_t(pkt[0]) << 8) | pkt[1];
        if (id != expected_id || (pkt[2] & 0x80u) == 0) return false;
        if ((pkt[3] & 0x0fu) != 0) return false; // non-NOERROR RCODE
        std::uint16_t const qd = (std::uint16_t(pkt[4]) << 8) | pkt[5];
        std::uint16_t const an = (std::uint16_t(pkt[6]) << 8) | pkt[7];
        std::size_t off = 12;
        for (std::uint16_t i = 0; i < qd; ++i) {
            auto next = skip_dns_name(pkt, off);
            if (!next || *next + 4 > pkt.size()) return false;
            off = *next + 4;
        }
        for (std::uint16_t i = 0; i < an; ++i) {
            auto next = skip_dns_name(pkt, off);
            if (!next || *next + 10 > pkt.size()) return false;
            off = *next;
            std::uint16_t const rtype = (std::uint16_t(pkt[off]) << 8) | pkt[off + 1];
            std::uint16_t const rdlen = (std::uint16_t(pkt[off + 8]) << 8) | pkt[off + 9];
            off += 10;
            if (off + rdlen > pkt.size()) return false;
            if (rtype == 16) {
                std::string value;
                std::size_t p = off, end = off + rdlen;
                while (p < end) {
                    std::size_t const slen = pkt[p++];
                    if (p + slen > end) break;
                    value.append(reinterpret_cast<char const*>(pkt.data() + p), slen);
                    p += slen;
                }
                if (value == expected_txt) return true;
            }
            off += rdlen;
        }
        return false;
    }

    inline auto query_txt_once(corosio::io_context& io, corosio::endpoint const& server,
                               std::string_view fqdn, std::string_view expected_txt,
                               std::chrono::steady_clock::time_point deadline) -> capy::task<bool> {
        std::array<std::uint8_t, 2> rand_id{};
        (void)crypto::random_bytes(rand_id);
        std::uint16_t const id = static_cast<std::uint16_t>((std::uint16_t(rand_id[0]) << 8) | rand_id[1]);
        auto query = build_txt_query(id, fqdn);
        if (!query) co_return false;
        corosio::udp_socket sock(io);
        if (sock.open(server.address().family())) co_return false;
        auto [se, sn] = co_await corosio::timeout(
            sock.send_to(capy::const_buffer(query->data(), query->size()), server), deadline);
        if (se || sn != query->size()) co_return false;
        std::array<std::uint8_t, 2048> rx{};
        corosio::endpoint from;
        auto [re, rn] = co_await corosio::timeout(
            sock.recv_from(capy::mutable_buffer(rx.data(), rx.size()), from), deadline);
        if (re || rn < 12) co_return false;
        co_return dns_response_has_txt(std::span(rx).first(rn), id, expected_txt);
    }

    inline auto wait_dns01_txt_propagation(std::string_view domain, std::string_view expected_txt,
                                           std::string_view resolver_spec, std::uint32_t timeout_ms,
                                           std::uint32_t poll_interval_ms, std::stop_token stop) -> bool {
        if (timeout_ms == 0) return true;
        std::vector<corosio::endpoint> resolvers;
        if (!resolver_spec.empty()) {
            if (auto ep = parse_dns_resolver_endpoint(resolver_spec)) resolvers.push_back(*ep);
            else return false;
        } else {
            if (auto ep = parse_dns_resolver_endpoint("1.1.1.1:53")) resolvers.push_back(*ep);
            if (auto ep = parse_dns_resolver_endpoint("8.8.8.8:53")) resolvers.push_back(*ep);
        }
        if (resolvers.empty()) return false;
        std::string fqdn = "_acme-challenge." + std::string(domain);
        corosio::io_context io{corosio::unsafe_io_options()};
        capy::async_event stop_wake;
        bool matched = false;
        auto const overall_dl = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
        auto const poll_gap = std::chrono::milliseconds(std::clamp<std::uint32_t>(poll_interval_ms, 100u, 30000u));
        std::stop_callback cb(stop, [&]() noexcept {
            capy::post_work(io.get_executor(), [&]() noexcept { stop_wake.set(); io.stop(); });
        });
        auto run = [&]() -> capy::task<> {
            while (!stop.stop_requested() && std::chrono::steady_clock::now() < overall_dl) {
                for (auto const& server : resolvers) {
                    if (stop.stop_requested()) break;
                    auto qdl = std::min(overall_dl, std::chrono::steady_clock::now() + std::chrono::seconds(2));
                    if (co_await query_txt_once(io, server, fqdn, expected_txt, qdl)) {
                        matched = true;
                        co_return;
                    }
                }
                auto wait_dl = std::min(overall_dl, std::chrono::steady_clock::now() + poll_gap);
                if (std::chrono::steady_clock::now() >= wait_dl) break;
                stop_wake.clear();
                if (stop.stop_requested()) break;
                (void)co_await corosio::timeout(stop_wake.wait(), wait_dl);
            }
        };
        capy::run_async(io.get_executor())(run());
        io.run();
        return matched;
    }
}
