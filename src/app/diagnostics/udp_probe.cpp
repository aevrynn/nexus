// UDP protocol probe suite (NTP / DNS / STUN) over direct UDP or RFC 1928 SOCKS5 UDP ASSOCIATE.
module diagnostics.udp_probe;
import std;
import encoding.json;
import crypto;
import platform.ip_address;
import platform.os_socket;

namespace diagnostics {
    namespace {
        auto lower_ascii(std::string_view s) -> std::string {
            std::string out(s);
            for (char& c : out) if (c >= 'A' && c <= 'Z') c = static_cast<char>(c + ('a' - 'A'));
            return out;
        }

        auto build_socks5_udp_packet(std::string_view host, std::uint16_t port,
                                     std::span<std::uint8_t const> payload) -> std::expected<std::vector<std::uint8_t>, std::string> {
            std::vector<std::uint8_t> frame{0x00, 0x00, 0x00};
            if (auto ip = platform::parse_ip_address(host)) {
                frame.push_back(ip->size == 4 ? 0x01u : 0x04u);
                frame.insert(frame.end(), ip->bytes.begin(), ip->bytes.begin() + ip->size);
            } else {
                if (host.empty() || host.size() > 255u) return std::unexpected("invalid UDP target hostname");
                frame.push_back(0x03u);
                frame.push_back(static_cast<std::uint8_t>(host.size()));
                frame.insert(frame.end(), host.begin(), host.end());
            }
            frame.push_back(static_cast<std::uint8_t>(port >> 8));
            frame.push_back(static_cast<std::uint8_t>(port & 0xffu));
            frame.insert(frame.end(), payload.begin(), payload.end());
            return frame;
        }

        struct Socks5UdpPacket {
            std::uint8_t atyp = 0;
            std::array<std::uint8_t, 16> addr{};
            std::string domain;
            std::uint16_t port = 0;
            std::span<std::uint8_t const> payload;
        };

        auto unwrap_socks5_udp_packet(std::span<std::uint8_t const> frame) -> std::optional<Socks5UdpPacket> {
            if (frame.size() < 4u || frame[0] != 0x00 || frame[1] != 0x00 || frame[2] != 0x00) return std::nullopt;
            Socks5UdpPacket out{};
            out.atyp = frame[3];
            std::size_t off = 4u;
            if (out.atyp == 0x01) {
                if (off + 4u > frame.size()) return std::nullopt;
                std::copy_n(frame.begin() + static_cast<std::ptrdiff_t>(off), 4, out.addr.begin());
                off += 4u;
            } else if (out.atyp == 0x04) {
                if (off + 16u > frame.size()) return std::nullopt;
                std::copy_n(frame.begin() + static_cast<std::ptrdiff_t>(off), 16, out.addr.begin());
                off += 16u;
            } else if (out.atyp == 0x03) {
                if (off >= frame.size()) return std::nullopt;
                std::size_t const dlen = frame[off++];
                if (off + dlen > frame.size()) return std::nullopt;
                out.domain.assign(reinterpret_cast<char const*>(frame.data() + off), dlen);
                off += dlen;
            } else return std::nullopt;
            if (off + 2u > frame.size()) return std::nullopt;
            out.port = static_cast<std::uint16_t>((frame[off] << 8u) | frame[off + 1u]);
            off += 2u;
            out.payload = frame.subspan(off);
            return out;
        }

        auto matches_socks5_source(Socks5UdpPacket const& pkt, std::optional<platform::IpAddress> const& target_ip,
                                   std::string_view target_host, std::uint16_t target_port) -> bool {
            if (pkt.port != target_port) return false;
            if (!target_ip) {
                if (pkt.atyp == 0x03u) {
                    auto norm = [](std::string_view s) {
                        if (s.ends_with('.')) s.remove_suffix(1);
                        return lower_ascii(s);
                    };
                    return !pkt.domain.empty() && norm(pkt.domain) == norm(target_host);
                }
                if (pkt.atyp == 0x01u || pkt.atyp == 0x04u) {
                    std::size_t const psz = pkt.atyp == 0x01u ? 4u : 16u;
                    return std::ranges::any_of(std::span(pkt.addr).first(psz), [](auto b) { return b != 0u; });
                }
                return false;
            }
            if (pkt.atyp != 0x01u && pkt.atyp != 0x04u) return false;
            static constexpr std::array<std::uint8_t, 12> kV4Mapped{0,0,0,0,0,0,0,0,0,0,0xff,0xff};
            std::size_t const psz = pkt.atyp == 0x01u ? 4u : 16u;
            if (target_ip->size == psz)
                return std::ranges::equal(std::span(pkt.addr).first(psz), target_ip->view());
            if (target_ip->size == 4 && psz == 16)
                return std::ranges::equal(std::span(pkt.addr).first(12), kV4Mapped) &&
                       std::ranges::equal(std::span(pkt.addr).subspan(12, 4), target_ip->view());
            if (target_ip->size == 16 && psz == 4)
                return std::ranges::equal(target_ip->view().first(12), kV4Mapped) &&
                       std::ranges::equal(target_ip->view().subspan(12, 4), std::span(pkt.addr).first(4));
            return false;
        }

        auto build_probe_request(std::string_view kind, std::vector<std::uint8_t>& req) -> std::expected<void, std::string> {
            req.clear();
            if (kind == "ntp") {
                req.assign(48u, 0u);
                req[0] = 0x23u; // LI=0, VN=4, Mode=3 (client)
                auto tx_ts = std::span(req).subspan(40u, 8u);
                do {
                    if (!crypto::random_bytes(tx_ts)) return std::unexpected("random_bytes failed");
                } while (std::ranges::all_of(tx_ts, [](auto b) { return b == 0u; }));
                return {};
            }
            if (kind == "dns") {
                std::array<std::uint8_t, 2> txid{};
                if (!crypto::random_bytes(txid)) return std::unexpected("random_bytes failed");
                req = {
                    txid[0], txid[1], 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                    7, 'e','x','a','m','p','l','e', 3, 'c','o','m', 0,
                    0x00, 0x01, 0x00, 0x01
                };
                return {};
            }
            if (kind == "stun") {
                req.assign(20u, 0u);
                req[0] = 0x00; req[1] = 0x01;
                req[4] = 0x21; req[5] = 0x12; req[6] = 0xa4; req[7] = 0x42;
                if (!crypto::random_bytes(std::span(req).subspan(8u, 12u))) return std::unexpected("random_bytes failed");
                return {};
            }
            return std::unexpected("unsupported probe kind: " + std::string(kind));
        }

        auto parse_stun_mapped(std::span<std::uint8_t const> pkt) -> std::optional<std::string> {
            std::size_t off = 20u;
            std::optional<std::string> fallback;
            while (off + 4u <= pkt.size()) {
                std::uint16_t type = static_cast<std::uint16_t>((pkt[off] << 8) | pkt[off + 1]);
                std::uint16_t len = static_cast<std::uint16_t>((pkt[off + 2] << 8) | pkt[off + 3]);
                off += 4u;
                if (off + len > pkt.size()) break;
                if ((type == 0x0020 || type == 0x0001) && len >= 8u) {
                    bool xored = (type == 0x0020);
                    std::uint8_t fam = pkt[off + 1];
                    std::uint16_t port = static_cast<std::uint16_t>((pkt[off + 2] << 8) | pkt[off + 3]);
                    if (xored) port ^= 0x2112u;
                    if (fam == 0x01 && len >= 8u) {
                        std::array<std::uint8_t, 4> a{pkt[off + 4], pkt[off + 5], pkt[off + 6], pkt[off + 7]};
                        if (xored) { a[0] ^= 0x21; a[1] ^= 0x12; a[2] ^= 0xa4; a[3] ^= 0x42; }
                        auto s = std::format("{}:{}", platform::format_ipv4(a), port);
                        if (xored) return s;
                        fallback = std::move(s);
                    } else if (fam == 0x02 && len >= 20u) {
                        std::array<std::uint8_t, 16> a{};
                        std::copy_n(pkt.begin() + static_cast<std::ptrdiff_t>(off + 4u), 16, a.begin());
                        if (xored) for (std::size_t i = 0; i < 16u; ++i) a[i] ^= pkt[4u + i];
                        auto s = std::format("[{}]:{}", platform::format_ipv6(a), port);
                        if (xored) return s;
                        fallback = std::move(s);
                    }
                }
                off += (len + 3u) & ~3u;
            }
            return fallback;
        }

        using DnsName = std::vector<std::string>;

        auto read_dns_name(std::span<std::uint8_t const> pkt, std::size_t& off, DnsName* name_out = nullptr) -> bool {
            std::size_t cur = off, end_off = 0, wire_len = 0;
            bool jumped = false;
            unsigned hops = 0;
            if (name_out) name_out->clear();
            while (cur < pkt.size()) {
                std::uint8_t len = pkt[cur];
                if (len == 0u) {
                    if (!jumped) end_off = cur + 1u;
                    off = end_off;
                    return true;
                }
                if ((len & 0xc0u) == 0xc0u) {
                    if (cur + 1u >= pkt.size() || ++hops > 16u) return false;
                    std::size_t target = (std::size_t(len & 0x3fu) << 8u) | pkt[cur + 1u];
                    if (target >= pkt.size()) return false;
                    if (!jumped) { end_off = cur + 2u; jumped = true; }
                    cur = target;
                    continue;
                }
                if ((len & 0xc0u) != 0u || len > 63u || cur + 1u + len > pkt.size()) return false;
                if (name_out) {
                    if (wire_len + len + 1u > 255u) return false;
                    wire_len += len + 1u;
                    std::string label; label.reserve(len);
                    for (std::size_t i = 0; i < len; ++i)
                        label.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(pkt[cur + 1u + i]))));
                    name_out->push_back(std::move(label));
                }
                cur += 1u + len;
            }
            return false;
        }

        auto verify_probe_response(std::string_view kind, std::span<std::uint8_t const> req,
                                   std::span<std::uint8_t const> rx) -> std::optional<std::string> {
            if (kind == "ntp") {
                if (rx.size() < 48u) return std::nullopt;
                auto const li = (rx[0] >> 6u) & 0x03u;
                auto const vn = (rx[0] >> 3u) & 0x07u;
                auto const mode = rx[0] & 0x07u;
                auto const stratum = rx[1];
                if (li == 3u || (vn != 3u && vn != 4u) || mode != 4u || stratum == 0u || stratum > 15u)
                    return std::nullopt;
                if (!std::ranges::equal(rx.subspan(24u, 8u), req.subspan(40u, 8u))) return std::nullopt;
                if (std::ranges::all_of(rx.subspan(32u, 4u), [](auto b) { return b == 0u; }) ||
                    std::ranges::all_of(rx.subspan(40u, 4u), [](auto b) { return b == 0u; }))
                    return std::nullopt;
                return std::format("stratum={} mode=4", unsigned(stratum));
            }
            if (kind == "dns") {
                if (rx.size() < 12u || rx[0] != req[0] || rx[1] != req[1]) return std::nullopt;
                if ((rx[2] & 0x80u) == 0u || (rx[2] & 0x78u) != 0u || (rx[2] & 0x02u) != 0u || (rx[3] & 0x0fu) != 0u)
                    return std::nullopt;
                std::uint16_t const qdcount = static_cast<std::uint16_t>((rx[4] << 8) | rx[5]);
                std::uint16_t const ancount = static_cast<std::uint16_t>((rx[6] << 8) | rx[7]);
                if (qdcount != 1u || ancount == 0u) return std::nullopt;
                std::size_t off = 12u;
                DnsName const expected_qname{"example", "com"};
                DnsName qname;
                if (!read_dns_name(rx, off, &qname) || qname != expected_qname || off + 4u > rx.size())
                    return std::nullopt;
                if (rx[off] != 0x00 || rx[off + 1] != 0x01 || rx[off + 2] != 0x00 || rx[off + 3] != 0x01)
                    return std::nullopt;
                off += 4u;
                std::vector<std::pair<DnsName, DnsName>> cnames;
                std::vector<DnsName> a_owners;
                for (std::uint16_t i = 0; i < ancount; ++i) {
                    DnsName owner;
                    if (!read_dns_name(rx, off, &owner) || off + 10u > rx.size()) return std::nullopt;
                    std::uint16_t const rtype = static_cast<std::uint16_t>((rx[off] << 8u) | rx[off + 1u]);
                    std::uint16_t const rclass = static_cast<std::uint16_t>((rx[off + 2u] << 8u) | rx[off + 3u]);
                    std::uint16_t const rdlen = static_cast<std::uint16_t>((rx[off + 8u] << 8u) | rx[off + 9u]);
                    off += 10u;
                    if (off + rdlen > rx.size()) return std::nullopt;
                    std::size_t const rdata_end = off + rdlen;
                    if (rclass == 1u && rtype == 1u && rdlen == 4u) {
                        a_owners.push_back(std::move(owner));
                    } else if (rclass == 1u && rtype == 5u) {
                        std::size_t cname_off = off;
                        DnsName target_name;
                        if (!read_dns_name(rx.first(rdata_end), cname_off, &target_name) || cname_off != rdata_end)
                            return std::nullopt;
                        cnames.emplace_back(std::move(owner), std::move(target_name));
                    }
                    off = rdata_end;
                }
                DnsName cur = expected_qname;
                std::vector<DnsName> seen{cur};
                bool resolved_a = false;
                for (unsigned hop = 0; hop <= 8u; ++hop) {
                    if (std::ranges::contains(a_owners, cur)) { resolved_a = true; break; }
                    if (hop == 8u) break;
                    auto it = std::ranges::find_if(cnames, [&](auto const& p) { return p.first == cur; });
                    if (it == cnames.end() || std::ranges::contains(seen, it->second)) break;
                    cur = it->second;
                    seen.push_back(cur);
                }
                if (!resolved_a) return std::nullopt;
                return std::format("rc=0 answers={}", ancount);
            }
            if (kind == "stun") {
                if (rx.size() < 20u || rx[0] != 0x01 || rx[1] != 0x01) return std::nullopt;
                if (rx[4] != 0x21 || rx[5] != 0x12 || rx[6] != 0xa4 || rx[7] != 0x42) return std::nullopt;
                std::uint16_t msg_len = static_cast<std::uint16_t>((rx[2] << 8) | rx[3]);
                if ((msg_len & 3u) != 0u || 20u + msg_len > rx.size()) return std::nullopt;
                if (!std::ranges::equal(rx.subspan(8u, 12u), req.subspan(8u, 12u))) return std::nullopt;
                auto mapped = parse_stun_mapped(rx.first(20u + msg_len));
                return mapped ? std::optional("mapped=" + *mapped) : std::nullopt;
            }
            return std::nullopt;
        }

        auto resolve_udp_endpoint(std::string_view host, std::uint16_t port) -> std::optional<platform::SocketPeer> {
            auto eps = platform::resolve_socket_endpoints(host, port, true);
            if (eps.empty()) return std::nullopt;
            return eps.front();
        }
    }

    auto run_udp_probe(UdpProbeOptions const& opts) -> UdpProbeResult {
        UdpProbeResult res{};
        res.kind = lower_ascii(opts.kind);
        res.via_socks5 = !opts.socks5_proxy.empty();
        if (res.kind != "ntp" && res.kind != "dns" && res.kind != "stun") { res.error = "unsupported --kind (expected ntp, dns, or stun)"; return res; }
        std::string target_spec = opts.target;
        if (target_spec.empty()) {
            if (res.via_socks5) target_spec = (res.kind == "ntp") ? "162.159.200.1:123" : (res.kind == "dns" ? "1.1.1.1:53" : "162.159.135.42:3478");
            else target_spec = (res.kind == "ntp") ? "time.cloudflare.com:123" : (res.kind == "dns" ? "1.1.1.1:53" : "stun.cloudflare.com:3478");
        }
        auto target_hp = platform::split_host_port(target_spec, true);
        if (!target_hp) { res.error = "invalid --target host:port"; return res; }
        auto target_ip = platform::parse_ip_address(target_hp->host);
        if (res.via_socks5 && !target_ip) {
            res.error = "--socks5 requires a numeric IP --target (<ip:port>)";
            return res;
        }
        if (!target_ip && (target_hp->host.empty() || target_hp->host.size() > 255u ||
            std::ranges::any_of(target_hp->host, [](unsigned char c) noexcept { return c <= 0x20u || c == 0x7fu; }))) {
            res.error = "invalid --target hostname"; return res;
        }
        std::uint32_t timeout_ms = std::clamp<std::uint32_t>(opts.timeout_ms ? opts.timeout_ms : 3000u, 100u, 30000u);
        std::uint32_t attempts = std::clamp<std::uint32_t>(opts.attempts ? opts.attempts : 2u, 1u, 10u);

        platform::OwnedSocket ctrl_sock{};
        platform::SocketPeer send_peer{};

        if (res.via_socks5) {
            auto proxy_hp = platform::split_host_port(opts.socks5_proxy, true);
            if (!proxy_hp) { res.error = "invalid --socks5 host:port"; return res; }
            platform::SocketPeer proxy_peer{};
            auto conn = platform::tcp_connect_timed(proxy_hp->host, proxy_hp->port, timeout_ms, &proxy_peer);
            if (!conn) { res.error = "SOCKS5 TCP connect failed or timed out"; return res; }
            ctrl_sock = std::move(*conn);

            std::array<std::uint8_t, 3> hello{0x05, 0x01, 0x00};
            std::array<std::uint8_t, 2> hrep{};
            if (!platform::tcp_write_all_timed(ctrl_sock.get(), hello, timeout_ms) ||
                !platform::tcp_read_exact_timed(ctrl_sock.get(), hrep, timeout_ms) ||
                hrep[0] != 0x05 || hrep[1] != 0x00) {
                res.error = "SOCKS5 greeting failed"; return res;
            }
            std::array<std::uint8_t, 10> assoc{0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0};
            std::array<std::uint8_t, 4> rep_hdr{};
            if (!platform::tcp_write_all_timed(ctrl_sock.get(), assoc, timeout_ms) ||
                !platform::tcp_read_exact_timed(ctrl_sock.get(), rep_hdr, timeout_ms) ||
                rep_hdr[0] != 0x05 || rep_hdr[1] != 0x00) {
                res.error = "SOCKS5 UDP ASSOCIATE rejected"; return res;
            }
            if (rep_hdr[3] == 0x01) {
                std::array<std::uint8_t, 6> bnd{};
                if (!platform::tcp_read_exact_timed(ctrl_sock.get(), bnd, timeout_ms)) { res.error = "SOCKS5 truncated reply"; return res; }
                send_peer.family = 4;
                std::memcpy(send_peer.address.data(), bnd.data(), 4);
                send_peer.port = static_cast<std::uint16_t>((bnd[4] << 8) | bnd[5]);
                if (std::ranges::all_of(std::span(bnd).first<4>(), [](auto b) { return b == 0; }) && proxy_peer.family == 4)
                    std::memcpy(send_peer.address.data(), proxy_peer.address.data(), 4);
            } else if (rep_hdr[3] == 0x04) {
                std::array<std::uint8_t, 18> bnd{};
                if (!platform::tcp_read_exact_timed(ctrl_sock.get(), bnd, timeout_ms)) { res.error = "SOCKS5 truncated reply"; return res; }
                send_peer.family = 6;
                std::memcpy(send_peer.address.data(), bnd.data(), 16);
                send_peer.port = static_cast<std::uint16_t>((bnd[16] << 8) | bnd[17]);
                if (std::ranges::all_of(std::span(bnd).first<16>(), [](auto b) { return b == 0; }) && proxy_peer.family == 6)
                    std::memcpy(send_peer.address.data(), proxy_peer.address.data(), 16);
            } else if (rep_hdr[3] == 0x03) {
                std::array<std::uint8_t, 1> dlen{};
                if (!platform::tcp_read_exact_timed(ctrl_sock.get(), dlen, timeout_ms)) { res.error = "SOCKS5 truncated reply"; return res; }
                std::vector<std::uint8_t> dbuf(dlen[0] + 2u);
                if (!platform::tcp_read_exact_timed(ctrl_sock.get(), dbuf, timeout_ms)) { res.error = "SOCKS5 truncated reply"; return res; }
                std::string bhost(reinterpret_cast<char const*>(dbuf.data()), dlen[0]);
                std::uint16_t bport = static_cast<std::uint16_t>((dbuf[dlen[0]] << 8) | dbuf[dlen[0] + 1]);
                auto ep = resolve_udp_endpoint(bhost, bport);
                if (!ep) { res.error = "failed to resolve SOCKS5 relay host"; return res; }
                send_peer = *ep;
            } else { res.error = "SOCKS5 unknown BND.ATYP"; return res; }
        } else if (auto ep = resolve_udp_endpoint(target_hp->host, target_hp->port)) {
            send_peer = *ep;
        } else {
            res.error = "failed to resolve UDP probe target"; return res;
        }

        auto udp = platform::open_udp_probe_socket(send_peer.family, true);
        if (!udp) { res.error = "UDP socket creation failed"; return res; }
        for (std::uint32_t att = 1; att <= attempts; ++att) {
            res.attempts = att;
            std::vector<std::uint8_t> req, wire;
            if (auto ok = build_probe_request(res.kind, req); !ok) { res.error = ok.error(); return res; }
            if (res.via_socks5) {
                auto framed = build_socks5_udp_packet(target_hp->host, target_hp->port, req);
                if (!framed) { res.error = framed.error(); return res; }
                wire = std::move(*framed);
            } else wire = req;
            auto t0 = std::chrono::steady_clock::now();
            auto deadline = t0 + std::chrono::milliseconds(timeout_ms);
            if (!platform::socket_sendto_peer(udp.get(), send_peer, wire)) { res.error = "UDP sendto failed"; continue; }
            std::array<std::uint8_t, 2048> rx{};
            while (true) {
                auto rem = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - std::chrono::steady_clock::now()).count();
                if (rem <= 0 || !platform::wait_socket_ready(udp.get(), false, static_cast<std::uint32_t>(rem))) break;
                platform::SocketPeer src{};
                auto n = platform::socket_recvfrom_peer(udp.get(), rx, &src);
                if (n <= 0 || src.family != send_peer.family || src.port != send_peer.port ||
                    (send_peer.family == 6 && src.scope_id != send_peer.scope_id) ||
                    !std::ranges::equal(std::span(src.address).first(src.family == 6 ? 16 : 4),
                                        std::span(send_peer.address).first(send_peer.family == 6 ? 16 : 4)))
                    continue;
                auto span = std::span<std::uint8_t const>(rx.data(), static_cast<std::size_t>(n));
                if (res.via_socks5) {
                    auto inner = unwrap_socks5_udp_packet(span);
                    if (!inner || !matches_socks5_source(*inner, target_ip, target_hp->host, target_hp->port)) continue;
                    span = inner->payload;
                }
                if (auto detail = verify_probe_response(res.kind, req, span)) {
                    auto rtt = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0).count();
                    res.ok = true; res.rtt_ms = static_cast<std::uint64_t>(rtt < 0 ? 0 : rtt);
                    res.detail = std::move(*detail); res.error.clear();
                    return res;
                }
            }
            res.error = "UDP probe timed out";
        }
        return res;
    }

    auto serialize_udp_probe_json(UdpProbeResult const& r) -> std::string {
        return std::format("{{\"ok\":{},\"kind\":{},\"via_socks5\":{},\"rtt_ms\":{},\"attempts\":{},\"detail\":{},\"error\":{}}}\n",
            r.ok ? "true" : "false", encoding::json_quote(r.kind), r.via_socks5 ? "true" : "false",
            r.rtt_ms, r.attempts, encoding::json_quote(r.detail), encoding::json_quote(r.error));
    }
}
