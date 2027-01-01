#pragma once

namespace masque_ip_peer {
    namespace q = quic;
    namespace n = ::ngtcp2;
    namespace h = ::nghttp3;
    using Registry = q::CidRegistry<2, 8>;

    struct IpServerHooks {
        Registry& registry;
        q::SessionHandle owner{};
        capy::async_event& notify;
        std::int64_t stream = -1;
        std::vector<std::pair<std::string, std::string>> fields;
        std::vector<std::uint8_t> tx_cap, tx_dgram, pending_echo;
        std::size_t cap_off = 0, cap_ack = 0;
        bool cap_sub = false, ready = false, rotated = false, rotate_requested = false;
        bool large_capsule = false;
        std::vector<std::uint8_t> pending;
        auto flush_echo() -> void {
            if (!tx_cap.empty() || pending_echo.empty()) return;
            tx_cap = std::exchange(pending_echo, {});
            (void)sess->h3().resume(stream);
            notify.set();
        }
        q::Http3DatagramSession<q::TlsServer, IpServerHooks>* sess = nullptr;
        auto maybe_rotate() -> void {
            if (rotate_requested && !rotated && tx_cap.empty() && sess) {
                rotated = true;
                tx_cap = make_assign_cap(99);
                cap_off = cap_ack = 0; cap_sub = false;
                (void)sess->h3().resume(stream);
                notify.set();
            }
        }

        static auto nv(std::string_view k, std::string_view v) noexcept -> h::nghttp3_nv {
            return {reinterpret_cast<std::uint8_t const*>(k.data()), reinterpret_cast<std::uint8_t const*>(v.data()),
                    k.size(), v.size(), h::nv_flag_none};
        }
        static void push_cap(std::vector<std::uint8_t>& out, std::uint64_t type, std::span<std::uint8_t const> body) {
            std::array<std::uint8_t, 16> hdr{};
            auto ts = q::varint_size(type), ls = q::varint_size(body.size());
            (void)q::write_varint(std::span(hdr), type, ts);
            (void)q::write_varint(std::span(hdr).subspan(ts), body.size(), ls);
            out.insert(out.end(), hdr.begin(), hdr.begin() + static_cast<std::ptrdiff_t>(ts + ls));
            out.insert(out.end(), body.begin(), body.end());
        }
        // Independent peer wire encodings, including IPv6 and the
        // replacement that removes the old IPv6 route and address.
        static auto make_assign_cap(std::uint8_t last) -> std::vector<std::uint8_t> {
            std::vector<std::uint8_t> body{0,4,10,10,0,last,32}, cap;
            if (last == 2) {
                body.insert(body.end(), {0,6,0xfd,0x10});
                body.insert(body.end(), 13, 0);
                body.insert(body.end(), {2,128});
            }
            push_cap(cap, 1, body);
            return cap;
        }
        static auto make_route_cap() -> std::vector<std::uint8_t> {
            std::vector<std::uint8_t> body{4,0,0,0,0,255,255,255,255,0,6}, cap;
            body.insert(body.end(), 16, 0);
            body.insert(body.end(), 16, 255);
            body.push_back(0);
            push_cap(cap, 3, body);
            return cap;
        }
        static auto reply(std::span<std::uint8_t const> packet) -> std::vector<std::uint8_t> {
            if (packet.empty()) return {};
            if ((packet.front() >> 4) == 4) {
                if (packet.size() < 20 || ::packet::internet_checksum(packet.first(20))) return {};
            } else if (!::packet::parse_udp6(packet)) return {};
            std::vector<std::uint8_t> out{0};
            out.append_range(packet);
            auto size = packet.front() >> 4 == 4 ? 4 : 16;
            auto start = out.begin() + (size == 4 ? 13 : 9);
            std::swap_ranges(start, start + size, start + size);
            return out;
        }
        auto changed() noexcept -> void { notify.set(); }
        auto h3_closed() noexcept -> void { ready = false; }
        auto transport_closed() noexcept -> void { ready = false; }
        auto stream_capacity() const noexcept -> std::size_t { return 4; }
        auto stream_state(std::uint64_t id) noexcept -> q::Http3StreamState {
            return static_cast<std::int64_t>(id) == stream && ready
                ? q::Http3StreamState{q::Http3StreamKind::datagram, true, true}
                : q::Http3StreamState{};
        }
        auto closed(std::int64_t, std::uint64_t, std::uint64_t) noexcept -> void { ready = false; }
        auto receive_closed(std::int64_t, std::uint64_t) noexcept -> void { ready = false; }
        auto send_closed(std::int64_t, std::uint64_t) noexcept -> void { ready = false; }
        auto protocol_error() noexcept -> void { ready = false; notify.set(); }
        auto begin_headers(std::int64_t, bool t) -> int { fields.clear(); return t ? h::err_callback_failure : 0; }
        auto header(std::int64_t, h::nghttp3_rcbuf* k, h::nghttp3_rcbuf* v, bool) -> int {
            auto a = h::nghttp3_rcbuf_get_buf(k), b = h::nghttp3_rcbuf_get_buf(v);
            fields.emplace_back(std::string(reinterpret_cast<char const*>(a.base), a.len),
                                std::string(reinterpret_cast<char const*>(b.base), b.len));
            return 0;
        }
        auto end_headers(std::int64_t id, bool fin, bool t) -> int {
            if (fin || t) return h::err_callback_failure;
            bool ok_proto = false, ok_auth = false, ok_path = false;
            for (auto const& [k, v] : fields) {
                if (k == ":protocol" && v == "connect-ip") ok_proto = true;
                if (k == "proxy-authorization" && v == "Bearer approved") ok_auth = true;
                if (k == ":path" && v == "/.well-known/masque/ip/*/*/") ok_path = true;
            }
            if (!ok_proto || !ok_auth || !ok_path || !sess) return h::err_callback_failure;
            stream = id;
            ready = true;
            std::array resp{nv(":status", "200"), nv("capsule-protocol", "?1")};
            if (sess->h3().response(id, resp, true)) return h::err_callback_failure;
            tx_cap = make_assign_cap(2);
            auto rc = make_route_cap();
            tx_cap.insert(tx_cap.end(), rc.begin(), rc.end());
            (void)sess->h3().resume(id);
            notify.set();
            return 0;
        }
        auto data(std::int64_t, std::span<std::uint8_t const> bytes) -> int {
            // This peer reads the two known capsule types with QUIC's
            // varint decoder independently of the plugin under test.
            pending.append_range(bytes);
            auto input = std::span<std::uint8_t const>(pending);
            while (!input.empty()) {
                auto type = q::read_varint(input);
                if (type.status != q::VarintStatus::accepted) break;
                auto length = q::read_varint(input.subspan(type.consumed));
                if (length.status != q::VarintStatus::accepted) break;
                auto header = type.consumed + length.consumed;
                if (length.value > 2048) return h::err_callback_failure;
                if (length.value > input.size() - header) break;
                if (type.value == 0) {
                    auto value = input.subspan(header, length.value);
                    if (value.empty() || value.front() != 0) return h::err_callback_failure;
                    if (value.back() == 99) {
                        rotate_requested = true;
                        maybe_rotate();
                    } else {
                        large_capsule |= value.size() == 1281;
                        auto body = reply(value.subspan(1));
                        if (body.empty()) return h::err_callback_failure;
                        push_cap(pending_echo, 0, body);
                        flush_echo();
                    }
                } else if (type.value != 2) return h::err_callback_failure;
                input = input.subspan(header + length.value);
            }
            pending.erase(pending.begin(), pending.end() - input.size());
            return 0;
        }
        auto data_acked(std::int64_t id, std::uint64_t sz) -> int {
            if (id == stream && sz <= tx_cap.size() - cap_ack) {
                cap_ack += sz;
                if (cap_ack == tx_cap.size()) { tx_cap.clear(); cap_off = cap_ack = 0; cap_sub = false; maybe_rotate(); flush_echo(); }
            }
            return 0;
        }
        auto end_stream(std::int64_t) -> int { ready = false; return 0; }
        auto shutdown(std::int64_t) -> int { ready = false; return 0; }
        auto read_data(std::int64_t id, std::span<h::nghttp3_vec> out, std::uint32_t& flags) -> h::nghttp3_ssize {
            if (id != stream || cap_sub || cap_off >= tx_cap.size() || out.empty()) return h::err_wouldblock;
            out[0] = {tx_cap.data() + cap_off, tx_cap.size() - cap_off};
            cap_sub = true;
            flags = h::data_flag_none;
            return 1;
        }
        auto datagram(std::uint64_t, std::span<std::uint8_t const> pkt) -> int {
            if (!ready || pkt.size() < 2 || pkt[0] != 0) return n::err_callback_failure;
            if (pkt.back() == 99) {
                rotate_requested = true;
                maybe_rotate();
            } else {
                tx_dgram = reply(pkt.subspan(1));
                if (tx_dgram.empty()) return n::err_callback_failure;
            }
            notify.set();
            return 0;
        }
        struct Packet { std::uint64_t stream{}; std::span<std::uint8_t const> payload; };
        auto datagram_output() const noexcept -> std::optional<Packet> {
            if (tx_dgram.empty()) return std::nullopt;
            return Packet{static_cast<std::uint64_t>(stream), tx_dgram};
        }
        auto datagram_accepted() noexcept -> void { tx_dgram.clear(); }
        auto datagram_rejected() noexcept -> void { tx_dgram.clear(); }
        auto datagram_budget() const noexcept -> std::size_t { return 1200; }
        auto add_connection_id(n::ngtcp2_cid const& id, n::ngtcp2_stateless_reset_token const&) noexcept -> int {
            return registry.insert(owner, {id.data, id.datalen}) ? 0 : n::err_callback_failure;
        }
        auto remove_connection_id(n::ngtcp2_cid const& id) noexcept -> int {
            (void)registry.remove(owner, {id.data, id.datalen});
            return 0;
        }
    };

    using SrvSession = q::Http3DatagramSession<q::TlsServer, IpServerHooks>;
    using SrvQuic = q::DatagramSession<q::TlsServer, SrvSession>;
    struct SrvBundle {
        io::endpoint local;
        q::TlsServer tls;
        IpServerHooks hooks;
        q::NativeMemory<> memory;
        SrvSession app;
        SrvQuic session;
        SrvBundle(tls::ServerCredential const& cred, Registry& reg, q::SessionHandle id, capy::async_event& ev,
                  io::endpoint const& local, std::size_t nbytes)
            : local(local), tls(cred, "h3"), hooks(reg, id, ev), memory(nbytes),
              app(tls, hooks, true, memory.http3()), session(tls, app, this->local) { hooks.sess = &app; }
    };
    struct SrvFactory {
        using Session = SrvQuic;
        tls::ServerCredential const& cred;
        io::endpoint local;
        std::unique_ptr<SrvBundle> bundle;
        capy::async_event* ev = nullptr;
        bool joined = false;
        auto admit(n::ngtcp2_pkt_hd const&, io::endpoint const&, Clock::time_point) const noexcept -> bool { return true; }
        auto create(q::SessionHandle owner, Registry& reg, std::span<std::uint8_t const> src, n::ngtcp2_pkt_hd const& init,
                    io::endpoint const& peer, Clock::time_point now) noexcept -> std::expected<Session*, int> {
            quic::TransportOptions opts{.enable_datagrams = true};
            opts.native_bytes = 262144;
            auto settings = quic::TransportProfile<4, 16384>::settings(opts);
            auto params = quic::TransportProfile<4, 16384>::parameters(opts);
            if (!settings || !params) return std::unexpected(n::err_invalid_argument);
            params->max_datagram_frame_size = 1200;
            params->original_dcid = init.dcid;
            params->original_dcid_present = 1;
            bundle = std::make_unique<SrvBundle>(cred, reg, owner, *ev, local, opts.native_bytes);
            n::ngtcp2_cid sc{};
            n::ngtcp2_cid_init(&sc, src.data(), src.size());
            if (auto err = bundle->session.start(true, init.scid, sc, peer, *settings, *params, bundle->memory.transport(), now)) {
                bundle.reset(); return std::unexpected(err);
            }
            return &bundle->session;
        }
        auto application_drained(q::SessionHandle, Session const&) const noexcept -> bool { return joined; }
        auto failed(q::SessionHandle, int) noexcept -> void { joined = true; }
        auto destroy(q::SessionHandle, Session&) noexcept -> void { bundle.reset(); }
    };

}
