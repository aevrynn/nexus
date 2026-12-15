// Event-driven zero-poll OpenVPN UDP/TCP transport and live soft-reset implementation.
module relay;
import std;
import crypto;
import platform.linux_random;
import platform.socket_fast_io;
import tls.profiles;
import tls.client_handshake_io;
import tls.application_io;
import openvpn.types;
import openvpn.wire;
import openvpn.control;
import openvpn.session;
import openvpn.tls_crypt;
import openvpn.mssfix;
import capy;
import corosio;
import relay.l3_mux;
import relay.endpoints.vpn_dns_registry;
import :openvpn_rekey;
import :openvpn_transport;

namespace relay::ovpn_detail {
    HostState::HostState(io::io_context& ctx, config::OpenVpnClientEndpoint const& c, tls::ShapedClientProfile const& t,
                         std::string const& pw, std::optional<std::array<std::uint8_t, 256>> const& static_key,
                         std::optional<openvpn::TlsCryptV2ClientKey> const& v2_key,
                         platform::SocketBinding b, TunnelFactory const* d)
        : context(ctx), cfg(c), tls(t), password(pw), static_key_ref(static_key), v2_key_ref(v2_key),
          allowed_ciphers(build_allowed_ciphers(c)), binding(std::move(b)), via(d),
          exit_notify_count(c.explicit_exit_notify),
          mss_v4_cap(effective_mss_v4_cap(c.mss_fix)),
          dns_tag(c.l3.tag),
          active_cipher(allowed_ciphers.empty() ? openvpn::Cipher::aes_256_gcm : allowed_ciphers.front()),
          ping_s(c.keepalive_s), ping_restart_s(c.keepalive_timeout_s),
          mux(L3Endpoint{c.has_v4, c.local_v4, c.has_v6, c.local_v6, c.l3.mtu}, &HostState::send_ip, this),
          use_tcp(c.transport == config::OpenVpnTransport::tcp || d != nullptr) {
        init_control_codec();
    }

    HostState::~HostState() {
        if (!reneg_password.empty()) {
            crypto::cleanse(std::span<std::uint8_t>(
                reinterpret_cast<std::uint8_t*>(reneg_password.data()), reneg_password.size()));
        }
        reneg.reset();
        if (dns_gen != 0 && !dns_tag.empty()) endpoints::clear_vpn_dns_if_generation(endpoints::VpnDnsKind::openvpn, dns_tag, dns_gen, dns_config_gen);
    }

    auto HostState::init_control_codec() -> void {
        tls_auth = openvpn::TlsAuthCodec{};
        tls_crypt = openvpn::TlsCryptCodec{};
        tls_crypt_v2 = openvpn::TlsCryptV2ClientCodec{};
        ctrl_codec_failed = false;
        session_epoch_s = static_cast<std::uint32_t>(
            std::chrono::duration_cast<std::chrono::seconds>(std::chrono::system_clock::now().time_since_epoch()).count());
        if (cfg.tls_auth_mode == config::OpenVpnTlsAuthMode::tls_crypt_v2) {
            ctrl_codec_failed = !v2_key_ref || !tls_crypt_v2.init(*v2_key_ref);
        } else if (cfg.tls_auth_mode == config::OpenVpnTlsAuthMode::tls_crypt) {
            ctrl_codec_failed = !static_key_ref || !tls_crypt.init(*static_key_ref, false);
        } else if (cfg.tls_auth_mode == config::OpenVpnTlsAuthMode::tls_auth) {
            auto kd = cfg.key_direction == 0 ? openvpn::KeyDirection::client_0
                : (cfg.key_direction == 1 ? openvpn::KeyDirection::client_1
                                          : openvpn::KeyDirection::bidirectional);
            ctrl_codec_failed = !static_key_ref || !tls_auth.init(*static_key_ref, kd, false, cfg.tls_auth_sha1);
        }
    }

    auto HostState::enqueue_wire_packet(std::vector<std::uint8_t> pkt) -> bool {
        if (stopped) return false;
        if (use_tcp) {
            auto framed = openvpn::encode_tcp_frame(pkt);
            if (!framed || !tx_push(std::move(*framed))) return false;
        } else {
            if (tx_ring.empty() && !udp_tx_in_flight && udp && udp->is_open() && platform::has_nonblock_udp_sendto()) {
                auto const r = platform::try_sendto_nonblock(
                    platform::to_socket_handle(udp->native_handle()), endpoints::to_socket_peer(udp_target),
                    std::as_bytes(std::span(pkt)));
                if (r.status == platform::FastIoStatus::ok) return true;
            }
            if (!tx_push(std::move(pkt))) return false;
        }
        tx_event.set();
        return true;
    }

    auto HostState::send_ip(void* ctx, std::span<std::uint8_t const> pkt) -> bool {
        auto* h = static_cast<HostState*>(ctx);
        if (h->stopped || !h->data.ready()) return false;
        std::span<std::uint8_t const> payload = pkt;
        std::array<std::uint8_t, 2048> mss_stack{};
        std::vector<std::uint8_t> mss_heap;
        if (h->mss_v4_cap > 0 && openvpn::is_tcp_syn_packet(pkt)) {
            std::span<std::uint8_t> mut;
            if (pkt.size() <= mss_stack.size()) {
                std::ranges::copy(pkt, mss_stack.begin());
                mut = std::span(mss_stack).first(pkt.size());
            } else {
                mss_heap.assign(pkt.begin(), pkt.end());
                mut = mss_heap;
            }
            (void)openvpn::mssfix_clamp_for_ipv4_budget(mut, h->mss_v4_cap);
            payload = mut;
        }
        std::array<std::uint8_t, 4096> comp_stack{};
        std::vector<std::uint8_t> comp_heap;
        if (h->compression == openvpn::CompressionFraming::stub_v1_fa) {
            auto const n = 1u + payload.size();
            auto dst = n <= comp_stack.size() ? std::span(comp_stack).first(n) : (comp_heap.resize(n), std::span(comp_heap));
            dst[0] = 0xfa; std::ranges::copy(payload, dst.begin() + 1); payload = dst;
        } else if (h->compression == openvpn::CompressionFraming::stub_v2 && !payload.empty() && payload[0] == 0x50) {
            auto const n = 2u + payload.size();
            auto dst = n <= comp_stack.size() ? std::span(comp_stack).first(n) : (comp_heap.resize(n), std::span(comp_heap));
            dst[0] = 0x50; dst[1] = 0x00; std::ranges::copy(payload, dst.begin() + 2); payload = dst;
        }
        auto const ovh = h->data.overhead();
        bool ok = false;
        if (!h->use_tcp && h->tx_ring.empty() && !h->udp_tx_in_flight && h->udp && h->udp->is_open() && platform::has_nonblock_udp_sendto() &&
            payload.size() <= 4096u - ovh) {
            std::array<std::uint8_t, 4096> wire{};
            auto n = h->data.seal_data_to(wire, payload);
            if (!n) return false;
            auto const r = platform::try_sendto_nonblock(
                platform::to_socket_handle(h->udp->native_handle()), endpoints::to_socket_peer(h->udp_target),
                std::as_bytes(std::span(wire).first(*n)));
            if (r.status == platform::FastIoStatus::ok) {
                ok = true;
            } else if (h->tx_push(std::vector<std::uint8_t>(wire.begin(), wire.begin() + static_cast<std::ptrdiff_t>(*n)))) {
                h->tx_event.set();
                ok = true;
            }
        } else if (h->use_tcp) {
            if (h->tx_ring.full() || payload.size() > 65535u - ovh) return false;
            std::vector<std::uint8_t> framed(2u + payload.size() + ovh);
            auto n = h->data.seal_data_to(std::span(framed).subspan(2), payload);
            if (!n || *n > 65535u) return false;
            framed[0] = static_cast<std::uint8_t>((*n >> 8) & 0xffu);
            framed[1] = static_cast<std::uint8_t>(*n & 0xffu);
            framed.resize(2u + *n);
            if (h->tx_push(std::move(framed))) { h->tx_event.set(); ok = true; }
        } else {
            if (h->tx_ring.full()) return false;
            auto sealed = h->data.seal_data(payload);
            if (!sealed) return false;
            ok = h->enqueue_wire_packet(std::move(*sealed));
        }
        if (!ok) return false;
        auto const ms = now_ms();
        h->last_tx_ms = ms;
        if (h->ctrl && h->reneg.phase == RenegState::Phase::idle && h->ctrl->should_trigger_soft_reset(h->data, ms)) {
            h->start_client_soft_reset(ms);
        } else {
            auto needed = h->mux.next_tick_ms(ms);
            if (is_tcp_psh_packet(payload) && (!needed || ms + 25u < *needed)) needed = ms + 25u;
            h->maybe_wake_timer(false, needed);
        }
        return true;
    }

    auto HostState::send_wire(std::span<std::uint8_t const> pkt) -> capy::task<bool> {
        if (stopped) co_return false;
        if (!use_tcp) {
            if (!udp || !udp->is_open()) co_return false;
            auto [ec, n] = co_await udp->send_to(capy::const_buffer(pkt.data(), pkt.size()), udp_target);
            co_return !ec && n == pkt.size();
        }
        auto framed = openvpn::encode_tcp_frame(pkt);
        if (!framed) co_return false;
        if (detour_tunnel) co_return co_await detour_tunnel->send(*framed);
        if (!tcp || !tcp->is_open()) co_return false;
        auto [ec, n] = co_await capy::write(*tcp, capy::const_buffer(framed->data(), framed->size()));
        co_return !ec && n == framed->size();
    }

    auto HostState::recv_wire(Clock::time_point deadline) -> capy::task<std::optional<std::vector<std::uint8_t>>> {
        if (!use_tcp) {
            if (!udp || !udp->is_open()) co_return std::nullopt;
            std::array<std::uint8_t, 4096> buf{};
            while (!stopped && Clock::now() < deadline) {
                io::endpoint src{};
                auto [ec, n] = co_await io::timeout(
                    udp->recv_from(capy::mutable_buffer(buf.data(), buf.size()), src), deadline);
                if (ec) co_return std::nullopt;
                if (n > 0 && endpoints_match(src, udp_target))
                    co_return std::vector<std::uint8_t>(buf.begin(), buf.begin() + static_cast<std::ptrdiff_t>(n));
            }
            co_return std::nullopt;
        }
        for (;;) {
            auto dec = openvpn::decode_tcp_frame(std::span(tcp_rx_buf).subspan(tcp_rx_head));
            if (!dec) co_return std::nullopt;
            if (*dec) { auto pkt = std::move((*dec)->first); consume_tcp_rx((*dec)->second); co_return pkt; }
            if (tcp_rx_buf.size() - tcp_rx_head > 65536 || stopped || Clock::now() >= deadline) co_return std::nullopt;
            std::array<std::uint8_t, 4096> tmp{};
            if (detour_tunnel) {
                auto read_detour = [&]() -> capy::task<capy::results<std::size_t>> {
                    auto stop = co_await capy::this_coro::stop_token;
                    std::stop_callback cb(stop, [this]() noexcept { if (detour_tunnel) detour_tunnel->cancel(); });
                    auto r = co_await detour_tunnel->read(tmp);
                    if (!r || *r == 0)
                        co_return capy::results<std::size_t>{stop.stop_requested()
                            ? std::make_error_code(std::errc::operation_canceled)
                            : std::make_error_code(std::errc::io_error), 0};
                    co_return capy::results<std::size_t>{{}, *r};
                };
                auto [ec, n] = co_await io::timeout(read_detour(), deadline);
                if (ec || n == 0) co_return std::nullopt;
                tcp_rx_buf.insert(tcp_rx_buf.end(), tmp.begin(), tmp.begin() + static_cast<std::ptrdiff_t>(n));
            } else if (tcp && tcp->is_open()) {
                auto [ec, n] = co_await io::timeout(tcp->read_some(capy::mutable_buffer(tmp.data(), tmp.size())), deadline);
                if (ec || n == 0) co_return std::nullopt;
                tcp_rx_buf.insert(tcp_rx_buf.end(), tmp.begin(), tmp.begin() + static_cast<std::ptrdiff_t>(n));
            } else co_return std::nullopt;
        }
    }

    auto HostState::send_ctrl_packets(std::vector<openvpn::ControlPacket> const& pkts) -> capy::task<bool> {
        for (auto const& p : pkts) {
            auto w = encode_ctrl(p);
            if (!w || !co_await send_wire(*w)) co_return false;
        }
        co_return true;
    }

    auto HostState::handle_wire_data(std::span<std::uint8_t const> wire, std::uint64_t ms) -> void {
        if (wire.empty()) return;
        auto op = static_cast<std::uint8_t>((wire[0] >> 3) & 0x1fu);
        auto const expected_op = static_cast<std::uint8_t>(data.use_data_v2() ? openvpn::Opcode::data_v2 : openvpn::Opcode::data_v1);
        if (op == expected_op) {
            auto const ovh = data.overhead();
            if (wire.size() < ovh) return;
            std::array<std::uint8_t, 4096> stack_plain{};
            std::vector<std::uint8_t> heap_plain;
            std::size_t const cap = wire.size() - ovh;
            std::span<std::uint8_t> pbuf = cap <= stack_plain.size()
                ? std::span(stack_plain).first(cap) : (heap_plain.resize(cap), std::span(heap_plain));
            auto opened = data.open_data_to(pbuf, wire, ms);
            if (!opened) return;
            auto plain = pbuf.first(*opened);
            if (compression == openvpn::CompressionFraming::stub_v1_fa) {
                if (plain.empty() || plain[0] != 0xfa) return;
                plain = plain.subspan(1);
            } else if (compression == openvpn::CompressionFraming::stub_v2 && !plain.empty() && plain[0] == 0x50) {
                if (plain.size() < 2 || plain[1] != 0x00) return;
                plain = plain.subspan(2);
            }
            if (plain.size() >= openvpn::occ_magic.size() &&
                std::ranges::equal(plain.first<16>(), openvpn::occ_magic)) {
                if (plain.size() >= 17 && plain[16] == 5) { stop(); return; }
                last_rx_ms = ms; return;
            }
            last_rx_ms = ms;
            if (plain.size() == openvpn::ping_magic.size() && std::ranges::equal(plain, openvpn::ping_magic)) return;
            if (mss_v4_cap > 0 && openvpn::is_tcp_syn_packet(plain))
                (void)openvpn::mssfix_clamp_for_ipv4_budget(plain, mss_v4_cap);
            if (raw_l3.on_rx_ip) raw_l3.on_rx_ip(plain);
            else mux.on_ip_packet(plain, ms);
            if (ctrl && reneg.phase == RenegState::Phase::idle && ctrl->should_trigger_soft_reset(data, ms))
                start_client_soft_reset(ms);
            else
                maybe_wake_timer(false, mux.next_tick_ms(ms));
            return;
        }
        auto cp = decode_ctrl(wire);
        if (!cp || !ctrl) return;
        if (reneg.phase != RenegState::Phase::idle && reneg.deadline_ms > 0 && ms >= reneg.deadline_ms) {
            auto const expired_kid = reneg.new_key_id;
            abort_reneg();
            if (cp->key_id == expired_kid) return;
        }
        bool const allow_new_sr = (reneg.phase == RenegState::Phase::idle && data.ready() && !ctrl->soft_reset_in_progress());
        if (cp->opcode == openvpn::Opcode::control_soft_reset_v1 && cp->key_id != ctrl->key_id() && !allow_new_sr) return;
        auto chunk = ctrl->on_packet(*cp, ms, allow_new_sr);
        if (!chunk) return;
        maybe_wake_timer(true, std::nullopt);
        if (auto ack = ctrl->take_ack()) (void)enqueue_ctrl(*ack);
        if (auto peer_kid = ctrl->consume_peer_soft_reset()) {
            if (auto rep = ctrl->make_soft_reset_reply(ms)) (void)enqueue_ctrl(*rep);
            if (begin_reneg_tls(*peer_kid, true, ms)) pump_reneg(ms);
            return;
        }
        if (reneg.phase == RenegState::Phase::wait_reset_reply &&
            ((cp->opcode == openvpn::Opcode::control_soft_reset_v1 && cp->key_id == reneg.new_key_id) ||
             (cp->opcode == openvpn::Opcode::ack_v1 && cp->key_id == reneg.new_key_id && !ctrl->has_unacked()))) {
            if (begin_reneg_tls(reneg.new_key_id, false, ms)) pump_reneg(ms);
            return;
        }
        if (reneg.phase != RenegState::Phase::idle) {
            if (!chunk->empty()) {
                if (chunk->size() > 65536u || reneg.tls_rx.size() > 65536u - chunk->size()) { abort_reneg(); return; }
                reneg.tls_rx.insert(reneg.tls_rx.end(), chunk->begin(), chunk->end());
            }
            pump_reneg(ms);
        }
    }

    auto HostState::udp_rx_loop(HostState* h) -> capy::task<capy::results<>> {
        auto is_transient = [](std::error_code ec) noexcept {
            return ec == std::errc::resource_unavailable_try_again || ec == std::errc::interrupted ||
                   ec == std::errc::connection_reset || ec == std::errc::connection_refused ||
                   ec == std::errc::message_size || ec == std::errc::network_unreachable ||
                   ec == std::errc::host_unreachable || ec == std::errc::no_buffer_space;
        };
        std::array<std::uint8_t, 4096> buf{};
        while (!h->stopped && !h->stop_src.stop_requested() && h->udp && h->udp->is_open()) {
            io::endpoint src{};
            auto [ec, n] = co_await h->udp->recv_from(capy::mutable_buffer(buf.data(), buf.size()), src);
            if (h->stopped || h->stop_src.stop_requested()) break;
            if (ec) { if (is_transient(ec)) continue; break; }
            if (n > 0 && endpoints_match(src, h->udp_target)) h->handle_wire_data(std::span(buf).first(n), now_ms());
        }
        h->stop();
        co_return capy::results<>{};
    }

    auto HostState::udp_tx_loop(HostState* h) -> capy::task<capy::results<>> {
        struct FinishGuard { HostState* h; ~FinishGuard() { h->udp_tx_finished = true; h->udp_tx_draining = false; h->exit_notify_pkts.clear(); h->timer_wake.set(); if (h->stopped && h->udp) h->udp->cancel(); } } guard{h};
        bool const fast = platform::has_nonblock_udp_sendto();
        auto const peer = endpoints::to_socket_peer(h->udp_target);
        auto send_one = [&](std::vector<std::uint8_t> const& pkt, std::optional<Clock::time_point> dl) -> capy::task<bool> {
            if (fast) {
                auto const r = platform::try_sendto_nonblock(platform::to_socket_handle(h->udp->native_handle()), peer, std::as_bytes(std::span(pkt)));
                if (r.status == platform::FastIoStatus::ok) co_return true;
                if (r.status == platform::FastIoStatus::error) co_return false;
            }
            h->udp_tx_in_flight = true;
            struct TxGuard { bool& f; ~TxGuard() { f = false; } } tx_guard{h->udp_tx_in_flight};
            auto [ec, n] = dl ? co_await io::timeout(h->udp->send_to(capy::const_buffer(pkt.data(), pkt.size()), h->udp_target), *dl)
                              : co_await h->udp->send_to(capy::const_buffer(pkt.data(), pkt.size()), h->udp_target);
            (void)n; co_return !ec;
        };
        while (!h->stopped && !h->stop_src.stop_requested() && h->udp && h->udp->is_open()) {
            h->tx_event.clear();
            if (h->tx_ring.empty()) { auto [ec] = co_await h->tx_event.wait(); if (ec) break; continue; }
            while (!h->tx_ring.empty() && !h->stopped && !h->stop_src.stop_requested() && h->udp && h->udp->is_open()) {
                auto const idx = h->tx_ring.front(); auto pkt = std::move(h->tx_slots[idx]); h->tx_ring.consume();
                if (!co_await send_one(pkt, std::nullopt)) { h->stop(); co_return capy::results<>{}; }
            }
        }
        if (h->udp_tx_draining && h->udp && h->udp->is_open()) {
            auto const dl = Clock::now() + std::chrono::milliseconds(200);
            while (!h->tx_ring.empty() && Clock::now() < dl && h->udp_tx_draining && h->udp && h->udp->is_open()) {
                auto const idx = h->tx_ring.front(); auto pkt = std::move(h->tx_slots[idx]); h->tx_ring.consume();
                if (!co_await send_one(pkt, dl)) break;
            }
            for (auto const& epkt : h->exit_notify_pkts) {
                if (Clock::now() >= dl || !h->udp_tx_draining || !h->udp || !h->udp->is_open()) break;
                if (!co_await send_one(epkt, dl)) break;
            }
        }
        h->stop();
        co_return capy::results<>{};
    }

    auto HostState::tcp_rx_loop(HostState* h) -> capy::task<capy::results<>> {
        std::array<std::uint8_t, 4096> tmp{};
        while (!h->stopped && !h->stop_src.stop_requested()) {
            for (;;) {
                auto dec = openvpn::decode_tcp_frame(std::span(h->tcp_rx_buf).subspan(h->tcp_rx_head));
                if (!dec) { h->stop(); co_return capy::results<>{}; }
                if (!*dec) break;
                auto pkt = std::move((*dec)->first);
                h->consume_tcp_rx((*dec)->second);
                h->handle_wire_data(pkt, now_ms());
                if (h->stopped) co_return capy::results<>{};
            }
            if (h->detour_tunnel) {
                auto r = co_await h->detour_tunnel->read(tmp);
                if (!r || *r == 0) break;
                h->tcp_rx_buf.insert(h->tcp_rx_buf.end(), tmp.begin(), tmp.begin() + static_cast<std::ptrdiff_t>(*r));
            } else if (h->tcp && h->tcp->is_open()) {
                auto [ec, n] = co_await h->tcp->read_some(capy::mutable_buffer(tmp.data(), tmp.size()));
                if (ec || n == 0) break;
                h->tcp_rx_buf.insert(h->tcp_rx_buf.end(), tmp.begin(), tmp.begin() + static_cast<std::ptrdiff_t>(n));
            } else break;
        }
        h->stop();
        co_return capy::results<>{};
    }

    auto HostState::tcp_tx_loop(HostState* h) -> capy::task<capy::results<>> {
        while (!h->stopped && !h->stop_src.stop_requested()) {
            h->tx_event.clear();
            if (h->tx_ring.empty()) { auto [ec] = co_await h->tx_event.wait(); if (ec) break; continue; }
            auto const idx = h->tx_ring.front();
            auto pkt = std::move(h->tx_slots[idx]);
            h->tx_ring.consume();
            bool ok = true;
            if (h->detour_tunnel) ok = co_await h->detour_tunnel->send(pkt);
            else if (h->tcp && h->tcp->is_open()) {
                auto [ec, n] = co_await capy::write(*h->tcp, capy::const_buffer(pkt.data(), pkt.size()));
                ok = !ec && n == pkt.size();
            } else ok = false;
            if (!ok) break;
        }
        h->stop();
        co_return capy::results<>{};
    }

    auto HostState::timer_loop(HostState* h) -> capy::task<capy::results<>> {
        while (!h->stopped && !h->stop_src.stop_requested()) {
            h->timer_wake.clear();
            h->timer_wake_pending = false;
            h->armed_deadline_ms.reset();
            if (h->stopped || h->stop_src.stop_requested()) break;
            h->in_timer_loop = true;
            auto const ms = now_ms();
            h->mux.tick(ms);
            h->data.expire_grace(ms);
            if (h->ctrl) {
                if (h->reneg.phase == RenegState::Phase::idle && h->ctrl->should_trigger_soft_reset(h->data, ms))
                    h->start_client_soft_reset(ms);
                if (h->reneg.phase != RenegState::Phase::idle) {
                    if (ms >= h->reneg.deadline_ms) h->abort_reneg();
                    else {
                        if (h->reneg.phase == RenegState::Phase::tls_handshake) h->pump_reneg(ms);
                        for (auto const& rp : h->ctrl->retransmit_due(ms, 350)) (void)h->enqueue_ctrl(rp);
                    }
                } else if (h->ctrl->has_unacked() && h->last_reneg_done_ms > 0 && ms < h->last_reneg_done_ms + 5000u) {
                    for (auto const& rp : h->ctrl->retransmit_due(ms, 350)) (void)h->enqueue_ctrl(rp);
                }
            }
            if (h->ping_s > 0 && ms >= h->last_tx_ms && ms - h->last_tx_ms >= static_cast<std::uint64_t>(h->ping_s) * 1000u) {
                if (auto ping = h->data.seal_data(openvpn::ping_magic)) { h->last_tx_ms = ms; (void)h->enqueue_wire_packet(std::move(*ping)); }
            }
            if (h->ping_restart_s > 0 && h->last_rx_ms > 0 && ms >= h->last_rx_ms &&
                ms - h->last_rx_ms >= static_cast<std::uint64_t>(h->ping_restart_s) * 1000u) { h->in_timer_loop = false; h->stop(); break; }
            std::optional<std::uint64_t> next = h->mux.next_tick_ms(ms);
            auto clamp = [&](std::uint64_t t) noexcept { if (!next || t < *next) next = t; };
            if (h->ping_s > 0) clamp(h->last_tx_ms + static_cast<std::uint64_t>(h->ping_s) * 1000u);
            if (h->ping_restart_s > 0 && h->last_rx_ms > 0) clamp(h->last_rx_ms + static_cast<std::uint64_t>(h->ping_restart_s) * 1000u);
            auto const& pol = h->data.renegotiation_policy();
            if (pol.interval_ms > 0 && h->active_key_activated_ms > 0 && h->reneg.phase == RenegState::Phase::idle)
                clamp(h->active_key_activated_ms + pol.interval_ms);
            if (h->reneg.phase != RenegState::Phase::idle) { clamp(h->reneg.deadline_ms); clamp(ms + 350u); }
            else if (h->ctrl && h->ctrl->has_unacked() && h->last_reneg_done_ms > 0 && ms < h->last_reneg_done_ms + 5000u) clamp(ms + 350u);
            h->in_timer_loop = false;
            h->timer_wake.clear();
            h->timer_wake_pending = false;
            if (h->stopped || h->stop_src.stop_requested()) break;
            h->armed_deadline_ms = next;
            if (next) {
                auto const wait_ms = *next > ms ? (*next - ms) : 1u;
                (void)co_await io::timeout(h->timer_wake.wait(), Clock::now() + std::chrono::milliseconds(wait_ms));
            } else if (auto [ec] = co_await h->timer_wake.wait(); ec) break;
        }
        if (h->udp_tx_draining && !h->udp_tx_finished && h->udp && h->udp->is_open()) {
            // Bound an already in-flight UDP send_to by the 200ms exit-notify deadline (cancel on expiry).
            auto const dl = Clock::now() + std::chrono::milliseconds(200);
            while (h->udp_tx_draining && !h->udp_tx_finished) {
                if (Clock::now() >= dl) { h->udp_tx_draining = false; if (h->udp) h->udp->cancel(); break; }
                h->timer_wake.clear();
                (void)co_await io::timeout(h->timer_wake.wait(), dl);
            }
        }
        co_return capy::results<>{};
    }

    auto HostState::stop() noexcept -> void {
        if (stopped) return;
        bool defer_udp_cancel = false;
        if (!use_tcp && started && loop_active && !udp_tx_finished && data.ready() && exit_notify_count > 0 && udp && udp->is_open()) {
            try {
                auto const occ = make_occ_exit_payload();
                unsigned const copies = std::min<unsigned>(exit_notify_count, 5u);
                exit_notify_pkts.clear();
                for (unsigned i = 0; i < copies; ++i)
                    if (auto sealed = data.seal_data(occ)) exit_notify_pkts.push_back(std::move(*sealed));
                if (!exit_notify_pkts.empty()) { udp_tx_draining = true; defer_udp_cancel = true; }
            } catch (...) { exit_notify_pkts.clear(); udp_tx_draining = false; defer_udp_cancel = false; }
        }
        stopped = true; stop_src.request_stop(); ready_event.set(); tx_event.set(); timer_wake.set();
        mux.reset_flows(); reneg.reset();
        if (dns_gen != 0 && !dns_tag.empty()) { endpoints::clear_vpn_dns_if_generation(endpoints::VpnDnsKind::openvpn, dns_tag, dns_gen, dns_config_gen); dns_gen = 0; }
        if (detour_tunnel) detour_tunnel->cancel();
        if (detour_session) detour_session->close();
        if (tcp) tcp->cancel();
        if (udp && !defer_udp_cancel) udp->cancel();
    }
}
