// OpenVPN client live soft-reset renegotiation state machine implementation.
module relay;
import std;
import crypto;
import platform.linux_random;
import tls.profiles;
import tls.client_handshake_io;
import tls.application_io;
import openvpn.types;
import openvpn.wire;
import openvpn.control;
import openvpn.session;
import capy;
import :openvpn_rekey;
import :openvpn_transport;

namespace relay::ovpn_detail {
    auto HostState::pump_app_send(tls::ApplicationIo& app, openvpn::ControlChannel& ch, std::span<std::uint8_t const> msg) -> capy::task<bool> {
        if (!app.send(msg)) co_return false;
        while (!app.pending_output().empty()) {
            auto const avail = ch.available_tx_bytes();
            if (avail == 0) co_return false;
            auto out = app.pending_output().first(std::min(app.pending_output().size(), avail));
            std::size_t const n = out.size();
            auto pkts = ch.enqueue_tls_bytes(out, now_ms());
            if (pkts.empty() || !co_await send_ctrl_packets(pkts) || !app.written(n)) co_return false;
        }
        co_return true;
    }

    auto HostState::pump_app_recv(tls::ApplicationIo& app, openvpn::ControlChannel& ch, std::vector<std::uint8_t>& tls_rx,
                                  std::vector<std::uint8_t>& plain_out, Clock::time_point dl) -> capy::task<bool> {
        static constexpr std::size_t kMaxTlsRxBytes = 65536u;
        std::size_t const before = plain_out.size();
        for (;;) {
            if (stopped || Clock::now() >= dl) co_return false;
            while (!app.pending_output().empty()) {
                auto const avail = ch.available_tx_bytes();
                if (avail == 0) break;
                auto out = app.pending_output().first(std::min(app.pending_output().size(), avail));
                std::size_t const n = out.size();
                auto pkts = ch.enqueue_tls_bytes(out, now_ms());
                if (pkts.empty() || !co_await send_ctrl_packets(pkts) || !app.written(n)) co_return false;
            }
            while (!tls_rx.empty()) {
                auto fed = app.feed(tls_rx);
                if (!fed) co_return false;
                tls_rx.erase(tls_rx.begin(), tls_rx.begin() + static_cast<std::ptrdiff_t>(fed->consumed));
                while (!app.pending_output().empty()) {
                    auto const avail = ch.available_tx_bytes();
                    if (avail == 0) break;
                    auto out = app.pending_output().first(std::min(app.pending_output().size(), avail));
                    std::size_t const n = out.size();
                    auto pkts = ch.enqueue_tls_bytes(out, now_ms());
                    if (pkts.empty() || !co_await send_ctrl_packets(pkts) || !app.written(n)) co_return false;
                }
                if (fed->event && fed->event->kind == tls::ApplicationEventKind::data) {
                    if (fed->event->data.size() > 16384u || plain_out.size() > 16384u - fed->event->data.size()) co_return false;
                    plain_out.insert(plain_out.end(), fed->event->data.begin(), fed->event->data.end());
                } else if (fed->event && (fed->event->kind == tls::ApplicationEventKind::close_notify ||
                                          fed->event->kind == tls::ApplicationEventKind::fatal_alert))
                    co_return false;
                if (!fed->consumed) break;
            }
            if (plain_out.size() > before) co_return true;
            auto slice_dl = std::min(dl, Clock::now() + std::chrono::milliseconds(400));
            auto pkt = co_await recv_wire(slice_dl);
            if (!pkt) {
                if (Clock::now() >= dl) co_return false;
                if (!co_await send_ctrl_packets(ch.retransmit_due(now_ms(), 350))) co_return false;
                continue;
            }
            auto cp = decode_ctrl(*pkt);
            if (!cp) continue;
            auto tls_chunk = ch.on_packet(*cp, now_ms(), false);
            if (!tls_chunk) co_return false;
            if (auto ack = ch.take_ack()) {
                auto aw = encode_ctrl(*ack);
                if (!aw || !co_await send_wire(*aw)) co_return false;
            }
            if (tls_chunk->size() > kMaxTlsRxBytes || tls_rx.size() > kMaxTlsRxBytes - tls_chunk->size()) co_return false;
            tls_rx.insert(tls_rx.end(), tls_chunk->begin(), tls_chunk->end());
        }
    }

    auto HostState::abort_reneg() noexcept -> void {
        data.abort_staged_key();
        if (ctrl) ctrl->complete_soft_reset();
        reneg.reset();
    }

    auto HostState::start_client_soft_reset(std::uint64_t ms) -> void {
        if (!ctrl || reneg.phase != RenegState::Phase::idle || stopped) return;
        auto sr = ctrl->begin_next_soft_reset(ms);
        if (!sr) return;
        reneg.reset();
        reneg.phase = RenegState::Phase::wait_reset_reply;
        reneg.new_key_id = ctrl->key_id();
        reneg.started_ms = ms;
        reneg.deadline_ms = ms + std::max<std::uint64_t>(cfg.connect_timeout_ms, 5000u);
        (void)enqueue_ctrl(*sr);
        timer_wake.set();
    }

    auto HostState::begin_reneg_tls(std::uint8_t new_kid, bool peer_init, std::uint64_t ms) -> bool {
        auto const dl_ms = (!peer_init && reneg.deadline_ms > ms)
            ? reneg.deadline_ms : (ms + std::max<std::uint64_t>(cfg.connect_timeout_ms, 5000u));
        auto wall_s = std::chrono::duration_cast<std::chrono::seconds>(
            std::chrono::system_clock::now().time_since_epoch()).count();
        auto hs = tls.handshake(ms, dl_ms, wall_s);
        if (!hs) { abort_reneg(); return false; }
        reneg.reset();
        reneg.phase = RenegState::Phase::tls_handshake;
        reneg.new_key_id = new_kid;
        reneg.started_ms = ms;
        reneg.deadline_ms = dl_ms;
        reneg.initiated_by_peer = peer_init;
        reneg.hs.emplace(std::move(*hs));
        timer_wake.set();
        return true;
    }

    auto HostState::flush_reneg_app_output(std::uint64_t ms) -> bool {
        if (!reneg.app || !ctrl) return false;
        while (!reneg.app->pending_output().empty()) {
            auto const avail = ctrl->available_tx_bytes();
            if (avail == 0) return true;
            auto out = reneg.app->pending_output().first(std::min(reneg.app->pending_output().size(), avail));
            std::size_t const n = out.size();
            auto pkts = ctrl->enqueue_tls_bytes(out, ms);
            if (pkts.empty()) return false;
            for (auto const& p : pkts) if (!enqueue_ctrl(p)) return false;
            if (!reneg.app->written(n)) return false;
        }
        return true;
    }

    auto HostState::pump_reneg(std::uint64_t ms) -> void {
        if (!ctrl || reneg.phase == RenegState::Phase::idle) return;
        if (reneg.phase == RenegState::Phase::tls_handshake) {
            if (!reneg.hs || !reneg.hs->tick(ms)) { abort_reneg(); return; }
            for (;;) {
                while (!reneg.hs->pending_output().empty()) {
                    auto const avail = ctrl->available_tx_bytes();
                    if (avail == 0) break;
                    auto out = reneg.hs->pending_output().first(std::min(reneg.hs->pending_output().size(), avail));
                    std::size_t const n = out.size();
                    auto pkts = ctrl->enqueue_tls_bytes(out, ms);
                    if (pkts.empty() || !reneg.hs->written(n, ms)) { abort_reneg(); return; }
                    for (auto const& p : pkts) (void)enqueue_ctrl(p);
                }
                while (!reneg.tls_rx.empty() && reneg.hs->pending_output().empty() && !reneg.hs->complete()) {
                    auto fed = reneg.hs->feed(reneg.tls_rx, ms);
                    if (!fed) { abort_reneg(); return; }
                    if (fed->consumed == 0) break;
                    reneg.tls_rx.erase(reneg.tls_rx.begin(), reneg.tls_rx.begin() + static_cast<std::ptrdiff_t>(fed->consumed));
                }
                if (reneg.hs->pending_output().empty() || ctrl->available_tx_bytes() == 0) break;
            }
            if (!reneg.hs->complete()) return;
            auto recs = reneg.hs->take_application_records();
            if (!recs) { abort_reneg(); return; }
            reneg.app.emplace(std::move(*recs));
            reneg.hs.reset();
            if (!platform::secure_random(std::as_writable_bytes(std::span{reneg.km_cli.pre_master})) ||
                !platform::secure_random(std::as_writable_bytes(std::span{reneg.km_cli.random1})) ||
                !platform::secure_random(std::as_writable_bytes(std::span{reneg.km_cli.random2}))) { abort_reneg(); return; }
            reneg.km_cli.options = openvpn::build_options_string(
                use_tcp ? openvpn::Transport::tcp : openvpn::Transport::udp, active_cipher,
                cfg.l3.mtu, false, cfg.tls_auth_mode != config::OpenVpnTlsAuthMode::none);
            reneg.km_cli.peer_info = openvpn::build_client_peer_info(
                std::span<openvpn::Cipher const>(&active_cipher, 1), cfg.l3.mtu, true);
            if (!reneg_password.empty()) { reneg.km_cli.username = reneg_username; reneg.km_cli.password = reneg_password; }
            else if (!auth_nocache) { reneg.km_cli.username = cfg.username; reneg.km_cli.password = password; }
            auto km_wire = openvpn::encode_key_method2_client(reneg.km_cli);
            if (!km_wire) { abort_reneg(); return; }
            struct VecWipe { std::vector<std::uint8_t>& v; ~VecWipe() { crypto::cleanse(v); } } wipe{*km_wire};
            if (!reneg.app->send(*km_wire) || !flush_reneg_app_output(ms)) { abort_reneg(); return; }
            reneg.phase = RenegState::Phase::key_method2;
        }
        if (reneg.phase == RenegState::Phase::key_method2 && reneg.app) {
            if (!flush_reneg_app_output(ms)) { abort_reneg(); return; }
            while (!reneg.tls_rx.empty()) {
                auto fed = reneg.app->feed(reneg.tls_rx);
                if (!fed) { abort_reneg(); return; }
                reneg.tls_rx.erase(reneg.tls_rx.begin(), reneg.tls_rx.begin() + static_cast<std::ptrdiff_t>(fed->consumed));
                if (!flush_reneg_app_output(ms)) { abort_reneg(); return; }
                if (fed->event && fed->event->kind == tls::ApplicationEventKind::data) {
                    reneg.app_plain.insert(reneg.app_plain.end(), fed->event->data.begin(), fed->event->data.end());
                    if (reneg.app_plain.size() > 16384) { abort_reneg(); return; }
                } else if (fed->event && (fed->event->kind == tls::ApplicationEventKind::close_notify ||
                                          fed->event->kind == tls::ApplicationEventKind::fatal_alert)) {
                    abort_reneg(); return;
                }
                if (!fed->consumed) break;
            }
            if (reneg.app_plain.size() >= 69) {
                auto km_srv = openvpn::decode_key_method2_server(reneg.app_plain);
                if (!km_srv) return;
                struct CleanseSrv {
                    openvpn::KeyMethod2Server& s;
                    ~CleanseSrv() noexcept { crypto::cleanse(s.random1); crypto::cleanse(s.random2); }
                } cleanse_srv{*km_srv};
                auto new_km = openvpn::derive_key_method2_keys(
                    reneg.km_cli.pre_master, reneg.km_cli.random1, km_srv->random1,
                    reneg.km_cli.random2, km_srv->random2, ctrl->local_session_id(), ctrl->remote_session_id(), false);
                if (!new_km || !data.stage_key(active_cipher, *new_km, reneg.new_key_id, ms) ||
                    !data.promote_staged_key(ms)) { abort_reneg(); return; }
                active_key_activated_ms = ms;
                last_reneg_done_ms = ms;
                ctrl->complete_soft_reset();
                reneg.reset();
                if (auto ping = data.seal_data_v2(openvpn::ping_magic)) {
                    last_tx_ms = ms;
                    (void)enqueue_wire_packet(std::move(*ping));
                }
                timer_wake.set();
            }
        }
    }
}
