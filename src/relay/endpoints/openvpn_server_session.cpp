// OpenVPN server per-client protocol state machine implementation.
module relay.endpoints.openvpn_server_session;
import std;
import config.endpoint_types;
import crypto;
import encoding.base64;
import encoding.hex;
import platform.linux_random;
import tls.profiles;
import openvpn.mssfix;

namespace relay::endpoints::ovpn_srv_detail {
    namespace {
        auto cleanse_clear(std::vector<std::uint8_t>& buf) noexcept -> void { if (!buf.empty()) crypto::cleanse(buf); buf.clear(); }
        auto cleanse_erase_prefix(std::vector<std::uint8_t>& buf, std::size_t n) noexcept -> void {
            if (n >= buf.size()) { cleanse_clear(buf); return; }
            std::size_t const rem = buf.size() - n; std::memmove(buf.data(), buf.data() + n, rem);
            crypto::cleanse(std::span<std::uint8_t>(buf.data() + rem, n)); buf.resize(rem);
        }
        template<class Emit>
        auto flush_alert_buf(openvpn::ControlChannel& ctrl, std::vector<std::uint8_t>& buf, std::uint64_t ms, Emit&& emit) -> int {
            while (!buf.empty()) {
                auto const avail = ctrl.available_tx_bytes(); if (avail == 0) return 0;
                auto const take = std::min(avail, buf.size());
                auto pkts = ctrl.enqueue_tls_bytes(std::span<std::uint8_t const>(buf).first(take), ms);
                if (pkts.empty()) return 0;
                for (auto const& p : pkts) if (!emit(p)) { cleanse_clear(buf); return -1; }
                cleanse_erase_prefix(buf, take);
            }
            return 1;
        }
    }

    ServerClientSession::ServerClientSession(ServerSharedConfig const& shared, IpLeasePool& pool,
                                             std::uint64_t local_sid, std::uint64_t now_ms)
        : shared_(shared), pool_(pool), ctrl_(local_sid, true), created_ms_(now_ms), last_rx_ms_(now_ms), last_tx_ms_(now_ms) {
        epoch_s_ = static_cast<std::uint32_t>(std::chrono::duration_cast<std::chrono::seconds>(std::chrono::system_clock::now().time_since_epoch()).count());
        if (shared_.cfg.tls_auth_mode == config::OpenVpnTlsAuthMode::none) codec_ok_ = true;
        else if (shared_.cfg.tls_auth_mode == config::OpenVpnTlsAuthMode::tls_crypt_v2) codec_ok_ = shared_.v2_server_key && tls_crypt_v2_.init(*shared_.v2_server_key);
        else if (shared_.cfg.tls_auth_mode == config::OpenVpnTlsAuthMode::tls_crypt) codec_ok_ = shared_.static_key && tls_crypt_.init(*shared_.static_key, true);
        else {
            auto kd = shared_.cfg.key_direction == 0 ? openvpn::KeyDirection::client_0 : (shared_.cfg.key_direction == 1 ? openvpn::KeyDirection::client_1 : openvpn::KeyDirection::bidirectional);
            codec_ok_ = shared_.static_key && tls_auth_.init(*shared_.static_key, kd, true, shared_.cfg.tls_auth_sha1);
        }
    }

    auto ServerClientSession::clear_pending_init_keys() noexcept -> void {
        if (!pending_init_keys_) return;
        crypto::cleanse(std::span<std::uint8_t>(pending_init_keys_->tx_key)); crypto::cleanse(std::span<std::uint8_t>(pending_init_keys_->rx_key));
        crypto::cleanse(std::span<std::uint8_t>(pending_init_keys_->tx_iv)); crypto::cleanse(std::span<std::uint8_t>(pending_init_keys_->rx_iv));
        pending_init_keys_.reset();
    }

    auto ServerClientSession::close_session(SessionOutcome& out) noexcept -> void {
        clear_pending_init_keys(); hs_.reset(); app_.reset(); tls_rx_.clear(); cleanse_clear(app_plain_);
        reneg_deadline_ms_ = 0; reneg_staged_ms_ = 0; phase_ = Phase::closed; out.closed = true;
    }

    ServerClientSession::~ServerClientSession() {
        if (!auth_token_secret_.empty()) crypto::cleanse(std::span<std::uint8_t>(reinterpret_cast<std::uint8_t*>(auth_token_secret_.data()), auth_token_secret_.size()));
        if (!auth_token_user_plain_.empty()) crypto::cleanse(std::span<std::uint8_t>(reinterpret_cast<std::uint8_t*>(auth_token_user_plain_.data()), auth_token_user_plain_.size()));
        clear_pending_init_keys(); cleanse_clear(app_plain_);
        if (lease_) { pool_.release(*lease_); lease_.reset(); }
    }

    auto ServerClientSession::encode_ctrl(openvpn::ControlPacket const& pkt) -> std::expected<std::vector<std::uint8_t>, std::string> {
        if (!codec_ok_) return std::unexpected("server codec not initialized");
        auto plain = openvpn::encode_control_packet(pkt); if (!plain) return plain;
        if (tls_crypt_v2_.active()) return tls_crypt_v2_.wrap(*plain, epoch_s_);
        if (tls_crypt_.active()) return tls_crypt_.wrap(*plain, epoch_s_);
        if (tls_auth_.active()) return tls_auth_.wrap(*plain, epoch_s_);
        return plain;
    }

    auto ServerClientSession::decode_ctrl(std::span<std::uint8_t const> wire) -> std::expected<openvpn::ControlPacket, std::string> {
        if (!codec_ok_) return std::unexpected("server codec not initialized");
        auto unwrap = [&](auto& codec) -> std::expected<openvpn::ControlPacket, std::string> { auto plain = codec.unwrap(wire); return plain ? openvpn::decode_control_packet(*plain) : std::unexpected(plain.error()); };
        if (tls_crypt_v2_.active()) return unwrap(tls_crypt_v2_);
        if (tls_crypt_.active()) return unwrap(tls_crypt_);
        if (tls_auth_.active()) return unwrap(tls_auth_);
        return openvpn::decode_control_packet(wire);
    }

    auto ServerClientSession::emit_ctrl(openvpn::ControlPacket const& pkt, SessionOutcome& out) -> bool {
        auto w = encode_ctrl(pkt); if (!w) return false; out.tx_wire.push_back(std::move(*w)); return true;
    }

    auto ServerClientSession::flush_app_tx(std::uint64_t ms, SessionOutcome& out) -> bool {
        if (!app_) return true;
        while (!app_->pending_output().empty()) {
            auto const avail = ctrl_.available_tx_bytes();
            if (avail == 0) return true;
            auto const bytes = app_->pending_output();
            auto const take = std::min(avail, bytes.size());
            auto pkts = ctrl_.enqueue_tls_bytes(bytes.first(take), ms);
            if (pkts.empty() || !app_->written(take)) return false;
            for (auto const& p : pkts) if (!emit_ctrl(p, out)) return false;
        }
        return true;
    }

    auto ServerClientSession::start_tls_handshake(std::uint64_t ms, std::uint64_t deadline_ms) -> bool {
        tls_rx_.clear();
        cleanse_clear(app_plain_);
        app_.reset();
        auto const dl = deadline_ms > ms ? deadline_ms : (ms + 1u);
        auto hs = tls::make_server_handshake(
            shared_.server_cred, ms, dl, {}, std::string_view{}, {}, shared_.client_auth);
        if (!hs) return false;
        hs_.emplace(std::move(*hs));
        return true;
    }

    auto ServerClientSession::build_server_hs_cfg(bool include_auth_token) -> openvpn::ServerHandshakeConfig {
        return build_server_handshake_config(shared_, lease_, auth_token_secret_, auth_token_user_plain_, include_auth_token);
    }

    auto ServerClientSession::pump_tls(std::uint64_t ms, SessionOutcome& out) -> void {
        if (!hs_) return;
        if (!hs_->tick(ms)) { if (phase_ == Phase::reneg_tls) abort_rekey(); else close_session(out); return; }
        for (;;) {
            while (!hs_->pending_output().empty()) {
                auto const avail = ctrl_.available_tx_bytes();
                if (avail == 0) return;
                auto const bytes = hs_->pending_output();
                auto const take = std::min(avail, bytes.size());
                auto pkts = ctrl_.enqueue_tls_bytes(bytes.first(take), ms);
                if (pkts.empty() || !hs_->written(take, ms)) { close_session(out); return; }
                for (auto const& p : pkts) if (!emit_ctrl(p, out)) { close_session(out); return; }
            }
            while (!tls_rx_.empty() && hs_->pending_output().empty() && !hs_->complete()) {
                auto fed = hs_->feed(tls_rx_, ms);
                if (!fed) {
                    bool const abort_only = (phase_ == Phase::reneg_tls && fed.error() != tls::ServerHandshakeIoError::authentication_failed);
                    auto alert = hs_->take_fatal_alert(); hs_.reset(); tls_rx_.clear();
                    if (alert && !alert->empty()) {
                        cleanse_clear(app_plain_); app_plain_.assign(alert->begin(), alert->end());
                        int const st = flush_alert_buf(ctrl_, app_plain_, ms, [&](openvpn::ControlPacket const& p) { return emit_ctrl(p, out); });
                        if (st == 0) { if (!abort_only) { established_ = false; clear_pending_init_keys(); } return; }
                        if (st < 0) { close_session(out); return; }
                    }
                    if (abort_only) abort_rekey(); else close_session(out);
                    return;
                }
                if (fed->consumed == 0) break;
                tls_rx_.erase(tls_rx_.begin(), tls_rx_.begin() + static_cast<std::ptrdiff_t>(fed->consumed));
            }
            if (hs_->pending_output().empty()) break;
        }
        if (!hs_->complete()) return;
        if (auto pc = hs_->take_peer_certificate()) peer_cert_ = std::move(*pc);
        auto recs = hs_->take_application_records(); hs_.reset();
        if (!recs) { close_session(out); return; }
        app_.emplace(std::move(*recs));
        phase_ = (phase_ == Phase::reneg_tls) ? Phase::reneg_wait_km2 : Phase::wait_km2;
        pump_app(ms, out);
    }

    auto ServerClientSession::pump_app(std::uint64_t ms, SessionOutcome& out) -> void {
        if (!app_) return;
        while (!tls_rx_.empty()) {
            auto fed = app_->feed(tls_rx_);
            if (!fed) { close_session(out); return; }
            tls_rx_.erase(tls_rx_.begin(), tls_rx_.begin() + static_cast<std::ptrdiff_t>(fed->consumed));
            if (!flush_app_tx(ms, out)) { close_session(out); return; }
            if (fed->event && fed->event->kind == tls::ApplicationEventKind::data) {
                app_plain_.insert(app_plain_.end(), fed->event->data.begin(), fed->event->data.end());
                if (app_plain_.size() > 16384) { close_session(out); return; }
            } else if (fed->event && (fed->event->kind == tls::ApplicationEventKind::close_notify ||
                                      fed->event->kind == tls::ApplicationEventKind::fatal_alert)) {
                cleanse_clear(app_plain_);
                if (phase_ == Phase::reneg_wait_km2) abort_rekey();
                else if (phase_ == Phase::wait_km2 || phase_ == Phase::wait_push_req) close_session(out);
                return;
            }
            if (!fed->consumed) break;
        }
        auto send_terminal_auth_failed = [&](std::string_view reason) {
            cleanse_clear(app_plain_);
            auto af = openvpn::encode_control_message(openvpn::encode_auth_failed(reason));
            if (app_->send(af) && flush_app_tx(ms, out) && !app_->pending_output().empty()) {
                auto rem = app_->pending_output(); app_plain_.assign(rem.begin(), rem.end());
                app_.reset(); hs_.reset(); tls_rx_.clear(); clear_pending_init_keys(); established_ = false;
                phase_ = (phase_ == Phase::reneg_wait_km2) ? Phase::reneg_tls : Phase::tls_handshake;
                return;
            }
            close_session(out);
        };
        if (phase_ == Phase::wait_km2 || phase_ == Phase::reneg_wait_km2) {
            if (app_plain_.size() < 125) return;
            auto cli_km = openvpn::decode_key_method2_client(app_plain_);
            if (!cli_km) return;
            bool const is_reneg = (phase_ == Phase::reneg_wait_km2);
            bool used_token = false, authed = false;
            if (is_reneg && !auth_token_secret_.empty() &&
                ServerSharedConfig::constant_time_str_eq(cli_km->username, auth_token_user_plain_) &&
                ServerSharedConfig::constant_time_str_eq(cli_km->password, auth_token_secret_)) {
                authed = used_token = true;
            } else { authed = shared_.verify_user_pass(cli_km->username, cli_km->password); }
            if (!authed) { send_terminal_auth_failed("authentication failed"); return; }
            if (!is_reneg) {
                authenticated_user_ = cli_km->username.empty() && peer_cert_ ? peer_cert_->common_name : cli_km->username;
                if (shared_.issue_auth_token && !shared_.users.empty()) {
                    std::array<std::uint8_t, 24> tok_bytes{};
                    if (platform::secure_random(std::as_writable_bytes(std::span{tok_bytes}))) {
                        auth_token_secret_ = encoding::hex_encode(tok_bytes);
                        auth_token_user_plain_ = authenticated_user_.empty() ? std::string("vpn-user") : authenticated_user_;
                        crypto::cleanse(tok_bytes);
                    }
                }
            }
            auto sh = ctrl_.server_process_key_method2(app_plain_, build_server_hs_cfg(!is_reneg));
            cleanse_clear(app_plain_);
            if (!sh) { close_session(out); return; }
            if (!is_reneg) {
                pending_init_cipher_ = sh->negotiated_cipher; pending_init_keys_ = sh->keys;
                if (!app_->send(sh->server_km_wire) || !flush_app_tx(ms, out)) { close_session(out); return; }
                phase_ = Phase::wait_push_req;
            } else {
                if (!data_.stage_key(sh->negotiated_cipher, sh->keys, pending_reneg_kid_, ms)) { abort_rekey(); return; }
                pending_reneg_used_token_ = used_token;
                if (!app_->send(sh->server_km_wire) || !flush_app_tx(ms, out)) { abort_rekey(); return; }
                reneg_staged_ms_ = app_->pending_output().empty() ? ms : 0u;
                phase_ = Phase::reneg_staged;
            }
        }
        if (phase_ == Phase::wait_push_req && app_->pending_output().empty()) {
            std::string_view sv(reinterpret_cast<char const*>(app_plain_.data()), app_plain_.size());
            if (auto nul = sv.find('\0'); nul != sv.npos) {
                auto msg = sv.substr(0, nul);
                auto const kind = openvpn::classify_control_message(msg);
                if (kind == openvpn::ControlMessageKind::exit_notify) { out.received_exit_notify = true; close_session(out); return; }
                if (kind != openvpn::ControlMessageKind::push_request || !pending_init_keys_) { close_session(out); return; }
                if (!lease_) {
                    auto allocated = pool_.allocate();
                    if (!allocated) { send_terminal_auth_failed("address pool exhausted"); return; }
                    lease_.emplace(std::move(*allocated));
                }
                auto push_cfg = build_server_hs_cfg(true).push_config;
                push_cfg.cipher = pending_init_cipher_; push_cfg.peer_id = lease_->peer_id;
                effective_push_ = std::move(push_cfg);
                auto reply = ctrl_.server_handle_control_message(msg, effective_push_);
                cleanse_erase_prefix(app_plain_, nul + 1);
                if (!reply || !*reply || !data_.init(pending_init_cipher_, *pending_init_keys_, lease_->peer_id, 0, ms)) {
                    if (lease_) { pool_.release(*lease_); lease_.reset(); }
                    close_session(out); return;
                }
                clear_pending_init_keys();
                openvpn::RenegotiationPolicy pol{};
                pol.interval_ms = static_cast<std::uint64_t>(shared_.cfg.reneg_sec) * 1000ull; pol.transition_window_ms = 60000ull;
                data_.set_renegotiation_policy(pol);
                if (!app_->send(**reply) || !flush_app_tx(ms, out)) {
                    if (lease_) { pool_.release(*lease_); lease_.reset(); }
                    close_session(out); return;
                }
                active_key_activated_ms_ = last_rx_ms_ = last_tx_ms_ = ms;
                tls_rx_.clear(); cleanse_clear(app_plain_);
                established_ = true; phase_ = Phase::established; out.just_established = true;
            }
        }
    }

    auto ServerClientSession::abort_rekey() noexcept -> void {
        data_.abort_staged_key(); ctrl_.complete_soft_reset();
        hs_.reset(); app_.reset(); tls_rx_.clear(); cleanse_clear(app_plain_);
        reneg_deadline_ms_ = 0; reneg_staged_ms_ = 0; pending_reneg_used_token_ = false; phase_ = Phase::established;
    }

    auto ServerClientSession::promote_staged(std::uint64_t ms, SessionOutcome& out) -> void {
        if (phase_ != Phase::reneg_staged) return;
        if (data_.promote_staged_key(ms)) {
            active_key_activated_ms_ = ms; out.rekey_promoted = true; out.rekey_used_auth_token = pending_reneg_used_token_;
        }
        pending_reneg_used_token_ = false; reneg_deadline_ms_ = 0; reneg_staged_ms_ = 0;
        ctrl_.complete_soft_reset(); app_.reset(); tls_rx_.clear(); cleanse_clear(app_plain_);
        phase_ = Phase::established;
    }

    auto ServerClientSession::on_data_v2_to(std::span<std::uint8_t const> wire, std::span<std::uint8_t> plain_buf,
                                            std::uint64_t ms) -> DataRxResult {
        DataRxResult res{};
        if (phase_ == Phase::closed) { res.closed = true; return res; }
        if (!established() || wire.size() < openvpn::kDataV2Overhead) return res;
        if (phase_ == Phase::reneg_staged && reneg_deadline_ms_ > 0 && ms >= reneg_deadline_ms_) abort_rekey();
        auto const pkt_kid = static_cast<std::uint8_t>(wire[0] & 0x07u);
        auto n = data_.open_data_v2_to(plain_buf, wire, ms);
        if (!n) return res;
        auto plain = plain_buf.first(*n);
        res.authenticated_rx = true;
        last_rx_ms_ = ms;
        if (auto staged = data_.staged_key_id(); staged && *staged == pkt_kid) {
            SessionOutcome tmp{};
            promote_staged(ms, tmp);
            res.rekey_promoted = tmp.rekey_promoted;
            res.rekey_used_auth_token = tmp.rekey_used_auth_token;
        }
        if (plain.size() >= openvpn::occ_magic.size() &&
            std::ranges::equal(plain.first<16>(), openvpn::occ_magic)) {
            if (plain.size() >= 17 && plain[16] == 5u) {
                res.received_exit_notify = true;
                phase_ = Phase::closed;
                res.closed = true;
            }
            return res;
        }
        if (plain.size() == openvpn::ping_magic.size() && std::ranges::equal(plain, openvpn::ping_magic)) return res;
        if (!lease_) return res;
        auto const valid_len = validate_leased_inner_ip(plain, *lease_);
        if (!valid_len) return res;
        plain = plain.first(*valid_len);
        if (shared_.mss_v4_cap > 0 && openvpn::is_tcp_syn_packet(plain))
            (void)openvpn::mssfix_clamp_for_ipv4_budget(plain, shared_.mss_v4_cap);
        res.rx_ip = plain;
        return res;
    }

    auto ServerClientSession::on_wire_packet(std::span<std::uint8_t const> wire, std::uint64_t ms) -> SessionOutcome {
        SessionOutcome out{};
        if (wire.empty() || phase_ == Phase::closed) { out.closed = (phase_ == Phase::closed); return out; }
        if (!established() && phase_ != Phase::reneg_tls && ms >= created_ms_ + kPendingHandshakeTimeoutMs) {
            close_session(out); return out;
        }
        auto const op = static_cast<std::uint8_t>((wire[0] >> 3) & 0x1fu);
        if (op == static_cast<std::uint8_t>(openvpn::Opcode::data_v2)) {
            if (!established() || wire.size() < openvpn::kDataV2Overhead) return out;
            std::vector<std::uint8_t> plain_buf(wire.size() - openvpn::kDataV2Overhead);
            auto dr = on_data_v2_to(wire, plain_buf, ms);
            out.authenticated_rx = dr.authenticated_rx; out.rekey_promoted = dr.rekey_promoted;
            out.rekey_used_auth_token = dr.rekey_used_auth_token; out.received_exit_notify = dr.received_exit_notify;
            out.closed = dr.closed;
            if (!dr.rx_ip.empty()) { plain_buf.resize(dr.rx_ip.size()); out.rx_ip = std::move(plain_buf); }
            return out;
        }

        if (phase_ == Phase::init && !is_initial_client_reset(wire, shared_.cfg.tls_auth_mode)) return out;
        auto cp = decode_ctrl(wire);
        if (!cp) return out;
        if (phase_ == Phase::init) {
            bool const valid_reset = (cp->key_id == 0 && cp->session_id != 0) &&
                (shared_.cfg.tls_auth_mode == config::OpenVpnTlsAuthMode::tls_crypt_v2
                    ? cp->opcode == openvpn::Opcode::control_hard_reset_client_v3
                    : (cp->opcode == openvpn::Opcode::control_hard_reset_client_v2 ||
                       cp->opcode == openvpn::Opcode::control_hard_reset_client_v3));
            if (!valid_reset) return out;
        }
        if ((phase_ == Phase::reneg_tls || phase_ == Phase::reneg_wait_km2 || phase_ == Phase::reneg_staged) &&
            reneg_deadline_ms_ > 0 && ms >= reneg_deadline_ms_) {
            auto const expired_kid = pending_reneg_kid_;
            if (phase_ == Phase::reneg_tls && !established_) { close_session(out); return out; }
            abort_rekey();
            if (cp->key_id == expired_kid) return out;
        }
        bool const allow_new_sr = established() && phase_ == Phase::established && !ctrl_.soft_reset_in_progress();
        if (cp->opcode == openvpn::Opcode::control_soft_reset_v1 && cp->key_id != ctrl_.key_id() && !allow_new_sr)
            return out;
        bool const was_started = ctrl_.handshake_started();
        auto chunk = ctrl_.on_packet(*cp, ms, allow_new_sr);
        if (!chunk) return out;
        last_rx_ms_ = ms;
        if (!was_started && ctrl_.handshake_started()) {
            (void)emit_ctrl(ctrl_.make_server_reset(ms), out);
            if (!start_tls_handshake(ms, created_ms_ + kPendingHandshakeTimeoutMs)) { close_session(out); return out; }
            phase_ = Phase::tls_handshake; return out;
        }
        if (auto ack = ctrl_.take_ack()) (void)emit_ctrl(*ack, out);
        if (auto peer_kid = ctrl_.consume_peer_soft_reset()) {
            pending_reneg_kid_ = *peer_kid;
            if (auto rep = ctrl_.make_soft_reset_reply(ms)) (void)emit_ctrl(*rep, out);
            auto const dl = ms + kRekeyTimeoutMs;
            if (start_tls_handshake(ms, dl)) { reneg_deadline_ms_ = dl; phase_ = Phase::reneg_tls; }
            else ctrl_.complete_soft_reset();
            return out;
        }
        if ((phase_ == Phase::tls_handshake || phase_ == Phase::reneg_tls) && !hs_ && !app_ && !app_plain_.empty()) {
            int const st = flush_alert_buf(ctrl_, app_plain_, ms, [&](openvpn::ControlPacket const& p) { return emit_ctrl(p, out); });
            if (st < 0 || (st > 0 && !(phase_ == Phase::reneg_tls && established_))) close_session(out);
            else if (st > 0) abort_rekey();
            return out;
        }
        if (app_ && !app_->pending_output().empty()) {
            if (!flush_app_tx(ms, out)) {
                if (phase_ == Phase::reneg_wait_km2 || phase_ == Phase::reneg_staged) abort_rekey();
                else close_session(out);
                return out;
            }
            if (phase_ == Phase::reneg_staged && app_->pending_output().empty()) reneg_staged_ms_ = ms;
        }
        bool const consumes_tls = (phase_ == Phase::tls_handshake || phase_ == Phase::reneg_tls ||
            phase_ == Phase::wait_km2 || phase_ == Phase::wait_push_req || phase_ == Phase::reneg_wait_km2);
        if (!chunk->empty() && consumes_tls) {
            if (chunk->size() > kMaxTlsRxBytes || tls_rx_.size() > kMaxTlsRxBytes - chunk->size()) { close_session(out); return out; }
            tls_rx_.insert(tls_rx_.end(), chunk->begin(), chunk->end());
        }
        if (phase_ == Phase::tls_handshake || phase_ == Phase::reneg_tls) pump_tls(ms, out);
        else if (phase_ == Phase::wait_km2 || phase_ == Phase::wait_push_req || phase_ == Phase::reneg_wait_km2) pump_app(ms, out);
        return out;
    }

    auto ServerClientSession::initiate_soft_reset(std::uint64_t ms) -> SessionOutcome {
        SessionOutcome out{};
        if (!established() || phase_ != Phase::established || ctrl_.soft_reset_in_progress()) return out;
        auto sr = ctrl_.begin_next_soft_reset(ms);
        if (!sr) return out;
        pending_reneg_kid_ = ctrl_.key_id();
        auto const dl = ms + kRekeyTimeoutMs;
        if (!start_tls_handshake(ms, dl)) { ctrl_.complete_soft_reset(); return out; }
        reneg_deadline_ms_ = dl;
        phase_ = Phase::reneg_tls;
        (void)emit_ctrl(*sr, out);
        return out;
    }

    auto ServerClientSession::seal_outgoing_ip_to(std::span<std::uint8_t> out, std::span<std::uint8_t const> ip_packet,
                                                  std::uint64_t ms) -> std::optional<std::size_t> {
        if (!established()) return std::nullopt;
        std::span<std::uint8_t const> payload = ip_packet;
        std::array<std::uint8_t, 2048> mss_stack{};
        std::vector<std::uint8_t> mss_heap;
        if (shared_.mss_v4_cap > 0 && openvpn::is_tcp_syn_packet(ip_packet)) {
            std::span<std::uint8_t> mut;
            if (ip_packet.size() <= mss_stack.size()) { std::ranges::copy(ip_packet, mss_stack.begin()); mut = std::span(mss_stack).first(ip_packet.size()); }
            else { mss_heap.assign(ip_packet.begin(), ip_packet.end()); mut = mss_heap; }
            (void)openvpn::mssfix_clamp_for_ipv4_budget(mut, shared_.mss_v4_cap);
            payload = mut;
        }
        auto n = data_.seal_data_v2_to(out, payload);
        if (!n) return std::nullopt;
        last_tx_ms_ = ms;
        return *n;
    }

    auto ServerClientSession::seal_outgoing_ip(std::span<std::uint8_t const> ip_packet, std::uint64_t ms)
        -> std::optional<std::vector<std::uint8_t>> {
        if (ip_packet.size() > std::numeric_limits<std::size_t>::max() - openvpn::kDataV2Overhead) return std::nullopt;
        std::vector<std::uint8_t> out(ip_packet.size() + openvpn::kDataV2Overhead);
        auto n = seal_outgoing_ip_to(out, ip_packet, ms);
        if (!n) return std::nullopt;
        out.resize(*n);
        return out;
    }

    auto ServerClientSession::tick(std::uint64_t ms) -> SessionOutcome {
        SessionOutcome out{};
        if (phase_ == Phase::closed) { out.closed = true; return out; }
        data_.expire_grace(ms);
        if ((phase_ == Phase::reneg_tls || phase_ == Phase::reneg_wait_km2 || phase_ == Phase::reneg_staged) &&
            reneg_deadline_ms_ > 0 && ms >= reneg_deadline_ms_) {
            if (phase_ == Phase::reneg_tls && !established_) { close_session(out); return out; }
            abort_rekey();
        }
        if (phase_ == Phase::reneg_staged && (!app_ || app_->pending_output().empty()) && ms >= reneg_staged_ms_ + 300u)
            promote_staged(ms, out);
        if (ctrl_.has_unacked()) for (auto const& rp : ctrl_.retransmit_due(ms, 350)) (void)emit_ctrl(rp, out);
        if (phase_ == Phase::tls_handshake || phase_ == Phase::reneg_tls) {
            if (hs_ && !hs_->tick(ms)) { if (phase_ == Phase::tls_handshake) { close_session(out); return out; } abort_rekey(); }
        }
        if (established()) {
            if (phase_ == Phase::established && ctrl_.should_trigger_soft_reset(data_, ms)) {
                auto sr_out = initiate_soft_reset(ms);
                out.tx_wire.insert(out.tx_wire.end(), std::make_move_iterator(sr_out.tx_wire.begin()), std::make_move_iterator(sr_out.tx_wire.end()));
            }
            auto const ping_s = shared_.cfg.push.ping_s;
            auto const restart_s = shared_.cfg.push.ping_restart_s;
            if (ping_s > 0 && ms >= last_tx_ms_ && ms - last_tx_ms_ >= static_cast<std::uint64_t>(ping_s) * 1000u) {
                if (auto ping = data_.seal_data_v2(openvpn::ping_magic)) { last_tx_ms_ = ms; out.tx_wire.push_back(std::move(*ping)); }
            }
            if (restart_s > 0 && ms >= last_rx_ms_ && ms - last_rx_ms_ >= static_cast<std::uint64_t>(restart_s) * 1000u) close_session(out);
        } else if (phase_ != Phase::reneg_tls && ms >= created_ms_ + kPendingHandshakeTimeoutMs) {
            close_session(out);
        }
        return out;
    }

    auto ServerClientSession::next_deadline_ms(std::uint64_t ms) const noexcept -> std::optional<std::uint64_t> {
        if (phase_ == Phase::closed) return std::nullopt;
        std::optional<std::uint64_t> next;
        auto clamp = [&](std::uint64_t t) noexcept { if (!next || t < *next) next = t; };
        if (ctrl_.has_unacked()) clamp(ms + 350u);
        if (phase_ == Phase::reneg_staged) {
            if (!app_ || app_->pending_output().empty()) clamp(reneg_staged_ms_ + 300u);
            if (reneg_deadline_ms_ > 0) clamp(reneg_deadline_ms_);
        }
        if (phase_ == Phase::reneg_tls || phase_ == Phase::reneg_wait_km2) {
            if (reneg_deadline_ms_ > 0) clamp(reneg_deadline_ms_);
            if (hs_) clamp(hs_->deadline());
        }
        if (established()) {
            if (shared_.cfg.push.ping_s > 0) clamp(last_tx_ms_ + static_cast<std::uint64_t>(shared_.cfg.push.ping_s) * 1000u);
            if (shared_.cfg.push.ping_restart_s > 0) clamp(last_rx_ms_ + static_cast<std::uint64_t>(shared_.cfg.push.ping_restart_s) * 1000u);
            if (shared_.cfg.reneg_sec > 0 && active_key_activated_ms_ > 0 && phase_ == Phase::established)
                clamp(active_key_activated_ms_ + static_cast<std::uint64_t>(shared_.cfg.reneg_sec) * 1000ull);
        } else if (phase_ != Phase::reneg_tls) {
            clamp(created_ms_ + kPendingHandshakeTimeoutMs);
            if (hs_) clamp(hs_->deadline());
        }
        return next;
    }
}
