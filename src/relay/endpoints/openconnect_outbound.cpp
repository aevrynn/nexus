module relay;
import std;
import containers.flat_hash_map;
import containers.flat_hash_set;
import proxy.v4;
import config;
import crypto;
import encoding.hex;
import platform.linux_random;
import platform.ip_address;
import platform.socket_fast_io;
import tls.profiles;
import tls.byte_stream;
import tls.connector;
import openconnect.types;
import openconnect.auth;
import openconnect.cstp;
import openconnect.dtls;
import capy;
import corosio;
import net.operation_token;
import relay.l3_mux;
import relay.endpoints.vpn_dns_registry;
import relay.endpoints.openconnect_otp;
import :raw_l3_host;
import :l3_tunnel;
import :raw_l3_runner;
import :openconnect_dtls;
import :openconnect_helpers;
namespace relay {
    namespace {
        using oc_detail::AuthStepOutput; using oc_detail::DtlsChannel; using oc_detail::OcConnector; using oc_detail::OcTlsStream; using oc_detail::StrWipe; using oc_detail::oc_now_ms; using encoding::hex_encode;
        struct OpenConnectProfile {
            config::OpenConnectEndpoint cfg; tls::ShapedClientProfile tls;
            std::string password, initial_cookie, client_cert_fp_hex;
            bool has_client_cert = false; std::optional<endpoints::OtpConfig> otp;
            mutable std::mutex hotp_mutex; mutable std::uint64_t hotp_counter = 0;
            std::uint64_t dns_config_gen = endpoints::current_vpn_dns_config_generation();
            OpenConnectProfile(config::OpenConnectEndpoint c, tls::ShapedClientProfile t, std::string pw, std::string ck, std::string cert_fp, bool has_cert, std::optional<endpoints::OtpConfig> otp_cfg)
                : cfg(std::move(c)), tls(std::move(t)), password(std::move(pw)), initial_cookie(std::move(ck)),
                  client_cert_fp_hex(std::move(cert_fp)), has_client_cert(has_cert), otp(std::move(otp_cfg)), hotp_counter(otp ? otp->counter : 0u) {}
            [[nodiscard]] auto try_generate_otp() const -> std::expected<std::optional<std::string>, std::string> {
                if (!otp || !otp->active()) return std::unexpected("OTP not configured");
                if (otp->mode == config::OpenConnectTokenMode::hotp) {
                    std::unique_lock lock(hotp_mutex, std::try_to_lock);
                    if (!lock.owns_lock()) return std::optional<std::string>{std::nullopt};
                    auto cnt = endpoints::try_next_hotp_counter(hotp_counter, otp->counter_file);
                    if (!cnt) return std::unexpected(cnt.error());
                    if (!*cnt) return std::optional<std::string>{std::nullopt};
                    auto code = endpoints::generate_hotp(otp->secret, **cnt, otp->digits, otp->hash);
                    return code ? std::expected<std::optional<std::string>, std::string>(std::move(*code)) : std::unexpected(code.error());
                }
                auto const now_s = std::chrono::duration_cast<std::chrono::seconds>(std::chrono::system_clock::now().time_since_epoch()).count();
                auto code = endpoints::generate_totp(otp->secret, now_s, otp->period_s, otp->digits, otp->hash);
                return code ? std::expected<std::optional<std::string>, std::string>(std::move(*code)) : std::unexpected(code.error());
            }
            struct Host : std::enable_shared_from_this<Host> {
                io::io_context& context; OpenConnectProfile const& profile; platform::TcpSocketOptions options; TunnelFactory const* via;
                net::UdpEndpoint connected_peer{}; std::vector<net::UdpEndpoint> connected_peers, resolved_peers;
                std::unique_ptr<Session> conn_session; std::unique_ptr<OcConnector> conn; std::unique_ptr<OcTlsStream> tls_stream;
                DtlsChannel dtls; std::vector<std::uint8_t> rx_buf; std::size_t rx_head = 0; openconnect::Session oc_session; L3Mux mux; endpoints::RawL3Callbacks raw_l3;
                std::uint16_t dpd_s = 30, keepalive_s = 20; std::deque<std::vector<std::uint8_t>> tx_queue;
                capy::async_event ready_event, tx_event; oc_detail::OcArmedTimer timer; std::stop_source stop_src;
                std::uint64_t last_tx_ms = 0, last_rx_ms = 0, last_dpd_tx_ms = 0, dns_gen = 0; std::string dns_tag;
                bool started = false, connecting = false, stopped = false, loop_active = false;
                Host(io::io_context& ctx, OpenConnectProfile const& p, platform::TcpSocketOptions opts, TunnelFactory const* d)
                    : context(ctx), profile(p), options(std::move(opts)), via(d),
                      mux(L3Endpoint{p.cfg.has_v4, p.cfg.local_v4, p.cfg.has_v6, p.cfg.local_v6, p.cfg.l3.mtu}, &Host::send_ip, this),
                      dpd_s(p.cfg.dpd_s), keepalive_s(p.cfg.keepalive_s), dns_tag(p.cfg.l3.tag) { dtls.allow_fallback = !p.cfg.dtls || p.cfg.dtls_fallback; }
                ~Host() { if (dns_gen != 0 && !dns_tag.empty()) endpoints::clear_vpn_dns_if_generation(endpoints::VpnDnsKind::openconnect, dns_tag, dns_gen, profile.dns_config_gen); }
                static auto send_ip(void* ctx, std::span<std::uint8_t const> pkt) -> bool {
                    auto* h = static_cast<Host*>(ctx); if (h->stopped) return false;
                    auto wake_for_tx = [&](std::uint64_t ms) noexcept {
                        auto needed = h->mux.next_tick_ms(ms);
                        if (oc_detail::is_tcp_psh_packet(pkt) && (!needed || ms + 25u < *needed)) needed = ms + 25u;
                        h->timer.maybe_wake(false, needed);
                    };
                    bool const strict_dtls = h->profile.cfg.dtls && !h->profile.cfg.dtls_fallback;
                    auto trigger_hard_stop = [h]() noexcept {
                        h->stop_src.request_stop();
                        h->ready_event.set();
                        h->tx_event.set();
                        h->timer.wake_unconditional();
                    };
                    if (h->dtls.established()) {
                        if (h->dtls.send_data(pkt, h->oc_session)) { auto const ms = oc_now_ms(); h->last_tx_ms = ms; wake_for_tx(ms); return true; }
                        if (h->dtls.failed_hard) { trigger_hard_stop(); return false; }
                        if (strict_dtls || !h->dtls.may_send_cstp_data()) return false;
                    } else if (strict_dtls || !h->dtls.may_send_cstp_data()) { if (h->dtls.failed_hard) trigger_hard_stop(); return false; }
                    if (h->dtls.failed_hard) { trigger_hard_stop(); return false; }
                    if (h->tx_queue.size() >= 256) return false;
                    auto frame = openconnect::encode_cstp_frame(openconnect::CstpType::data, pkt); if (!frame) return false;
                    auto const ms = oc_now_ms(); h->last_tx_ms = ms; h->tx_queue.push_back(std::move(*frame)); h->tx_event.set(); wake_for_tx(ms); return true;
                }

                auto open_tls(Session& p, std::unique_ptr<Session>& s, std::unique_ptr<OcConnector>& c,
                              std::unique_ptr<OcTlsStream>& st, Clock::time_point dl) -> capy::task<bool> {
                    return oc_detail::open_oc_tls(context, p, profile.tls, options, via, profile.cfg, connected_peer, s, c, st, dl, &connected_peers);
                }
                auto authenticate_wire(Session& p, std::string const& req, Clock::time_point dl)
                    -> capy::task<std::expected<AuthStepOutput, std::string>> {
                    return oc_detail::oc_authenticate_wire(context, p, profile.tls, options, via, profile.cfg, connected_peer, req, dl, &connected_peers);
                }

                static auto rx_loop(Host* h) -> capy::task<capy::results<>> {
                    std::array<std::uint8_t, 4096> buf{};
                    while (!h->stopped && !h->stop_src.stop_requested()) {
                        for (;;) {
                            auto dec = openconnect::decode_cstp_frame_view(std::span(h->rx_buf).subspan(h->rx_head));
                            if (!dec) { if (dec.error() == "incomplete") break; h->stop(); co_return capy::results<>{}; }
                            auto [view, consumed] = *dec;
                            auto ms = oc_now_ms(); h->last_rx_ms = ms;
                            bool should_stop = false;
                            if (view.type == openconnect::CstpType::data) {
                                if (h->raw_l3.on_rx_ip) h->raw_l3.on_rx_ip(view.payload);
                                else { h->mux.on_ip_packet(view.payload, ms); h->timer.maybe_wake(false, h->mux.next_tick_ms(ms)); }
                            } else if (view.type == openconnect::CstpType::dpd_req) {
                                if (auto enc = openconnect::encode_cstp_frame(openconnect::CstpType::dpd_resp, view.payload); enc && h->tx_queue.size() < 256) {
                                    h->tx_queue.push_back(std::move(*enc)); h->tx_event.set();
                                }
                            } else if (view.type == openconnect::CstpType::disconnect) {
                                (void)h->oc_session.handle_frame(openconnect::CstpFrame{view.type, {}});
                                should_stop = true;
                            }
                            h->rx_head += consumed;
                            if (h->rx_head == h->rx_buf.size()) { h->rx_buf.clear(); h->rx_head = 0; }
                            else if (h->rx_head >= 4096 && h->rx_head * 2 >= h->rx_buf.size()) {
                                h->rx_buf.erase(h->rx_buf.begin(), h->rx_buf.begin() + static_cast<std::ptrdiff_t>(h->rx_head)); h->rx_head = 0;
                            }
                            if (should_stop) { h->stop(); co_return capy::results<>{}; }
                        }
                        auto r = co_await h->tls_stream->read(buf);
                        if (!r || *r == 0) break;
                        h->rx_buf.insert(h->rx_buf.end(), buf.begin(), buf.begin() + static_cast<std::ptrdiff_t>(*r));
                    }
                    h->stop(); co_return capy::results<>{};
                }

                static auto tx_loop(Host* h) -> capy::task<capy::results<>> {
                    while (!h->stopped && !h->stop_src.stop_requested()) {
                        h->tx_event.clear();
                        if (h->tx_queue.empty()) { auto [ec] = co_await h->tx_event.wait(); if (ec) break; continue; }
                        auto frame = std::move(h->tx_queue.front()); h->tx_queue.pop_front();
                        if (!co_await h->tls_stream->send(frame)) break;
                    }
                    h->stop(); co_return capy::results<>{};
                }

                static auto dtls_rx_loop(Host* h) -> capy::task<capy::results<>> {
                    std::array<std::uint8_t, 4096> buf{};
                    while (!h->stopped && !h->stop_src.stop_requested() && h->dtls.enabled && h->dtls.udp) {
                        io::endpoint src{};
                        auto [ec, n] = co_await h->dtls.udp->recv_from(capy::mutable_buffer(buf.data(), buf.size()), src);
                        if (ec) {
                            if (h->stopped || !h->dtls.enabled) break;
                            if (h->dtls.fallback.on_transport_error(h->oc_session) == openconnect::FallbackAction::fallback_to_cstp) {
                                h->dtls.failed_hard = !h->dtls.allow_fallback; h->dtls.cancel(); if (h->dtls.failed_hard) h->stop(); break;
                            }
                            continue;
                        }
                        if (n > 0 && oc_detail::oc_endpoints_match(src, h->dtls.target)) {
                            auto const ms = oc_now_ms();
                            bool const was_est = h->dtls.established(); bool got_data = false;
                            bool const ok = h->dtls.on_datagram(std::span(buf).first(n), h->oc_session, ms, [&](std::span<std::uint8_t const> ip) {
                                h->last_rx_ms = ms; got_data = true;
                                if (h->raw_l3.on_rx_ip) h->raw_l3.on_rx_ip(ip); else h->mux.on_ip_packet(ip, ms);
                            });
                            if (h->dtls.failed_hard) { h->stop(); break; }
                            if (ok) {
                                auto needed = h->mux.next_tick_ms(ms);
                                if (auto dt = h->dtls.next_timer_ms(); dt && (!needed || *dt < *needed)) needed = *dt;
                                h->timer.maybe_wake(!was_est || !h->dtls.established() || !got_data, needed);
                            }
                        }
                    }
                    co_return capy::results<>{};
                }

                static auto dtls_tx_loop(Host* h) -> capy::task<capy::results<>> {
                    bool const fast = platform::has_nonblock_udp_sendto();
                    while (!h->stopped && !h->stop_src.stop_requested() && h->dtls.enabled && h->dtls.udp) {
                        h->dtls.tx_event.clear();
                        if (h->dtls.tx_queue.empty()) { auto [ec] = co_await h->dtls.tx_event.wait(); if (ec) break; continue; }
                        while (!h->dtls.tx_queue.empty() && !h->stopped && !h->stop_src.stop_requested() && h->dtls.enabled && h->dtls.udp) {
                            auto item = std::move(h->dtls.tx_queue.front()); h->dtls.tx_queue.pop_front();
                            bool tx_err = false;
                            if (fast) {
                                auto const r = platform::try_sendto_nonblock(
                                    platform::to_socket_handle(h->dtls.udp->native_handle()), h->dtls.target_sock_peer, std::as_bytes(std::span(item.pkt)));
                                if (r.status == platform::FastIoStatus::ok) {
                                    if (item.final_flight_gen != 0 && h->dtls.on_final_flight_packet_sent(item.final_flight_gen, true, oc_now_ms()))
                                        h->timer.maybe_wake(true, h->dtls.next_timer_ms());
                                    continue;
                                }
                                if (r.status == platform::FastIoStatus::error) tx_err = true;
                            }
                            if (!tx_err) {
                                h->dtls.tx_in_flight = true;
                                struct InFlight { bool& f; ~InFlight() { f = false; } } guard{h->dtls.tx_in_flight};
                                auto [ec, n] = co_await h->dtls.udp->send_to(capy::const_buffer(item.pkt.data(), item.pkt.size()), h->dtls.target);
                                tx_err = static_cast<bool>(ec) || n != item.pkt.size();
                            }
                            if (item.final_flight_gen != 0 && !h->stopped && h->dtls.enabled &&
                                h->dtls.on_final_flight_packet_sent(item.final_flight_gen, !tx_err, oc_now_ms()))
                                h->timer.maybe_wake(true, h->dtls.next_timer_ms());
                            if (tx_err && !h->stopped && h->dtls.enabled &&
                                h->dtls.fallback.on_transport_error(h->oc_session) == openconnect::FallbackAction::fallback_to_cstp) {
                                h->dtls.failed_hard = !h->dtls.allow_fallback; h->dtls.cancel();
                                if (h->dtls.failed_hard) h->stop();
                                co_return capy::results<>{};
                            }
                        }
                    }
                    co_return capy::results<>{};
                }

                static auto timer_loop(Host* h) -> capy::task<capy::results<>> {
                    auto enqueue_ctrl = [&](auto frame, bool is_dpd, std::uint64_t ms) {
                        if (auto enc = openconnect::encode_cstp_frame(frame.type, frame.payload); enc && h->tx_queue.size() < 256) {
                            h->last_tx_ms = ms; if (is_dpd) h->last_dpd_tx_ms = ms;
                            h->tx_queue.push_back(std::move(*enc)); h->tx_event.set();
                        }
                    };
                    while (!h->stopped && !h->stop_src.stop_requested()) {
                        h->timer.begin_tick();
                        if (h->stopped || h->stop_src.stop_requested()) { h->timer.in_loop = false; break; }
                        auto ms = oc_now_ms(); h->mux.tick(ms);
                        if (h->dtls.enabled) { h->dtls.tick(h->oc_session, ms); if (h->dtls.failed_hard) { h->timer.in_loop = false; h->stop(); break; } }
                        auto const dpd_ms = static_cast<std::uint64_t>(h->dpd_s) * 1000u, ka_ms = static_cast<std::uint64_t>(h->keepalive_s) * 1000u;
                        if (h->dpd_s > 0 && ms >= h->last_rx_ms && ms - h->last_rx_ms >= dpd_ms && ms >= h->last_dpd_tx_ms && ms - h->last_dpd_tx_ms >= dpd_ms)
                            enqueue_ctrl(h->oc_session.make_dpd_req(), true, ms);
                        else if (h->keepalive_s > 0 && ms >= h->last_tx_ms && ms - h->last_tx_ms >= ka_ms)
                            enqueue_ctrl(h->oc_session.make_keepalive(), false, ms);
                        if (h->dpd_s > 0 && h->last_rx_ms > 0 && ms >= h->last_rx_ms && ms - h->last_rx_ms >= dpd_ms * 3u) { h->timer.in_loop = false; h->stop(); break; }
                        std::optional<std::uint64_t> next = h->mux.next_tick_ms(ms);
                        auto clamp = [&](std::uint64_t t) noexcept { if (!next || t < *next) next = t; };
                        if (auto dt = h->dtls.next_timer_ms()) clamp(*dt);
                        if (h->dpd_s > 0) { clamp(std::max(h->last_rx_ms, h->last_dpd_tx_ms) + dpd_ms); if (h->last_rx_ms > 0) clamp(h->last_rx_ms + dpd_ms * 3u); }
                        if (h->keepalive_s > 0) clamp(h->last_tx_ms + ka_ms);
                        h->timer.end_tick(next);
                        if (next) (void)co_await io::timeout(h->timer.wake.wait(), Clock::now() + std::chrono::milliseconds(*next > ms ? (*next - ms) : 1u));
                        else if (auto [ec] = co_await h->timer.wake.wait(); ec) break;
                    }
                    co_return capy::results<>{};
                }

                static auto run(std::shared_ptr<Host> h) -> capy::task<> {
                    struct Guard { Host& host; ~Guard() { host.dtls.close(); host.loop_active = false; } } guard{*h};
                    (void)co_await capy::when_all(rx_loop(h.get()), tx_loop(h.get()), timer_loop(h.get()), dtls_rx_loop(h.get()), dtls_tx_loop(h.get()));
                }

                auto generate_otp_async(Session const& s, Clock::time_point deadline) -> capy::task<std::expected<std::string, std::string>> {
                    for (std::uint32_t backoff_ms = 5u; ; backoff_ms = std::min<std::uint32_t>(backoff_ms * 2u, 50u)) {
                        if (stopped || s.closed || stop_src.stop_requested() || Clock::now() >= deadline) co_return std::unexpected("OTP generation timed out");
                        auto got = profile.try_generate_otp();
                        if (!got) co_return std::unexpected(got.error());
                        if (*got) co_return std::move(**got);
                        auto const step_dl = std::min(deadline, Clock::now() + std::chrono::milliseconds(backoff_ms));
                        if (stopped || s.closed || stop_src.stop_requested()) co_return std::unexpected("OTP generation canceled");
                        (void)co_await net::OperationToken(io::delay(step_dl), stop_src);
                    }
                }

                auto ensure_started(Session& s, DnsSlot& dns, Clock::time_point deadline) -> capy::task<bool> {
                    (void)dns;
                    if (stopped || s.closed || Clock::now() >= deadline) co_return false;
                    if (started) co_return true;
                    while (connecting) {
                        ready_event.clear();
                        auto [ec] = co_await io::timeout(ready_event.wait(), deadline);
                        if (ec || stopped || s.closed || Clock::now() >= deadline) co_return false;
                        if (started) co_return true;
                    }
                    if (stopped) co_return false;
                    connecting = true;
                    struct Fin {
                        Host& h;
                        ~Fin() {
                            if (!h.started) {
                                if (h.dns_gen != 0 && !h.dns_tag.empty()) { endpoints::clear_vpn_dns_if_generation(endpoints::VpnDnsKind::openconnect, h.dns_tag, h.dns_gen, h.profile.dns_config_gen); h.dns_gen = 0; }
                                h.rx_buf.clear(); h.rx_head = 0; h.tx_queue.clear();
                                h.dtls.close();
                                if (h.tls_stream) h.tls_stream->cancel();
                                if (h.conn) h.conn->cancel();
                                h.tls_stream.reset(); h.conn.reset();
                            }
                            h.connecting = false; h.ready_event.set();
                        }
                    } fin{*this};

                    std::string cookie = profile.initial_cookie, cstp_req, dtls_secret_hex;
                    connected_peers.clear(); resolved_peers.clear();
                    std::array<std::uint8_t, 48> dtls_secret{};
                    StrWipe w1{cookie}, w2{cstp_req}, w3{dtls_secret_hex};
                    struct SecWipe {
                        std::array<std::uint8_t, 48>& sec;
                        ~SecWipe() { crypto::cleanse(std::span<std::uint8_t>(sec)); }
                    } w4{dtls_secret};

                    if (cookie.empty()) {
                        bool sent_primary_pw = false;
                        endpoints::AuthFormHints last_hints{};
                        std::string opaque;
                        for (int step = 0; step < 4 && cookie.empty(); ++step) {
                            bool const init_only = (step == 0);
                            openconnect::AuthRequest req{profile.cfg.username, profile.password, profile.cfg.group, opaque,
                                profile.cfg.user_agent, profile.has_client_cert, profile.client_cert_fp_hex};
                            std::string otp_code; StrWipe otp_wipe{otp_code};
                            bool const has_otp = profile.otp && profile.otp->active();
                            bool const send_otp_as_pw = !init_only && has_otp && !last_hints.has_secondary_password && !last_hints.has_answer &&
                                (profile.password.empty() || last_hints.looks_like_otp_prompt || sent_primary_pw);
                            if (!init_only && sent_primary_pw && !send_otp_as_pw &&
                                !last_hints.has_secondary_password && !last_hints.has_answer)
                                co_return false;
                            if (!init_only && has_otp && (send_otp_as_pw || last_hints.has_secondary_password || last_hints.has_answer)) {
                                auto gen = co_await generate_otp_async(s, deadline);
                                if (!gen) co_return false;
                                otp_code = std::move(*gen);
                                if (send_otp_as_pw) req.password = otp_code;
                            }
                            std::string wire_req = (!init_only && !otp_code.empty() && (last_hints.has_secondary_password || last_hints.has_answer))
                                ? endpoints::build_otp_http_auth_request(profile.cfg.server_name, req, otp_code, last_hints)
                                : openconnect::build_http_auth_request(profile.cfg.server_name, req, init_only);
                            StrWipe wire_wipe{wire_req};
                            if (!init_only && !profile.password.empty() && !send_otp_as_pw) sent_primary_pw = true;
                            auto res = co_await authenticate_wire(s, wire_req, deadline);
                            if (!res) co_return false;
                            if (res->parsed.authenticated) { cookie = std::move(res->parsed.cookie); break; }
                            if (!res->parsed.needs_auth_reply) co_return false;
                            opaque = std::move(res->parsed.opaque);
                            last_hints = res->hints;
                        }
                        if (cookie.empty()) co_return false;
                    }

                    if (!co_await open_tls(s, conn_session, conn, tls_stream, deadline)) co_return false;
                    resolved_peers = connected_peers;
                    if (connected_peer.port != 0 && !std::ranges::contains(resolved_peers, connected_peer)) resolved_peers.push_back(connected_peer);
                    bool const try_dtls = profile.cfg.dtls && !via;
                    if (try_dtls) {
                        if (!platform::secure_random(std::as_writable_bytes(std::span{dtls_secret}))) co_return false;
                        dtls_secret_hex = hex_encode(dtls_secret);
                    }
                    cstp_req = openconnect::build_cstp_connect_headers(
                        profile.cfg.server_name, cookie, profile.cfg.l3.mtu,
                        dtls_secret_hex, profile.cfg.user_agent, false);
                    if (!co_await tls_stream->send(std::span(reinterpret_cast<std::uint8_t const*>(cstp_req.data()), cstp_req.size()), deadline))
                        co_return false;

                    std::string hdrs;
                    std::array<std::uint8_t, 4096> buf{};
                    std::size_t hdr_end = std::string::npos;
                    while (hdrs.size() < 16384) {
                        auto r = co_await tls_stream->read(buf, deadline);
                        if (!r || *r == 0) co_return false;
                        hdrs.append(reinterpret_cast<char const*>(buf.data()), *r);
                        if (auto p = hdrs.find("\r\n\r\n"); p != hdrs.npos) { hdr_end = p + 4; break; }
                    }
                    if (hdr_end == std::string::npos) co_return false;
                    std::vector<std::uint8_t> pending_rx;
                    if (hdr_end < hdrs.size()) {
                        pending_rx.assign(reinterpret_cast<std::uint8_t const*>(hdrs.data() + hdr_end),
                                          reinterpret_cast<std::uint8_t const*>(hdrs.data() + hdrs.size()));
                    }
                    auto raw_hdrs = std::string_view(hdrs).substr(0, hdr_end);
                    auto parsed = openconnect::parse_cstp_connect_headers(raw_hdrs);
                    if (!parsed) co_return false;

                    L3Endpoint ep_l3{profile.cfg.has_v4, profile.cfg.local_v4, profile.cfg.has_v6, profile.cfg.local_v6, profile.cfg.l3.mtu};
                    bool pushed_v4 = false, pushed_v6 = false;
                    if (!parsed->ipv4_address.empty())
                        if (auto ip4 = platform::parse_ip_address(parsed->ipv4_address); ip4 && ip4->size == 4) {
                            ep_l3.has_v4 = true; pushed_v4 = true; std::ranges::copy(ip4->view(), ep_l3.local_v4.begin());
                        }
                    if (!parsed->ipv6_address.empty())
                        if (auto ip6 = platform::parse_ip_address(parsed->ipv6_address); ip6 && ip6->size == 16) {
                            ep_l3.has_v6 = true; pushed_v6 = true; std::ranges::copy(ip6->view(), ep_l3.local_v6.begin());
                        }
                    if (parsed->has_mtu) ep_l3.mtu = parsed->mtu;
                    auto search_domains = oc_detail::extract_cstp_search_domains(raw_hdrs);

                    bool dtls_started = false;
                    if (profile.cfg.dtls) {
                        dtls_started = !via && !parsed->dtls_session_id.empty() &&
                            dtls.start(context, connected_peer, *parsed, dtls_secret, options.binding,
                                       profile.cfg.dtls_fallback, oc_now_ms(), deadline);
                        if (!dtls_started && !profile.cfg.dtls_fallback) co_return false;
                        if (dtls_started && !profile.cfg.dtls_fallback &&
                            !co_await dtls.await_handshake(oc_session, deadline, [&] { return stopped || s.closed; }))
                            co_return false;
                    }
                    mux.set_endpoint(ep_l3); dpd_s = parsed->dpd_s; keepalive_s = parsed->keepalive_s;
                    if (raw_l3.on_network_update) {
                        endpoints::RawIpNetworkSpec spec{.interface_name = profile.cfg.l3.interface_name, .mtu = ep_l3.mtu};
                        for (auto const& dp : connected_peers)
                            if (auto outer = raw_l3_detail::udp_host_cidr(dp); !outer.empty() && !std::ranges::contains(spec.exclude_routes, outer))
                                spec.exclude_routes.push_back(std::move(outer));
                        if (auto outer = raw_l3_detail::udp_host_cidr(connected_peer); !outer.empty() && !std::ranges::contains(spec.exclude_routes, outer))
                            spec.exclude_routes.push_back(std::move(outer));
                        std::uint8_t v4_pfx = pushed_v4 ? std::uint8_t{32} : profile.cfg.local_v4_prefix;
                        if (pushed_v4 && !parsed->ipv4_netmask.empty()) {
                            if (auto nm = platform::parse_ip_address(parsed->ipv4_netmask); nm && nm->size == 4) {
                                auto mb = nm->view();
                                std::uint32_t const m = (std::uint32_t(mb[0]) << 24) | (std::uint32_t(mb[1]) << 16) |
                                    (std::uint32_t(mb[2]) << 8) | mb[3];
                                std::uint32_t const inv = ~m;
                                if ((inv & (inv + 1u)) == 0u) v4_pfx = static_cast<std::uint8_t>(std::popcount(m));
                            }
                        }
                        std::uint8_t const v6_pfx = pushed_v6 ? (parsed->has_ipv6_prefix ? parsed->ipv6_prefix : std::uint8_t{128})
                                                              : profile.cfg.local_v6_prefix;
                        std::string v4, v6;
                        raw_l3_detail::format_l3_addresses(v4, v6, ep_l3.has_v4, ep_l3.local_v4, ep_l3.has_v6, ep_l3.local_v6, v4_pfx, v6_pfx);
                        if (!v4.empty()) spec.addresses.push_back(v4); if (!v6.empty()) spec.addresses.push_back(v6);
                        raw_l3_detail::extract_cstp_split_routes(raw_hdrs, spec);
                        if (!spec.addresses.empty()) raw_l3.on_network_update(spec);
                    }
                    rx_buf = std::move(pending_rx); rx_head = 0;
                    oc_session.on_connected(dtls_started);
                    last_tx_ms = last_rx_ms = last_dpd_tx_ms = oc_now_ms(); loop_active = true;
                    try {
                        auto keep = shared_from_this();
                        capy::run_async(context.get_executor(), []() noexcept {}, [keep](std::exception_ptr) noexcept { keep->stop(); })(run(keep));
                    } catch (...) { loop_active = false; stop(); co_return false; }
                    if (!stopped && !dns_tag.empty() && (!parsed->dns_servers.empty() || !search_domains.empty())) {
                        bool const is_default = search_domains.empty();
                        dns_gen = endpoints::publish_vpn_dns(endpoints::VpnDnsKind::openconnect, dns_tag, parsed->dns_servers, std::move(search_domains), is_default, profile.dns_config_gen, &context);
                    }
                    started = !stopped; co_return started;
                }

                auto stop() noexcept -> void {
                    if (stopped) return;
                    stopped = true; stop_src.request_stop(); ready_event.set(); tx_event.set(); timer.wake_unconditional();
                    mux.reset_flows(); dtls.cancel();
                    if (dns_gen != 0 && !dns_tag.empty()) { endpoints::clear_vpn_dns_if_generation(endpoints::VpnDnsKind::openconnect, dns_tag, dns_gen, profile.dns_config_gen); dns_gen = 0; }
                    if (tls_stream) tls_stream->cancel();
                    if (conn) conn->cancel();
                    if (conn_session) conn_session->close();
                }
            };

            WorkerEpoch hosts_epoch{};
            std::mutex mutex;
            containers::FlatHashMap<io::io_context*, std::shared_ptr<Host>> hosts;
            std::vector<std::pair<io::io_context*, std::shared_ptr<Host>>> retired;
            containers::FlatHashSet<io::io_context*> stopped_contexts;

            ~OpenConnectProfile() {
                auto wipe = [](std::string& s) { if (!s.empty()) crypto::cleanse(std::span<std::uint8_t>(reinterpret_cast<std::uint8_t*>(s.data()), s.size())); };
                wipe(password); wipe(initial_cookie);
            }

            auto get_host(io::io_context& ctx, platform::TcpSocketOptions const& opts, TunnelFactory const* via) -> std::shared_ptr<Host> {
                return l3_detail::get_or_create_l3_host<Host>(*this, ctx, [&] {
                    return std::make_shared<Host>(ctx, *this, opts, via);
                });
            }
        };
        using l3_detail::L3Tunnel; using OpenConnectTunnel = L3Tunnel<OpenConnectProfile::Host>;
        auto build_oc_profile(config::OpenConnectEndpoint const& cfg, std::uint64_t dns_gen) -> std::expected<std::shared_ptr<OpenConnectProfile>, std::string> {
            auto loaded = oc_detail::load_openconnect_secrets(cfg);
            if (!loaded) return std::unexpected(loaded.error());
            auto profile = std::make_shared<OpenConnectProfile>(cfg, std::move(loaded->tls), std::move(loaded->password),
                std::move(loaded->cookie), std::move(loaded->client_cert_fp_hex), loaded->has_client_cert, std::move(loaded->otp));
            profile->dns_config_gen = dns_gen; return profile;
        }
    }
#ifdef NEXUS_PROTOCOL_MODULES
#define make_openconnect_factory nx_openconnect
#endif
    auto make_openconnect_factory(config::OpenConnectEndpoint const& cfg) -> std::expected<TunnelFactory, std::string> {
        auto built = build_oc_profile(cfg, endpoints::current_vpn_dns_config_generation());
        if (!built) return std::unexpected(built.error());
        auto profile = std::move(*built);
        TunnelFactory factory{
            [profile](Session& s, io::io_context& ctx, bool rl, TcpSocketOptions const* lower) -> pro::proxy<TunnelFacade> {
                auto h = profile->get_host(ctx, lower ? *lower : profile->cfg.tcp_options, nullptr);
                return h ? pro::make_proxy<TunnelFacade, OpenConnectTunnel>(s, std::move(h), profile->cfg.connect_timeout_ms, rl) : pro::proxy<TunnelFacade>{};
            }, cfg.connect_timeout_ms,
            [profile](Session& s, io::io_context& ctx, TunnelFactory const& lower, bool rl) -> pro::proxy<TunnelFacade> {
                auto h = profile->get_host(ctx, platform::TcpSocketOptions{}, &lower);
                return h ? pro::make_proxy<TunnelFacade, OpenConnectTunnel>(s, std::move(h), profile->cfg.connect_timeout_ms, rl) : pro::proxy<TunnelFacade>{};
            }, std::nullopt, cfg.tcp_options.configured()};
        l3_detail::attach_l3_factory_lifecycle(factory, profile); return factory;
    }
    namespace endpoints {
#ifdef NEXUS_PROTOCOL_MODULES
#define make_openconnect_raw_l3 nx_openconnect_raw
#endif
        auto make_openconnect_raw_l3(config::OpenConnectEndpoint const& cfg, std::uint64_t config_generation, RawL3Callbacks callbacks) -> std::expected<RawL3Session, std::string> {
            if (cfg.l3.on_demand) return std::unexpected("OpenConnect system #true TUN does not support on-demand");
            auto built = build_oc_profile(cfg, config_generation); if (!built) return std::unexpected(built.error());
            auto net_seed = [](OpenConnectProfile::Host&) {};
            return RawL3Session(std::make_unique<raw_l3_detail::RawL3Runner<OpenConnectProfile, OpenConnectProfile::Host, decltype(net_seed), platform::TcpSocketOptions>>(
                std::move(*built), std::move(callbacks), cfg.tcp_options, cfg.connect_timeout_ms, net_seed));
        }
    }
}
