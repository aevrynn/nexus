// Event-driven OpenConnect DTLS 1.2 UDP transport + automatic CSTP fallback helper.
export module relay:openconnect_dtls;
import std;
import capy;
import corosio;
import platform.socket_fast_io;
import platform.socket_options;
import net.udp_connect;
import net.udp_socket;
import openconnect.types;
import openconnect.cstp;
import openconnect.dtls;
import relay.endpoints.vpn_dns_registry;
import :types;

export namespace relay::oc_detail {
    namespace io = ::corosio;

    inline auto oc_now_ms() noexcept -> std::uint64_t {
        return static_cast<std::uint64_t>(
            std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now().time_since_epoch()).count());
    }

    inline auto extract_cstp_search_domains(std::string_view raw_headers) -> std::vector<std::string> {
        std::vector<std::string> domains;
        auto eq_ci = [](std::string_view a, std::string_view b) noexcept {
            if (a.size() != b.size()) return false;
            for (std::size_t i = 0; i < a.size(); ++i) {
                auto ca = static_cast<unsigned char>(a[i]), cb = static_cast<unsigned char>(b[i]);
                if (ca >= 'A' && ca <= 'Z') ca = static_cast<unsigned char>(ca - 'A' + 'a');
                if (cb >= 'A' && cb <= 'Z') cb = static_cast<unsigned char>(cb - 'A' + 'a');
                if (ca != cb) return false;
            }
            return true;
        };
        auto trim = [](std::string_view s) noexcept {
            while (!s.empty() && (s.front() == ' ' || s.front() == '\t' || s.front() == '\r')) s.remove_prefix(1);
            while (!s.empty() && (s.back() == ' ' || s.back() == '\t' || s.back() == '\r')) s.remove_suffix(1);
            return s;
        };
        std::size_t pos = 0;
        while (pos < raw_headers.size()) {
            auto nl = raw_headers.find('\n', pos);
            auto line = (nl == raw_headers.npos) ? raw_headers.substr(pos) : raw_headers.substr(pos, nl - pos);
            pos = (nl == raw_headers.npos) ? raw_headers.size() : nl + 1;
            auto colon = line.find(':');
            if (colon == line.npos) continue;
            auto k = trim(line.substr(0, colon));
            auto v = trim(line.substr(colon + 1));
            if (v.empty()) continue;
            if (eq_ci(k, "X-CSTP-Default-Domain") || eq_ci(k, "X-CSTP-Split-DNS")) {
                std::size_t dp = 0;
                while (dp < v.size()) {
                    auto sep = v.find_first_of(", \t", dp);
                    auto tok = trim(sep == v.npos ? v.substr(dp) : v.substr(dp, sep - dp));
                    dp = sep == v.npos ? v.size() : sep + 1;
                    if (!tok.empty() && !std::ranges::contains(domains, std::string(tok)))
                        domains.emplace_back(tok);
                }
            }
        }
        return domains;
    }

    inline auto decode_session_id(std::string_view text) -> std::vector<std::uint8_t> {
        if (text.size() >= 2 && (text.size() % 2) == 0) {
            std::vector<std::uint8_t> hex;
            hex.reserve(text.size() / 2);
            bool all_hex = true;
            for (std::size_t i = 0; i < text.size(); i += 2) {
                unsigned v = 0;
                auto [end, ec] = std::from_chars(text.data() + i, text.data() + i + 2, v, 16);
                if (ec != std::errc{} || end != text.data() + i + 2) { all_hex = false; break; }
                hex.push_back(static_cast<std::uint8_t>(v));
            }
            if (all_hex && !hex.empty()) return hex;
        }
        return std::vector<std::uint8_t>(text.begin(), text.end());
    }

    inline auto to_corosio_endpoint(net::UdpEndpoint const& peer) noexcept -> io::endpoint {
        if (peer.family == 4) {
            io::ipv4_address::bytes_type b{peer.address[0], peer.address[1], peer.address[2], peer.address[3]};
            return io::endpoint(io::ipv4_address(b), peer.port);
        }
        io::ipv6_address::bytes_type b{};
        std::ranges::copy(peer.address, b.begin());
        return io::endpoint(io::ipv6_address(b), peer.port);
    }

    inline auto oc_endpoints_match(io::endpoint const& a, io::endpoint const& b) noexcept -> bool {
        if (a.port() != b.port()) return false;
        if (a == b) return true;
        auto v4_of = [](io::endpoint const& e) noexcept -> std::optional<std::array<std::uint8_t, 4>> {
            if (e.address().is_v4()) {
                auto x = e.address().to_v4().to_bytes();
                return std::array<std::uint8_t, 4>{x[0], x[1], x[2], x[3]};
            }
            auto x = e.address().to_v6().to_bytes();
            for (std::size_t i = 0; i < 10; ++i) if (x[i] != 0) return std::nullopt;
            if (x[10] == 0xff && x[11] == 0xff) return std::array<std::uint8_t, 4>{x[12], x[13], x[14], x[15]};
            return std::nullopt;
        };
        auto a4 = v4_of(a), b4 = v4_of(b);
        return a4 && b4 && *a4 == *b4;
    }

    [[nodiscard]] inline auto is_tcp_psh_packet(std::span<std::uint8_t const> pkt) noexcept -> bool {
        if (pkt.size() < 40) return false;
        auto const ver = pkt[0] >> 4;
        if (ver == 4) {
            if (pkt[9] != 6) return false;
            std::size_t const ihl = static_cast<std::size_t>(pkt[0] & 0x0fu) * 4u;
            return ihl >= 20 && ihl + 14 <= pkt.size() && (pkt[ihl + 13] & 0x08u) != 0;
        }
        return ver == 6 && pkt.size() >= 60 && pkt[6] == 6 && (pkt[53] & 0x08u) != 0;
    }

    struct OcArmedTimer {
        capy::async_event wake;
        std::optional<std::uint64_t> armed_ms;
        bool pending = false;
        bool in_loop = false;

        auto begin_tick() noexcept -> void { wake.clear(); pending = false; armed_ms.reset(); in_loop = true; }
        auto end_tick(std::optional<std::uint64_t> next) noexcept -> void { in_loop = false; armed_ms = next; }
        auto wake_unconditional() noexcept -> void { wake.set(); }
        auto maybe_wake(bool force, std::optional<std::uint64_t> dl) noexcept -> void {
            if (in_loop || pending) return;
            if (force || (dl && (!armed_ms || *dl < *armed_ms))) { pending = true; wake.set(); }
        }
    };

    struct DtlsChannel {
        enum class TxEnqueueStatus : std::uint8_t { sent_sync, queued, failed };
        struct TxItem {
            std::vector<std::uint8_t> pkt;
            std::uint64_t final_flight_gen = 0;
        };

        std::optional<io::udp_socket> udp;
        io::endpoint target{};
        platform::SocketPeer target_sock_peer{};
        openconnect::DtlsTransport dtls;
        openconnect::DtlsFallbackController fallback;
        std::vector<std::uint8_t> client_hello_wire;
        std::vector<std::vector<std::uint8_t>> final_flight;
        std::vector<std::uint8_t> tx_scratch, rx_scratch;
        std::vector<openconnect::CstpFrameSlice> rx_slices;
        std::deque<TxItem> tx_queue;
        capy::async_event tx_event;
        std::uint64_t handshake_start_ms = 0;
        std::uint64_t handshake_timeout_ms = 5000;
        std::uint64_t dpd_interval_ms = 30000;
        std::uint64_t last_ch_tx_ms = 0;
        std::uint64_t last_final_flight_tx_ms = 0;
        std::uint64_t final_flight_until_ms = 0;
        std::uint64_t final_flight_gen = 0;
        std::size_t final_flight_pending = 0;
        std::uint64_t last_rx_ms = 0;
        std::uint64_t last_dpd_tx_ms = 0;
        bool enabled = false;
        bool allow_fallback = true;
        bool failed_hard = false;
        bool tx_in_flight = false;
        bool final_flight_sent = false;
        bool final_flight_attempt_failed = false;

        [[nodiscard]] auto established() const noexcept -> bool {
            return enabled && udp.has_value() && dtls.established() && final_flight_sent;
        }
        [[nodiscard]] auto may_send_cstp_data() const noexcept -> bool { return allow_fallback; }

        auto mark_final_flight_sent(std::uint64_t now_ms) noexcept -> void {
            if (!final_flight_sent) {
                final_flight_sent = true;
                fallback.on_established(now_ms);
                last_rx_ms = last_dpd_tx_ms = now_ms;
            }
            final_flight_until_ms = now_ms + handshake_timeout_ms;
        }

        auto on_final_flight_packet_sent(std::uint64_t gen, bool ok, std::uint64_t now_ms) noexcept -> bool {
            if (!enabled || !dtls.established() || gen == 0 || gen != final_flight_gen) return false;
            if (final_flight_pending > 0) --final_flight_pending;
            if (!ok) { final_flight_attempt_failed = true; return true; }
            if (final_flight_pending == 0 && !final_flight_attempt_failed) { mark_final_flight_sent(now_ms); return true; }
            return false;
        }

        auto enqueue_tx_item(std::vector<std::uint8_t> pkt, std::uint64_t ff_gen = 0) -> TxEnqueueStatus {
            if (!enabled || !udp) return TxEnqueueStatus::failed;
            if (tx_queue.empty() && !tx_in_flight && udp->is_open() && platform::has_nonblock_udp_sendto()) {
                auto const r = platform::try_sendto_nonblock(
                    platform::to_socket_handle(udp->native_handle()), target_sock_peer, std::as_bytes(std::span(pkt)));
                if (r.status == platform::FastIoStatus::ok) return TxEnqueueStatus::sent_sync;
                if (r.status == platform::FastIoStatus::error) return TxEnqueueStatus::failed;
            }
            if (tx_queue.size() >= 256) return TxEnqueueStatus::failed;
            tx_queue.push_back(TxItem{std::move(pkt), ff_gen});
            tx_event.set();
            return TxEnqueueStatus::queued;
        }

        auto enqueue_tx(std::vector<std::uint8_t> pkt) -> bool {
            return enqueue_tx_item(std::move(pkt), 0) != TxEnqueueStatus::failed;
        }

        auto enqueue_final_flight(std::vector<std::vector<std::uint8_t>> const& pkts, openconnect::Session& sess,
                                  std::uint64_t now_ms) -> bool {
            if (!enabled || !udp || pkts.empty()) return false;
            ++final_flight_gen;
            auto const gen = final_flight_gen;
            final_flight_pending = 0; final_flight_attempt_failed = false;
            last_final_flight_tx_ms = now_ms;
            for (auto const& p : pkts) {
                auto const st = enqueue_tx_item(p, gen);
                if (st == TxEnqueueStatus::queued) ++final_flight_pending;
                else if (st == TxEnqueueStatus::failed) {
                    final_flight_attempt_failed = true;
                    if (fallback.on_transport_error(sess) == openconnect::FallbackAction::fallback_to_cstp) {
                        failed_hard = !allow_fallback; cancel(); return false;
                    }
                }
            }
            if (!final_flight_attempt_failed && final_flight_pending == 0) mark_final_flight_sent(now_ms);
            return true;
        }

        auto start(io::io_context& ctx, net::UdpEndpoint const& peer, openconnect::AuthResult const& parsed,
                   std::array<std::uint8_t, 48> const& secret, platform::SocketBinding const& binding,
                   bool allow_fb, std::uint64_t now_ms, Clock::time_point dl) -> bool {
            close();
            allow_fallback = allow_fb;
            failed_hard = false;
            if (!peer.family || !peer.port || parsed.dtls_session_id.empty() ||
                parsed.dtls_version != openconnect::DtlsVersion::dtls1_2)
                return false;
            auto target_peer = peer;
            if (parsed.dtls_port) target_peer.port = parsed.dtls_port;
            target = to_corosio_endpoint(target_peer);
            target_sock_peer = endpoints::to_socket_peer(target);

            udp.emplace(ctx);
            if (net::prepare_udp_socket(*udp, target, binding.configured() ? &binding : nullptr, dl)) {
                close();
                return false;
            }
            auto parsed_cipher = parsed.dtls_cipher.empty()
                ? std::optional<openconnect::DtlsCipher>{openconnect::DtlsCipher::aes_256_gcm}
                : openconnect::parse_dtls_cipher_name(parsed.dtls_cipher);
            if (!parsed_cipher) { close(); return false; }
            openconnect::DtlsConfig cfg{};
            cfg.version = openconnect::DtlsVersion::dtls1_2;
            cfg.cipher = *parsed_cipher;
            cfg.server_role = false;
            cfg.session_id = decode_session_id(parsed.dtls_session_id);
            cfg.master_secret = secret;
            cfg.mtu = parsed.dtls_mtu ? parsed.dtls_mtu : parsed.mtu;
            if (!dtls.init(cfg)) { close(); return false; }

            auto ch = dtls.build_client_hello();
            if (!ch) { close(); return false; }
            auto sent = platform::send_raw_datagram(
                platform::to_socket_handle(udp->native_handle()), endpoints::to_socket_peer(target),
                std::as_bytes(std::span(*ch)));
            if (sent.status == platform::FastIoStatus::error) { close(); return false; }
            client_hello_wire = std::move(*ch);
            handshake_start_ms = last_ch_tx_ms = last_rx_ms = last_dpd_tx_ms = now_ms;
            handshake_timeout_ms = 5000;
            auto dpd_s = parsed.dtls_dpd_s ? parsed.dtls_dpd_s : parsed.dpd_s;
            dpd_interval_ms = static_cast<std::uint64_t>(dpd_s ? dpd_s : 30u) * 1000u;
            fallback = openconnect::DtlsFallbackController(handshake_timeout_ms, dpd_interval_ms);
            fallback.begin_handshake(now_ms);
            enabled = true;
            return true;
        }

        template<class CancelFn>
        auto await_handshake(openconnect::Session& sess, Clock::time_point dl, CancelFn&& cancelled) -> capy::task<bool> {
            std::array<std::uint8_t, 4096> buf{};
            auto send_flight = [&](std::vector<std::vector<std::uint8_t>> const& pkts, std::uint64_t ts) -> capy::task<int> {
                bool all_sent = true;
                for (auto const& pkt : pkts) {
                    auto [sec, sent] = co_await udp->send_to(capy::const_buffer(pkt.data(), pkt.size()), target);
                    if (sec || sent != pkt.size()) {
                        all_sent = false;
                        if (fallback.on_transport_error(sess) == openconnect::FallbackAction::fallback_to_cstp) {
                            failed_hard = !allow_fallback; close(); co_return -1;
                        }
                    }
                }
                last_final_flight_tx_ms = ts;
                co_return all_sent ? 1 : 0;
            };
            while (enabled && udp && !established() && !failed_hard && !cancelled() && Clock::now() < dl) {
                auto const now = oc_now_ms();
                auto const next_rtx = (dtls.established() ? last_final_flight_tx_ms : last_ch_tx_ms) + 250u;
                auto const next_ms = std::min(next_rtx, handshake_start_ms + handshake_timeout_ms);
                auto const step_dl = std::min(dl, Clock::now() + std::chrono::milliseconds(next_ms > now ? (next_ms - now) : 1u));
                io::endpoint src{};
                auto [ec, n] = co_await io::timeout(udp->recv_from(capy::mutable_buffer(buf.data(), buf.size()), src), step_dl);
                auto const after_ms = oc_now_ms();
                if (!ec && n > 0 && oc_endpoints_match(src, target)) {
                    auto out = dtls.on_handshake_datagram(std::span(buf).first(n));
                    if (!out) { (void)fallback.on_invalid_datagram(); }
                    else {
                        if (dtls.client_hello_acked()) client_hello_wire.clear();
                        if (dtls.established() && !out->empty()) final_flight = *out;
                        if (!out->empty()) {
                            int const sr = co_await send_flight(*out, after_ms);
                            if (sr < 0) co_return false;
                            if (dtls.established() && sr > 0) {
                                final_flight_sent = true;
                                final_flight_until_ms = after_ms + handshake_timeout_ms;
                                fallback.on_established(after_ms);
                                last_rx_ms = last_dpd_tx_ms = after_ms;
                                co_return true;
                            }
                        }
                    }
                } else if (ec && ec != capy::cond::timeout) {
                    if (fallback.on_transport_error(sess) == openconnect::FallbackAction::fallback_to_cstp) {
                        failed_hard = !allow_fallback; close(); co_return false;
                    }
                }
                if (!dtls.established() && !client_hello_wire.empty() && after_ms >= last_ch_tx_ms + 250u) {
                    auto [sec, sent] = co_await udp->send_to(capy::const_buffer(client_hello_wire.data(), client_hello_wire.size()), target);
                    (void)sent; last_ch_tx_ms = after_ms;
                    if (sec && fallback.on_transport_error(sess) == openconnect::FallbackAction::fallback_to_cstp) {
                        failed_hard = !allow_fallback; close(); co_return false;
                    }
                } else if (dtls.established() && !final_flight_sent && !final_flight.empty() && after_ms >= last_final_flight_tx_ms + 250u) {
                    int const sr = co_await send_flight(final_flight, after_ms);
                    if (sr < 0) co_return false;
                    if (sr > 0) {
                        final_flight_sent = true; final_flight_until_ms = after_ms + handshake_timeout_ms;
                        fallback.on_established(after_ms); last_rx_ms = last_dpd_tx_ms = after_ms; co_return true;
                    }
                }
                if (fallback.poll(after_ms, sess) == openconnect::FallbackAction::fallback_to_cstp) {
                    failed_hard = !allow_fallback; close(); co_return false;
                }
            }
            if (!established()) { if (!allow_fallback) failed_hard = true; close(); co_return false; }
            co_return true;
        }

        auto enqueue_tx_span(std::span<std::uint8_t const> pkt) -> bool {
            if (!enabled || !udp) return false;
            if (tx_queue.empty() && !tx_in_flight && udp->is_open() && platform::has_nonblock_udp_sendto()) {
                auto const r = platform::try_sendto_nonblock(
                    platform::to_socket_handle(udp->native_handle()), target_sock_peer, std::as_bytes(pkt));
                if (r.status == platform::FastIoStatus::ok) return true;
                if (r.status == platform::FastIoStatus::error) return false;
            }
            if (tx_queue.size() >= 256) return false;
            tx_queue.push_back(TxItem{std::vector<std::uint8_t>(pkt.begin(), pkt.end()), 0});
            tx_event.set();
            return true;
        }

        auto send_data(std::span<std::uint8_t const> ip_pkt, openconnect::Session& sess) -> bool {
            if (!established()) return false;
            if (!dtls.seal_tunnel_frame_into(tx_scratch, openconnect::CstpType::data, ip_pkt) ||
                !enqueue_tx_span(tx_scratch)) {
                if (fallback.on_transport_error(sess) == openconnect::FallbackAction::fallback_to_cstp) {
                    failed_hard = !allow_fallback; cancel();
                }
                return false;
            }
            return true;
        }

        template<class OnData>
        auto on_datagram(std::span<std::uint8_t const> dg, openconnect::Session& sess,
                         std::uint64_t now_ms, OnData&& on_data) -> bool {
            if (!enabled || !udp) return false;
            if (!dtls.established()) {
                auto out = dtls.on_handshake_datagram(dg);
                if (!out) { (void)fallback.on_invalid_datagram(); return false; }
                if (dtls.client_hello_acked()) client_hello_wire.clear();
                if (dtls.established()) {
                    if (!out->empty()) {
                        final_flight = *out;
                        final_flight_until_ms = now_ms + handshake_timeout_ms;
                        (void)enqueue_final_flight(*out, sess, now_ms);
                    }
                } else {
                    for (auto const& p : *out) (void)enqueue_tx(p);
                }
                return true;
            }
            if (!dg.empty() && (dg[0] == 20u || dg[0] == 22u)) {
                if (final_flight.empty() || now_ms >= final_flight_until_ms) {
                    (void)fallback.on_invalid_datagram(); return false;
                }
                auto out = dtls.on_handshake_datagram(dg);
                if (!out) { (void)fallback.on_invalid_datagram(); return false; }
                if (!out->empty()) (void)enqueue_final_flight(*out, sess, now_ms);
                return true;
            }
            if (!dtls.open_tunnel_frames_into(dg, rx_scratch, rx_slices)) { (void)fallback.on_invalid_datagram(); return false; }
            final_flight.clear(); final_flight_pending = 0; final_flight_attempt_failed = false;
            if (!final_flight_sent) { final_flight_sent = true; fallback.on_established(now_ms); }
            for (auto const& slice : rx_slices) {
                auto payload = std::span<std::uint8_t const>(rx_scratch).subspan(slice.offset, slice.length);
                if (slice.type == openconnect::CstpType::data) {
                    fallback.on_rx_valid(now_ms); last_rx_ms = now_ms; on_data(payload);
                } else if (slice.type == openconnect::CstpType::dpd_req) {
                    fallback.on_rx_valid(now_ms); last_rx_ms = now_ms;
                    if (dtls.seal_tunnel_frame_into(tx_scratch, openconnect::CstpType::dpd_resp, payload))
                        (void)enqueue_tx_span(tx_scratch);
                } else if (slice.type == openconnect::CstpType::dpd_resp) {
                    fallback.on_dpd_response(now_ms); last_rx_ms = now_ms;
                } else if (slice.type == openconnect::CstpType::keepalive) {
                    fallback.on_rx_valid(now_ms); last_rx_ms = now_ms;
                } else if (slice.type == openconnect::CstpType::disconnect) {
                    sess.fallback_to_cstp(); failed_hard = !allow_fallback; cancel(); break;
                }
            }
            return true;
        }

        auto tick(openconnect::Session& sess, std::uint64_t now_ms) -> void {
            if (!enabled || !udp) return;
            if (!dtls.established() && !client_hello_wire.empty() && now_ms >= last_ch_tx_ms + 250u) {
                (void)enqueue_tx(client_hello_wire); last_ch_tx_ms = now_ms;
            } else if (dtls.established() && !final_flight_sent && !final_flight.empty() &&
                       now_ms >= last_final_flight_tx_ms + 250u &&
                       (final_flight_pending == 0 || final_flight_attempt_failed)) {
                (void)enqueue_final_flight(final_flight, sess, now_ms);
            } else if (dtls.established() && final_flight_sent && !final_flight.empty() && now_ms >= final_flight_until_ms) {
                final_flight.clear(); dtls.clear_final_flight();
            }
            auto act = fallback.poll(now_ms, sess);
            if (act == openconnect::FallbackAction::send_dpd_req && established()) {
                last_dpd_tx_ms = now_ms;
                if (auto req = dtls.seal_tunnel_frame(openconnect::CstpType::dpd_req, {})) (void)enqueue_tx(std::move(*req));
            } else if (act == openconnect::FallbackAction::fallback_to_cstp) {
                failed_hard = !allow_fallback; cancel();
            }
        }

        [[nodiscard]] auto next_timer_ms() const noexcept -> std::optional<std::uint64_t> {
            if (!enabled || !udp) return std::nullopt;
            if (!established()) {
                if (dtls.established() && final_flight_pending > 0 && !final_flight_attempt_failed)
                    return handshake_start_ms + handshake_timeout_ms;
                auto const base = dtls.established() ? last_final_flight_tx_ms : last_ch_tx_ms;
                return std::min(base + 250u, handshake_start_ms + handshake_timeout_ms);
            }
            std::optional<std::uint64_t> next;
            if (dpd_interval_ms != 0) next = std::max(last_rx_ms, last_dpd_tx_ms) + dpd_interval_ms;
            if (!final_flight.empty() && (!next || final_flight_until_ms < *next)) next = final_flight_until_ms;
            return next;
        }

        auto cancel() noexcept -> void {
            enabled = false; tx_in_flight = false; final_flight_sent = false; final_flight_until_ms = 0;
            final_flight_gen = 0; final_flight_pending = 0; final_flight_attempt_failed = false;
            client_hello_wire.clear(); final_flight.clear(); tx_event.set();
            if (udp) udp->cancel();
        }

        auto close() noexcept -> void {
            enabled = false; tx_in_flight = false; final_flight_sent = false; final_flight_until_ms = 0;
            final_flight_gen = 0; final_flight_pending = 0; final_flight_attempt_failed = false;
            client_hello_wire.clear(); final_flight.clear(); tx_queue.clear(); tx_event.set();
            dtls.reset();
            if (udp) { udp->close(); udp.reset(); }
        }
    };
}
