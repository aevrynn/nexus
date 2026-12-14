// OpenVPN Server Endpoint Host implementation (event-driven Corosio UDP & TCP listeners).
module relay.endpoints.openvpn_server;
import std;
import containers.flat_hash_map;
import config.endpoint_types;
import config.listen_types;
import platform.ip_address;
import platform.linux_random;
import platform.socket_fast_io;
import openvpn.types;
import openvpn.wire;
import openvpn.session;
import relay.listener_options;
import relay.endpoints.vpn_dns_registry;
import relay.endpoints.openvpn_server_pool;
import relay.endpoints.openvpn_server_session;
import capy;
import corosio;

namespace relay::endpoints {
    namespace {
        namespace io = ::corosio;
        using Clock = std::chrono::steady_clock;
        using namespace ovpn_srv_detail;
        constexpr auto kDataV2Op = static_cast<std::uint8_t>(openvpn::Opcode::data_v2);

        auto now_ms() noexcept -> std::uint64_t { return static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now().time_since_epoch()).count()); }
        auto make_ep_key(io::endpoint const& ep) noexcept -> ServerEndpointKey {
            ServerEndpointKey k{.v6 = ep.address().is_v6(), .port = ep.port()};
            if (k.v6) std::ranges::copy(ep.address().to_v6().to_bytes(), k.addr.begin()); else std::ranges::copy(ep.address().to_v4().to_bytes(), k.addr.begin());
            return k;
        }
        auto make_listen_endpoint(config::OpenVpnServerEndpoint const& cfg) -> std::expected<io::endpoint, std::string> {
            auto mk = [&](bool v6, std::span<std::uint8_t const> a) {
                if (v6) { io::ipv6_address::bytes_type b{}; std::copy_n(a.begin(), 16, b.begin()); return io::endpoint(io::ipv6_address(b), cfg.listen_port); }
                io::ipv4_address::bytes_type b{}; std::copy_n(a.begin(), 4, b.begin()); return io::endpoint(io::ipv4_address(b), cfg.listen_port);
            };
            if (std::ranges::all_of(cfg.listen_address, [](std::uint8_t b) { return b == 0; }) && !cfg.listen_host.empty()) {
                auto p = platform::parse_ip_address(cfg.listen_host);
                return p ? std::expected<io::endpoint, std::string>(mk(p->size != 4, p->view())) : std::unexpected("invalid OpenVPN server listen_host");
            }
            return mk(cfg.listen_ipv6, cfg.listen_address);
        }
    }

    OpenVpnServerHost::UdpPeer::UdpPeer(io::endpoint r, ServerSharedConfig const& sh, IpLeasePool& pool, std::uint64_t sid, std::uint64_t ms)
        : remote(r), ep_key(make_ep_key(r)), session(sh, pool, sid, ms) {}

    OpenVpnServerHost::TcpPeer::TcpPeer(io::tcp_socket s, ServerSharedConfig const& sh, IpLeasePool& pool, std::uint64_t sid, std::uint64_t ms)
        : socket(std::move(s)), session(sh, pool, sid, ms) {}
    auto OpenVpnServerHost::TcpPeer::enqueue_framed(std::vector<std::uint8_t> f) -> bool {
        if (closed || draining_tx || tx_queue.size() >= 512) return false;
        tx_queue.push_back(std::move(f)); tx_event.set(); return true;
    }
    auto OpenVpnServerHost::TcpPeer::enqueue_wire(std::span<std::uint8_t const> w) -> bool {
        if (closed || draining_tx || tx_queue.size() >= 512) return false;
        auto f = openvpn::encode_tcp_frame(w); return f && enqueue_framed(std::move(*f));
    }
    auto OpenVpnServerHost::TcpPeer::begin_tx_drain() noexcept -> void {
        if (closed || draining_tx) return;
        draining_tx = true; drain_deadline = Clock::now() + std::chrono::milliseconds(500); tx_event.set(); timer.wake_unconditional();
    }
    auto OpenVpnServerHost::TcpPeer::stop() noexcept -> void {
        if (closed) return;
        closed = true; draining_tx = false; drain_deadline.reset(); tx_event.set(); timer.wake_unconditional(); socket.cancel();
    }

    OpenVpnServerHost::OpenVpnServerHost(io::io_context& ctx, ServerSharedConfig sh, OpenVpnServerCallbacks cb, IpLeasePool p)
        : context_(ctx), shared_(std::move(sh)), callbacks_(std::move(cb)), pool_(std::move(p)), admitting_flag_(!callbacks_.start_paused),
          cross_tx_node_(CrossTxResume{this}, CrossTxDestroy{this}) {}

    OpenVpnServerHost::~OpenVpnServerHost() {
        stopped_flag_.store(true, std::memory_order_release);
        { std::lock_guard lk(cross_tx_mu_); cross_tx_q_.clear(); }
        stop_src_.request_stop();
        if (udp_) { udp_->close(); udp_.reset(); }
        if (acceptor_) { acceptor_->close(); acceptor_.reset(); }
    }

    auto OpenVpnServerHost::record_ctrl_stats(ServerClientSession const& sess, bool est, bool rekey, bool tok, bool exit_n) -> void {
        if (!est && !rekey && !exit_n) return;
        std::lock_guard lock(stats_mutex_);
        if (est) { ++stats_data_.handshakes_completed; if (sess.has_verified_peer_cert()) ++stats_data_.mtls_verified_clients; stats_data_.last_negotiated_cipher = sess.active_cipher(); stats_data_.last_active_key_id = sess.active_key_id(); }
        if (rekey) { ++stats_data_.rekeys_completed; if (tok) ++stats_data_.auth_token_rekeys; stats_data_.last_active_key_id = sess.active_key_id(); }
        if (exit_n) ++stats_data_.exit_notifies_received;
    }
    auto OpenVpnServerHost::record_outcome(ServerClientSession const& sess, SessionOutcome const& out, bool& notified) -> void {
        if (out.rx_ip) data_rx_packets_.fetch_add(1, std::memory_order_relaxed);
        record_ctrl_stats(sess, out.just_established, out.rekey_promoted, out.rekey_used_auth_token, out.received_exit_notify);
        if (out.just_established && !notified) { notified = true; if (callbacks_.on_client_connected) callbacks_.on_client_connected(sess.peer_id(), sess.username(), sess.peer_cert_cn()); }
        if (out.rx_ip && callbacks_.on_client_ip) callbacks_.on_client_ip(sess.peer_id(), *out.rx_ip);
    }
    auto OpenVpnServerHost::record_data_rx(ServerClientSession const& sess, DataRxResult const& dr) -> void {
        if (!dr.rx_ip.empty()) data_rx_packets_.fetch_add(1, std::memory_order_relaxed);
        record_ctrl_stats(sess, false, dr.rekey_promoted, dr.rekey_used_auth_token, dr.received_exit_notify);
        if (!dr.rx_ip.empty() && callbacks_.on_client_ip) callbacks_.on_client_ip(sess.peer_id(), dr.rx_ip);
    }
    auto OpenVpnServerHost::update_active_client_count() -> void { std::lock_guard lock(stats_mutex_); stats_data_.active_clients = udp_by_pid_.size() + tcp_by_pid_.size(); }
    auto OpenVpnServerHost::release_and_notify(ServerClientSession& sess, bool was_notified) -> void {
        auto const pid = sess.peer_id();
        if (auto lease = sess.take_lease()) pool_.release(*lease);
        if (was_notified && pid != 0 && callbacks_.on_client_disconnected) callbacks_.on_client_disconnected(pid);
    }
    auto OpenVpnServerHost::stop_all_tcp_peers() noexcept -> void {
        std::vector<std::shared_ptr<TcpPeer>> peers; peers.reserve(tcp_by_pid_.size() + tcp_pending_.size());
        for (auto const& [pid, p] : tcp_by_pid_) peers.push_back(p);
        for (auto const& p : tcp_pending_) peers.push_back(p);
        for (auto const& p : peers) p->stop();
    }
    auto OpenVpnServerHost::cancel_all_on_executor() noexcept -> void {
        stopped_flag_.store(true, std::memory_order_release); stop_event_.set(); udp_tx_event_.set(); udp_timer_.wake_unconditional();
        if (udp_) udp_->cancel();
        if (acceptor_) acceptor_->cancel();
        stop_all_tcp_peers();
    }
    auto OpenVpnServerHost::endpoint_owned_by_other(ServerEndpointKey const& k, std::shared_ptr<UdpPeer> const& peer) const noexcept -> bool {
        auto it = udp_by_ep_.find(k); auto pit = udp_pending_by_ep_.find(k);
        return (it != udp_by_ep_.end() && it->second != peer) || (pit != udp_pending_by_ep_.end() && pit->second != peer);
    }
    auto OpenVpnServerHost::try_udp_fast_send(io::endpoint const& dst, std::span<std::uint8_t const> pkt) noexcept -> platform::FastIoStatus {
        return (udp_ && udp_->is_open() && platform::has_nonblock_udp_sendto())
            ? platform::try_sendto_nonblock(platform::to_socket_handle(udp_->native_handle()), to_socket_peer(dst), std::as_bytes(pkt)).status
            : platform::FastIoStatus::unsupported;
    }
    auto OpenVpnServerHost::enqueue_udp_tx(io::endpoint const& dst, std::vector<std::uint8_t> pkt) -> bool {
        if (stopped_flag_.load(std::memory_order_relaxed)) return false;
        if (udp_tx_queue_.empty() && !udp_tx_in_flight_) {
            auto const st = try_udp_fast_send(dst, pkt);
            if (st == platform::FastIoStatus::ok) return true;
            if (st == platform::FastIoStatus::error) return false;
        }
        if (udp_tx_queue_.size() >= 1024) return false;
        udp_tx_queue_.emplace_back(dst, std::move(pkt)); udp_tx_event_.set(); return true;
    }
    auto OpenVpnServerHost::promote_udp_peer(std::shared_ptr<UdpPeer> const& peer) -> void {
        if (peer->registered || !peer->session.established() || !peer->session.has_lease() || endpoint_owned_by_other(peer->ep_key, peer)) return;
        if (auto it = udp_pending_by_ep_.find(peer->ep_key); it != udp_pending_by_ep_.end() && it->second == peer) udp_pending_by_ep_.erase(it);
        udp_by_ep_[peer->ep_key] = peer; udp_by_pid_[peer->session.peer_id()] = peer; peer->registered = true; update_active_client_count();
    }
    auto OpenVpnServerHost::remove_udp_peer(std::shared_ptr<UdpPeer> const& peer) -> void {
        auto const pid = peer->session.peer_id();
        if (auto it = udp_by_ep_.find(peer->ep_key); it != udp_by_ep_.end() && it->second == peer) udp_by_ep_.erase(it);
        if (auto it = udp_pending_by_ep_.find(peer->ep_key); it != udp_pending_by_ep_.end() && it->second == peer) udp_pending_by_ep_.erase(it);
        if (pid != 0) if (auto it = udp_by_pid_.find(pid); it != udp_by_pid_.end() && it->second == peer) udp_by_pid_.erase(it);
        release_and_notify(peer->session, peer->connected_notified); update_active_client_count();
    }
    auto OpenVpnServerHost::remove_tcp_peer(std::shared_ptr<TcpPeer> const& peer) -> void {
        auto const pid = peer->session.peer_id(); std::erase(tcp_pending_, peer);
        if (pid != 0) if (auto it = tcp_by_pid_.find(pid); it != tcp_by_pid_.end() && it->second == peer) tcp_by_pid_.erase(it);
        release_and_notify(peer->session, peer->connected_notified); update_active_client_count();
    }
    auto OpenVpnServerHost::cleanup_udp_state() -> void {
        if (udp_) { udp_->close(); udp_.reset(); }
        std::vector<std::shared_ptr<UdpPeer>> all; all.reserve(udp_by_pid_.size() + udp_pending_by_ep_.size());
        for (auto& [pid, p] : udp_by_pid_) all.push_back(std::move(p));
        for (auto& [k, p] : udp_pending_by_ep_) all.push_back(std::move(p));
        udp_by_pid_.clear(); udp_by_ep_.clear(); udp_pending_by_ep_.clear(); udp_tx_queue_.clear(); udp_tx_in_flight_ = false;
        for (auto const& p : all) release_and_notify(p->session, p->connected_notified);
        update_active_client_count();
    }
    template<class Fn> auto OpenVpnServerHost::post_on_executor(Fn&& fn) -> bool {
        auto self = weak_from_this().lock();
        if (!self) return false;
        struct ActiveGuard {
            std::shared_ptr<OpenVpnServerHost> host;
            explicit ActiveGuard(std::shared_ptr<OpenVpnServerHost> h) noexcept : host(std::move(h)) {}
            ActiveGuard(ActiveGuard&&) noexcept = default;
            auto operator=(ActiveGuard&&) noexcept -> ActiveGuard& = default;
            ~ActiveGuard() noexcept { if (host) host->active_tasks_.fetch_sub(1, std::memory_order_acq_rel); }
        };
        active_tasks_.fetch_add(1, std::memory_order_acq_rel);
        try {
            capy::post_work(context_.get_executor(), [g = ActiveGuard(std::move(self)), f = std::forward<Fn>(fn)]() mutable noexcept {
                try { f(*g.host); } catch (...) {}
            });
            return true;
        } catch (...) { return false; }
    }
    auto OpenVpnServerHost::send_ip_to_peer_on_executor(std::uint32_t peer_id, std::span<std::uint8_t const> ip_packet) -> bool {
        if (stopped_flag_.load(std::memory_order_relaxed)) return false;
        auto const ms = now_ms();
        if (auto it = udp_by_pid_.find(peer_id); it != udp_by_pid_.end()) {
            if (udp_tx_queue_.size() >= 1024) return false;
            auto& peer = *it->second;
            if (udp_tx_queue_.empty() && !udp_tx_in_flight_ && platform::has_nonblock_udp_sendto() && ip_packet.size() <= 4096u - openvpn::kDataV2Overhead) {
                std::array<std::uint8_t, 4096> wire{}; auto n = peer.session.seal_outgoing_ip_to(wire, ip_packet, ms); if (!n) return false;
                auto const st = try_udp_fast_send(peer.remote, std::span(wire).first(*n));
                if (st == platform::FastIoStatus::error) return false;
                if (st != platform::FastIoStatus::ok) { udp_tx_queue_.emplace_back(peer.remote, std::vector<std::uint8_t>(wire.begin(), wire.begin() + static_cast<std::ptrdiff_t>(*n))); udp_tx_event_.set(); }
            } else { auto sealed = peer.session.seal_outgoing_ip(ip_packet, ms); if (!sealed || !enqueue_udp_tx(peer.remote, std::move(*sealed))) return false; }
            data_tx_packets_.fetch_add(1, std::memory_order_relaxed); return true;
        }
        if (auto it = tcp_by_pid_.find(peer_id); it != tcp_by_pid_.end()) {
            auto& tp = it->second; auto framed = (tp->closed || tp->draining_tx || tp->tx_queue.size() >= 512) ? std::nullopt : tp->session.seal_tcp_framed_ip(ip_packet, ms);
            if (!framed || !tp->enqueue_framed(std::move(*framed))) return false;
            data_tx_packets_.fetch_add(1, std::memory_order_relaxed); return true;
        }
        return false;
    }
    auto OpenVpnServerHost::trigger_rekey_on_executor(std::uint32_t peer_id) -> bool {
        if (stopped_flag_.load(std::memory_order_relaxed)) return false;
        auto const ms = now_ms();
        if (auto it = udp_by_pid_.find(peer_id); it != udp_by_pid_.end()) { for (auto& pkt : it->second->session.initiate_soft_reset(ms).tx_wire) (void)enqueue_udp_tx(it->second->remote, std::move(pkt)); udp_timer_.maybe_wake(true, std::nullopt); return true; }
        if (auto it = tcp_by_pid_.find(peer_id); it != tcp_by_pid_.end()) { for (auto const& tx : it->second->session.initiate_soft_reset(ms).tx_wire) (void)it->second->enqueue_wire(tx); it->second->timer.maybe_wake(true, std::nullopt); return true; }
        return false;
    }

    auto OpenVpnServerHost::handle_udp_datagram(io::endpoint const& src, std::span<std::uint8_t const> wire, std::uint64_t ms) -> void {
        if (wire.empty() || !admitting_flag_.load(std::memory_order_acquire)) return;
        if (static_cast<std::uint8_t>((wire[0] >> 3) & 0x1fu) == kDataV2Op) {
            if (wire.size() < openvpn::kDataV2Overhead) return;
            std::uint32_t const pid = (std::uint32_t(wire[1]) << 16) | (std::uint32_t(wire[2]) << 8) | wire[3];
            auto it = udp_by_pid_.find(pid); if (it == udp_by_pid_.end()) return;
            auto peer = it->second; auto const src_key = make_ep_key(src); bool const floated = (src_key != peer->ep_key);
            if (floated && endpoint_owned_by_other(src_key, peer)) return;
            peer->session.on_data_v2_dispatch(wire, ms, [&](DataRxResult const& dr) {
                if (floated && dr.authenticated_rx && !endpoint_owned_by_other(src_key, peer)) {
                    if (auto oit = udp_by_ep_.find(peer->ep_key); oit != udp_by_ep_.end() && oit->second == peer) udp_by_ep_.erase(oit);
                    peer->remote = src; peer->ep_key = src_key; udp_by_ep_[src_key] = peer;
                }
                record_data_rx(peer->session, dr);
                if (dr.closed) remove_udp_peer(peer);
                udp_timer_.maybe_wake(dr.rekey_promoted || dr.received_exit_notify || dr.closed, dr.closed ? std::nullopt : peer->session.next_deadline_ms(ms));
            });
            return;
        }
        auto key = make_ep_key(src); std::shared_ptr<UdpPeer> peer;
        if (auto it = udp_by_ep_.find(key); it != udp_by_ep_.end()) peer = it->second;
        else if (auto pit = udp_pending_by_ep_.find(key); pit != udp_pending_by_ep_.end()) peer = pit->second;
        else {
            if (!is_initial_client_reset(wire, shared_.cfg.tls_auth_mode)) return;
            if (udp_pending_by_ep_.size() >= kMaxPendingHandshakes) {
                std::vector<std::shared_ptr<UdpPeer>> expired;
                for (auto const& [pk, pp] : udp_pending_by_ep_)
                    if (ms >= pp->session.created_ms() + ServerClientSession::kPendingHandshakeTimeoutMs) expired.push_back(pp);
                for (auto const& ep : expired) remove_udp_peer(ep);
                if (udp_pending_by_ep_.size() >= kMaxPendingHandshakes) return;
            }
            std::uint64_t sid = 0; if (!platform::secure_random(std::as_writable_bytes(std::span(&sid, 1))) || sid == 0) return;
            auto cand = std::make_shared<UdpPeer>(src, shared_, pool_, sid, ms);
            auto outcome = cand->session.on_wire_packet(wire, ms);
            if (!cand->session.handshake_started() || outcome.closed) return;
            udp_pending_by_ep_[key] = cand;
            for (auto& pkt : outcome.tx_wire) (void)enqueue_udp_tx(cand->remote, std::move(pkt));
            udp_timer_.maybe_wake(true, std::nullopt); return;
        }
        auto outcome = peer->session.on_wire_packet(wire, ms);
        promote_udp_peer(peer);
        for (auto& pkt : outcome.tx_wire) (void)enqueue_udp_tx(peer->remote, std::move(pkt));
        record_outcome(peer->session, outcome, peer->connected_notified);
        if (outcome.closed) remove_udp_peer(peer);
        udp_timer_.maybe_wake(true, std::nullopt);
    }

    auto OpenVpnServerHost::stop_watcher(OpenVpnServerHost* self) -> capy::task<capy::results<>> { (void)co_await self->stop_event_.wait(); self->cancel_all_on_executor(); co_return capy::results<>{}; }
    auto OpenVpnServerHost::udp_rx_loop(OpenVpnServerHost* self) -> capy::task<capy::results<>> {
        std::array<std::uint8_t, 4096> buf{};
        while (!self->stopped_flag_.load(std::memory_order_relaxed) && self->udp_ && self->udp_->is_open()) {
            io::endpoint src{}; auto [ec, n] = co_await self->udp_->recv_from(capy::mutable_buffer(buf.data(), buf.size()), src);
            if (ec) {
                if (self->stopped_flag_.load(std::memory_order_relaxed)) break;
                if (ec == std::errc::resource_unavailable_try_again || ec == std::errc::operation_would_block ||
                    ec == std::errc::interrupted || ec == std::errc::connection_reset || ec == std::errc::connection_refused ||
                    ec == std::errc::message_size || ec == std::errc::host_unreachable || ec == std::errc::network_unreachable) continue;
                if (ec == std::errc::no_buffer_space || ec == std::errc::not_enough_memory) { (void)co_await io::delay(std::chrono::milliseconds(10)); continue; }
                break;
            }
            if (n > 0) self->handle_udp_datagram(src, std::span(buf).first(n), now_ms());
        }
        self->cancel_all_on_executor(); co_return capy::results<>{};
    }
    auto OpenVpnServerHost::udp_tx_loop(OpenVpnServerHost* self) -> capy::task<capy::results<>> {
        while (!self->stopped_flag_.load(std::memory_order_relaxed) && self->udp_ && self->udp_->is_open()) {
            self->udp_tx_event_.clear();
            if (self->udp_tx_queue_.empty()) { auto [ec] = co_await self->udp_tx_event_.wait(); if (ec) break; continue; }
            while (!self->udp_tx_queue_.empty() && !self->stopped_flag_.load(std::memory_order_relaxed) && self->udp_ && self->udp_->is_open()) {
                auto [dst, pkt] = std::move(self->udp_tx_queue_.front()); self->udp_tx_queue_.pop_front();
                auto const st = self->try_udp_fast_send(dst, pkt);
                if (st == platform::FastIoStatus::ok || st == platform::FastIoStatus::error) continue;
                self->udp_tx_in_flight_ = true; struct TxG { bool& f; ~TxG() { f = false; } } g{self->udp_tx_in_flight_};
                auto [ec, n] = co_await self->udp_->send_to(capy::const_buffer(pkt.data(), pkt.size()), dst); (void)n;
                if (ec && self->stopped_flag_.load(std::memory_order_relaxed)) break;
            }
        }
        co_return capy::results<>{};
    }
    auto OpenVpnServerHost::udp_timer_loop(OpenVpnServerHost* self) -> capy::task<capy::results<>> {
        while (!self->stopped_flag_.load(std::memory_order_relaxed)) {
            self->udp_timer_.begin_tick(); if (self->stopped_flag_.load(std::memory_order_relaxed)) break;
            auto const ms = now_ms(); std::vector<std::shared_ptr<UdpPeer>> rm; std::optional<std::uint64_t> next;
            auto tick_peer = [&](std::shared_ptr<UdpPeer> const& peer) {
                auto out = peer->session.tick(ms);
                for (auto& pkt : out.tx_wire) (void)self->enqueue_udp_tx(peer->remote, std::move(pkt));
                self->record_outcome(peer->session, out, peer->connected_notified);
                if (out.closed) { rm.push_back(peer); return; }
                if (auto dl = peer->session.next_deadline_ms(ms)) if (!next || *dl < *next) next = *dl;
            };
            for (auto& [pid, peer] : self->udp_by_pid_) tick_peer(peer);
            for (auto& [ek, peer] : self->udp_pending_by_ep_) tick_peer(peer);
            for (auto const& p : rm) self->remove_udp_peer(p);
            self->udp_timer_.armed_ms = next;
            if (next) (void)co_await io::timeout(self->udp_timer_.wake.wait(), Clock::now() + std::chrono::milliseconds(*next > ms ? (*next - ms) : 1u));
            else if (auto [ec] = co_await self->udp_timer_.wake.wait(); ec) break;
        }
        co_return capy::results<>{};
    }
    auto OpenVpnServerHost::run_udp(std::shared_ptr<OpenVpnServerHost> self) -> capy::task<> {
        struct G { std::shared_ptr<OpenVpnServerHost> s; ~G() { s->cleanup_udp_state(); s->running_flag_.store(false, std::memory_order_relaxed); s->active_tasks_.fetch_sub(1, std::memory_order_acq_rel); } } g{self};
        (void)co_await capy::when_all(udp_rx_loop(self.get()), udp_tx_loop(self.get()), udp_timer_loop(self.get()), stop_watcher(self.get()));
    }
    auto OpenVpnServerHost::tcp_client_rx(OpenVpnServerHost* self, TcpPeer* peer) -> capy::task<capy::results<>> {
        std::array<std::uint8_t, 4096> tmp{};
        while (!peer->closed && !peer->draining_tx && !self->stopped_flag_.load(std::memory_order_relaxed)) {
            for (;;) {
                auto dec = openvpn::decode_tcp_frame(std::span(peer->rx_buf).subspan(peer->rx_head));
                if (!dec) { peer->stop(); co_return capy::results<>{}; }
                if (!*dec) break;
                auto pkt = std::move((*dec)->first); peer->rx_head += (*dec)->second;
                if (peer->rx_head == peer->rx_buf.size()) { peer->rx_buf.clear(); peer->rx_head = 0; }
                else if (peer->rx_head >= 4096 && peer->rx_head * 2 >= peer->rx_buf.size()) { peer->rx_buf.erase(peer->rx_buf.begin(), peer->rx_buf.begin() + static_cast<std::ptrdiff_t>(peer->rx_head)); peer->rx_head = 0; }
                auto const ms = now_ms();
                if (!pkt.empty() && static_cast<std::uint8_t>((pkt[0] >> 3) & 0x1fu) == kDataV2Op && pkt.size() >= openvpn::kDataV2Overhead) {
                    bool closed_now = false;
                    peer->session.on_data_v2_dispatch(pkt, ms, [&](DataRxResult const& dr) {
                        self->record_data_rx(peer->session, dr); closed_now = dr.closed;
                        if (!dr.closed) peer->timer.maybe_wake(dr.rekey_promoted || dr.received_exit_notify, peer->session.next_deadline_ms(ms));
                    });
                    if (closed_now) { peer->stop(); co_return capy::results<>{}; }
                } else {
                    auto out = peer->session.on_wire_packet(pkt, ms);
                    if (!peer->registered && peer->session.established() && peer->session.has_lease()) {
                        auto sp = peer->shared_from_this(); std::erase(self->tcp_pending_, sp);
                        self->tcp_by_pid_[peer->session.peer_id()] = sp; peer->registered = true; self->update_active_client_count();
                    }
                    for (auto const& tx : out.tx_wire) (void)peer->enqueue_wire(tx);
                    self->record_outcome(peer->session, out, peer->connected_notified);
                    if (out.closed) { peer->begin_tx_drain(); co_return capy::results<>{}; }
                    peer->timer.maybe_wake(true, std::nullopt);
                }
            }
            if (peer->rx_buf.size() - peer->rx_head > 65536) { peer->stop(); break; }
            auto [ec, n] = co_await peer->socket.read_some(capy::mutable_buffer(tmp.data(), tmp.size()));
            if (ec || n == 0) break;
            peer->rx_buf.insert(peer->rx_buf.end(), tmp.begin(), tmp.begin() + static_cast<std::ptrdiff_t>(n));
        }
        if (!peer->draining_tx) peer->stop(); co_return capy::results<>{};
    }
    auto OpenVpnServerHost::tcp_client_tx(OpenVpnServerHost* self, TcpPeer* peer) -> capy::task<capy::results<>> {
        auto write_frame = [&](std::vector<std::uint8_t> const& frame, std::optional<Clock::time_point> dl) -> capy::task<bool> {
            for (std::span<std::uint8_t const> r = frame; !r.empty(); ) {
                auto const eff_dl = dl ? dl : peer->drain_deadline;
                auto [ec, n] = eff_dl ? co_await io::timeout(peer->socket.write_some(capy::const_buffer(r.data(), r.size())), *eff_dl) : co_await peer->socket.write_some(capy::const_buffer(r.data(), r.size()));
                if (ec || n == 0 || n > r.size()) co_return false;
                r = r.subspan(n);
            }
            co_return true;
        };
        while (!peer->closed && !self->stopped_flag_.load(std::memory_order_relaxed)) {
            if (peer->draining_tx) {
                auto const dl = peer->drain_deadline.value_or(Clock::now() + std::chrono::milliseconds(500));
                bool all_written = true;
                while (!peer->tx_queue.empty() && !peer->closed && !self->stopped_flag_.load(std::memory_order_relaxed)) {
                    if (Clock::now() >= dl) { all_written = false; break; }
                    auto f = std::move(peer->tx_queue.front()); peer->tx_queue.pop_front();
                    if (!co_await write_frame(f, dl)) { all_written = false; break; }
                }
                if (all_written && !peer->closed && Clock::now() < dl) (void)peer->socket.shutdown(io::shutdown_send);
                break;
            }
            peer->tx_event.clear();
            if (peer->tx_queue.empty()) { auto [ec] = co_await peer->tx_event.wait(); if (ec) break; continue; }
            auto f = std::move(peer->tx_queue.front()); peer->tx_queue.pop_front();
            if (!co_await write_frame(f, std::nullopt)) break;
        }
        peer->stop(); co_return capy::results<>{};
    }
    auto OpenVpnServerHost::tcp_client_timer(OpenVpnServerHost* self, TcpPeer* peer) -> capy::task<capy::results<>> {
        while (!peer->closed && !peer->draining_tx && !self->stopped_flag_.load(std::memory_order_relaxed)) {
            peer->timer.begin_tick(); if (peer->closed || peer->draining_tx || self->stopped_flag_.load(std::memory_order_relaxed)) break;
            auto const ms = now_ms(); auto out = peer->session.tick(ms);
            for (auto const& tx : out.tx_wire) (void)peer->enqueue_wire(tx);
            self->record_outcome(peer->session, out, peer->connected_notified);
            if (out.closed) { peer->begin_tx_drain(); break; }
            auto next = peer->session.next_deadline_ms(ms); peer->timer.armed_ms = next;
            if (next) (void)co_await io::timeout(peer->timer.wake.wait(), Clock::now() + std::chrono::milliseconds(*next > ms ? (*next - ms) : 1u));
            else if (auto [ec] = co_await peer->timer.wake.wait(); ec) break;
        }
        while (peer->draining_tx && !peer->closed && !self->stopped_flag_.load(std::memory_order_relaxed) && peer->drain_deadline) {
            if (Clock::now() >= *peer->drain_deadline) { peer->stop(); break; }
            peer->timer.wake.clear();
            (void)co_await io::timeout(peer->timer.wake.wait(), *peer->drain_deadline);
        }
        co_return capy::results<>{};
    }
    auto OpenVpnServerHost::run_tcp_client(std::shared_ptr<OpenVpnServerHost> self, std::shared_ptr<TcpPeer> peer) -> capy::task<> {
        struct G { std::shared_ptr<OpenVpnServerHost> s; std::shared_ptr<TcpPeer> p; ~G() { p->socket.close(); s->remove_tcp_peer(p); s->active_tasks_.fetch_sub(1, std::memory_order_acq_rel); } } g{self, peer};
        (void)co_await capy::when_all(tcp_client_rx(self.get(), peer.get()), tcp_client_tx(self.get(), peer.get()), tcp_client_timer(self.get(), peer.get()));
    }
    auto OpenVpnServerHost::tcp_accept_loop(std::shared_ptr<OpenVpnServerHost> self) -> capy::task<capy::results<>> {
        while (!self->stopped_flag_.load(std::memory_order_relaxed) && self->acceptor_) {
            auto [ec, sock] = co_await self->acceptor_->accept();
            if (ec) {
                if (self->stopped_flag_.load(std::memory_order_relaxed)) break;
                if (ec == std::errc::connection_aborted || ec == std::errc::connection_reset || ec == std::errc::interrupted ||
                    ec == std::errc::resource_unavailable_try_again || ec == std::errc::operation_would_block) continue;
                if (ec == std::errc::too_many_files_open || ec == std::errc::too_many_files_open_in_system ||
                    ec == std::errc::no_buffer_space || ec == std::errc::not_enough_memory) { (void)co_await io::delay(std::chrono::milliseconds(10)); continue; }
                break;
            }
            if (!self->admitting_flag_.load(std::memory_order_acquire)) { sock.close(); continue; }
            std::uint64_t sid = 0; if (!platform::secure_random(std::as_writable_bytes(std::span(&sid, 1))) || sid == 0) { sock.close(); continue; }
            auto peer = std::make_shared<TcpPeer>(std::move(sock), self->shared_, self->pool_, sid, now_ms());
            if (self->tcp_pending_.size() >= kMaxPendingHandshakes) { peer->socket.close(); continue; }
            self->tcp_pending_.push_back(peer); self->active_tasks_.fetch_add(1, std::memory_order_acq_rel);
            try { capy::run_async(self->context_.get_executor(), self->stop_src_.get_token(), []() noexcept {}, [peer](std::exception_ptr) noexcept { peer->stop(); })(run_tcp_client(self, peer)); }
            catch (...) { self->active_tasks_.fetch_sub(1, std::memory_order_acq_rel); self->remove_tcp_peer(peer); peer->socket.close(); }
        }
        self->cancel_all_on_executor(); co_return capy::results<>{};
    }
    auto OpenVpnServerHost::run_tcp_accept(std::shared_ptr<OpenVpnServerHost> self) -> capy::task<> {
        struct G { std::shared_ptr<OpenVpnServerHost> s; ~G() { if (s->acceptor_) { s->acceptor_->close(); s->acceptor_.reset(); } s->stop_all_tcp_peers(); s->running_flag_.store(false, std::memory_order_relaxed); s->active_tasks_.fetch_sub(1, std::memory_order_acq_rel); } } g{self};
        (void)co_await capy::when_all(tcp_accept_loop(self), stop_watcher(self.get()));
    }

    auto OpenVpnServerHost::create(corosio::io_context& context, config::OpenVpnServerEndpoint cfg, OpenVpnServerCallbacks callbacks) -> std::expected<std::shared_ptr<OpenVpnServerHost>, std::string> {
        auto loaded = load_server_shared_config(std::move(cfg), callbacks.issue_auth_token);
        if (!loaded) return std::unexpected(loaded.error());
        return std::shared_ptr<OpenVpnServerHost>(new OpenVpnServerHost(context, std::move(loaded->first), std::move(callbacks), std::move(loaded->second)));
    }
    auto OpenVpnServerHost::start() -> std::expected<std::uint16_t, std::string> {
        auto self = weak_from_this().lock();
        if (!self || running_flag_.load(std::memory_order_relaxed) || !quiesced()) return std::unexpected("OpenVPN server already running or draining");
        auto ep = make_listen_endpoint(shared_.cfg); if (!ep) return std::unexpected(ep.error());
        udp_tx_queue_.clear(); udp_tx_in_flight_ = false; stop_src_ = std::stop_source{}; stop_event_.clear(); stopped_flag_.store(false, std::memory_order_relaxed);
        config::ListenOptions lopts{};
        auto spawn = [&](auto&& make_task, auto on_fail) -> std::expected<void, std::string> {
            running_flag_.store(true, std::memory_order_relaxed); active_tasks_.fetch_add(1, std::memory_order_acq_rel);
            try { capy::run_async(context_.get_executor(), stop_src_.get_token(), []() noexcept {}, [self](std::exception_ptr) noexcept { self->stopped_flag_.store(true, std::memory_order_release); self->stop_src_.request_stop(); })(make_task()); }
            catch (...) { active_tasks_.fetch_sub(1, std::memory_order_acq_rel); running_flag_.store(false, std::memory_order_relaxed); on_fail(); return std::unexpected("failed to spawn OpenVPN server loop"); }
            return {};
        };
        if (shared_.cfg.transport == config::OpenVpnTransport::udp) {
            udp_.emplace(context_);
            if (auto err = open_and_bind_udp_listener(*udp_, *ep, lopts, false)) { udp_.reset(); return std::unexpected("OpenVPN UDP listen bind failed: " + err.message()); }
            auto const port = udp_->local_endpoint().port(); bound_port_val_.store(port, std::memory_order_relaxed);
            if (auto ok = spawn([&] { return run_udp(self); }, [&] { udp_->close(); udp_.reset(); }); !ok) return std::unexpected(ok.error());
            return port;
        }
        acceptor_.emplace(context_);
        if (auto err = open_and_bind_tcp_listener(*acceptor_, *ep, lopts, false, false, true, false)) { acceptor_.reset(); return std::unexpected("OpenVPN TCP listen bind failed: " + err.message()); }
        if (auto err = acceptor_->listen()) { acceptor_->close(); acceptor_.reset(); return std::unexpected("OpenVPN TCP listen failed: " + err.message()); }
        auto const port = acceptor_->local_endpoint().port(); bound_port_val_.store(port, std::memory_order_relaxed);
        if (auto ok = spawn([&] { return run_tcp_accept(self); }, [&] { acceptor_->close(); acceptor_.reset(); }); !ok) return std::unexpected(ok.error());
        return port;
    }
    auto OpenVpnServerHost::CrossTxResume::operator()() const noexcept -> void {
        auto self = std::move(host->cross_tx_keepalive_); if (!self) return;
        struct Guard { std::shared_ptr<OpenVpnServerHost> h; ~Guard() noexcept { h->active_tasks_.fetch_sub(1, std::memory_order_acq_rel); } } g{std::move(self)};
        g.h->cross_tx_posted_.store(false, std::memory_order_release);
        std::deque<std::pair<std::uint32_t, std::vector<std::uint8_t>>> batch;
        { std::lock_guard lk(g.h->cross_tx_mu_); batch.swap(g.h->cross_tx_q_); }
        for (auto const& [pid, pkt] : batch) try { (void)g.h->send_ip_to_peer_on_executor(pid, pkt); } catch (...) {}
    }
    auto OpenVpnServerHost::CrossTxDestroy::operator()() const noexcept -> void {
        if (auto self = std::move(host->cross_tx_keepalive_)) { self->cross_tx_posted_.store(false, std::memory_order_release); self->active_tasks_.fetch_sub(1, std::memory_order_acq_rel); }
    }
    auto OpenVpnServerHost::send_ip_to_peer(std::uint32_t peer_id, std::span<std::uint8_t const> ip_packet) -> bool {
        if (stopped_flag_.load(std::memory_order_acquire) || ip_packet.empty()) return false;
        if (context_.get_executor().running_in_this_thread()) return send_ip_to_peer_on_executor(peer_id, ip_packet);
        if (!pool_.has_peer(peer_id)) return false;
        { std::lock_guard lk(cross_tx_mu_); if (stopped_flag_.load(std::memory_order_acquire) || cross_tx_q_.size() >= kMaxPendingTunTx) return false;
          cross_tx_q_.emplace_back(peer_id, std::vector<std::uint8_t>(ip_packet.begin(), ip_packet.end())); }
        if (!cross_tx_posted_.exchange(true, std::memory_order_acq_rel)) {
            auto self = weak_from_this().lock();
            if (!self) { cross_tx_posted_.store(false, std::memory_order_release); return false; }
            active_tasks_.fetch_add(1, std::memory_order_acq_rel); cross_tx_keepalive_ = std::move(self);
            try { context_.get_executor().post(cross_tx_node_.item()); }
            catch (...) { cross_tx_keepalive_.reset(); cross_tx_posted_.store(false, std::memory_order_release); active_tasks_.fetch_sub(1, std::memory_order_acq_rel); return false; }
        }
        return true;
    }
    auto OpenVpnServerHost::send_ip_packet(std::span<std::uint8_t const> ip_packet) -> bool { auto pid = pool_.lookup_destination_peer(ip_packet); return pid && send_ip_to_peer(*pid, ip_packet); }
    auto OpenVpnServerHost::trigger_rekey(std::uint32_t peer_id) -> bool { return !stopped_flag_.load(std::memory_order_acquire) && (context_.get_executor().running_in_this_thread() ? trigger_rekey_on_executor(peer_id) : (pool_.has_peer(peer_id) && post_on_executor([peer_id](OpenVpnServerHost& s) { (void)s.trigger_rekey_on_executor(peer_id); }))); }
    auto OpenVpnServerHost::set_admitting(bool admitting) noexcept -> void { admitting_flag_.store(admitting, std::memory_order_release); }
    auto OpenVpnServerHost::stop() noexcept -> void {
        if (stopped_flag_.exchange(true, std::memory_order_acq_rel)) return;
        { std::lock_guard lk(cross_tx_mu_); cross_tx_q_.clear(); }
        stop_src_.request_stop();
        if (context_.get_executor().running_in_this_thread()) cancel_all_on_executor();
        else (void)post_on_executor([](OpenVpnServerHost& s) { s.cancel_all_on_executor(); });
    }
    auto OpenVpnServerHost::running() const noexcept -> bool { return running_flag_.load(std::memory_order_relaxed); }
    auto OpenVpnServerHost::quiesced() const noexcept -> bool { return active_tasks_.load(std::memory_order_acquire) == 0; }
    auto OpenVpnServerHost::bound_port() const noexcept -> std::uint16_t { return bound_port_val_.load(std::memory_order_relaxed); }
    auto OpenVpnServerHost::stats() const -> OpenVpnServerStats {
        OpenVpnServerStats snap{}; { std::lock_guard lock(stats_mutex_); snap = stats_data_; }
        snap.data_rx_packets = data_rx_packets_.load(std::memory_order_relaxed); snap.data_tx_packets = data_tx_packets_.load(std::memory_order_relaxed); return snap;
    }
}
