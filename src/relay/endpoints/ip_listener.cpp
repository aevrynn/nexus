module;
#include "../../../include/nexus/protocol_ip_listener.h"
module relay.endpoints.ip_listener;
import std;
import containers.flat_hash_map;
import config.listen_types;
import platform.socket_fast_io;
import relay.listener_options;
import relay.endpoints.vpn_dns_registry;
import capy;
import corosio;

namespace relay::endpoints {
    namespace {
        namespace io = ::corosio;
        using Clock = std::chrono::steady_clock;
        auto now_ns() noexcept -> std::uint64_t {
            using namespace std::chrono;
            return static_cast<std::uint64_t>(duration_cast<nanoseconds>(Clock::now().time_since_epoch()).count());
        }
    }

    auto IpListenerHost::TcpPeer::begin_tx_drain() noexcept -> void {
        if (closed || draining_tx) return;
        draining_tx = true;
        drain_deadline = Clock::now() + std::chrono::milliseconds(500);
        tx_event.set();
        drain_event.set();
    }

    auto IpListenerHost::TcpPeer::stop() noexcept -> void {
        if (std::exchange(closed, true)) return;
        draining_tx = false;
        drain_deadline.reset();
        tx_event.set();
        drain_event.set();
        socket.cancel();
    }

    IpListenerHost::~IpListenerHost() {
        if (udp_) udp_->close();
        if (acceptor_) acceptor_->close();
        release_worker();
    }

    auto IpListenerHost::release_worker() noexcept -> void {
        void* worker;
        {
            std::lock_guard lock(cross_tx_mu_);
            cross_tx_q_.clear();
            worker = std::exchange(worker_, nullptr);
        }
        if (worker) {
            binding_.port.stop(worker);
            binding_.port.destroy(worker);
        }
    }

    auto IpListenerHost::cancel_all_on_executor() noexcept -> void {
        if (std::exchange(cancelling_, true)) return;
        stopped_flag_.store(true, std::memory_order_release);
        stop_event_.set();
        udp_tx_event_.set();
        timer_.wake.set();
        if (udp_) udp_->cancel();
        if (acceptor_) acceptor_->cancel();
        // A completion can retire a client while its socket is cancelled.
        // Snapshot IDs so no iterator or client pointer crosses another stop.
        std::vector<std::uint64_t> pending;
        pending.reserve(streams_.size());
        for (auto const& [id, stream] : streams_) pending.push_back(id);
        for (auto id : pending) {
            if (auto it = streams_.find(id); it != streams_.end()) it->second->stop();
        }
    }

    auto IpListenerHost::receive(nx_ip_link const& link, ListenerPacket packet) -> bool {
        std::uint64_t next = UINT64_MAX;
        auto result = binding_.listener.receive(worker_, &link, packet.data(), packet.size(), now_ns(), &next);
        timer_.advance(next);
        return result == 0;
    }

    template<class Fn> auto IpListenerHost::post_on_executor(Fn&& fn) -> bool {
        auto self = weak_from_this().lock();
        if (!self) return false;
        struct ActiveGuard {
            std::shared_ptr<IpListenerHost> host;
            explicit ActiveGuard(std::shared_ptr<IpListenerHost> h) noexcept : host(std::move(h)) {}
            ActiveGuard(ActiveGuard&&) noexcept = default;
            auto operator=(ActiveGuard&&) noexcept -> ActiveGuard& = default;
            ~ActiveGuard() noexcept { if (host) host->active_tasks_.fetch_sub(1, std::memory_order_acq_rel); }
        };
        active_tasks_.fetch_add(1, std::memory_order_acq_rel);
        try {
            capy::post_work(context_.get_executor(), [g = ActiveGuard(std::move(self)), f = std::forward<Fn>(fn)]() mutable noexcept {
                f(*g.host);
            });
            return true;
        } catch (...) { return false; }
    }
    auto IpListenerHost::stop_watcher(IpListenerHost* self) -> capy::task<capy::results<>> {
        (void)co_await self->stop_event_.wait();
        self->cancel_all_on_executor();
        co_return capy::results<>{};
    }

    auto IpListenerHost::poll_loop(IpListenerHost* self) -> capy::task<capy::results<>> {
        using namespace std::chrono;
        auto& timer = self->timer_;
        while (!self->stopped_flag_.load(std::memory_order_relaxed)) {
            timer.wake.clear();
            std::uint64_t next = UINT64_MAX;
            auto wall = static_cast<std::uint64_t>(duration_cast<nanoseconds>(system_clock::now().time_since_epoch()).count());
            if (self->binding_.port.poll(self->worker_, now_ns(), wall, &next)) break;
            timer.next = next;
            if (next >= static_cast<std::uint64_t>(INT64_MAX)) {
                auto [ec] = co_await timer.wake.wait();
                if (ec) break;
            } else {
                auto until = Clock::time_point(ceil<Clock::duration>(nanoseconds(next)));
                auto [ec] = co_await io::timeout(timer.wake.wait(), until);
                if (ec && !capy::is_timeout(ec)) break;
            }
        }
        self->cancel_all_on_executor();
        co_return capy::results<>{};
    }

    auto IpListenerHost::udp_rx_loop(IpListenerHost* self) -> capy::task<capy::results<>> {
        std::array<std::uint8_t, 65536> buf;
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
            if (n && self->admitting_flag_.load(std::memory_order_acquire)) {
                nx_ip_link link{};
                auto& remote = link.remote;
                remote.port = src.port();
                if (src.is_v6()) {
                    auto addr = src.address().to_v6();
                    remote.ip.family = 6;
                    remote.scope_id = static_cast<std::uint32_t>(addr.scope_id());
                    std::ranges::copy(addr.to_bytes(), remote.ip.bytes);
                } else {
                    remote.ip.family = 4;
                    std::ranges::copy(src.address().to_v4().to_bytes(), remote.ip.bytes);
                }
                (void)self->receive(link, std::span(buf).first(n));
            }
        }
        self->cancel_all_on_executor(); co_return capy::results<>{};
    }
    auto IpListenerHost::udp_tx_loop(IpListenerHost* self) -> capy::task<capy::results<>> {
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
    auto IpListenerHost::tcp_client_rx(IpListenerHost* self, TcpPeer* peer) -> capy::task<capy::results<>> {
        std::array<std::uint8_t, 4096> buffer;
        while (!peer->closed && !peer->draining_tx && !self->stopped_flag_.load(std::memory_order_relaxed)) {
            auto [ec, n] = co_await peer->socket.read_some(capy::mutable_buffer(buffer.data(), buffer.size()));
            if (peer->closed || peer->draining_tx || self->stopped_flag_.load(std::memory_order_relaxed)) break;
            if (n && !self->receive({.stream = peer->id}, std::span(buffer).first(n))) {
                peer->begin_tx_drain();
                break;
            }
            if (ec || !n) break;
        }
        if (!peer->draining_tx) peer->stop();
        co_return capy::results<>{};
    }

    auto IpListenerHost::tcp_client_tx(IpListenerHost* self, TcpPeer* peer) -> capy::task<capy::results<>> {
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
    auto IpListenerHost::tcp_client_drain(IpListenerHost*, TcpPeer* peer) -> capy::task<capy::results<>> {
        if (!peer->closed && !peer->draining_tx) (void)co_await peer->drain_event.wait();
        if (!peer->closed && peer->drain_deadline) {
            peer->drain_event.clear();
            (void)co_await io::timeout(peer->drain_event.wait(), *peer->drain_deadline);
            peer->stop();
        }
        co_return capy::results<>{};
    }

    auto IpListenerHost::run_tcp_client(std::shared_ptr<IpListenerHost> self, std::unique_ptr<TcpPeer> peer)
        -> capy::task<> {
        struct Retire {
            IpListenerHost& host;
            TcpPeer& peer;
            ~Retire() {
                peer.socket.close();
                host.streams_.erase(peer.id);
                if (host.worker_) host.binding_.listener.disconnected(host.worker_, peer.id);
                if (host.streams_.empty() && !host.running()) host.release_worker();
                host.active_tasks_.fetch_sub(1, std::memory_order_acq_rel);
            }
        } retire{*self, *peer};
        (void)co_await capy::when_all(tcp_client_rx(self.get(), peer.get()), tcp_client_tx(self.get(), peer.get()),
                                     tcp_client_drain(self.get(), peer.get()));
    }

    auto IpListenerHost::tcp_accept_loop(IpListenerHost* self) -> capy::task<capy::results<>> {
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
            if (self->stopped_flag_.load(std::memory_order_acquire)) { sock.close(); break; }
            if (!self->admitting_flag_.load(std::memory_order_acquire)) { sock.close(); continue; }
            auto id = ++self->next_stream_;
            if (!id || self->binding_.listener.accept(self->worker_, id, now_ns())) { sock.close(); continue; }
            auto peer = std::make_unique<TcpPeer>(std::move(sock), id);
            self->streams_.emplace(id, peer.get());
            self->timer_.advance(0);
            self->active_tasks_.fetch_add(1, std::memory_order_acq_rel);
            try {
                capy::run_async(self->context_.get_executor(), self->stop_src_.get_token(), []() noexcept {},
                    [owner = self->shared_from_this()](std::exception_ptr) noexcept { owner->cancel_all_on_executor(); })(
                        run_tcp_client(self->shared_from_this(), std::move(peer)));
            } catch (...) {
                if (self->streams_.erase(id)) {
                    self->active_tasks_.fetch_sub(1, std::memory_order_acq_rel);
                    self->binding_.listener.disconnected(self->worker_, id);
                }
            }
        }
        self->cancel_all_on_executor();
        co_return capy::results<>{};
    }

    auto IpListenerHost::run_listener(std::shared_ptr<IpListenerHost> self) -> capy::task<> {
        struct Retire {
            IpListenerHost& host;
            ~Retire() {
                host.cancel_all_on_executor();
                if (host.udp_) { host.udp_->close(); host.udp_.reset(); }
                if (host.acceptor_) { host.acceptor_->close(); host.acceptor_.reset(); }
                host.udp_tx_queue_.clear();
                host.running_flag_.store(false, std::memory_order_release);
                // The last TCP client retires the worker after disconnected.
                if (host.streams_.empty()) host.release_worker();
                host.active_tasks_.fetch_sub(1, std::memory_order_acq_rel);
            }
        } retire{*self};
        if (self->binding_.stream) {
            (void)co_await capy::when_all(tcp_accept_loop(self.get()), poll_loop(self.get()), stop_watcher(self.get()));
        } else {
            (void)co_await capy::when_all(udp_rx_loop(self.get()), udp_tx_loop(self.get()),
                                         poll_loop(self.get()), stop_watcher(self.get()));
        }
    }

    auto IpListenerHost::start() -> std::expected<std::uint16_t, std::string> {
        if (running() || !quiesced()) return std::unexpected("IP listener already running or draining");
        auto self = shared_from_this();
        config::ListenOptions options{};
        auto bind = [&]() -> std::expected<std::uint16_t, std::string> {
            if (binding_.stream) {
                auto& socket = acceptor_.emplace(context_);
                if (auto ec = open_and_bind_tcp_listener(socket, binding_.local, options, false, false, true, false))
                    return std::unexpected("TCP listener bind failed: " + ec.message());
                if (auto ec = socket.listen()) return std::unexpected("TCP listen failed: " + ec.message());
                return socket.local_endpoint().port();
            }
            auto& socket = udp_.emplace(context_);
            if (auto ec = open_and_bind_udp_listener(socket, binding_.local, options, false))
                return std::unexpected("UDP listener bind failed: " + ec.message());
            return socket.local_endpoint().port();
        };
        auto port = bind();
        if (!port) {
            udp_.reset();
            acceptor_.reset();
            return port;
        }
        worker_ = binding_.port.create(binding_.configuration.get(), &host_, ++generation_);
        if (!worker_) {
            udp_.reset();
            acceptor_.reset();
            return std::unexpected("IP listener worker rejected configuration");
        }
        stop_src_ = std::stop_source{};
        cancelling_ = false;
        stop_event_.clear();
        timer_.next = UINT64_MAX;
        stopped_flag_.store(false, std::memory_order_release);
        running_flag_.store(true, std::memory_order_release);
        active_tasks_.fetch_add(1, std::memory_order_acq_rel);
        try {
            capy::run_async(context_.get_executor(), stop_src_.get_token(), []() noexcept {},
                [self](std::exception_ptr) noexcept { self->stop(); })(run_listener(self));
        } catch (...) {
            stopped_flag_.store(true, std::memory_order_release);
            running_flag_.store(false, std::memory_order_release);
            active_tasks_.fetch_sub(1, std::memory_order_acq_rel);
            release_worker();
            udp_.reset();
            acceptor_.reset();
            return std::unexpected("failed to start IP listener");
        }
        return port;
    }

    auto IpListenerHost::trigger_rekey(std::uint32_t peer_id) -> bool {
        if (stopped_flag_.load(std::memory_order_acquire)) return false;
        auto request = [peer_id](IpListenerHost& host) noexcept {
            if (!host.worker_ || host.binding_.listener.rekey(host.worker_, peer_id, now_ns())) return false;
            host.timer_.advance(0);
            return true;
        };
        if (context_.get_executor().running_in_this_thread()) return request(*this);
        return post_on_executor(request);
    }

    auto IpListenerHost::stop() noexcept -> void {
        if (stopped_flag_.exchange(true, std::memory_order_acq_rel)) return;
        stop_src_.request_stop();
        if (context_.get_executor().running_in_this_thread()) cancel_all_on_executor();
        else (void)post_on_executor([](IpListenerHost& host) noexcept { host.cancel_all_on_executor(); });
    }
}
