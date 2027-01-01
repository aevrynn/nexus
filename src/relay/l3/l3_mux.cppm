// Shared user-space L3 IP <-> active TCP / UDP-NAT multiplexer for WireGuard & CONNECT-IP outbounds.
export module relay.l3_mux;
import std;
import containers.ring_queue;
import packet;
import tcp.send;
import tcp.receive;
import capy;
import corosio;
import relay.l3_port_pool;

export namespace relay {
    struct L3Endpoint {
        bool has_v4 = true;
        std::array<std::uint8_t, 4> local_v4{10, 0, 0, 2};
        bool has_v6 = false;
        std::array<std::uint8_t, 16> local_v6{};
        std::uint16_t mtu = 1420;
    };

    class L3Mux {
    public:
        using PacketView = std::span<std::uint8_t const>;
        using SendPacketFn = bool (*)(void* ctx, PacketView packet);
        // Consume a prefix only. Views expire as soon as the callback returns.
        using SendBatchFn = std::size_t (*)(void* ctx, std::span<PacketView const> packets);
        static constexpr std::size_t send_batch_limit = 8;

        // Batches finish with tick() before the driver yields or waits.
        // Deferred input is borrowed inside a protocol callback. No send
        // callback may run until the owner returns from it and calls tick().
        enum class ReceiveMode { immediate, batched, deferred };

        struct TcpFlow {
            enum class State { syn_sent, established, closed };
            bool is_v6 = false, peer_sack = false, ack_pending = false, flush_pending = false;
            tcp::SackBlock pending_duplicate{};
            std::array<std::uint8_t, 16> remote{};
            std::uint16_t remote_port = 0, local_port = 0, peer_mss = 1360;
            std::uint32_t peer_window = 65535;
            std::uint16_t last_rx_win = 65535;
            std::uint8_t peer_shift = 0, local_shift = 0;
            std::uint32_t read_bytes = 0;
            std::uint64_t read_started = 0;
            State state = State::syn_sent;
            std::uint32_t iss = 0;
            std::uint64_t syn_deadline = 0;
            unsigned syn_retries = 0;
            std::optional<tcp::TimedSend> send;
            std::optional<tcp::ReceiveBuffer> recv;
            bool fin_requested = false, fin_sent = false, fin_acked = false;
            std::uint32_t fin_seq = 0;
            std::uint64_t fin_deadline = 0;
            unsigned fin_retries = 0;
            std::uint64_t persist_deadline = 0, write_retry = 0, ack_retry = 0;
            unsigned write_failures = 0;
            unsigned persist_retries = 0;
            capy::async_event changed;
        };

        struct UdpDatagram {
            bool is_v6 = false;
            std::array<std::uint8_t, 16> source{};
            std::uint16_t source_port = 0;
            std::vector<std::uint8_t> payload;
        };

        struct UdpFlow {
            std::uint16_t local_port = 0;
            bool closed = false;
            containers::BoundedRing<UdpDatagram, 128> rx_queue;
            capy::async_event rx_event;
        };

    private:
        // Contiguous active vector + open-addressed local_port index (backward-shift delete).
        template<class Flow>
        class PortTable {
            static constexpr std::uint32_t kNull = std::numeric_limits<std::uint32_t>::max();
            std::vector<std::shared_ptr<Flow>> items_;
            std::vector<std::uint32_t> buckets_;
            std::size_t mask_ = 0;

            static constexpr auto hash_port(std::uint16_t port) noexcept -> std::size_t {
                return static_cast<std::size_t>((static_cast<std::uint32_t>(port) * 2654435761u) >> 16);
            }
            auto insert_bucket(std::uint16_t port, std::uint32_t idx) noexcept -> void {
                for (std::size_t pos = hash_port(port) & mask_; ; pos = (pos + 1) & mask_) {
                    if (buckets_[pos] == kNull) { buckets_[pos] = idx; return; }
                }
            }
            auto ensure_capacity(std::size_t target) -> void {
                if (!buckets_.empty() && target * 2 <= buckets_.size()) return;
                std::size_t bsz = buckets_.empty() ? 32 : buckets_.size() * 2;
                while (bsz < target * 2) bsz <<= 1;
                buckets_.assign(bsz, kNull);
                mask_ = bsz - 1;
                for (std::uint32_t i = 0; i < items_.size(); ++i) insert_bucket(items_[i]->local_port, i);
            }
            [[nodiscard]] auto find_bucket(std::uint16_t port) const noexcept -> std::size_t {
                if (buckets_.empty() || items_.empty()) return buckets_.size();
                for (std::size_t pos = hash_port(port) & mask_; ; pos = (pos + 1) & mask_) {
                    auto cur = buckets_[pos];
                    if (cur == kNull) return buckets_.size();
                    if (items_[cur]->local_port == port) return pos;
                }
            }
        public:
            [[nodiscard]] auto empty() const noexcept -> bool { return items_.empty(); }
            [[nodiscard]] auto items() noexcept -> std::vector<std::shared_ptr<Flow>>& { return items_; }
            [[nodiscard]] auto items() const noexcept -> std::vector<std::shared_ptr<Flow>> const& { return items_; }
            [[nodiscard]] auto contains(std::uint16_t port) const noexcept -> bool { return find_bucket(port) < buckets_.size(); }
            [[nodiscard]] auto find(std::uint16_t port) const noexcept -> Flow* {
                auto pos = find_bucket(port);
                return pos < buckets_.size() ? items_[buckets_[pos]].get() : nullptr;
            }
            auto insert(std::shared_ptr<Flow> flow) -> void {
                ensure_capacity(items_.size() + 1);
                auto idx = static_cast<std::uint32_t>(items_.size());
                auto port = flow->local_port;
                items_.push_back(std::move(flow));
                insert_bucket(port, idx);
            }
            auto erase(std::uint16_t port, Flow const* expected) noexcept -> bool {
                auto pos = find_bucket(port);
                if (pos >= buckets_.size()) return false;
                auto idx = buckets_[pos];
                if (items_[idx].get() != expected) return false;
                std::size_t hole = pos;
                for (std::size_t scan = (hole + 1) & mask_; buckets_[scan] != kNull; scan = (scan + 1) & mask_) {
                    auto cur = buckets_[scan];
                    auto ideal = hash_port(items_[cur]->local_port) & mask_;
                    if (((scan - ideal) & mask_) >= ((scan - hole) & mask_)) {
                        buckets_[hole] = cur;
                        hole = scan;
                    }
                }
                buckets_[hole] = kNull;
                auto const last = static_cast<std::uint32_t>(items_.size() - 1);
                if (idx != last) {
                    auto moved_port = items_[last]->local_port;
                    items_[idx] = std::move(items_[last]);
                    for (std::size_t p = hash_port(moved_port) & mask_; ; p = (p + 1) & mask_) {
                        if (buckets_[p] == last) { buckets_[p] = idx; break; }
                    }
                }
                items_.pop_back();
                return true;
            }
            auto clear() noexcept -> void {
                items_.clear();
                std::ranges::fill(buckets_, kNull);
            }
        };

        static constexpr std::uint8_t rx_shift = 2;
        static constexpr std::size_t initial_rx = 64 * 1024, max_rx = initial_rx << rx_shift;
        static constexpr std::size_t extra_rx_budget = 8 * 1024 * 1024;
        std::size_t extra_rx_ = 0;
        L3Endpoint cfg_;
        SendPacketFn send_fn_;
        void* send_ctx_;
        std::uint16_t port_begin_ = 32768, port_end_ = 60999;
        std::uint16_t next_port_ = 32768;
        std::shared_ptr<L3PortPool> port_pool_;
        std::optional<std::size_t> worker_id_;
        PortTable<TcpFlow> tcp_;
        PortTable<UdpFlow> udp_;
        packet::Bytes tx_scratch_;
        SendBatchFn send_batch_ = nullptr;
        // Reuse tx_scratch_ for the first segment. Only a multi-segment
        // submission needs additional storage.
        using BatchStorage = std::array<packet::Bytes, send_batch_limit - 1>;
        std::unique_ptr<BatchStorage> batch_scratch_;
        std::vector<std::shared_ptr<TcpFlow>> tick_scratch_;

        auto alloc_tcp_port() -> std::optional<std::uint16_t> {
            if (port_pool_) return port_pool_->acquire_tcp(worker_id_);
            std::uint32_t span = static_cast<std::uint32_t>(port_end_) - port_begin_ + 1u;
            for (std::uint32_t n = 0; n < span; ++n) {
                std::uint16_t p = next_port_;
                next_port_ = next_port_ >= port_end_ ? port_begin_ : static_cast<std::uint16_t>(next_port_ + 1);
                if (!tcp_.contains(p)) return p;
            }
            return std::nullopt;
        }
        auto alloc_udp_port() -> std::optional<std::uint16_t> {
            if (port_pool_) return port_pool_->acquire_udp(worker_id_);
            std::uint32_t span = static_cast<std::uint32_t>(port_end_) - port_begin_ + 1u;
            for (std::uint32_t n = 0; n < span; ++n) {
                std::uint16_t p = next_port_;
                next_port_ = next_port_ >= port_end_ ? port_begin_ : static_cast<std::uint16_t>(next_port_ + 1);
                if (!udp_.contains(p)) return p;
            }
            return std::nullopt;
        }

        auto local_mss(bool is_v6) const noexcept -> std::uint16_t {
            std::uint16_t hdr = is_v6 ? 60 : 40;
            return cfg_.mtu > hdr + 128 ? static_cast<std::uint16_t>(cfg_.mtu - hdr) : 536;
        }

        auto make_tcp(packet::Bytes buf, TcpFlow const& f, std::uint32_t seq, std::uint32_t ack,
                      std::uint16_t flags, std::uint16_t win, PacketView opts, PacketView payload,
                      PacketView payload_tail, tcp::SackBlock duplicate = {}) -> std::expected<packet::Bytes, packet::PacketError> {
            std::array<std::uint8_t, tcp::max_sack_option_bytes> sack;
            if (f.peer_sack && (flags & 0x10) && opts.empty() && f.recv && (f.recv->has_gaps() || !duplicate.empty())) {
                auto const used = (f.is_v6 ? 60u : 40u) + payload.size() + payload_tail.size();
                if (used < cfg_.mtu)
                    opts = f.recv->sack_options(std::span(sack).first(std::min(sack.size(), cfg_.mtu - used)), duplicate);
            }
            if (!f.is_v6) {
                packet::Address4 dst{};
                std::copy_n(f.remote.begin(), 4, dst.begin());
                packet::Tcp4View v{cfg_.local_v4, dst, f.local_port, f.remote_port, seq, ack, flags, win, 0, opts, payload};
                return packet::make_tcp4(v, payload_tail, cfg_.mtu, std::move(buf));
            }
            packet::Address6 dst{};
            std::copy_n(f.remote.begin(), 16, dst.begin());
            packet::Tcp6View v{cfg_.local_v6, dst, f.local_port, f.remote_port, seq, ack, flags, win, 0, opts, payload};
            return packet::make_tcp6(v, payload_tail, cfg_.mtu, std::move(buf));
        }

        auto emit_tcp(TcpFlow const& f, std::uint32_t seq, std::uint32_t ack, std::uint16_t flags,
                      std::uint16_t win, PacketView opts, PacketView payload, PacketView payload_tail = {},
                      tcp::SackBlock duplicate = {}) -> bool {
            auto pkt = make_tcp(std::exchange(tx_scratch_, {}), f, seq, ack, flags, win, opts, payload, payload_tail, duplicate);
            if (!pkt) return false;
            bool ok = send_fn_(send_ctx_, *pkt);
            tx_scratch_ = std::move(*pkt);
            return ok;
        }

        auto emit_batch(TcpFlow&, tcp::SendView, std::uint16_t, std::uint64_t) -> bool;

        auto offer_scale(TcpFlow const& f) const noexcept -> bool {
            return cfg_.mtu >= (f.is_v6 ? 60u : 40u) + 12u;
        }

        auto emit_syn(TcpFlow const& f) -> bool {
            auto mss = local_mss(f.is_v6);
            std::array<std::uint8_t, 12> opt{2, 4, static_cast<std::uint8_t>(mss >> 8),
                static_cast<std::uint8_t>(mss), 4, 2, 1, 1, 1, 3, 3, rx_shift}; // MSS, SACK permitted, window scale
            return emit_tcp(f, f.iss, 0, 0x02, 65535, std::span(opt).first(offer_scale(f) ? 12u : 8u), {});
        }

        static auto same_remote(bool is_v6, std::array<std::uint8_t, 16> const& a, std::span<std::uint8_t const> b) noexcept -> bool {
            std::size_t n = is_v6 ? 16 : 4;
            return b.size() >= n && std::equal(a.begin(), a.begin() + static_cast<std::ptrdiff_t>(n), b.begin());
        }

        static auto win16(TcpFlow const& f) noexcept -> std::uint16_t {
            return static_cast<std::uint16_t>(std::min<std::size_t>(f.recv->window() >> f.local_shift, 65535));
        }

        auto send_ack(TcpFlow& f, std::uint64_t now, tcp::SackBlock duplicate = {}) -> void {
            f.ack_pending = false;
            auto const seq = f.fin_sent ? f.fin_seq + 1 : f.send->next();
            auto const rw = win16(f);
            if (emit_tcp(f, seq, f.recv->next(), 0x10, rw, {}, {}, {}, duplicate)) {
                f.last_rx_win = rw;
                f.ack_retry = 0;
            } else {
                // Coalesce failed ACKs. Retry with the latest sequence and receive window.
                f.ack_retry = now + (f.ack_retry ? 25 : 1);
            }
        }

        auto handle_tcp_seg(bool is_v6, std::span<std::uint8_t const> src_ip, std::uint16_t sport, std::uint16_t dport,
                            std::uint32_t seq, std::uint32_t ack, std::uint16_t flags, std::uint16_t peer_win,
                            std::span<std::uint8_t const> opts, std::span<std::uint8_t const> payload,
                            std::uint64_t now, ReceiveMode mode) -> void;

    public:
        L3Mux(L3Endpoint cfg, SendPacketFn send_fn, void* send_ctx) noexcept
            : cfg_(cfg), send_fn_(send_fn), send_ctx_(send_ctx) {}
        ~L3Mux() { reset_flows(); }

        [[nodiscard]] auto endpoint() const noexcept -> L3Endpoint const& { return cfg_; }
        auto set_endpoint(L3Endpoint cfg) noexcept -> void { cfg_ = cfg; }
        auto set_batch_sender(SendBatchFn callback) noexcept -> void { send_batch_ = callback; }
        auto set_port_range(std::uint16_t begin, std::uint16_t end) noexcept -> void {
            if (begin >= 1024 && begin <= end) { port_begin_ = begin; port_end_ = end; next_port_ = begin; }
        }
        auto set_port_pool(std::shared_ptr<L3PortPool> pool, std::optional<std::size_t> worker_id = std::nullopt) noexcept -> void {
            port_pool_ = std::move(pool);
            worker_id_ = worker_id;
        }
        auto reset_flows() -> void {
            for (auto& f : tcp_.items()) { f->state = TcpFlow::State::closed; f->changed.set(); if (port_pool_) port_pool_->release_tcp(f->local_port); }
            tcp_.clear();
            extra_rx_ = 0;
            for (auto& f : udp_.items()) { f->closed = true; f->rx_event.set(); if (port_pool_) port_pool_->release_udp(f->local_port); }
            udp_.clear();
        }
        [[nodiscard]] auto active() const noexcept -> bool { return !tcp_.empty() || !udp_.empty(); }

        auto open_tcp(corosio::endpoint const& dst, std::uint32_t iss, std::uint64_t now) -> std::shared_ptr<TcpFlow> {
            bool is_v6 = dst.address().is_v6();
            if ((is_v6 && !cfg_.has_v6) || (!is_v6 && !cfg_.has_v4)) return nullptr;
            auto port = alloc_tcp_port(); if (!port) return nullptr;
            struct Guard { L3PortPool* pool; std::uint16_t p; bool armed; ~Guard() { if (armed && pool) pool->release_tcp(p); } } pg{port_pool_.get(), *port, true};
            auto flow = std::make_shared<TcpFlow>();
            flow->is_v6 = is_v6; flow->local_port = *port; flow->remote_port = dst.port();
            flow->iss = iss; flow->syn_deadline = now + 1000;
            if (is_v6) { auto b = dst.address().to_v6().to_bytes(); std::ranges::copy(b, flow->remote.begin()); }
            else { auto b = dst.address().to_v4().to_bytes(); std::ranges::copy(b, flow->remote.begin()); }
            tcp_.insert(flow); pg.armed = false;
            (void)emit_syn(*flow);
            return flow;
        }
        auto close_tcp(TcpFlow& f) -> void {
            auto* found = tcp_.find(f.local_port); if (!found || found != &f) return;
            if (f.state == TcpFlow::State::established) {
                auto s = f.fin_sent ? f.fin_seq + 1 : f.send->next();
                (void)emit_tcp(f, s, f.recv->next(), 0x04, 0, {}, {});
            }
            f.state = TcpFlow::State::closed; f.changed.set();
            auto const port = f.local_port;
            auto const capacity = f.recv ? f.recv->capacity() : 0;
            if (tcp_.erase(port, &f)) {
                if (capacity > initial_rx) extra_rx_ -= capacity - initial_rx;
                if (port_pool_) port_pool_->release_tcp(port);
            }
        }

        auto request_fin(TcpFlow& f, std::uint64_t now) -> void {
            if (f.state != TcpFlow::State::established || f.fin_requested) return;
            f.fin_requested = true;
            flush_tx(f, now);
        }

        auto on_rx_read(TcpFlow& f, std::uint64_t now, std::size_t bytes) -> void;

        auto flush_tx(TcpFlow& f, std::uint64_t now) -> void {
            if (f.state != TcpFlow::State::established || !f.peer_mss) return;
            if (send_batch_ && now < f.write_retry) return;
            f.write_retry = 0;
            auto const cap = std::min<std::size_t>(32768, f.peer_window);
            auto const limit = send_batch_ ? cap : std::size_t{f.peer_mss};
            while (f.send->in_flight() < cap && f.send->in_flight() < f.send->queued()) {
                auto budget = std::min(limit, cap - f.send->in_flight());
                auto slice = f.send->unsent_view(budget);
                if (slice.empty()) break;
                auto const rw = win16(f);
                if (slice.size() > f.peer_mss) {
                    if (emit_batch(f, slice, rw, now)) continue;
                    if (f.state == TcpFlow::State::closed) return;
                } else if (emit_tcp(f, slice.sequence, f.recv->next(), 0x18, rw, {}, slice.head, slice.tail)) {
                    f.write_failures = 0;
                    f.ack_pending = false;
                    f.ack_retry = 0;
                    f.last_rx_win = rw;
                    if (!f.send->sent(slice.size(), now)) {
                        f.state = TcpFlow::State::closed;
                        f.changed.set();
                        return;
                    }
                    continue;
                }
                // A refused first segment has no ACK to resume it. For short
                // batches retry the unsent suffix even if the peer delays ACKs.
                if (send_batch_ || !f.send->in_flight()) {
                    auto delay = std::uint64_t{1} << std::min(f.write_failures, 8u);
                    f.write_retry = std::min(now, std::numeric_limits<std::uint64_t>::max() - delay) + delay;
                    if (f.write_failures < 8) ++f.write_failures;
                }
                break;
            }
            if (f.peer_window == 0 && f.send->in_flight() == 0 && f.send->queued() > 0 && f.persist_deadline == 0)
                f.persist_deadline = now + 500;
            if (f.fin_requested && !f.fin_sent && f.send->queued() == 0) {
                f.fin_seq = f.send->next();
                f.fin_sent = true;
                f.fin_retries = 0;
                f.fin_deadline = now + 1000;
                auto const rw = win16(f);
                if (emit_tcp(f, f.fin_seq, f.recv->next(), 0x11, rw, {}, {})) {
                    f.last_rx_win = rw;
                    f.ack_pending = false;
                }
            }
        }

        auto open_udp() -> std::shared_ptr<UdpFlow> {
            auto port = alloc_udp_port(); if (!port) return nullptr;
            struct Guard { L3PortPool* pool; std::uint16_t p; bool armed; ~Guard() { if (armed && pool) pool->release_udp(p); } } pg{port_pool_.get(), *port, true};
            auto flow = std::make_shared<UdpFlow>();
            flow->local_port = *port;
            udp_.insert(flow); pg.armed = false;
            return flow;
        }
        auto close_udp(UdpFlow& f) -> void {
            auto* found = udp_.find(f.local_port); if (!found || found != &f) return;
            f.closed = true; f.rx_event.set();
            auto const port = f.local_port;
            if (udp_.erase(port, &f) && port_pool_) port_pool_->release_udp(port);
        }

        auto send_udp(UdpFlow const& f, bool is_v6, std::span<std::uint8_t const> dst,
                      std::uint16_t dport, std::span<std::uint8_t const> payload) -> bool {
            if (f.closed) return false;
            auto buf = std::exchange(tx_scratch_, {});
            if (!is_v6) {
                if (!cfg_.has_v4 || dst.size() < 4) { tx_scratch_ = std::move(buf); return false; }
                packet::Address4 d4{};
                std::copy_n(dst.begin(), 4, d4.begin());
                auto pkt = packet::make_udp4(cfg_.local_v4, d4, f.local_port, dport, payload, cfg_.mtu, std::move(buf));
                if (!pkt) return false;
                bool ok = send_fn_(send_ctx_, *pkt);
                tx_scratch_ = std::move(*pkt);
                return ok;
            }
            if (!cfg_.has_v6 || dst.size() < 16) { tx_scratch_ = std::move(buf); return false; }
            packet::Address6 d6{};
            std::copy_n(dst.begin(), 16, d6.begin());
            auto pkt = packet::make_udp6(cfg_.local_v6, d6, f.local_port, dport, payload, cfg_.mtu, std::move(buf));
            if (!pkt) return false;
            bool ok = send_fn_(send_ctx_, *pkt);
            tx_scratch_ = std::move(*pkt);
            return ok;
        }

        auto on_ip_packet(std::span<std::uint8_t const> pkt, std::uint64_t now,
                          ReceiveMode mode = ReceiveMode::immediate) -> void;

        auto tick(std::uint64_t now) -> void;
        [[nodiscard]] auto next_tick_ms(std::uint64_t now) const noexcept -> std::optional<std::uint64_t> {
            std::optional<std::uint64_t> next;
            auto clamp = [&](std::uint64_t t) noexcept { if (!next || t < *next) next = t; };
            for (auto const& f : tcp_.items()) {
                if (f->state == TcpFlow::State::syn_sent) clamp(f->syn_deadline);
                else if (f->state == TcpFlow::State::established) {
                    if (f->ack_pending || f->flush_pending) clamp(now);
                    if (f->ack_retry) clamp(f->ack_retry);
                    if (f->write_retry) clamp(f->write_retry);
                    if (f->send && f->send->fast_retransmit_pending()) clamp(now + 1);
                    else if (f->send && f->send->deadline()) {
                        auto at = *f->send->deadline();
                        clamp(at > now ? at : now + 25);
                    }
                    if (f->persist_deadline) clamp(f->persist_deadline);
                    if (f->fin_sent && !f->fin_acked) clamp(f->fin_deadline);
                }
            }
            return next;
        }
    };
}
