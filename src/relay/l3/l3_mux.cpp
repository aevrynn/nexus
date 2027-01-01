module relay.l3_mux;
import std;
import packet;
import containers.ring_queue;
import tcp.send;
import tcp.receive;
import capy;

namespace relay {
    auto L3Mux::emit_batch(TcpFlow& f, tcp::SendView bytes, std::uint16_t window, std::uint64_t now) -> bool {
        // All TCP flows on this mux share the same reusable packet buffers.
        // Do not advance TimedSend until the endpoint accepts a prefix.
        if (!batch_scratch_) batch_scratch_ = std::make_unique<BatchStorage>();
        std::array<PacketView, send_batch_limit> views;
        auto const ack = f.recv->next();
        auto const mss = std::size_t{f.peer_mss};
        auto const available = bytes.size();
        std::size_t count = 0;
        while (count < views.size() && !bytes.empty()) {
            auto n = std::min(bytes.size(), mss);
            auto head = bytes.head.first(std::min(n, bytes.head.size()));
            auto tail = bytes.tail.first(n - head.size());
            auto& storage = count ? (*batch_scratch_)[count - 1] : tx_scratch_;
            auto packet = make_tcp(std::move(storage), f, bytes.sequence, ack, 0x18, window, {}, head, tail);
            if (!packet) return false;
            storage = std::move(*packet);
            views[count++] = storage;
            bytes.sequence += static_cast<std::uint32_t>(n);
            bytes.head = bytes.head.subspan(head.size());
            bytes.tail = bytes.tail.subspan(tail.size());
            if (bytes.head.empty()) bytes.head = std::exchange(bytes.tail, {});
        }
        auto accepted = send_batch_(send_ctx_, std::span(views).first(count));
        if (!accepted || f.state == TcpFlow::State::closed) return false;
        if (accepted > count) {
            f.state = TcpFlow::State::closed;
            f.changed.set();
            return false;
        }
        f.write_failures = 0;
        f.ack_pending = false;
        f.ack_retry = 0;
        f.last_rx_win = window;
        // The first MSS sets the RTT checkpoint and arms retransmission.
        // All remaining segments use the same send time. Commit their bytes
        // together, accounting for a short segment only at the end.
        auto const committed = std::min(available, accepted * mss);
        if (!f.send->sent(mss, now) || (committed > mss && !f.send->sent(committed - mss, now))) {
            // The endpoint already owns this prefix. Never submit it twice.
            f.state = TcpFlow::State::closed;
            f.changed.set();
            return false;
        }
        return accepted == count;
    }

    auto L3Mux::handle_tcp_seg(bool is_v6, std::span<std::uint8_t const> src_ip, std::uint16_t sport, std::uint16_t dport,
                              std::uint32_t seq, std::uint32_t ack, std::uint16_t flags, std::uint16_t peer_win,
                              std::span<std::uint8_t const> opts, std::span<std::uint8_t const> payload,
                              std::uint64_t now, ReceiveMode mode) -> void {
        auto* fp = tcp_.find(dport);
        if (!fp) return;
        auto& f = *fp;
        if (f.is_v6 != is_v6 || f.remote_port != sport || !same_remote(is_v6, f.remote, src_ip) || f.state == TcpFlow::State::closed)
            return;
        if (flags & 0x04) {
            f.state = TcpFlow::State::closed;
            f.changed.set();
            return;
        }
        if (f.state == TcpFlow::State::syn_sent) {
            if ((flags & 0x12) != 0x12 || ack != f.iss + 1) return;
            auto syn = packet::parse_tcp_syn_options(opts);
            if (!syn) return;
            auto sb = tcp::TimedSend::create(f.iss + 1, 65536);
            auto rb = tcp::ReceiveBuffer::create(seq + 1, initial_rx);
            if (!sb || !rb) { f.state = TcpFlow::State::closed; f.changed.set(); return; }
            f.send.emplace(std::move(*sb));
            f.recv.emplace(std::move(*rb));
            f.peer_mss = std::min(local_mss(is_v6), std::max<std::uint16_t>(536, syn->mss.value_or(536)));
            f.peer_sack = syn->sack_permitted;
            if (syn->window_scale && offer_scale(f)) {
                f.peer_shift = *syn->window_scale;
                f.local_shift = rx_shift;
            }
            // RFC 7323: SYN and SYN-ACK window fields are never scaled.
            f.peer_window = peer_win;
            f.send->set_peer_window(peer_win);
            f.state = TcpFlow::State::established;
            if (mode == ReceiveMode::deferred) f.ack_pending = true;
            else send_ack(f, now);
            f.changed.set();
            return;
        }
        bool need_ack = false, defer = false;
        tcp::SackBlock duplicate;
        if (flags & 0x10) {
            f.peer_window = static_cast<std::uint32_t>(peer_win) << ((flags & 0x02) ? 0 : f.peer_shift);
            if (f.peer_window > 0) { f.persist_deadline = 0; f.persist_retries = 0; }
            std::uint32_t data_ack = ack;
            if (f.fin_sent && ack == f.fin_seq + 1) {
                f.fin_acked = true;
                data_ack = f.send->next();
            }
            bool carries_data_or_ctrl = !payload.empty() || ((flags & 0x03u) != 0);
            (void)f.send->acknowledge(data_ack, now, carries_data_or_ctrl, f.peer_window);
            if (mode == ReceiveMode::deferred) f.flush_pending = true;
            else flush_tx(f, now);
            if (f.state == TcpFlow::State::closed) return;
        }
        if (!payload.empty()) {
            // Pair in-order ACKs within one receive burst. A gap, a gap fill,
            // a duplicate or a FIN must always be acknowledged immediately.
            auto const ordered = seq == f.recv->next() && !f.recv->has_gaps();
            auto const result = f.recv->insert(seq, payload);
            // On window pressure or a duplicate while holes remain, wait one
            // RTO before sampling growth again. Reads and ACKs stay immediate.
            if ((result.outside || (!result.duplicate_block.empty() && f.recv->has_gaps())) &&
                f.local_shift && f.recv->capacity() < max_rx) {
                f.read_bytes = 0;
                f.read_started = now + f.send->rto();
            }
            duplicate = result.duplicate_block;
            defer = mode == ReceiveMode::batched && !f.ack_pending && !(flags & 0x03) &&
                ordered && result.accepted == payload.size() && f.recv->window() >= f.peer_mss;
            need_ack = true;
        }
        if (flags & 0x01) {
            auto fr = f.recv->insert_fin(seq + static_cast<std::uint32_t>(payload.size()));
            if (fr == tcp::FinResult::accepted || fr == tcp::FinResult::duplicate) need_ack = true;
        }
        if (need_ack && !f.ack_retry) {
            if (mode == ReceiveMode::deferred) {
                f.ack_pending = true;
                if (!duplicate.empty()) f.pending_duplicate = duplicate;
            } else if (defer) f.ack_pending = true;
            else send_ack(f, now, duplicate);
        }
        if (need_ack || (flags & 0x10)) f.changed.set();
    }

    auto L3Mux::on_rx_read(TcpFlow& f, std::uint64_t now, std::size_t bytes) -> void {
        if (f.state != TcpFlow::State::established || !f.recv || f.recv->finished()) return;
        auto const capacity = f.recv->capacity();
        if (f.local_shift && capacity < max_rx && extra_rx_ + capacity <= extra_rx_budget && now >= f.read_started) {
            // Sample application consumption on reads only. Grow one step after a
            // full window in two RTTs, and only when there is nothing to copy.
            auto const interval = 2 * std::clamp<std::uint64_t>(f.send->srtt_ms().value_or(50), 8, 250);
            if (!f.read_bytes || now - f.read_started > interval) {
                f.read_started = now;
                f.read_bytes = 0;
            }
            f.read_bytes = static_cast<std::uint32_t>(std::min(capacity, f.read_bytes + bytes));
            if (f.read_bytes == capacity && !f.recv->ready() && !f.recv->has_gaps()) {
                if (f.recv->grow_if_empty(capacity * 2)) extra_rx_ += capacity;
                f.read_bytes = 0;
            }
        }
        auto const prior = static_cast<std::uint32_t>(f.last_rx_win) << f.local_shift;
        auto const window = static_cast<std::uint32_t>(win16(f)) << f.local_shift;
        if (!f.ack_retry && window > prior && (prior < f.peer_mss || window - prior >= 16384))
            send_ack(f, now);
    }

    auto L3Mux::on_ip_packet(std::span<std::uint8_t const> pkt, std::uint64_t now,
                             ReceiveMode mode) -> void {
        if (pkt.size() < 20) return;
        auto ver = pkt[0] >> 4;
        if (ver == 4) {
            // Select the transport before verifying the IPv4 header checksum.
            if (pkt[9] == 17) {
                auto u = packet::parse_udp4(pkt);
                if (!u) return;
                if (auto* flow = udp_.find(u->destination_port); flow && !flow->rx_queue.full()) {
                    UdpDatagram dg{false, {}, u->source_port, {u->payload.begin(), u->payload.end()}};
                    std::ranges::copy(u->source, dg.source.begin());
                    flow->rx_queue.push_back(std::move(dg));
                    flow->rx_event.set();
                }
                return;
            }
            if (pkt[9] != 6) return;
            if (auto t = packet::parse_tcp4(pkt)) {
                handle_tcp_seg(false, t->source, t->source_port, t->destination_port,
                               t->sequence, t->acknowledgement, t->flags, t->window, t->options, t->payload, now, mode);
            }
        } else if (ver == 6 && pkt.size() >= 40) {
            // IPv6 extension headers still need the full transport parsers.
            if (pkt[6] != 6) {
                auto u = packet::parse_udp6(pkt);
                if (!u && pkt[6] == 17) return;
                if (u) {
                    if (auto* flow = udp_.find(u->destination_port); flow && !flow->rx_queue.full()) {
                        UdpDatagram dg{true, u->source, u->source_port, {u->payload.begin(), u->payload.end()}};
                        flow->rx_queue.push_back(std::move(dg));
                        flow->rx_event.set();
                    }
                    return;
                }
            }
            if (auto t = packet::parse_tcp6(pkt)) {
                handle_tcp_seg(true, t->source, t->source_port, t->destination_port,
                               t->sequence, t->acknowledgement, t->flags, t->window, t->options, t->payload, now, mode);
            }
        }
    }

    auto L3Mux::tick(std::uint64_t now) -> void {
        // Holding only due flows keeps callbacks safe if they close another flow.
        auto snap = std::move(tick_scratch_);
        snap.clear();
        for (auto const& f : tcp_.items()) {
            if (f->state == TcpFlow::State::syn_sent) {
                if (now >= f->syn_deadline) snap.push_back(f);
            } else if (f->state == TcpFlow::State::established &&
                       (f->ack_pending || f->flush_pending || (f->ack_retry && now >= f->ack_retry) ||
                        (f->write_retry && now >= f->write_retry) ||
                        (f->persist_deadline && now >= f->persist_deadline) ||
                        (f->fin_sent && !f->fin_acked && now >= f->fin_deadline) ||
                        f->send->fast_retransmit_pending() ||
                        (f->send->deadline() && now >= *f->send->deadline()))) {
                snap.push_back(f);
            }
        }
        for (auto& f : snap) {
            if (f->state == TcpFlow::State::closed) continue;
            if (f->state == TcpFlow::State::syn_sent && now >= f->syn_deadline) {
                if (f->syn_retries >= 4) { f->state = TcpFlow::State::closed; f->changed.set(); continue; }
                ++f->syn_retries;
                f->syn_deadline = now + (1000ull << std::min(f->syn_retries, 3u));
                (void)emit_syn(*f);
            } else if (f->state == TcpFlow::State::established) {
                if (std::exchange(f->flush_pending, false) || (f->write_retry && now >= f->write_retry)) flush_tx(*f, now);
                if (f->state == TcpFlow::State::closed) continue;
                if (f->ack_pending || !f->pending_duplicate.empty() || (f->ack_retry && now >= f->ack_retry))
                    send_ack(*f, now, std::exchange(f->pending_duplicate, {}));
                if (f->send->expired(now)) { f->state = TcpFlow::State::closed; f->changed.set(); continue; }
                auto const rtx_max = f->peer_window ? std::min<std::size_t>(f->peer_mss, f->peer_window) : std::size_t{f->peer_mss};
                if (auto d = f->send->due_view(now, rtx_max); d && *d) {
                    auto const rw = win16(*f);
                    if (emit_tcp(*f, (*d)->sequence, f->recv->next(), 0x18, rw, {}, (*d)->head, (*d)->tail)) {
                        f->last_rx_win = rw;
                        (void)f->send->retransmitted(now);
                    }
                } else if (f->peer_window == 0 && f->send->in_flight() == 0 && f->send->queued() > 0 &&
                           f->persist_deadline && now >= f->persist_deadline) {
                    if (f->persist_retries >= 8) { f->state = TcpFlow::State::closed; f->changed.set(); continue; }
                    ++f->persist_retries;
                    f->persist_deadline = now + (500ull << std::min(f->persist_retries, 4u));
                    auto const rw = win16(*f);
                    if (emit_tcp(*f, f->send->una() - 1, f->recv->next(), 0x10, rw, {}, {})) f->last_rx_win = rw;
                } else if (f->fin_sent && !f->fin_acked && now >= f->fin_deadline) {
                    if (f->fin_retries >= 8) { f->state = TcpFlow::State::closed; f->changed.set(); continue; }
                    ++f->fin_retries;
                    f->fin_deadline = now + (1000ull << std::min(f->fin_retries, 3u));
                    auto const rw = win16(*f);
                    if (emit_tcp(*f, f->fin_seq, f->recv->next(), 0x11, rw, {}, {})) f->last_rx_win = rw;
                }
            }
        }
        snap.clear();
        tick_scratch_ = std::move(snap);
    }
}
