module relay.l3_mux;
import std;
import tcp.send;
import tcp.receive;
import capy;

namespace relay {
    auto L3Mux::tick(std::uint64_t now) -> void {
        // Holding only due flows keeps callbacks safe if they close another flow.
        auto snap = std::move(tick_scratch_);
        snap.clear();
        for (auto const& f : tcp_.items()) {
            if (f->state == TcpFlow::State::syn_sent) {
                if (now >= f->syn_deadline) snap.push_back(f);
            } else if (f->state == TcpFlow::State::established &&
                       ((f->ack_retry && now >= f->ack_retry) ||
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
                if (f->write_retry && now >= f->write_retry) flush_tx(*f, now);
                if (f->ack_retry && now >= f->ack_retry) send_ack(*f, now);
                if (f->send->expired(now)) { f->state = TcpFlow::State::closed; f->changed.set(); continue; }
                auto const rtx_max = f->peer_window ? std::min<std::size_t>(f->peer_mss, f->peer_window) : std::size_t{f->peer_mss};
                if (auto d = f->send->due_view(now, rtx_max); d && *d) {
                    auto const rw = win16(*f->recv);
                    if (emit_tcp(*f, (*d)->sequence, f->recv->next(), 0x18, rw, {}, (*d)->head, (*d)->tail)) {
                        f->last_rx_win = rw;
                        (void)f->send->retransmitted(now);
                    }
                } else if (f->peer_window == 0 && f->send->in_flight() == 0 && f->send->queued() > 0 &&
                           f->persist_deadline && now >= f->persist_deadline) {
                    if (f->persist_retries >= 8) { f->state = TcpFlow::State::closed; f->changed.set(); continue; }
                    ++f->persist_retries;
                    f->persist_deadline = now + (500ull << std::min(f->persist_retries, 4u));
                    auto const rw = win16(*f->recv);
                    if (emit_tcp(*f, f->send->una() - 1, f->recv->next(), 0x10, rw, {}, {})) f->last_rx_win = rw;
                } else if (f->fin_sent && !f->fin_acked && now >= f->fin_deadline) {
                    if (f->fin_retries >= 8) { f->state = TcpFlow::State::closed; f->changed.set(); continue; }
                    ++f->fin_retries;
                    f->fin_deadline = now + (1000ull << std::min(f->fin_retries, 3u));
                    auto const rw = win16(*f->recv);
                    if (emit_tcp(*f, f->fin_seq, f->recv->next(), 0x11, rw, {}, {})) f->last_rx_win = rw;
                }
            }
        }
        snap.clear();
        tick_scratch_ = std::move(snap);
    }
}
