module relay.endpoints.openvpn_server_impl;
import std;
import relay.endpoints.openvpn_server;
import relay.endpoints.openvpn_server_pool;
import capy;
import corosio;

namespace relay::endpoints {
    auto OpenVpnServerHost::CrossTxResume::operator()() const noexcept -> void {
        auto self = std::move(host->cross_tx_keepalive_); if (!self) return;
        struct Guard { std::shared_ptr<OpenVpnServerHost> h; ~Guard() noexcept { h->active_tasks_.fetch_sub(1, std::memory_order_acq_rel); } } g{std::move(self)};
        auto& batch = g.h->draining_tx_;
        {
            std::lock_guard lk(g.h->cross_tx_mu_);
            std::swap(batch, g.h->cross_tx_q_);
            g.h->cross_tx_posted_.store(false, std::memory_order_release);
        }
        for (auto const& e : batch.entries) try {
            (void)g.h->send_ip_to_peer_on_executor(e.peer, std::span(batch.bytes).subspan(e.offset, e.length));
        } catch (...) {}
        batch.clear();
    }
    auto OpenVpnServerHost::CrossTxDestroy::operator()() const noexcept -> void {
        if (auto self = std::move(host->cross_tx_keepalive_)) { self->cross_tx_posted_.store(false, std::memory_order_release); self->active_tasks_.fetch_sub(1, std::memory_order_acq_rel); }
    }
    // Both ingress paths already run on the server executor. Peer forwarding
    // needs neither a round trip through the host nor the TUN submission queue.
    auto OpenVpnServerHost::route_client_ip(std::uint32_t peer_id, OpenVpnPacket packet) -> void {
        auto reply = [&](OpenVpnPacket response) {
            return !response.empty() && send_ip_to_peer_on_executor(peer_id, response);
        };
        if (callbacks_.consume && callbacks_.consume(peer_id, packet, reply)) return;
        if (auto pid = pool_.lookup_destination_peer(packet); pid && send_ip_to_peer_on_executor(*pid, packet)) {
            if (callbacks_.on_peer_routed) callbacks_.on_peer_routed();
            return;
        }
        if (callbacks_.fallback) callbacks_.fallback(packet, reply);
    }

    auto OpenVpnServerHost::submit_tun(std::span<OpenVpnPacket const> packets) -> void {
        std::array<std::uint32_t, openvpn_batch_size> peers;
        while (!packets.empty() && !stopped_flag_.load(std::memory_order_acquire)) {
            auto batch = packets.first(std::min(packets.size(), peers.size()));
            pool_.lookup_destinations(batch, peers);
            (void)enqueue_packets(batch, peers);
            packets = packets.subspan(batch.size());
        }
    }

    // The reader owns the input until return. Copy only packets with a live
    // lease into a reusable contiguous queue, then wake the executor once.
    auto OpenVpnServerHost::enqueue_packets(std::span<OpenVpnPacket const> packets,
                                            std::span<std::uint32_t const> peers) -> bool {
        std::lock_guard lk(cross_tx_mu_);
        if (stopped_flag_.load(std::memory_order_acquire)) return false;
        auto& q = cross_tx_q_;
        auto previous = q.entries.size();
        auto offset = q.bytes.size();
        try {
            for (std::size_t i = 0; i < packets.size() && q.entries.size() < kMaxPendingTunTx; ++i) {
                if (!peers[i] || packets[i].empty()) continue;
                q.entries.push_back({peers[i], q.bytes.size(), packets[i].size()});
                q.bytes.insert(q.bytes.end(), packets[i].begin(), packets[i].end());
            }
        } catch (...) {
            q.entries.resize(previous);
            q.bytes.resize(offset);
            return false;
        }
        if (q.entries.size() == previous) return false;
        if (cross_tx_posted_.exchange(true, std::memory_order_acq_rel)) return true;
        cross_tx_keepalive_ = weak_from_this().lock();
        if (cross_tx_keepalive_) {
            active_tasks_.fetch_add(1, std::memory_order_acq_rel);
            try {
                context_.get_executor().post(cross_tx_node_.item());
                return true;
            } catch (...) {
                active_tasks_.fetch_sub(1, std::memory_order_acq_rel);
                cross_tx_keepalive_.reset();
            }
        }
        cross_tx_posted_.store(false, std::memory_order_release);
        q.clear();
        return false;
    }
}
