module plugin.wireguard.multi_peer_outbound;
import std;
import plugin.wireguard.packet;
import plugin.wireguard.crypto;
import plugin.wireguard.endpoint;
import plugin.wireguard.identity;
import plugin.wireguard.port_types;
import plugin.wireguard.registry;
import plugin.wireguard.routing;

namespace wireguard {
    auto MultiPeerOutbound::prepare_handshake(Slot& slot, HandshakeRequest request, Clock::time_point now,
                                              std::chrono::system_clock::time_point wall)
        -> std::expected<std::optional<EndpointDatagram>, MultiPeerError> {
        auto registry = registry_.batch();
        auto result = port_detail::prepare_handshake(identity_->services(), registry, slot.internal_handle,
            *slot.endpoint, request, now, wall);
        if (result) return std::move(*result);
        switch (result.error().code) {
        case PortError::entropy: return std::unexpected(MultiPeerError::entropy);
        case PortError::clock: return std::unexpected(MultiPeerError::clock);
        case PortError::host: return std::unexpected(MultiPeerError::full);
        default: return std::unexpected(MultiPeerError::protocol);
        }
    }

    auto MultiPeerOutbound::poll_tx(Clock::time_point now, std::chrono::system_clock::time_point wall,
                                    std::vector<OutboundDatagram>& out, std::size_t max_datagrams)
        -> std::expected<Clock::time_point, MultiPeerError> {
        out.clear();
        if (auto ok = observe(now); !ok) return std::unexpected(ok.error());
        auto wake = Clock::time_point::max();
        auto const n = slots_.size();
        for (std::size_t step = 0; step < n && out.size() < max_datagrams; ++step) {
            auto const idx = next_poll_slot_;
            if (++next_poll_slot_ == n) next_poll_slot_ = 0;
            if (!slots_[idx]) continue;
            auto& slot = *slots_[idx];
            if (!slot.occupied || !slot.endpoint) continue;
            if (slot.next_poll > now) {
                wake = std::min(wake, slot.next_poll);
                continue;
            }
            auto deadline = Clock::time_point::max();
            if (slot.spec.on_demand && !slot.endpoint->queued_packets()) {
                auto const timeout = slot.spec.idle_timeout;
                auto const idle = timeout > std::chrono::duration_cast<std::chrono::seconds>(
                    Clock::time_point::max() - slot.last_activity)
                    ? Clock::time_point::max() : slot.last_activity + timeout;
                if (now >= idle) {
                    sleep_slot(slot);
                    continue;
                }
                deadline = idle;
            }
            auto polled = slot.endpoint->poll(now);
            if (!polled) return std::unexpected(MultiPeerError::protocol);
            if (auto synced = sync_registry(slot); !synced) return std::unexpected(synced.error());
            if (polled->handshake) {
                auto prepared = prepare_handshake(slot, *polled->handshake, now, wall);
                if (!prepared) return std::unexpected(prepared.error());
                polled->datagram = std::move(*prepared);
            }
            if (!polled->datagram) {
                if (polled->gave_up && slot.spec.on_demand) deadline = now;
                slot.next_poll = std::min(deadline, slot.endpoint->next_poll(now));
                wake = std::min(wake, slot.next_poll);
                continue;
            }
            auto& dg = *polled->datagram;
            // Endpoint only produces canonical frames. Standard peers can
            // send them unchanged, including the three zero reserved bytes.
            if (slot.spec.reserved.provider() != Provider::standard && !slot.spec.reserved.apply(dg.bytes))
                return std::unexpected(MultiPeerError::protocol);
            out.push_back({slot.handle, dg.destination, std::move(dg.bytes), dg.kind,
                           slot.internal_handle, dg.serial});
        }
        return wake;
    }

    auto MultiPeerOutbound::output_valid(OutboundDatagram const& dg) const noexcept -> bool {
        auto const* slot = find_by_public(dg.peer);
        return slot && slot->endpoint && slot->internal_handle == dg.instance &&
               slot->endpoint->output_valid(dg.serial);
    }

    auto MultiPeerOutbound::complete_send(OutboundDatagram const& dg, bool success, Clock::time_point now)
        -> bool {
        auto* slot = find_by_public(dg.peer);
        if (!slot || !slot->endpoint || slot->internal_handle != dg.instance ||
            !slot->endpoint->output_valid(dg.serial) || !observe(now) ||
            !slot->endpoint->complete_send(dg.serial, success, now)) return false;
        slot->next_poll = {};
        if (success) {
            ++stats_.tx_datagrams;
            if (dg.kind == OutboundKind::data) {
                slot->state = PeerActivationState::active;
                slot->last_activity = now;
            }
        } else {
            ++stats_.tx_failed;
        }
        return true;
    }
}
