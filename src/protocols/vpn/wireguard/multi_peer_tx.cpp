module wireguard.multi_peer_outbound;
import std;
import crypto;
import net.udp_socket;
import platform.linux_random;
import wireguard;
import wireguard.crypto;
import wireguard.endpoint;
import wireguard.identity;
import wireguard.port_types;
import wireguard.registry;
import wireguard.routing;

namespace wireguard {
    namespace {
        auto fill_random(std::span<std::uint8_t> out) noexcept -> bool {
            return platform::secure_random(std::as_writable_bytes(out)).has_value();
        }
    }

    auto MultiPeerOutbound::prepare_handshake(Slot& slot, HandshakeRequest req, Clock::time_point now,
                                              std::chrono::system_clock::time_point wall)
        -> std::expected<std::optional<EndpointDatagram>, MultiPeerError> {
        sync_registry(slot);
        SecretKey eph_bytes;
        if (!fill_random(eph_bytes.writable())) return std::unexpected(MultiPeerError::entropy);
        auto ephemeral = crypto::X25519Private::from_bytes(eph_bytes.view());
        if (!ephemeral) return std::unexpected(MultiPeerError::protocol);
        std::array<std::uint8_t, 4> seed{};
        if (!fill_random(seed)) return std::unexpected(MultiPeerError::entropy);
        auto index = registry_.reserve(slot.internal_handle, req.ticket, load_le32(seed));
        if (!index) return std::unexpected(MultiPeerError::full);

        std::expected<EndpointDatagram, EndpointFailure> out =
            std::unexpected(EndpointFailure{EndpointError::protocol, {}});
        if (req.reason == HandshakeReason::response) {
            out = slot.endpoint->respond(req, index->index, std::move(*ephemeral), now, IndexMode::exact);
        } else {
            auto secs = std::chrono::duration_cast<std::chrono::seconds>(wall.time_since_epoch());
            auto nanos = std::chrono::duration_cast<std::chrono::nanoseconds>(wall.time_since_epoch() - secs);
            auto ts = secs.count() < 0
                ? std::expected<Timestamp, Error>(std::unexpected(Error::invalid_timestamp))
                : make_timestamp(secs.count(), nanos.count());
            if (!ts) {
                (void)registry_.release(*index);
                return std::unexpected(MultiPeerError::clock);
            }
            out = slot.endpoint->initiate(req, index->index, std::move(*ephemeral), *ts,
                                          std::chrono::milliseconds(0), now, IndexMode::exact);
        }
        if (!out) {
            (void)registry_.release(*index);
            sync_registry(slot);
            if (out.error().code == EndpointError::not_due || out.error().code == EndpointError::stale_attempt)
                return {};
            return std::unexpected(MultiPeerError::protocol);
        }
        sync_registry(slot);
        return std::move(*out);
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
            if (!slot.spec.reserved.apply(dg.bytes)) return std::unexpected(MultiPeerError::protocol);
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
