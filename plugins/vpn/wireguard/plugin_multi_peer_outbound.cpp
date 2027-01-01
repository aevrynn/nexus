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
    MultiPeerOutbound::MultiPeerOutbound(crypto::X25519Private identity) noexcept
        : identity_(std::move(identity)), ingress_(IdentityIngress::create(*identity_)) {}

    MultiPeerOutbound::~MultiPeerOutbound() { close(); }

    auto MultiPeerOutbound::create(crypto::Services const& services, SecretKey private_key)
        -> std::expected<std::unique_ptr<MultiPeerOutbound>, MultiPeerError> {
        crypto::X25519Private id(services, std::move(private_key));
        auto out = std::unique_ptr<MultiPeerOutbound>(new MultiPeerOutbound(std::move(id)));
        if (!out->ingress_) return std::unexpected(MultiPeerError::configuration);
        return out;
    }

    auto MultiPeerOutbound::observe(Clock::time_point now) noexcept -> std::expected<void, MultiPeerError> {
        if (closed_) return std::unexpected(MultiPeerError::closed);
        if (now < Clock::time_point{} || (observed_ && now < *observed_))
            return std::unexpected(MultiPeerError::clock);
        observed_ = now;
        return {};
    }

    auto MultiPeerOutbound::find_by_public(PeerHandle handle) noexcept -> Slot* {
        if (handle.slot >= slots_.size() || !handle.generation || !slots_[handle.slot]) return nullptr;
        auto& s = *slots_[handle.slot];
        return (s.occupied && s.handle == handle) ? &s : nullptr;
    }

    auto MultiPeerOutbound::find_by_public(PeerHandle handle) const noexcept -> Slot const* {
        if (handle.slot >= slots_.size() || !handle.generation || !slots_[handle.slot]) return nullptr;
        auto const& s = *slots_[handle.slot];
        return (s.occupied && s.handle == handle) ? &s : nullptr;
    }

    auto MultiPeerOutbound::find_by_internal(PeerHandle internal) noexcept -> Slot* {
        if (internal.slot >= slots_.size() || !internal.generation || !slots_[internal.slot]) return nullptr;
        auto& s = *slots_[internal.slot];
        return (s.occupied && s.internal_handle == internal) ? &s : nullptr;
    }

    auto MultiPeerOutbound::find_by_internal(PeerHandle internal) const noexcept -> Slot const* {
        if (internal.slot >= slots_.size() || !internal.generation || !slots_[internal.slot]) return nullptr;
        auto const& s = *slots_[internal.slot];
        return (s.occupied && s.internal_handle == internal) ? &s : nullptr;
    }

    auto MultiPeerOutbound::unbind_internal_handle(Slot& slot) noexcept -> void {
        if (!slot.internal_handle.generation) return;
        (void)routes_.erase(slot.internal_handle);
        (void)keys_.erase(slot.internal_handle);
        (void)registry_.erase(slot.internal_handle);
        slot.internal_handle = {};
    }

    auto MultiPeerOutbound::rotate_internal_handle(Slot& slot) -> std::expected<void, MultiPeerError> {
        auto old=slot.internal_handle;
        if (!routes_.valid(old) || !keys_.view().matches(old,slot.spec.peer_public))
            return std::unexpected(MultiPeerError::protocol);
        auto next=registry_.rotate(old,[&](PeerHandle replacement) noexcept {
            // Both handles share one existing live slot. A higher generation
            // rebinds all routes in place without growing either table.
            if (!keys_.activate(replacement,slot.spec.peer_public)) return false;
            return routes_.rebind_peer(old,replacement).has_value();
        });
        if (!next) return std::unexpected(MultiPeerError::full);
        slot.internal_handle=*next;
        return {};
    }

    auto MultiPeerOutbound::sync_registry(Slot& slot) noexcept -> std::expected<void, MultiPeerError> {
        if (slot.endpoint && slot.endpoint->indexes_changed() && !registry_.sync(slot.internal_handle, *slot.endpoint))
            return std::unexpected(MultiPeerError::protocol);
        return {};
    }

    auto MultiPeerOutbound::create_endpoint_for(Slot& slot) -> std::expected<void, MultiPeerError> {
        EndpointConfig cfg{}; cfg.peer_public = slot.spec.peer_public; cfg.allowed_ips = slot.spec.allowed_ips;
        cfg.peer = slot.spec.endpoint; cfg.mtu = slot.spec.mtu; cfg.persistent_keepalive = slot.spec.persistent_keepalive;
        auto psk = slot.spec.psk ? std::span<std::uint8_t const>(slot.spec.psk->view()) : std::span<std::uint8_t const>{};
        auto created = Endpoint::emplace_into(slot.endpoint, identity_->duplicate(), std::move(cfg), psk);
        if (!created) return std::unexpected(MultiPeerError::configuration);
        slot.next_poll = {};
        slot.endpoint->seed_initiation_timestamp(slot.saved_timestamp);
        return {};
    }

    auto MultiPeerOutbound::sleep_slot(Slot& slot) noexcept -> void {
        if (!slot.occupied || slot.state == PeerActivationState::asleep) return;
        if (slot.endpoint) {
            if (auto ts = slot.endpoint->last_initiation_timestamp(); ts > slot.saved_timestamp) slot.saved_timestamp = ts;
            slot.endpoint->close(); slot.endpoint.reset();
        }
        // Keep routes & public key active so outbound packets wake this peer transparently.
        if (auto lat = registry_.latest(slot.internal_handle)) (void)registry_.sync(slot.internal_handle, ReceiverIndexes{}, *lat);
        slot.state = PeerActivationState::asleep; ++stats_.sleeps;
    }

    auto MultiPeerOutbound::wake_slot(Slot& slot, Clock::time_point now) -> std::expected<void, MultiPeerError> {
        if (auto lat = registry_.latest(slot.internal_handle); lat && *lat > 0)
            if (auto rotated = rotate_internal_handle(slot); !rotated) return rotated;
        if (!slot.endpoint) if (auto created = create_endpoint_for(slot); !created) return created;
        slot.state = PeerActivationState::waking; slot.last_activity = now; ++stats_.wakes;
        return slot.endpoint->request_handshake(now) ? std::expected<void, MultiPeerError>{} : std::unexpected(MultiPeerError::protocol);
    }

    auto MultiPeerOutbound::add_peer(OutboundPeerSpec spec, Clock::time_point now)
        -> std::expected<PeerHandle, MultiPeerError> {
        if (auto ok = observe(now); !ok) return std::unexpected(ok.error());
        if (spec.allowed_ips.empty() || (spec.endpoint.family
            ? !spec.endpoint.port || (spec.endpoint.family != 4 && spec.endpoint.family != 6)
            : spec.endpoint.port != 0))
            return std::unexpected(MultiPeerError::configuration);
        if (spec.on_demand && spec.idle_timeout.count() <= 0)
            return std::unexpected(MultiPeerError::configuration);
        for (auto const& prefix : spec.allowed_ips) {
            if (!valid_prefix(prefix)) return std::unexpected(MultiPeerError::invalid_prefix);
        }
        auto handle=registry_.add();
        if (!handle) return std::unexpected(MultiPeerError::full);
        // Registration determines the slot once. Only the internal generation
        // changes during sleep/wake, so lookup never needs a reverse table.
        auto index=handle->slot;
        if (index >= slots_.size()) slots_.resize(static_cast<std::size_t>(index) + 1);
        if (!slots_[index]) slots_[index] = std::make_unique<Slot>();
        auto& slot=*slots_[index];
        slot.handle=slot.internal_handle=*handle;
        slot.saved_timestamp={}; slot.last_activity=now; slot.spec=std::move(spec);
        struct Rollback {
            MultiPeerOutbound& owner;
            Slot& slot;
            ~Rollback() {
                if (slot.occupied) return;
                owner.unbind_internal_handle(slot);
                owner.slots_[slot.handle.slot].reset();
            }
        } rollback{*this,slot};
        auto activated=keys_.activate(*handle,slot.spec.peer_public);
        if (!activated) {
            if (activated.error().code==identity::ErrorCode::duplicate_key) return std::unexpected(MultiPeerError::duplicate_peer);
            if (activated.error().code==identity::ErrorCode::invalid_key) return std::unexpected(MultiPeerError::configuration);
            return std::unexpected(MultiPeerError::full);
        }
        if (slot.spec.on_demand || !slot.spec.endpoint.family) slot.state=PeerActivationState::asleep;
        else {
            auto created=create_endpoint_for(slot);
            if (!created) return std::unexpected(created.error());
            slot.state=PeerActivationState::waking;
            if (!slot.endpoint->request_handshake(now)) return std::unexpected(MultiPeerError::protocol);
        }
        if (!routes_.activate(*handle) || !routes_.prepare_assign(slot.spec.allowed_ips))
            return std::unexpected(MultiPeerError::full);
        for (auto const& prefix:slot.spec.allowed_ips) {
            if (!routes_.assign(*handle,prefix)) return std::unexpected(MultiPeerError::full);
        }
        if (auto synced = sync_registry(slot); !synced) return std::unexpected(synced.error());
        slot.occupied=true;
        return slot.handle;
    }

    auto MultiPeerOutbound::remove_peer(PeerHandle handle) noexcept -> std::expected<void, MultiPeerError> {
        auto* slot = find_by_public(handle);
        if (!slot) return std::unexpected(MultiPeerError::peer_not_found);
        if (slot->endpoint) { slot->endpoint->close(); slot->endpoint.reset(); }
        if (slot->spec.psk) slot->spec.psk->clear();
        unbind_internal_handle(*slot);
        slots_[handle.slot].reset();
        return {};
    }

    auto MultiPeerOutbound::update_peer_endpoint(PeerHandle handle, EndpointAddress endpoint) noexcept
        -> std::expected<void, MultiPeerError> {
        if (!endpoint.port || (endpoint.family != 4 && endpoint.family != 6))
            return std::unexpected(MultiPeerError::configuration);
        auto* slot = find_by_public(handle);
        if (!slot) return std::unexpected(MultiPeerError::peer_not_found);
        if (slot->endpoint) {
            if (!slot->endpoint->change_path(endpoint, false))
                return std::unexpected(MultiPeerError::configuration);
        }
        if (auto synced = sync_registry(*slot); !synced) return synced;
        slot->next_poll = {};
        slot->spec.endpoint = endpoint;
        return {};
    }

    auto MultiPeerOutbound::set_peer_address(PeerHandle handle, EndpointAddress endpoint, Clock::time_point now)
        -> std::expected<void, MultiPeerError> {
        if (auto ok = observe(now); !ok) return ok;
        auto* slot = find_by_public(handle);
        if (!slot) return std::unexpected(MultiPeerError::peer_not_found);
        if (slot->spec.endpoint == endpoint) return {};
        if (!endpoint.family && !endpoint.port) {
            sleep_slot(*slot);
            slot->spec.endpoint = {};
            return {};
        }
        bool const was_unavailable = !slot->spec.endpoint.family;
        if (auto updated = update_peer_endpoint(handle, endpoint); !updated) return updated;
        if (was_unavailable && !slot->spec.on_demand) return wake_slot(*slot, now);
        return {};
    }

    auto MultiPeerOutbound::enqueue_ip(Bytes input, Clock::time_point now, std::vector<std::uint8_t>&& storage)
        -> std::expected<PeerHandle, MultiPeerError> {
        if (auto ok = observe(now); !ok) return std::unexpected(ok.error());
        auto packet = parse_inner_packet(input);
        if (!packet || packet->packet.size() != input.size()) return std::unexpected(MultiPeerError::protocol);
        auto dst = std::span(packet->destination).first(packet->family == 4 ? 4u : 16u);
        auto owner = routes_.lookup(packet->family, dst);
        auto* slot = owner ? find_by_internal(*owner) : nullptr;
        if (!slot || !slot->spec.endpoint.family) {
            ++stats_.route_misses;
            return std::unexpected(MultiPeerError::no_route);
        }
        if (slot->state == PeerActivationState::asleep) {
            if (auto woke = wake_slot(*slot, now); !woke) return std::unexpected(woke.error());
        } else {
            slot->last_activity = now;
        }
        slot->next_poll = {};
        auto enq = slot->endpoint->enqueue(*packet, now, std::move(storage));
        if (!enq) {
            if (enq.error().code == EndpointError::queue_full)
                return std::unexpected(MultiPeerError::queue_full);
            return std::unexpected(MultiPeerError::protocol);
        }
        return slot->handle;
    }

    auto MultiPeerOutbound::receive_udp(std::span<std::uint8_t const> wire, EndpointAddress source,
                                        Clock::time_point now)
        -> std::expected<bool, MultiPeerError> {
        if (auto ok = observe(now); !ok) return std::unexpected(ok.error());
        PacketFields fields;
        bool has_nonzero_reserved;
        auto mtype = message_type(wire, &fields, &has_nonzero_reserved);
        if (!mtype) return false;
        // Only control messages require a canonical complete wire image.
        // Transport uses the decoded fields and the original ciphertext.
        static_assert(initiation_size >= response_size && initiation_size >= cookie_size);
        std::array<std::uint8_t, initiation_size> control;
        if (has_nonzero_reserved && *mtype != MessageType::transport) {
            std::ranges::copy(wire, control.begin());
            control[1] = control[2] = control[3] = 0;
            wire = Bytes(control).first(wire.size());
        }

        if (*mtype == MessageType::initiation) {
            if (!ingress_) return false;
            auto rec = ingress_->receive(wire, source, true, now, keys_.view(), false, false);
            if (!rec || !rec->selected) return false;
            auto ih = rec->selected->peer();
            auto* slot = find_by_internal(ih);
            if (!slot || !slot->spec.endpoint.family) return false;
            if (has_nonzero_reserved && slot->spec.reserved.provider() == Provider::standard) return false;
            bool const was_asleep = (slot->state == PeerActivationState::asleep);
            if (was_asleep) {
                if (auto created = create_endpoint_for(*slot); !created) return std::unexpected(created.error());
            }
            slot->next_poll = {};
            auto res = slot->endpoint->receive_selected(std::move(*rec->selected), keys_.view(), now, routes_.view(ih));
            if (!res) {
                if (was_asleep) { slot->endpoint->close(); slot->endpoint.reset(); }
                else if (auto synced = sync_registry(*slot); !synced) return std::unexpected(synced.error());
                return false;
            }
            if (was_asleep) {
                if (auto lat = registry_.latest(slot->internal_handle); lat && *lat > 0) {
                    if (auto rotated = rotate_internal_handle(*slot); !rotated) {
                        slot->endpoint->close(); slot->endpoint.reset();
                        return std::unexpected(rotated.error());
                    }
                }
                slot->state = PeerActivationState::waking;
                slot->last_activity = now;
                ++stats_.wakes;
            }
            if (auto synced = sync_registry(*slot); !synced) return std::unexpected(synced.error());
            if (res->key_confirmed) slot->state = PeerActivationState::active;
            return true;
        }

        auto binding = registry_.lookup(fields.receiver);
        if (!binding) return false;
        auto* slot = find_by_internal(binding->peer);
        if (!slot || !slot->endpoint) return false;
        if (has_nonzero_reserved && slot->spec.reserved.provider() == Provider::standard) return false;
        slot->next_poll = {};
        auto policy = routes_.view(slot->internal_handle);
        auto res = *mtype == MessageType::transport
            ? slot->endpoint->receive_data({fields.receiver, fields.counter, wire.subspan(transport_header_size)}, source, now, policy)
            : slot->endpoint->receive(wire, source, true, now, false, policy);
        if (auto synced = sync_registry(*slot); !synced) return std::unexpected(synced.error());
        if (!res) {
            if (res.error().code == EndpointError::disallowed_source) ++stats_.rpf_drops;
            return false;
        }
        if (res->key_confirmed || !res->packet.empty() || res->keepalive ||
            slot->endpoint->has_current()) {
            slot->state = PeerActivationState::active;
        }
        if (!res->packet.empty()) {
            slot->last_activity = now;
            if (rx_queue_.size() < max_rx_queue) {
                rx_queue_.push_back({slot->handle, std::move(res->packet)});
                ++stats_.rx_packets;
            }
        }
        return true;
    }

    auto MultiPeerOutbound::peer_state(PeerHandle handle) const noexcept
        -> std::optional<PeerActivationState> {
        auto const* slot = find_by_public(handle);
        return slot ? std::optional(slot->state) : std::nullopt;
    }

    auto MultiPeerOutbound::stats() const noexcept -> MultiPeerStats {
        MultiPeerStats s = stats_;
        s.peer_count = s.active_peers = s.waking_peers = s.asleep_peers = 0;
        for (auto const& sp : slots_) {
            if (!sp || !sp->occupied) continue;
            auto const& slot = *sp;
            ++s.peer_count;
            if (slot.state == PeerActivationState::active) ++s.active_peers;
            else if (slot.state == PeerActivationState::waking) ++s.waking_peers;
            else ++s.asleep_peers;
        }
        return s;
    }

    auto MultiPeerOutbound::close() noexcept -> void {
        if (closed_) return;
        closed_ = true;
        for (auto& sp : slots_) {
            if (!sp || !sp->occupied) continue;
            auto& slot = *sp;
            if (slot.endpoint) { slot.endpoint->close(); slot.endpoint.reset(); }
            if (slot.spec.psk) slot.spec.psk->clear();
            unbind_internal_handle(slot);
            slot.occupied = false;
        }
        rx_queue_.clear();
        if (ingress_) ingress_->close();
        identity_.reset();
    }
}
