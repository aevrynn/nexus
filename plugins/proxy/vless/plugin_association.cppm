module;
#include <nexus/protocol_packet_stream.h>
export module plugin.vless.association;
import std;
import plugin.vless.wire;
import plugin.vless.datagram;

export namespace nexus::vless::xudp {
    class Association {
        Role role_;
        Flows flows_;
        std::size_t limit_;
        std::uint64_t generation_{}, serial_{};
        std::uint16_t latest_{};
        bool single_domain_{}, opened_{}, pending_{}, failed_{};

        [[nodiscard]] auto receive_routed(this Association& self, Packet const& packet, Entry* entry,
                                          nx_association& event) -> int {
            if (packet.kind == Kind::end) {
                self.single_domain_ = false;
                if (!entry) return NX_ASSOC_UNKNOWN;
                self.flows_.erase(*entry);
                if (self.flows_.count() && self.latest_ == packet.id) self.latest_ = self.flows_.first().id;
                return NX_ASSOC_SKIP;
            }
            if (packet.target) {
                if (!entry) {
                    if (self.flows_.count() >= self.limit_) return NX_ASSOC_FULL;
                    entry = &self.flows_.open(packet.id, ++self.generation_, *packet.target);
                } else if (packet.kind == Kind::open) entry->initial = Peer(*packet.target);
                if (!self.opened_) {
                    self.single_domain_ = packet.kind == Kind::open && !packet.handover &&
                        packet.target->family == Family::domain;
                    self.opened_ = true;
                } else if (packet.kind == Kind::open || self.latest_ != packet.id ||
                           !entry->initial.matches(*packet.target)) self.single_domain_ = false;
                self.flows_.route(*entry, *packet.target);
            } else if (!entry) return NX_ASSOC_UNKNOWN;
            self.latest_ = packet.id;
            if (!packet.payload) return NX_ASSOC_SKIP;
            assign(event.peer, packet.target.value_or(entry->initial.view()));
            event.generation = entry->generation;
            return NX_READY;
        }

        [[nodiscard]] auto receive(this Association& self, Packet const& packet, nx_association& event) -> int {
            if (self.pending_ || self.failed_) return -1;
            if (packet.kind == Kind::keepalive || (packet.kind == Kind::open && self.role_ == Role::dial))
                return NX_ASSOC_SKIP;
            event.flow = packet.id;
            event.handover = packet.handover;
            event.payload_offset = packet.offset;
            event.payload_size = packet.size;
            event.flags = (packet.payload ? NX_ASSOC_PAYLOAD : 0) | (packet.failed ? NX_ASSOC_ERROR : 0);
            auto* entry = self.flows_.find(packet.id);
            if (self.role_ == Role::routed) return self.receive_routed(packet, entry, event);
            if (packet.kind == Kind::open) {
                if (entry) return NX_ASSOC_DUPLICATE;
                if (self.flows_.count() >= self.limit_ || self.generation_ == UINT64_MAX) {
                    event.flags = NX_ASSOC_CONTROL | NX_ASSOC_END | NX_ASSOC_ERROR;
                    return NX_ASSOC_FULL;
                }
                if (!packet.target) return -1;
                entry = &self.flows_.open(packet.id, ++self.generation_, *packet.target);
                event.flags |= NX_ASSOC_OPEN;
            } else if (!entry) {
                if (packet.kind == Kind::data && (self.role_ == Role::direct || packet.payload))
                    event.flags = NX_ASSOC_CONTROL | NX_ASSOC_END;
                return NX_ASSOC_UNKNOWN;
            }
            event.generation = entry->generation;
            if (packet.kind == Kind::end) {
                self.flows_.erase(*entry);
                event.flags = NX_ASSOC_END;
                return NX_READY;
            }
            if (!packet.payload && packet.kind != Kind::open) return NX_ASSOC_SKIP;
            auto destination = packet.target.value_or(entry->initial.view());
            if (self.role_ == Role::dial) {
                if (!std::get<Grants>(entry->state).accepts(destination)) return NX_ASSOC_DENIED;
            } else if (entry->initial.family == Family::domain && !entry->initial.matches(destination))
                entry->mixed = true;
            assign(event.peer, destination);
            return NX_READY;
        }

        [[nodiscard]] auto request(this Association& self, nx_association const& event, Address target,
                                   nx_buffer& wire, std::uint64_t& transaction) -> int {
            if (self.serial_ == UINT64_MAX) return NX_ASSOC_ROTATE;
            auto initial = !self.flows_.count();
            if (initial && self.generation_ >= 65535) return NX_ASSOC_ROTATE;
            Packet packet{static_cast<std::uint16_t>(self.generation_ + initial),
                          initial ? Kind::open : Kind::data, true, false, target};
            if (initial) packet.handover = event.handover;
            else {
                auto& entry = self.flows_.first();
                if (!entry.initial.matches(target)) entry.mixed = true;
                if (!entry.mixed) packet.target.reset();
            }
            if (!packet.prepend(wire)) return -1;
            auto& entry = initial ? self.flows_.open(packet.id, ++self.generation_, target) : self.flows_.first();
            // No receive is allowed until finish. Stage authorization so a
            // successful transport completion requires no allocations.
            std::get<Grants>(entry.state).add(target);
            self.pending_ = true;
            transaction = ++self.serial_;
            return NX_READY;
        }

        [[nodiscard]] auto current(this Association& self, nx_association const& event) noexcept -> Entry* {
            if (self.role_ != Role::direct || event.flow > 65535) return nullptr;
            auto* entry = self.flows_.find(static_cast<std::uint16_t>(event.flow));
            return entry && entry->generation == event.generation ? entry : nullptr;
        }

        [[nodiscard]] auto encode(this Association& self, nx_association const& event, nx_buffer& wire,
                                  std::uint64_t& transaction) -> int {
            if (self.failed_ || self.pending_ || event.flow > 65535) return -1;
            transaction = 0;
            if (event.flags & NX_ASSOC_END) {
                Packet packet{static_cast<std::uint16_t>(event.flow), Kind::end, false,
                              bool(event.flags & NX_ASSOC_ERROR)};
                return packet.prepend(wire) ? NX_READY : -1;
            }
            auto target = address(event.peer);
            if (!target.valid() || !target.port || !(event.flags & NX_ASSOC_PAYLOAD)) return -1;
            if (self.role_ == Role::dial) return self.request(event, target, wire, transaction);
            if (!self.flows_.count()) return NX_ASSOC_DENIED;
            Packet packet{static_cast<std::uint16_t>(event.flow), Kind::data, true, false, target};
            if (self.role_ == Role::routed) {
                auto* route = self.flows_.match(target);
                packet.id = route ? route->id : self.latest_;
                if (self.single_domain_ && target.family != Family::domain &&
                    self.flows_.first().initial.port == target.port) packet.target.reset();
            } else {
                auto* entry = self.current(event);
                if (!entry || !std::get<Grants>(entry->state).accepts(target)) return NX_ASSOC_DENIED;
                if (!event.handover && !entry->mixed && entry->initial.family == Family::domain &&
                    entry->initial.port == target.port) packet.target.reset();
            }
            return packet.prepend(wire) ? NX_READY : -1;
        }

    public:
        Association(Role role, std::size_t limit)
            : role_(role), flows_(role), limit_(limit ? std::min<std::size_t>(limit, 65536) : 65536) {}

        [[nodiscard]] static constexpr auto table(decltype(nx_packet_stream_v1::kind) kind) noexcept
            -> nx_packet_stream_v1 {
            return {
                NX_PACKET_STREAM_ABI, sizeof(nx_packet_stream_v1), 2 + 512 + 2, 0, kind,
                [](void const*, void const*, std::uint32_t role, std::size_t limit) noexcept -> void* {
                    if (role < NX_ASSOC_DIAL || role > NX_ASSOC_ROUTED) return nullptr;
                    return new Association(static_cast<Role>(role), limit);
                },
                [](void* state) { delete static_cast<Association*>(state); },
                [](void* state, Byte const* data, std::size_t length, std::size_t* required,
                   nx_association* event) noexcept -> int {
                    if (!state || (!data && length) || !required || !event) return -1;
                    *event = {};
                    auto packet = Packet::parse({data, length}, *required);
                    if (!packet) return packet.error() == Error::incomplete ? NX_READ : -1;
                    return static_cast<Association*>(state)->receive(*packet, *event);
                },
                [](void* state, nx_association const* event, nx_buffer* wire, std::uint64_t* token) noexcept -> int {
                    if (!state || !event || !nx_buffer_valid(wire) || !token) return -1;
                    return static_cast<Association*>(state)->encode(*event, *wire, *token);
                },
                [](void* state, std::uint64_t token, int success) noexcept -> int {
                    auto& self = *static_cast<Association*>(state);
                    if (!self.pending_ || token != self.serial_) return -1;
                    self.failed_ = !success;
                    self.pending_ = false;
                    return NX_READY;
                },
                [](void* state, nx_association const* event) -> int {
                    auto* entry = static_cast<Association*>(state)->current(*event);
                    auto peer = address(event->peer);
                    if (!entry || !peer.valid() || !peer.port) return -1;
                    std::get<Grants>(entry->state).add(peer);
                    return NX_READY;
                },
                [](void* state, nx_association const* event) -> int {
                    auto* entry = static_cast<Association*>(state)->current(*event);
                    return entry && std::get<Grants>(entry->state).accepts(address(event->peer))
                        ? NX_READY : NX_ASSOC_DENIED;
                },
                [](void* state, std::uint64_t id, std::uint64_t generation) noexcept -> int {
                    auto& self = *static_cast<Association*>(state);
                    auto* entry = self.current({.flow = id, .generation = generation});
                    if (!entry) return -1;
                    self.flows_.erase(*entry);
                    return NX_READY;
                }
            };
        }
    };
}
