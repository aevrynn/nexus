module;
#include <nexus/protocol_listener.h>
export module plugin.shadowsocks.listener;
import std;
import plugin.shadowsocks.associations;
import plugin.shadowsocks.clock;
import plugin.shadowsocks.crypto;
import plugin.shadowsocks.packets;
import plugin.shadowsocks.profile;
import plugin.shadowsocks.replay;
import plugin.shadowsocks.server;
import plugin.shadowsocks.wire;

export namespace ss2022 {
    [[nodiscard]] inline auto packet_error(Error error) noexcept -> int {
        switch (error) {
        case Error::random: return NX_PACKET_RANDOM;
        case Error::state:
        case Error::backend:
        case Error::invalid_key: return -1;
        case Error::duplicate: return NX_PACKET_DUPLICATE;
        case Error::too_old: return NX_PACKET_TOO_OLD;
        case Error::exhausted: return NX_PACKET_EXHAUSTED;
        case Error::full: return NX_PACKET_FULL;
        case Error::reversed: return NX_PACKET_CLOCK;
        case Error::missing: return NX_PACKET_MISSING;
        case Error::invalid_peer: return NX_PACKET_INVALID_PEER;
        case Error::conflict: return NX_PACKET_CONFLICT;
        case Error::rejected: return NX_PACKET_REJECTED;
        case Error::oversize: return NX_PACKET_DROP;
        default: return NX_PACKET_RETRY;
        }
    }

    [[nodiscard]] inline auto open_server(void const* configuration, std::size_t capacity) noexcept -> void* try {
        auto* profile = static_cast<Profile const*>(configuration);
        if (!profile || !profile->inbound || profile->mode != NX_PACKET_NATIVE || profile->users()) return nullptr;
        auto keys = PacketKeys::create(*profile);
        if (!keys) return nullptr;
        auto hash = profile->crypto.identity(profile->key.get());
        if (!hash) return nullptr;
        return new Server(*profile, *hash, std::move(*keys), capacity);
    } catch (...) { return nullptr; }

    inline auto destroy_server(void* state) noexcept -> void { delete static_cast<Server*>(state); }

    [[nodiscard]] inline auto receive_packet(void* state, nx_packet_time now, nx_packet_scope const* scope,
        nx_packet_route const* route, nx_key_view wire, nx_buffer* plain, nx_packet_request* out) noexcept -> int try {
        auto* bytes = nx_buffer_data(plain);
        if (!state || !scope || !bytes || !out || (!wire.data && wire.size)) return -1;
        if (wire.size > plain->capacity - plain->offset) return -1;
        auto request = static_cast<Server*>(state)->receive({now.monotonic_ns, now.wall_seconds}, *scope, route,
            {wire.data, wire.size}, {bytes, wire.size});
        if (!request) return packet_error(request.error());
        *out = *request;
        plain->length = static_cast<std::size_t>(out->payload.data - bytes) + out->payload.size;
        return NX_READY;
    } catch (...) { return -1; }

    [[nodiscard]] inline auto reply_packet(void* state, nx_packet_time now, Id listener, Id flow,
        nx_packet_peer const* source, nx_key_view payload, nx_buffer* wire, nx_packet_reply* reply) noexcept -> int try {
        auto* output = nx_buffer_data(wire);
        if (!state || !source || !reply || !output || (!payload.data && payload.size)) return -1;
        auto size = static_cast<Server*>(state)->reply({now.monotonic_ns, now.wall_seconds}, listener, flow,
            *source, {payload.data, payload.size}, {output, wire->capacity - wire->offset}, *reply);
        if (!size) return packet_error(size.error());
        wire->length = *size;
        return NX_READY;
    } catch (...) { return -1; }

    [[nodiscard]] inline auto server_size(void const* state) noexcept -> std::size_t {
        return state ? static_cast<Server const*>(state)->sessions().size() : 0;
    }

    [[nodiscard]] inline auto active(void const* state, Id listener) noexcept -> int {
        return state && static_cast<Server const*>(state)->sessions().active(listener);
    }

    [[nodiscard]] inline auto peer(void const* state, Id flow, nx_packet_peer* out) noexcept -> int {
        if (!state || !out) return -1;
        auto const& sessions = static_cast<Server const*>(state)->sessions();
        auto slot = sessions.find(flow);
        if (slot == no_slot) return NX_PACKET_MISSING;
        *out = sessions.at(slot).peer;
        return NX_READY;
    }

    [[nodiscard]] inline auto current(void const* state, Id flow, Id generation, Id const* listener) noexcept -> Slot {
        return state ? static_cast<Server const*>(state)->sessions().current(flow, generation, listener) : no_slot;
    }

    [[nodiscard]] inline auto retire(void* state, Id flow, Id generation, Id const* listener, Tick now) noexcept -> Slot {
        auto slot = current(state, flow, generation, listener);
        if (slot != no_slot) static_cast<Server*>(state)->sessions().retire(slot, now);
        return slot;
    }

    [[nodiscard]] inline auto retire_next(void* state, Id listener, Tick now, Id* cursor) noexcept -> Slot {
        if (!state || !cursor) return no_slot;
        return static_cast<Server*>(state)->sessions().retire_next(listener, now, *cursor);
    }

    [[nodiscard]] inline auto expire(void* state, nx_packet_time now, Id const* listener, nx_packet_expired* out,
                                     std::size_t capacity, std::size_t* count) noexcept -> int try {
        if (!state || !count) return -1;
        auto status = static_cast<Server*>(state)->sessions().expire({now.monotonic_ns, now.wall_seconds},
            listener, out, capacity, *count);
        return status ? NX_READY : packet_error(status.error());
    } catch (...) { return -1; }

    inline constexpr nx_packet_listener_v1 packet_listener{
        NX_PACKET_LISTENER_ABI, sizeof(nx_packet_listener_v1), NX_SOCKS_ADDRESS,
        chacha_overhead + header_size + 8 + 19,
        open_server, destroy_server, packet_route, receive_packet, reply_packet,
        server_size, active, peer, current, retire, retire_next, expire
    };
}
