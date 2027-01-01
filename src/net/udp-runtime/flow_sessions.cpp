module;
#include "../../../include/nexus/protocol_listener.h"
module net.udp_flow_sessions;
import std;
import crypto;
import net.principal_bytes;

namespace net::udp_flow {
    namespace {
        using udp_detail::id_to_u64;
        using udp_detail::u64_to_id;

        auto failure(int status) noexcept -> UdpSessionError {
            using enum UdpSessionError;
            switch (status) {
            case NX_PACKET_RETRY: return packet;
            case NX_PACKET_DUPLICATE: return duplicate;
            case NX_PACKET_TOO_OLD: return too_old;
            case NX_PACKET_FULL: return full;
            case NX_PACKET_CLOCK: return time_reversed;
            case NX_PACKET_MISSING: return missing;
            case NX_PACKET_CONFLICT: return session_id_conflict;
            case NX_PACKET_EXHAUSTED: return exhausted;
            case NX_PACKET_REJECTED: return admission;
            case NX_PACKET_INVALID_PEER: return invalid_peer;
            case NX_PACKET_RANDOM: return random;
            default: return invalid_state;
            }
        }
        auto to_peer(UdpPeer const& peer) noexcept -> nx_packet_peer {
            nx_packet_peer result{peer.family, {}, peer.port, peer.ingress};
            std::ranges::copy(peer.address, result.address);
            return result;
        }
        auto from_peer(nx_packet_peer const& peer) noexcept -> UdpPeer {
            UdpPeer result{peer.family, {}, peer.port, peer.ingress};
            std::ranges::copy(peer.address, result.address.begin());
            return result;
        }
        auto sample(std::chrono::steady_clock::time_point now, std::uint64_t wall = 0) noexcept -> nx_packet_time {
            return {std::chrono::duration_cast<std::chrono::nanoseconds>(now.time_since_epoch()).count(), wall};
        }
        auto contains(std::span<std::uint8_t const> bytes, nx_key_view view) noexcept -> bool {
            auto offset = reinterpret_cast<std::uintptr_t>(view.data) - reinterpret_cast<std::uintptr_t>(bytes.data());
            return offset <= bytes.size() && view.size <= bytes.size() - offset;
        }
        struct Plaintext {
            std::array<std::uint8_t, 2048> local;
            std::unique_ptr<std::uint8_t[]> heap;
            std::span<std::uint8_t> storage;

            explicit Plaintext(std::size_t size)
                : heap(size > local.size() ? std::make_unique_for_overwrite<std::uint8_t[]>(size) : nullptr),
                  storage(heap ? heap.get() : local.data(), size) {}
            ~Plaintext() { crypto::cleanse(storage); }
        };
    }

    auto UdpRequestStorage::take(this UdpRequestStorage& self, nx_packet_request const& request) -> UdpPacket {
        self.address_.assign(request.address.data, request.address.data + request.address.size);
        self.payload_.assign(request.payload.data, request.payload.data + request.payload.size);
        return {u64_to_id(request.flow), std::move(self.address_), std::move(self.payload_)};
    }
    auto UdpRequestStorage::reclaim(this UdpRequestStorage& self, UdpPacket& packet) noexcept -> void {
        auto release = [](auto& spare, auto& bytes) {
            if (bytes.capacity() > 2048 || bytes.capacity() <= spare.capacity()) return;
            crypto::cleanse(bytes);
            bytes.clear();
            spare = std::move(bytes);
        };
        release(self.address_, packet.address);
        release(self.payload_, packet.payload);
    }

    auto UdpServerSessions::create(nx_packet_listener_v1 const* api, void const* configuration,
        std::size_t capacity, std::string_view method) -> std::shared_ptr<UdpServerSessions> {
        if (!nx_packet_listener_valid(api) || api->framing != NX_SOCKS_ADDRESS || !configuration) return {};
        State state(api->open(configuration, capacity), api->destroy);
        if (!state) return {};
        return std::shared_ptr<UdpServerSessions>(new UdpServerSessions(*api, std::move(state), method));
    }

    auto UdpServerSessions::receive(this UdpServerSessions& self, std::span<std::uint8_t const> wire,
        UdpPeer peer, Clock::time_point now, std::uint64_t wall, UdpReceiveScope scope)
        -> std::expected<UdpAccepted, UdpSessionError> {
        if (wire.empty() || wire.size() > 65535) return std::unexpected(UdpSessionError::packet);
        auto const* identity = scope.identity ? &*scope.identity : nullptr;
        auto const* budget = identity ? identity->byte_budget : nullptr;
        struct Admission {
            std::vector<Entry>& entries;
            UdpRequestIdentity const* identity;
            std::shared_ptr<void> lease;
            std::uint32_t slot = NX_PACKET_NO_SLOT;
        } admission{self.entries_, identity, {}};
        nx_packet_scope context{
            to_peer(peer), scope.listener_generation, identity ? identity->account : 0,
            scope.allow_new, &admission,
            [](void* opaque, std::uint32_t slot) noexcept -> int {
                auto& state = *static_cast<Admission*>(opaque);
                if (slot > state.entries.size()) return -1;
                try {
                    if (slot == state.entries.size()) state.entries.emplace_back();
                    state.slot = slot;
                    if (!state.identity || !state.identity->acquire) return 0;
                    state.lease = state.identity->acquire(state.identity->principal);
                    return state.lease ? 0 : -1;
                } catch (std::bad_alloc const&) {
                    // Admission failed before the plugin published this flow.
                    return -1;
                }
            }
        };
        Plaintext plain(wire.size());
        nx_buffer buffer{plain.storage.data(), plain.storage.size(), 0, 0};
        nx_packet_request request{};
        auto status = self.api_.receive(self.state_.get(), sample(now, wall), &context,
            identity ? &identity->route : nullptr, {wire.data(), wire.size()}, &buffer, &request);
        if (status != NX_READY) return std::unexpected(failure(status));
        if (buffer.base != plain.storage.data() || buffer.capacity != plain.storage.size() ||
            !nx_buffer_valid(&buffer) || !request.generation || !request.address.size)
            return std::unexpected(UdpSessionError::invalid_state);
        auto bytes = plain.storage.subspan(buffer.offset, buffer.length);
        if (!contains(bytes, request.address) || !contains(bytes, request.payload))
            return std::unexpected(UdpSessionError::invalid_state);

        auto index = request.slot;
        if (request.fresh) {
            if (index != admission.slot || index >= self.entries_.size())
                return std::unexpected(UdpSessionError::invalid_state);
            self.entries_[index] = {std::move(admission.lease), budget};
            self.history_ = true;
        } else if (index >= self.entries_.size() || self.entries_[index].byte_budget != budget) {
            return std::unexpected(UdpSessionError::invalid_state);
        }
        UdpRequestStorage local;
        auto& storage = scope.storage ? *scope.storage : local;
        return UdpAccepted{storage.take(request), request.fresh != 0, request.generation, &self, peer,
            identity ? std::optional(identity->user) : std::nullopt};
    }

    auto UdpServerSessions::response_from(this UdpServerSessions& self, UdpResponse& output,
        std::array<std::uint8_t, 8> flow, UdpPeer source, std::span<std::uint8_t const> payload,
        Clock::time_point now, std::uint64_t wall, std::uint64_t listener)
        -> std::expected<bool, UdpSessionError> {
        if (payload.size() > 65535) return false;
        auto peer = to_peer(source);
        // Preserve a previous reply if the caller forwards a slice of it.
        auto less = std::less<std::uint8_t const*>{};
        bool overlaps = !payload.empty() && !output.wire.empty() &&
            less(output.wire.data(), payload.data() + payload.size()) &&
            less(payload.data(), output.wire.data() + output.wire.size());
        auto storage = overlaps ? std::vector<std::uint8_t>{} : std::move(output.wire);
        storage.resize(std::min<std::size_t>(65535, payload.size() + self.api_.overhead));
        nx_buffer wire{storage.data(), storage.size(), 0, 0};
        nx_packet_reply reply{};
        auto status = self.api_.reply(self.state_.get(), sample(now, wall), listener, id_to_u64(flow), &peer,
            {payload.data(), payload.size()}, &wire, &reply);
        if (status == NX_PACKET_DROP) return false;
        if (status != NX_READY) return std::unexpected(failure(status));
        if (wire.base != storage.data() || wire.capacity != storage.size() || !nx_buffer_valid(&wire) ||
            wire.offset || !wire.length || !reply.generation)
            return std::unexpected(UdpSessionError::invalid_state);
        storage.resize(wire.length);
        output = {from_peer(reply.peer), std::move(storage), {flow, reply.generation, &self}, payload.size()};
        return true;
    }

    auto UdpServerSessions::expire(this UdpServerSessions& self, Clock::time_point now,
        std::uint64_t wall, std::optional<std::uint64_t> listener)
        -> std::expected<std::vector<std::array<std::uint8_t, 8>>, UdpSessionError> {
        auto time = sample(now, wall);
        auto owner = listener ? &*listener : nullptr;
        std::size_t count = 0;
        auto status = self.api_.expire(self.state_.get(), time, owner, nullptr, 0, &count);
        if (status != NX_READY) return std::unexpected(failure(status));
        std::vector<std::array<std::uint8_t, 8>> expired;
        auto reclaim = [&] {
            if (!owner && !self.entries_.empty() && !self.size()) std::vector<Entry>{}.swap(self.entries_);
        };
        if (!count) {
            reclaim();
            return expired;
        }
        if (count > self.entries_.size()) return std::unexpected(UdpSessionError::invalid_state);
        expired.reserve(count);
        std::array<nx_packet_expired, 16> local;
        auto heap = count > local.size() ? std::make_unique_for_overwrite<nx_packet_expired[]>(count) : nullptr;
        auto released = heap ? heap.get() : local.data();
        auto capacity = count;
        status = self.api_.expire(self.state_.get(), time, owner, released, capacity, &count);
        if (status != NX_READY) return std::unexpected(failure(status));
        if (count > capacity) return std::unexpected(UdpSessionError::invalid_state);
        for (auto const& item : std::span(released, count)) {
            if (item.slot >= self.entries_.size()) return std::unexpected(UdpSessionError::invalid_state);
            self.entries_[item.slot] = {};
            if (item.owned) expired.push_back(u64_to_id(item.flow));
        }
        reclaim();
        return expired;
    }

    auto UdpServerSessions::retire_listener(this UdpServerSessions& self, std::uint64_t listener,
        Clock::time_point now) noexcept -> void {
        std::uint64_t cursor = 0;
        auto ns = sample(now).monotonic_ns;
        for (;;) {
            auto slot = self.api_.retire_next(self.state_.get(), listener, ns, &cursor);
            if (slot >= self.entries_.size()) return;
            self.entries_[slot] = {};
        }
    }
    auto UdpServerSessions::retire(this UdpServerSessions& self, UdpSessionHandle const& session,
        Clock::time_point now, std::optional<std::uint64_t> listener) noexcept -> bool {
        if (session.owner != &self) return false;
        auto slot = self.api_.retire(self.state_.get(), id_to_u64(session.id), session.generation,
            listener ? &*listener : nullptr, sample(now).monotonic_ns);
        if (slot >= self.entries_.size()) return false;
        self.entries_[slot] = {};
        return true;
    }
    auto UdpServerSessions::reserve_bytes(this UdpServerSessions const& self, UdpSessionHandle const& session,
        std::uint64_t listener, bool upstream, std::size_t size, Clock::time_point now)
        -> std::optional<net::PrincipalBytes::Reservation> {
        auto index = self.current_index(session, listener);
        if (!index) return {};
        auto budget = self.entries_[*index].byte_budget;
        if (budget) return budget->reserve_datagram(upstream, size, now);
        return std::optional<net::PrincipalBytes::Reservation>(std::in_place);
    }
    auto UdpServerSessions::current_index(this UdpServerSessions const& self,
        UdpSessionHandle const& session, std::optional<std::uint64_t> listener) noexcept
        -> std::optional<std::uint32_t> {
        if (session.owner != &self) return {};
        auto index = self.api_.current(self.state_.get(), id_to_u64(session.id), session.generation,
            listener ? &*listener : nullptr);
        if (index >= self.entries_.size()) return {};
        return index;
    }
    auto UdpServerSessions::peer(this UdpServerSessions const& self, std::array<std::uint8_t, 8> id)
        -> std::optional<UdpPeer> {
        nx_packet_peer peer{};
        if (self.api_.peer(self.state_.get(), id_to_u64(id), &peer)) return {};
        return from_peer(peer);
    }
}
