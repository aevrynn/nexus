export module plugin.wireguard.registry;
import std;
import plugin.wireguard.packet;
import plugin.wireguard.endpoint;
import plugin.wireguard.routing;

export namespace wireguard {
    using PeerHandle=routing::PeerHandle;
    enum class HostError { peers_full,stale_peer,exhausted,stale_attempt,index_conflict,indexes_full,
        reservation_exists,unreserved_index,invalid_snapshot,no_peer,initiation_peer_required,
        invalid_packet,source,queue_full,peer_queue_full,packet_too_large };
    struct HostFailure { HostError code; std::optional<Error> protocol; };
    struct IndexReservation {
        PeerHandle peer;
        std::uint64_t ticket,serial;
        std::uint32_t index;
    };
    struct ReceiverBinding {
        PeerHandle peer;
        std::uint32_t index;
        std::uint64_t ticket;
        auto operator==(ReceiverBinding const&) const -> bool = default;
    };
    struct RegistryStatus { std::size_t peers=0,indexes=0,reservations=0; };
    namespace host_detail {
        inline auto failure(HostError code,std::optional<Error> protocol={}) noexcept -> std::unexpected<HostFailure> { return std::unexpected(HostFailure{code,protocol}); }
    }
    struct RegistryMember {
        std::uint64_t generation{}, latest{};
        bool live{};
        std::uint8_t active{};
    };
    struct RegistryEntry {
        std::uint64_t ticket{}, serial{};
        std::uint32_t index{};
        bool reserved{};
    };
    namespace host_detail {
        struct Binding {
            std::uint16_t slot;
            RegistryEntry const* entry;
        };
        [[nodiscard]] inline auto find_binding(std::span<RegistryMember const> peers,
                                               std::span<RegistryEntry const> entries, std::uint32_t index) noexcept
            -> std::optional<Binding> {
            for (std::size_t i = 0; i < peers.size(); ++i) {
                if (!peers[i].active || !peers[i].live) continue;
                for (auto const& entry : entries.subspan(i * index_count, index_count))
                    if (entry.ticket && entry.index == index)
                        return Binding{static_cast<std::uint16_t>(i), &entry};
            }
            return {};
        }
    }

    // Capacity-independent access to existing storage. A batch may reserve
    // and publish indices but cannot change the peer set or resize a table.
    class RegistryBatch {
        std::span<RegistryMember> peers_;
        std::span<RegistryEntry> entries_;
        std::uint64_t& serial_;

        [[nodiscard]] auto entries(this RegistryBatch const& self, PeerHandle peer) noexcept -> std::span<RegistryEntry> {
            return self.entries_.subspan(peer.slot * index_count, index_count);
        }

    public:
        RegistryBatch(std::span<RegistryMember> peers, std::span<RegistryEntry> entries, std::uint64_t& serial) noexcept
            : peers_(peers), entries_(entries), serial_(serial) {}

        [[nodiscard]] auto valid(this RegistryBatch const& self, PeerHandle peer) noexcept -> bool {
            return peer.slot < self.peers_.size() && self.peers_[peer.slot].live && peer.generation &&
                self.peers_[peer.slot].generation == peer.generation;
        }

        // Check the whole snapshot before committing any changes. The common
        // path only looks at this endpoint's own reserved receiver indices.
        [[nodiscard]] auto sync(this RegistryBatch const& self, PeerHandle peer, ReceiverIndexes const& snapshot,
                                std::uint64_t latest) noexcept -> std::expected<void, HostFailure> {
            if (!self.valid(peer)) return host_detail::failure(HostError::stale_peer);
            auto& member = self.peers_[peer.slot];
            if (latest < member.latest) return host_detail::failure(HostError::stale_attempt);
            auto entries = self.entries(peer);
            std::bitset<index_count> seen;
            for (auto const& index : snapshot) {
                if (!index.used) continue;
                if (!index.ticket || index.ticket > latest) return host_detail::failure(HostError::invalid_snapshot);
                auto it = std::ranges::find_if(entries, [&](auto const& entry) {
                    return entry.ticket && entry.index == index.value;
                });
                if (it == entries.end()) {
                    auto conflict = host_detail::find_binding(self.peers_, self.entries_, index.value);
                    return host_detail::failure(conflict ? HostError::index_conflict : HostError::unreserved_index);
                }
                auto slot = static_cast<std::size_t>(it - entries.begin());
                if (seen[slot]) return host_detail::failure(HostError::invalid_snapshot);
                if (it->ticket != index.ticket || (it->reserved && index.ticket != latest))
                    return host_detail::failure(HostError::stale_attempt);
                seen[slot] = true;
            }
            for (std::size_t i = 0; i < entries.size(); ++i) {
                auto& entry = entries[i];
                if (!entry.ticket) continue;
                if (seen[i]) entry.reserved = false;
                else if (!entry.reserved || entry.ticket != latest) {
                    entry = {};
                    --member.active;
                }
            }
            member.latest = latest;
            return {};
        }

        // One endpoint belongs to one registry for its lifetime. Transport
        // packets normally change only replay and timer state. Reconcile
        // receiver ownership after a new request, allocation or retirement.
        [[nodiscard]] auto sync(this RegistryBatch const& self, PeerHandle peer, Endpoint& endpoint) noexcept
            -> std::expected<void, HostFailure> {
            if (!endpoint.indexes_changed()) {
                if (!self.valid(peer)) return host_detail::failure(HostError::stale_peer);
                return {};
            }
            auto result = self.sync(peer, endpoint.receiver_indexes(), endpoint.latest_attempt());
            if (result) endpoint.indexes_published();
            return result;
        }

        [[nodiscard]] auto reserve(this RegistryBatch& self, PeerHandle peer, std::uint64_t ticket, std::uint32_t seed,
                                   IndexMode mode = IndexMode::probe) noexcept -> std::expected<IndexReservation, HostFailure> {
            if (!self.valid(peer)) return host_detail::failure(HostError::stale_peer);
            auto& member = self.peers_[peer.slot];
            if (!ticket || ticket != member.latest) return host_detail::failure(HostError::stale_attempt);
            RegistryEntry* empty = nullptr;
            for (auto& entry : self.entries(peer)) {
                if (!entry.ticket && !empty) empty = &entry;
                if (entry.reserved && entry.ticket == ticket) return host_detail::failure(HostError::reservation_exists);
            }
            if (!empty) return host_detail::failure(HostError::indexes_full);
            if (self.serial_ == std::numeric_limits<std::uint64_t>::max()) return host_detail::failure(HostError::exhausted);
            for (std::size_t probe = 0; probe <= self.entries_.size(); ++probe, ++seed) {
                if (host_detail::find_binding(self.peers_, self.entries_, seed)) {
                    if (mode == IndexMode::exact) return host_detail::failure(HostError::index_conflict);
                    continue;
                }
                *empty = {ticket, ++self.serial_, seed, true};
                ++member.active;
                return IndexReservation{peer, ticket, empty->serial, seed};
            }
            return host_detail::failure(HostError::indexes_full);
        }

        [[nodiscard]] auto release(this RegistryBatch const& self, IndexReservation const& reservation) noexcept
            -> std::expected<void, HostFailure> {
            auto peer = reservation.peer;
            if (!self.valid(peer) || !reservation.ticket || reservation.ticket != self.peers_[peer.slot].latest)
                return host_detail::failure(HostError::stale_attempt);
            for (auto& entry : self.entries(peer)) {
                if (entry.reserved && entry.ticket == reservation.ticket &&
                    entry.serial == reservation.serial && entry.index == reservation.index) {
                    entry = {};
                    --self.peers_[peer.slot].active;
                    return {};
                }
            }
            return host_detail::failure(HostError::stale_attempt);
        }
    };
    // One receiver-index namespace for one local UDP port/executor. Handles
    // and reservations contain values only: this class never borrows a peer,
    // Endpoint, packet or task. Endpoint owners remain stable in the host.
    template<std::size_t PeerCapacity=32> class PeerRegistry {
        static_assert(PeerCapacity<=4096);
        static constexpr bool kDynamic=(PeerCapacity==0);
        static constexpr auto indexes_per_peer=std::tuple_size_v<ReceiverIndexes>;
        static_assert(indexes_per_peer<=std::numeric_limits<std::uint8_t>::max());
        using Peer = RegistryMember;
        using Entry = RegistryEntry;
        using PeerStorage=std::conditional_t<kDynamic,std::vector<Peer>,std::array<Peer,PeerCapacity ? PeerCapacity : 1>>;
        using IndexStorage=std::conditional_t<kDynamic,std::vector<Entry>,std::array<Entry,(PeerCapacity ? PeerCapacity : 1)*indexes_per_peer>>;
        PeerStorage peers_{};
        IndexStorage indexes_{};
        std::uint64_t reservation_serial_=0;
        auto peer_indexes(std::size_t slot) noexcept -> std::span<Entry,indexes_per_peer> {
            return std::span<Entry,indexes_per_peer>(indexes_.data()+slot*indexes_per_peer,indexes_per_peer);
        }
        auto peer_indexes(std::size_t slot) const noexcept -> std::span<Entry const,indexes_per_peer> {
            return std::span<Entry const,indexes_per_peer>(indexes_.data()+slot*indexes_per_peer,indexes_per_peer);
        }
    public:
        PeerRegistry()=default;
        PeerRegistry(PeerRegistry const&)=delete;
        auto operator=(PeerRegistry const&) -> PeerRegistry& = delete;
        PeerRegistry(PeerRegistry&&)=delete;
        auto operator=(PeerRegistry&&) -> PeerRegistry& = delete;
        [[nodiscard]] auto valid(PeerHandle peer) const noexcept -> bool {
            return peer.slot<peers_.size() && peers_[peer.slot].live && peer.generation && peers_[peer.slot].generation==peer.generation;
        }
        [[nodiscard]] auto add() noexcept -> std::expected<PeerHandle,HostFailure> {
            for (std::size_t i=0;i<peers_.size();++i) {
                auto& peer=peers_[i];
                if (peer.live || peer.generation==std::numeric_limits<std::uint64_t>::max()) continue;
                peer.live=true; peer.active=0; ++peer.generation; peer.latest=0;
                return PeerHandle{static_cast<std::uint16_t>(i),peer.generation};
            }
            if constexpr (kDynamic) {
                if (peers_.size()>=std::numeric_limits<std::uint16_t>::max())
                    return host_detail::failure(HostError::peers_full);
                auto const i=peers_.size();
                indexes_.resize((i + 1) * indexes_per_peer);
                peers_.push_back(Peer{1, 0, true, 0});
                return PeerHandle{static_cast<std::uint16_t>(i),1};
            }
            return host_detail::failure(HostError::peers_full);
        }
        // Rotate a sleeping peer in its original slot. Validate the complete
        // new binding before retiring any outstanding reservation or packet.
        template<class Publish> requires std::is_nothrow_invocable_r_v<bool,Publish&,PeerHandle>
        [[nodiscard]] auto rotate(PeerHandle peer,Publish&& publish) noexcept -> std::expected<PeerHandle,HostFailure> {
            if (!valid(peer)) return host_detail::failure(HostError::stale_peer);
            if (peer.generation==std::numeric_limits<std::uint64_t>::max()) return host_detail::failure(HostError::exhausted);
            PeerHandle next{peer.slot,peer.generation+1};
            if (!publish(next)) return host_detail::failure(HostError::stale_peer);
            for (auto& index:peer_indexes(peer.slot)) index={};
            peers_[peer.slot]=Peer{next.generation,0,true,0};
            return next;
        }
        [[nodiscard]] auto erase(PeerHandle peer) noexcept -> std::expected<void,HostFailure> {
            if (!valid(peer)) return host_detail::failure(HostError::stale_peer);
            for (auto& index:peer_indexes(peer.slot)) index={};
            peers_[peer.slot].active=0; peers_[peer.slot].live=false; peers_[peer.slot].latest=0; return {};
        }
        [[nodiscard]] auto latest(PeerHandle peer) const noexcept -> std::expected<std::uint64_t,HostFailure> {
            if (!valid(peer)) return host_detail::failure(HostError::stale_peer);
            return peers_[peer.slot].latest;
        }
        // Borrow only for synchronous work; add() may relocate dynamic tables.
        [[nodiscard]] auto batch() noexcept -> RegistryBatch { return {peers_, indexes_, reservation_serial_}; }
        [[nodiscard]] auto sync(PeerHandle peer,ReceiverIndexes const& snapshot,std::uint64_t latest) noexcept -> std::expected<void,HostFailure> {
            return batch().sync(peer,snapshot,latest);
        }
        [[nodiscard]] auto sync(PeerHandle peer,Endpoint& endpoint) noexcept -> std::expected<void,HostFailure> {
            return batch().sync(peer,endpoint);
        }
        [[nodiscard]] auto reserve(PeerHandle peer,std::uint64_t ticket,std::uint32_t seed,IndexMode mode=IndexMode::probe) noexcept
            -> std::expected<IndexReservation,HostFailure> {
            auto view = batch();
            return view.reserve(peer,ticket,seed,mode);
        }
        [[nodiscard]] auto valid(IndexReservation const& reservation) const noexcept -> bool {
            if (!valid(reservation.peer) || peers_[reservation.peer.slot].latest != reservation.ticket) return false;
            for (auto const& entry : peer_indexes(reservation.peer.slot))
                if (entry.reserved && entry.index == reservation.index && entry.ticket == reservation.ticket &&
                    entry.serial == reservation.serial) return true;
            return false;
        }
        [[nodiscard]] auto release(IndexReservation const& reservation) noexcept -> std::expected<void,HostFailure> {
            return batch().release(reservation);
        }
        [[nodiscard]] auto lookup(std::uint32_t index) const noexcept -> std::expected<ReceiverBinding,HostFailure> {
            auto owner = host_detail::find_binding(peers_, indexes_, index);
            if (!owner || owner->entry->reserved) return host_detail::failure(HostError::no_peer);
            return ReceiverBinding{{owner->slot, peers_[owner->slot].generation}, index, owner->entry->ticket};
        }
        [[nodiscard]] auto owns(ReceiverBinding const& binding) const noexcept -> bool {
            if (!binding.ticket || !valid(binding.peer)) return false;
            for (auto const& entry : peer_indexes(binding.peer.slot))
                if (!entry.reserved && entry.ticket == binding.ticket && entry.index == binding.index) return true;
            return false;
        }
        [[nodiscard]] auto classify(std::span<std::uint8_t const> wire) const noexcept -> std::expected<ReceiverBinding,HostFailure> {
            PacketFields fields;
            auto type=message_type(wire,&fields); if (!type) return host_detail::failure(HostError::invalid_packet,type.error());
            if (*type==MessageType::initiation) return host_detail::failure(HostError::initiation_peer_required);
            return lookup(fields.receiver);
        }
        [[nodiscard]] auto status() const noexcept -> RegistryStatus {
            RegistryStatus result;
            for (std::size_t p=0;p<peers_.size();++p) {
                result.peers+=peers_[p].live;
                if (!peers_[p].active) continue;
                for (auto const& entry:peer_indexes(p)) if (entry.ticket) { ++result.indexes; result.reservations+=entry.reserved; }
            }
            return result;
        }
    };
}
