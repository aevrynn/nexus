module;
#include <nexus/protocol_listener.h>
export module plugin.shadowsocks.associations;
import std;
import plugin.shadowsocks.clock;
import plugin.shadowsocks.crypto;
import plugin.shadowsocks.replay;
import plugin.shadowsocks.wire;

export namespace ss2022 {
    [[nodiscard]] inline auto valid_peer(nx_packet_peer const& peer) noexcept -> bool {
        if (!peer.port) return false;
        if (peer.family == 6) return true;
        constexpr std::array<Byte, 12> zeros{};
        return peer.family == 4 && !std::memcmp(peer.address + 4, zeros.data(), zeros.size());
    }

    struct Association {
        Window replay;
        nx_packet_peer peer;
        Tick last;
        Id client, generation, listener, account;
        std::optional<Id> server;
        Sequence sequence;
        Slot older, newer;
        Aead rx, tx;
        bool retired = false;

        Association(Id flow, Id generation, nx_packet_scope const& scope, Aead key)
            : peer(scope.peer), client(flow), generation(generation), listener(scope.listener),
              account(scope.account), rx(std::move(key)) {}

        [[nodiscard]] auto idle(this Association const& self, Tick now) noexcept -> bool {
            return now >= self.last && elapsed(now, self.last) >= idle_ns;
        }
    };

    // Each owner's slots remain stable across rehashing and listener
    // replacement. Retired associations shed the crypto contexts while their
    // replay windows stay in the idle queue for the full exposure interval.
    class Associations {
        struct Cell {
            std::optional<Association> live;
            Slot free;
        };
        static constexpr std::size_t slab_size = 8;
        using Slab = std::array<Cell, slab_size>;

        std::vector<std::unique_ptr<Slab>> slabs_;
        Index clients_, issued_;
        Clock clock_;
        std::size_t capacity_;
        Slot head_ = no_slot, tail_ = no_slot, spare_ = no_slot, next_ = 0;
        Sequence generation_{1};
        std::optional<Sequence> servers_;

        [[nodiscard]] auto cell(this auto& self, Slot i) noexcept -> decltype(auto) {
            return (*self.slabs_[i / slab_size])[i % slab_size];
        }
        auto unlink(this Associations& self, Association const& item) noexcept -> void {
            if (item.newer == no_slot) self.head_ = item.older;
            else self.at(item.newer).older = item.older;
            if (item.older == no_slot) self.tail_ = item.newer;
            else self.at(item.older).newer = item.newer;
        }
        auto link(this Associations& self, Slot slot, Tick now) noexcept -> void {
            auto& item = self.at(slot);
            item.last = now;
            // A listener retirement may have moved the head past the
            // current packet's earlier paired sample.
            auto older = self.head_;
            Slot newer = no_slot;
            while (older != no_slot && self.at(older).last > now) {
                newer = older;
                older = self.at(older).older;
            }
            item.newer = newer;
            item.older = older;
            if (newer == no_slot) self.head_ = slot;
            else self.at(newer).older = slot;
            if (older == no_slot) self.tail_ = slot;
            else self.at(older).newer = slot;
        }

        [[nodiscard]] auto create(this Associations& self, nx_packet_scope const& scope, Stamp now,
                                  Packet const& packet, Aead key) -> Result<Slot> {
            if (self.capacity_ && self.clients_.size() >= self.capacity_) return std::unexpected(Error::full);
            auto slot = self.spare_ != no_slot ? self.spare_ : self.next_;
            if (slot == no_slot) return std::unexpected(Error::exhausted);
            auto generation = self.generation_.take();
            if (!generation) return std::unexpected(generation.error());
            if (scope.admit && scope.admit(scope.context, slot)) return std::unexpected(Error::rejected);
            if (slot / slab_size == self.slabs_.size())
                self.slabs_.push_back(std::make_unique_for_overwrite<Slab>());
            auto& cell = self.cell(slot);
            auto& item = cell.live.emplace(packet.session, *generation, scope, std::move(key));
            auto first = item.replay.commit(packet.number);
            if (!first) {
                cell.live.reset();
                return std::unexpected(first.error());
            }
            auto published = self.clients_.insert(packet.session, slot);
            if (!published) {
                cell.live.reset();
                return std::unexpected(published.error());
            }
            if (self.spare_ == no_slot) ++self.next_;
            else self.spare_ = cell.free;
            self.link(slot, now.mono);
            return slot;
        }

        [[nodiscard]] auto issue(this Associations& self, Crypto crypto, Slot slot) -> Result<Id> {
            if (!self.servers_) {
                std::array<Byte, 8> seed;
                if (auto rc = crypto.random(seed); !rc) return std::unexpected(rc.error());
                self.servers_.emplace(read_be<Id>(seed.data()));
            }
            for (;;) {
                auto id = self.servers_->take();
                if (!id) return std::unexpected(id.error());
                if (self.find(*id) != no_slot || self.issued_.find(*id) != no_slot) continue;
                auto published = self.issued_.insert(*id, slot);
                if (!published) return std::unexpected(published.error());
                return *id;
            }
        }

        // A sweep without a listener belongs to the history owner after
        // all dispatchers have drained. Release empty storage whether the
        // last flow expired now or during a previous live listener sweep.
        auto reclaim(this Associations& self, Id const* listener) noexcept -> void {
            if (listener || self.clients_.size() || self.slabs_.empty()) return;
            decltype(self.slabs_){}.swap(self.slabs_);
            self.clients_ = Index{};
            self.issued_ = Index{};
            self.spare_ = no_slot;
            self.next_ = 0;
            // Keep the paired clock, next generation and server ID sequence.
        }

    public:
        explicit Associations(std::size_t capacity) : capacity_(capacity) {}

        [[nodiscard]] auto at(this Associations& self, Slot slot) noexcept -> Association& {
            return *self.cell(slot).live;
        }
        [[nodiscard]] auto at(this Associations const& self, Slot slot) noexcept -> Association const& {
            return *self.cell(slot).live;
        }
        [[nodiscard]] auto size(this Associations const& self) noexcept -> std::size_t {
            return self.clients_.size();
        }
        [[nodiscard]] auto find(this Associations const& self, Id client) noexcept -> Slot {
            return self.clients_.find(client);
        }
        [[nodiscard]] auto active(this Associations const& self, Id listener) noexcept -> bool {
            for (auto i = self.head_; i != no_slot; i = self.at(i).older) {
                auto const& item = self.at(i);
                if (!item.retired && item.listener == listener) return true;
            }
            return false;
        }
        [[nodiscard]] auto current(this Associations const& self, Id client, Id generation,
                                   Id const* listener) noexcept -> Slot {
            auto slot = self.find(client);
            if (slot == no_slot) return no_slot;
            auto const& item = self.at(slot);
            if (item.retired || item.generation != generation || (listener && item.listener != *listener))
                return no_slot;
            return slot;
        }

        auto touch(this Associations& self, Slot slot, Tick now) noexcept -> void {
            auto& item = self.at(slot);
            now = std::max(now, item.last);
            if (slot == self.head_) {
                item.last = now;
                return;
            }
            self.unlink(item);
            self.link(slot, now);
        }

        [[nodiscard]] auto accept(this Associations& self, Slot slot, Stamp now, nx_packet_scope const& scope,
                                  Packet const& packet, Aead candidate) -> Result<Slot> {
            if (slot == no_slot) {
                // issue() excludes every live client ID. An existing client
                // therefore cannot also be in the issued server ID index.
                if (self.issued_.find(packet.session) != no_slot) return std::unexpected(Error::conflict);
                if (!scope.allow_new) return std::unexpected(Error::other_generation);
            } else {
                auto const& item = self.at(slot);
                if (item.listener != scope.listener || item.account != scope.account)
                    return std::unexpected(Error::other_generation);
                if (item.retired) return std::unexpected(Error::missing);
            }
            auto status = self.clock_.advance(now, Clock::Role::server);
            if (!status) return std::unexpected(status.error());
            if (slot == no_slot) return self.create(scope, now, packet, std::move(candidate));
            auto& item = self.at(slot);
            auto accepted = item.replay.commit(packet.number);
            if (!accepted) return std::unexpected(accepted.error());
            item.peer = scope.peer;
            self.touch(slot, now.mono);
            return slot;
        }

        [[nodiscard]] auto reserve_reply(this Associations& self, Crypto crypto, Slot slot, Stamp now) -> Result<Id> {
            auto status = self.clock_.advance(now, Clock::Role::server);
            if (!status) return std::unexpected(status.error());
            auto& item = self.at(slot);
            if (!item.server) {
                auto id = self.issue(crypto, slot);
                if (!id) return std::unexpected(id.error());
                item.server = *id;
            }
            return item.sequence.take();
        }

        auto retire(this Associations& self, Slot slot, Tick now) noexcept -> void {
            auto& item = self.at(slot);
            item.retired = true;
            item.tx.reset();
            item.rx.reset();
            if (now > item.last) self.touch(slot, now);
        }
        [[nodiscard]] auto retire_next(this Associations& self, Id listener, Tick now, Id& cursor) noexcept -> Slot {
            if (cursor > self.next_) return no_slot;
            auto slot = cursor ? static_cast<Slot>(cursor - 1) : self.head_;
            while (slot != no_slot) {
                if (!self.cell(slot).live) return no_slot;
                auto const& item = self.at(slot);
                if (!item.retired && item.listener == listener) {
                    cursor = static_cast<Id>(item.older) + 1;
                    self.retire(slot, now);
                    return slot;
                }
                slot = item.older;
            }
            return no_slot;
        }

        [[nodiscard]] auto expire(this Associations& self, Stamp now, Id const* listener, nx_packet_expired* out,
                                  std::size_t capacity, std::size_t& count) -> Result<void> {
            auto status = self.clock_.advance(now, Clock::Role::server);
            if (!status) return status;
            count = 0;
            auto end = self.tail_;
            while (end != no_slot) {
                auto const& item = self.at(end);
                if (!item.idle(now.mono)) break;
                if (!listener || *listener == item.listener || item.retired) ++count;
                end = item.newer;
            }
            if (!count) {
                self.reclaim(listener);
                return {};
            }
            if (!out) return {};
            if (capacity < count) return std::unexpected(Error::full);
            for (auto slot = self.tail_; slot != end;) {
                auto const& item = self.at(slot);
                auto next = item.newer;
                bool owned = !listener || *listener == item.listener;
                if (owned || item.retired) {
                    *out++ = {item.client, slot, owned};
                    if (item.server) self.issued_.erase(*item.server);
                    self.clients_.erase(item.client);
                    self.unlink(item);
                    auto& cell = self.cell(slot);
                    cell.live.reset();
                    cell.free = std::exchange(self.spare_, slot);
                }
                slot = next;
            }
            self.reclaim(listener);
            return {};
        }
    };
}
