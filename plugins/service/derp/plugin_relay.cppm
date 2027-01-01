module;
#include <nexus/protocol_services.h>
export module plugin.derp.relay;
import std;
export import plugin.derp.frames;

export namespace derp {
    struct Peer {
        std::uint64_t id;
        std::uint64_t seen{};
        Key key{};
        bool joined{}, preferred{};
        // A successful send installs one departure subscription. Each end
        // stores the index at the other, so unlinking either end needs no
        // search of unrelated sessions or their per-key sender lists.
        struct Link {
            Peer* peer;
            std::size_t reverse;
        };
        std::vector<Link> senders, targets;
        // The index is a hint into live links, never a separately retained
        // peer pointer. A swap-pop, reconnect or key change can invalidate
        // the hint, so every hit checks the entire destination key.
        std::size_t recent{};

        [[nodiscard]] auto target(this Peer const& self, std::span<std::uint8_t const, 32> key)
            noexcept -> Peer* {
            if (self.recent >= self.targets.size()) return nullptr;
            auto peer = self.targets[self.recent].peer;
            return std::ranges::equal(peer->key, key) ? peer : nullptr;
        }

        auto track(this Peer& self, Peer& source) -> void {
            if (&source == &self) return;
            if (source.targets.size() < self.senders.size()) {
                auto found = std::ranges::find(source.targets, &self, &Link::peer);
                if (found != source.targets.end()) {
                    source.recent = static_cast<std::size_t>(found - source.targets.begin());
                    return;
                }
            } else {
                auto found = std::ranges::find(self.senders, &source, &Link::peer);
                if (found != self.senders.end()) {
                    source.recent = found->reverse;
                    return;
                }
            }
            source.recent = source.targets.size();
            source.targets.push_back({&self, self.senders.size()});
            self.senders.push_back({&source, source.targets.size() - 1});
        }

        auto forget_targets(this Peer& self) noexcept -> void {
            for (auto [target, slot] : self.targets) {
                auto& links = target->senders;
                if (slot + 1 != links.size()) {
                    auto moved = links.back();
                    links[slot] = moved;
                    moved.peer->targets[moved.reverse].reverse = slot;
                }
                links.pop_back();
            }
            self.targets.clear();
        }

        auto forget_sender(this Peer& self, std::size_t index) noexcept -> void {
            auto [source, slot] = self.senders[index];
            auto& targets = source->targets;
            if (slot + 1 != targets.size()) {
                auto moved = targets.back();
                targets[slot] = moved;
                moved.peer->senders[moved.reverse].reverse = slot;
            }
            targets.pop_back();
            if (index + 1 != self.senders.size()) {
                auto moved = self.senders.back();
                self.senders[index] = moved;
                moved.peer->targets[moved.reverse].reverse = index;
            }
            self.senders.pop_back();
        }

        auto inherit_senders(this Peer& self, Peer& previous) noexcept -> void {
            self.senders = std::move(previous.senders);
            for (std::size_t i = 0; i < self.senders.size();) {
                auto [source, slot] = self.senders[i];
                if (source == &self) self.forget_sender(i);
                else {
                    source->targets[slot].peer = &self;
                    ++i;
                }
            }
        }

        auto depart(this Peer& self, Channel channel) noexcept -> void {
            constexpr std::array<std::uint8_t, 1> gone{1};
            while (!self.senders.empty()) {
                auto id = self.senders.back().peer->id;
                self.forget_sender(self.senders.size() - 1);
                (void)channel.send(id, Type::gone, self.key, gone);
            }
        }
    };

    struct Stats {
        std::size_t connected{};
        std::uint64_t forwarded{}, dropped{}, pings{};
    };

    // The connection already identifies the sender. Only destinations need
    // an index. Sessions own stable Peer objects, so rehashing moves pointers.
    class Relay {
        std::vector<Peer*> index_;
        Stats stats_{};

        [[nodiscard]] auto home(this Relay const& self, std::span<std::uint8_t const, 32> key)
            noexcept -> std::size_t {
            std::array<std::uint64_t, 4> words;
            std::memcpy(words.data(), key.data(), key.size());
            auto hash = words[0] ^ words[1] ^ words[2] ^ words[3];
            hash ^= hash >> 30;
            hash *= 0xbf58476d1ce4e5b9ULL;
            hash ^= hash >> 27;
            hash *= 0x94d049bb133111ebULL;
            return static_cast<std::size_t>(hash ^ (hash >> 31)) & (self.index_.size() - 1);
        }

        [[nodiscard]] auto slot(this Relay const& self, std::span<std::uint8_t const, 32> key)
            noexcept -> std::size_t {
            auto mask = self.index_.size() - 1;
            auto i = self.home(key);
            while (self.index_[i] && !std::ranges::equal(self.index_[i]->key, key))
                i = (i + 1) & mask;
            return i;
        }

        auto insert(this Relay& self, Peer& peer) -> void {
            if (self.stats_.connected >= self.index_.size() / 2) {
                std::vector<Peer*> prior(std::max<std::size_t>(8, self.index_.size() * 2));
                self.index_.swap(prior);
                for (auto p : prior)
                    if (p) self.index_[self.slot(p->key)] = p;
            }
            self.index_[self.slot(peer.key)] = &peer;
            peer.joined = true;
            ++self.stats_.connected;
        }

        auto erase(this Relay& self, Peer& peer) noexcept -> void {
            auto mask = self.index_.size() - 1;
            auto gap = self.slot(peer.key);
            // Shift only entries whose probe path crosses the gap. Masked
            // distances also cover runs that wrap from the last slot to 0.
            for (auto i = (gap + 1) & mask; self.index_[i]; i = (i + 1) & mask) {
                auto start = self.home(self.index_[i]->key);
                if (((gap - start) & mask) < ((i - start) & mask)) {
                    self.index_[gap] = self.index_[i];
                    gap = i;
                }
            }
            self.index_[gap] = nullptr;
            --self.stats_.connected;
            peer.joined = false;
        }

    public:
        [[nodiscard]] auto stats(this Relay const& self) noexcept -> Stats { return self.stats_; }

        [[nodiscard]] auto join(this Relay& self, Channel channel, Peer& peer,
                                Key const& key, std::uint64_t now, std::size_t limit) -> bool {
            auto same = self.index_.empty() ? nullptr : self.index_[self.slot(key)];
            if (limit && self.stats_.connected >= limit && !same && !peer.joined) return false;
            if (same != &peer) {
                if (same) {
                    (void)channel.send(same->id, Type::health, {}, bytes("duplicate"), true);
                    self.erase(*same);
                    same->forget_targets();
                }
                if (peer.joined) {
                    peer.depart(channel);
                    self.erase(peer);
                }
                if (same) peer.inherit_senders(*same);
                peer.key = key;
                self.insert(peer);
            }
            peer.seen = now;
            peer.preferred = false;
            return true;
        }

        [[nodiscard]] auto handle(this Relay& self, Channel channel, Peer& peer,
                                  Frame frame, std::uint64_t now) -> bool {
            if (!peer.joined) return false;
            peer.seen = now;
            switch (frame.type) {
            case Type::send: {
                auto key = frame.payload.first<32>();
                auto known = peer.target(key);
                auto recipient = known ? known : self.index_[self.slot(key)];
                if (!recipient || !channel.send(recipient->id, Type::receive, peer.key, frame.payload.subspan(32))) {
                    ++self.stats_.dropped;
                    break;
                }
                if (!known) recipient->track(peer);
                ++self.stats_.forwarded;
                break;
            }
            case Type::preferred:
                peer.preferred = frame.payload.front() != 0;
                break;
            case Type::ping:
                if (channel.send(peer.id, Type::pong, {}, frame.payload.first<8>()))
                    ++self.stats_.pings;
                break;
            default: break;
            }
            return true;
        }

        auto tick(this Relay const& self, Channel channel, std::uint64_t now, std::uint64_t idle) noexcept -> void {
            if (!self.stats_.connected) return;
            for (auto p : self.index_) {
                if (!p) continue;
                if (idle && now >= p->seen && now - p->seen >= idle) channel.drain(p->id);
                else (void)channel.send(p->id, Type::keepalive);
            }
        }

        auto disconnect(this Relay& self, Channel channel, Peer& peer) noexcept -> void {
            if (!peer.joined) return;
            peer.forget_targets();
            peer.depart(channel);
            self.erase(peer);
        }
    };
}
