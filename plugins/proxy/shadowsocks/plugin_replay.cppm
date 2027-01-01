export module plugin.shadowsocks.replay;
import std;
import plugin.shadowsocks.wire;
import plugin.shadowsocks.clock;

export namespace ss2022 {
    class Sequence {
        Id next_;
        bool exhausted_ = false;
    public:
        explicit Sequence(Id first = 0) noexcept : next_(first) {}
        [[nodiscard]] auto take(this Sequence& self) noexcept -> Result<Id> {
            if (self.exhausted_) return std::unexpected(Error::exhausted);
            auto value = self.next_++;
            self.exhausted_ = self.next_ == 0;
            return value;
        }
    };

    class Window {
        static constexpr std::size_t width = 8192;
        std::array<Id, width / 64> seen_{};
        Id highest_ = 0;

        [[nodiscard]] static constexpr auto word(Id value) noexcept -> std::size_t {
            return (value % width) / 64;
        }
    public:
        [[nodiscard]] auto commit(this Window& self, Id number) noexcept -> Result<void> {
            auto bit = Id{1} << (number % 64);
            if (number <= self.highest_) {
                if (self.highest_ - number >= width) return std::unexpected(Error::too_old);
                if (self.seen_[word(number)] & bit) return std::unexpected(Error::duplicate);
            } else {
                // Consecutive numbers replace the outgoing bit directly.
                // Only skipped positions might retain bits from the last lap.
                auto distance = number - self.highest_;
                if (distance >= width) {
                    self.seen_.fill(0);
                } else if (distance > 1) {
                    auto first = self.highest_ + 1;
                    while (first < number) {
                        auto offset = first % 64;
                        auto count = std::min(number - first, 64 - offset);
                        self.seen_[word(first)] &= ~((~Id{} >> (64 - count)) << offset);
                        first += count;
                    }
                }
                self.highest_ = number;
            }
            self.seen_[word(number)] |= bit;
            return {};
        }
    };

    class ClientHistory {
        struct Peer {
            Id server;
            std::unique_ptr<Window> window;
        };
        // Most associations see exactly one reply session. Allocate its
        // window after authentication and grow only for additional peers.
        std::optional<Peer> first_;
        std::vector<Peer> extra_;
        Clock clock_;
        Sequence sequence_;

    public:
        [[nodiscard]] auto next(this ClientHistory& self, Stamp now) noexcept -> Result<Id> {
            auto status = self.advance(now);
            if (!status) return std::unexpected(status.error());
            return self.sequence_.take();
        }
        [[nodiscard]] auto advance(this ClientHistory& self, Stamp now) noexcept -> Result<void> {
            return self.clock_.advance(now, Clock::Role::client);
        }
        [[nodiscard]] auto accept(this ClientHistory& self, Id server, Id number) -> Result<void> {
            if (!self.first_) self.first_.emplace(server, std::make_unique<Window>());
            if (self.first_->server == server) return self.first_->window->commit(number);
            for (auto& peer : self.extra_) {
                if (peer.server == server) return peer.window->commit(number);
            }
            if (self.extra_.size() >= 7) return std::unexpected(Error::full);
            auto& peer = self.extra_.emplace_back(server, std::make_unique<Window>());
            return peer.window->commit(number);
        }
    };

    [[nodiscard]] inline auto mix(Id value) noexcept -> Id {
        value ^= value >> 30;
        value *= 0xbf58476d1ce4e5b9ULL;
        value ^= value >> 27;
        value *= 0x94d049bb133111ebULL;
        return value ^ (value >> 31);
    }

    using Slot = std::uint32_t;
    inline constexpr Slot no_slot = std::numeric_limits<Slot>::max();

    // The packet owner keeps address-stable, lazily allocated association
    // slabs. Only these lightweight ID-to-slot entries move on growth.
    class Index {
        struct Item {
            Id key;
            Slot slot = no_slot;
        };
        std::vector<Item> buckets_;
        std::size_t count_ = 0;

        [[nodiscard]] static auto position(std::span<Item const> items, Id key) noexcept -> std::size_t {
            auto mask = items.size() - 1;
            auto pos = static_cast<std::size_t>(mix(key)) & mask;
            while (items[pos].slot != no_slot && items[pos].key != key) pos = (pos + 1) & mask;
            return pos;
        }

    public:
        [[nodiscard]] auto size(this Index const& self) noexcept -> std::size_t { return self.count_; }

        [[nodiscard]] auto find(this Index const& self, Id key) noexcept -> Slot {
            return self.buckets_.empty() ? no_slot : self.buckets_[position(self.buckets_, key)].slot;
        }

        [[nodiscard]] auto insert(this Index& self, Id key, Slot slot) -> Result<void> {
            if (self.count_ >= self.buckets_.size() / 2) {
                auto size = self.buckets_.size();
                if (size > self.buckets_.max_size() / 2) return std::unexpected(Error::exhausted);
                std::vector<Item> next(size ? size * 2 : 8);
                for (auto item : self.buckets_)
                    if (item.slot != no_slot) next[position(next, item.key)] = item;
                self.buckets_.swap(next);
            }
            auto& item = self.buckets_[position(self.buckets_, key)];
            if (item.slot != no_slot) return std::unexpected(Error::conflict);
            item = {key, slot};
            ++self.count_;
            return {};
        }

        auto erase(this Index& self, Id key) noexcept -> void {
            auto mask = self.buckets_.size() - 1;
            auto hole = position(self.buckets_, key);
            for (auto i = (hole + 1) & mask; self.buckets_[i].slot != no_slot; i = (i + 1) & mask) {
                auto ideal = static_cast<std::size_t>(mix(self.buckets_[i].key)) & mask;
                if (((hole - ideal) & mask) < ((i - ideal) & mask)) {
                    self.buckets_[hole] = self.buckets_[i];
                    hole = i;
                }
            }
            self.buckets_[hole].slot = no_slot;
            --self.count_;
        }
    };
}
