export module plugin.vless.tickets;
import std;
import plugin.vless.wire;
import plugin.vless.crypto;

export namespace nexus::vless::encryption {
    // Each ticket admits a given ephemeral relay secret exactly once. The
    // owner holds the lock only for the table update, never across I/O.
    class ReplaySet {
        struct Seen { Digest digest; std::size_t next; };
        std::vector<Seen> seen_;
        std::vector<std::size_t> heads_;

        [[nodiscard]] auto head(this ReplaySet& self, Digest const& digest) noexcept -> std::size_t& {
            std::size_t value;
            std::memcpy(&value, digest.data(), sizeof(value));
            return self.heads_[value & (self.heads_.size() - 1)];
        }
    public:
        [[nodiscard]] auto admit(this ReplaySet& self, Digest const& digest) -> bool {
            if (self.heads_.size() == self.seen_.size()) {
                auto capacity = std::max<std::size_t>(4, self.heads_.size() * 2);
                self.heads_.assign(capacity, 0);
                self.seen_.reserve(capacity);
                for (std::size_t i = 0; i < self.seen_.size(); ++i)
                    self.seen_[i].next = std::exchange(self.head(self.seen_[i].digest), i + 1);
            }
            auto& head = self.head(digest);
            for (auto i = head; i; i = self.seen_[i - 1].next)
                if (self.seen_[i - 1].digest == digest) return false;
            self.seen_.push_back({digest, head});
            head = self.seen_.size();
            return true;
        }
    };

    enum class TicketStatus { accepted, expired, replay };

    class Tickets {
        using Clock = std::chrono::steady_clock;
        struct Saved {
            Secret<64> key;
            Ticket ticket;
            Clock::time_point expires;
            ReplaySet replay;
            std::size_t next{};
            Saved(Services const& services, Ticket id, Bytes pfs, Clock::time_point limit)
                : key(services), ticket(id), expires(limit) { std::ranges::copy_n(pfs.begin(), 64, key.data.begin()); }
        };
        static constexpr std::size_t limit = 4096;
        Services const& services_;
        std::optional<Saved> cached_;
        // The monotonic clock can pause during suspend. The peer keeps
        // aging our client ticket. Retire it at the first of both limits
        // so a backwards wall clock adjustment cannot extend its lifetime.
        std::chrono::system_clock::time_point wall_expiry_{};
        std::vector<std::optional<Saved>> issued_;
        std::vector<std::size_t> heads_;
        std::size_t begin_{}, count_{};
        std::mutex mutex_;

        [[nodiscard]] auto find(this Tickets& self, Ticket const& id) noexcept -> std::size_t& {
            std::size_t hash;
            std::memcpy(&hash, id.data() + 2, sizeof(hash));
            auto* ptr = &self.heads_[hash % limit];
            while (*ptr) {
                auto& item = self.issued_[*ptr - 1];
                if (item && item->ticket == id) break;
                ptr = &item->next;
            }
            return *ptr;
        }
        auto prune(this Tickets& self, Clock::time_point now, bool reserve) -> void {
            while (self.count_) {
                auto& first = self.issued_[self.begin_];
                if (!first || (first->expires > now && (!reserve || self.count_ < limit))) break;
                self.find(first->ticket) = first->next;
                first.reset();
                self.begin_ = (self.begin_ + 1) % limit;
                --self.count_;
            }
        }
    public:
        explicit Tickets(Services const& services) : services_(services) {}
        auto store(this Tickets& self, Bytes pfs, Ticket const& ticket) -> void {
            auto lifetime = std::chrono::seconds(word(ticket));
            if (!lifetime.count()) return;
            std::lock_guard lock(self.mutex_);
            self.cached_.emplace(self.services_, ticket, pfs, Clock::now() + lifetime);
            self.wall_expiry_ = std::chrono::system_clock::now() + lifetime;
        }
        [[nodiscard]] auto acquire(this Tickets& self, Buffer pfs) -> std::optional<Ticket> {
            std::lock_guard lock(self.mutex_);
            if (!self.cached_) return {};
            if (self.cached_->expires <= Clock::now() || self.wall_expiry_ <= std::chrono::system_clock::now()) {
                self.cached_.reset();
                return {};
            }
            std::ranges::copy(self.cached_->key.data, pfs.begin());
            return self.cached_->ticket;
        }
        auto invalidate(this Tickets& self, Bytes pfs) -> void {
            std::lock_guard lock(self.mutex_);
            if (self.cached_ && self.services_.equal(self.cached_->key.data.data(), pfs.data(), 64))
                self.cached_.reset();
        }
        [[nodiscard]] auto issue(this Tickets& self, Bytes pfs, std::uint32_t from, std::uint32_t to)
            -> std::expected<Ticket, Error> {
            Ticket ticket;
            if (!random(self.services_, ticket)) return std::unexpected(Error::random);
            if (!from && !to) { put(ticket, 0); return ticket; }
            std::array<Byte, 8> sample;
            if (!random(self.services_, sample)) return std::unexpected(Error::random);
            auto number = std::bit_cast<std::uint64_t>(sample);
            auto [lo, hi] = std::minmax(from, to);
            auto ttl = to ? lo + number % (hi - lo + 1) : from * (50 + number % 51) / 100;
            put(ticket, std::min<std::uint64_t>(ttl, 65535));
            if (!ttl) return ticket;
            std::lock_guard lock(self.mutex_);
            auto now = Clock::now();
            if (self.heads_.empty()) self.heads_.resize(limit);
            self.prune(now, true);
            auto index = self.find(ticket);
            if (index) { put(ticket, 0); return ticket; }
            auto next = (self.begin_ + self.count_) % limit;
            if (next == self.issued_.size()) self.issued_.emplace_back();
            self.issued_[next].emplace(self.services_, ticket, pfs, now + std::chrono::seconds(hi + 120u));
            self.find(ticket) = next + 1;
            ++self.count_;
            return ticket;
        }
        [[nodiscard]] auto consume(this Tickets& self, Ticket const& ticket, Bytes nfs, Buffer pfs) -> TicketStatus {
            Digest digest;
            if (!derive(self.services_, {}, nfs, digest)) return TicketStatus::replay;
            std::lock_guard lock(self.mutex_);
            auto now = Clock::now();
            self.prune(now, false);
            if (!self.count_) return TicketStatus::expired;
            auto i = self.find(ticket);
            if (!i) return TicketStatus::expired;
            auto& item = self.issued_[i - 1];
            if (!item || item->expires <= now) return TicketStatus::expired;
            if (!item->replay.admit(digest)) return TicketStatus::replay;
            std::ranges::copy(item->key.data, pfs.begin());
            return TicketStatus::accepted;
        }
    };
}
