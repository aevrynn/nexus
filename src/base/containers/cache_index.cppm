export module containers.cache_index;
export import containers.flat_id_map;
import containers.swiss_group;
import std;

export namespace containers {
    // Flat fixed-slot CLOCK (Second-Chance) table with O(1) SwissTable SIMD
    // hash lookup and 1-byte atomic access bits (zero dirty writes on hot hits).
    template<class Entry>
    class ClockTable {
        static constexpr std::uint32_t kEmpty = std::numeric_limits<std::uint32_t>::max();
        static constexpr std::size_t kAccessChunk = 256;

        struct Slot {
            std::optional<Entry> value;
            std::size_t hash = 0;
            std::uint32_t next_free = kEmpty;
        };

        std::size_t capacity_ = 0;
        std::size_t size_ = 0;
        std::size_t next_alloc_ = 0;
        std::size_t hand_ = 0;
        std::uint32_t free_head_ = kEmpty;
        std::vector<Slot> slots_;
        std::vector<std::unique_ptr<std::array<std::atomic<std::uint8_t>, kAccessChunk>>> accessed_;
        SwissSlotIndex index_;

        [[nodiscard]] auto access_bit(std::uint32_t idx) const noexcept -> std::atomic<std::uint8_t>& {
            return (*accessed_[idx / kAccessChunk])[idx % kAccessChunk];
        }

        [[nodiscard]] auto slot_hash() const noexcept {
            return [this](std::uint32_t idx) noexcept -> std::uint64_t {
                return static_cast<std::uint64_t>(slots_[idx].hash);
            };
        }

    public:
        explicit ClockTable(std::size_t capacity = 0) noexcept : capacity_(capacity) {}

        ClockTable(ClockTable const&) = delete;
        auto operator=(ClockTable const&) -> ClockTable& = delete;
        ClockTable(ClockTable&& o) noexcept
            : capacity_(std::exchange(o.capacity_, 0)), size_(std::exchange(o.size_, 0)),
              next_alloc_(std::exchange(o.next_alloc_, 0)), hand_(std::exchange(o.hand_, 0)),
              free_head_(std::exchange(o.free_head_, kEmpty)), slots_(std::move(o.slots_)),
              accessed_(std::move(o.accessed_)), index_(std::move(o.index_)) {}
        auto operator=(ClockTable&& o) noexcept -> ClockTable& {
            if (this != &o) {
                capacity_ = std::exchange(o.capacity_, 0); size_ = std::exchange(o.size_, 0);
                next_alloc_ = std::exchange(o.next_alloc_, 0); hand_ = std::exchange(o.hand_, 0);
                free_head_ = std::exchange(o.free_head_, kEmpty); slots_ = std::move(o.slots_);
                accessed_ = std::move(o.accessed_); index_ = std::move(o.index_);
            }
            return *this;
        }

        [[nodiscard]] auto size() const noexcept -> std::size_t { return size_; }
        [[nodiscard]] auto capacity() const noexcept -> std::size_t { return capacity_; }
        [[nodiscard]] auto empty() const noexcept -> bool { return size_ == 0; }

        template<class Pred>
        [[nodiscard]] auto find(std::size_t hash, Pred&& matches) const noexcept -> std::optional<std::uint32_t> {
            if (!size_) return {};
            return index_.find(static_cast<std::uint64_t>(hash), [&](std::uint32_t cur) noexcept {
                return slots_[cur].hash == hash && slots_[cur].value && matches(*slots_[cur].value);
            });
        }

        auto touch(std::uint32_t idx) const noexcept -> void {
            if (auto& bit = access_bit(idx); bit.load(std::memory_order_relaxed) == 0)
                bit.store(1, std::memory_order_relaxed);
        }

        template<class Self>
        [[nodiscard]] auto at(this Self&& self, std::uint32_t idx) noexcept -> decltype(auto) {
            return std::forward_like<Self>(*self.slots_[idx].value);
        }
        [[nodiscard]] auto has_slot(std::uint32_t idx) const noexcept -> bool {
            return idx < next_alloc_ && slots_[idx].value.has_value();
        }

        auto erase(std::uint32_t idx) noexcept -> void {
            if (idx >= next_alloc_ || !slots_[idx].value) return;
            index_.erase(static_cast<std::uint64_t>(slots_[idx].hash), idx);
            slots_[idx].value.reset();
            slots_[idx].next_free = free_head_;
            free_head_ = idx;
            access_bit(idx).store(0, std::memory_order_relaxed);
            --size_;
        }

        template<class MatchPred, class ExpiredPred>
        auto upsert(std::size_t hash, MatchPred&& matches, Entry entry, ExpiredPred&& is_expired) -> std::uint32_t {
            if (!capacity_) return kEmpty;
            if (auto existing = find(hash, matches)) {
                slots_[*existing].value.emplace(std::move(entry));
                access_bit(*existing).store(0, std::memory_order_relaxed);
                return *existing;
            }
            if (size_ < capacity_) {
                std::uint32_t idx = 0;
                if (free_head_ != kEmpty) {
                    idx = free_head_;
                    free_head_ = slots_[idx].next_free;
                    slots_[idx].next_free = kEmpty;
                } else {
                    if (next_alloc_ / kAccessChunk >= accessed_.size()) {
                        auto blk = std::make_unique<std::array<std::atomic<std::uint8_t>, kAccessChunk>>();
                        for (auto& a : *blk) a.store(0, std::memory_order_relaxed);
                        accessed_.push_back(std::move(blk));
                    }
                    slots_.emplace_back();
                    idx = static_cast<std::uint32_t>(next_alloc_++);
                }
                slots_[idx].hash = hash;
                access_bit(idx).store(0, std::memory_order_relaxed);
                try {
                    slots_[idx].value.emplace(std::move(entry));
                    index_.insert(static_cast<std::uint64_t>(hash), idx, slot_hash());
                } catch (...) {
                    slots_[idx].value.reset();
                    slots_[idx].next_free = free_head_;
                    free_head_ = idx;
                    throw;
                }
                ++size_;
                return idx;
            }
            std::uint32_t victim = 0;
            for (std::size_t step = 0; step < capacity_ * 2 + 1; ++step) {
                auto idx = static_cast<std::uint32_t>(hand_);
                hand_ = (hand_ + 1 == capacity_) ? 0 : hand_ + 1;
                if (!slots_[idx].value) { victim = idx; break; }
                if (is_expired(*slots_[idx].value) || access_bit(idx).load(std::memory_order_relaxed) == 0) {
                    victim = idx;
                    break;
                }
                access_bit(idx).store(0, std::memory_order_relaxed);
                victim = idx;
            }
            bool had_val = slots_[victim].value.has_value();
            if (had_val) index_.erase(static_cast<std::uint64_t>(slots_[victim].hash), victim);
            try {
                slots_[victim].hash = hash;
                slots_[victim].value.emplace(std::move(entry));
                access_bit(victim).store(0, std::memory_order_relaxed);
                index_.insert(static_cast<std::uint64_t>(hash), victim, slot_hash());
                if (!had_val) ++size_;
            } catch (...) {
                slots_[victim].value.reset();
                slots_[victim].next_free = free_head_;
                free_head_ = victim;
                if (had_val) --size_;
                throw;
            }
            return victim;
        }

        template<class Pred>
        auto erase_if(Pred&& pred) noexcept -> void {
            if (!size_) return;
            for (std::size_t i = 0; i < next_alloc_; ++i) {
                if (slots_[i].value && pred(*slots_[i].value)) {
                    auto idx = static_cast<std::uint32_t>(i);
                    index_.erase(static_cast<std::uint64_t>(slots_[i].hash), idx);
                    slots_[i].value.reset();
                    slots_[i].next_free = free_head_;
                    free_head_ = idx;
                    access_bit(idx).store(0, std::memory_order_relaxed);
                    --size_;
                }
            }
        }

        template<class Fn>
        auto for_each(Fn&& fn) const -> void {
            for (std::size_t i = 0; i < next_alloc_; ++i) {
                if (slots_[i].value) fn(*slots_[i].value);
            }
        }
        template<class Fn>
        auto for_each_slot(Fn&& fn) const -> void {
            for (std::size_t i = 0; i < next_alloc_; ++i) {
                if (slots_[i].value) fn(static_cast<std::uint32_t>(i), *slots_[i].value);
            }
        }

        auto clear() noexcept -> void {
            slots_.clear();
            slots_.shrink_to_fit();
            accessed_.clear();
            accessed_.shrink_to_fit();
            index_.reset();
            free_head_ = kEmpty;
            size_ = 0;
            next_alloc_ = 0;
            hand_ = 0;
        }
    };

    // Zero-node-allocation O(1) LRU table backed by a contiguous array,
    // intrusive uint32_t index doubly-linked list, and SwissTable SIMD hash index.
    template<class Entry>
    class IntrusiveLruTable {
        static constexpr std::uint32_t kNull = std::numeric_limits<std::uint32_t>::max();

        struct Node {
            std::optional<Entry> value;
            std::size_t hash = 0;
            std::uint32_t prev = kNull;
            std::uint32_t next = kNull;
        };

        std::vector<Node> nodes_;
        SwissSlotIndex index_;
        std::size_t size_ = 0;
        std::uint32_t head_ = kNull;
        std::uint32_t tail_ = kNull;
        std::uint32_t free_head_ = kNull;

        [[nodiscard]] auto node_hash() const noexcept {
            return [this](std::uint32_t idx) noexcept -> std::uint64_t {
                return static_cast<std::uint64_t>(nodes_[idx].hash);
            };
        }

        auto unlink(std::uint32_t idx) noexcept -> void {
            auto p = nodes_[idx].prev;
            auto n = nodes_[idx].next;
            if (p != kNull) nodes_[p].next = n; else head_ = n;
            if (n != kNull) nodes_[n].prev = p; else tail_ = p;
            nodes_[idx].prev = kNull;
            nodes_[idx].next = kNull;
        }

        auto link_front(std::uint32_t idx) noexcept -> void {
            nodes_[idx].prev = kNull;
            nodes_[idx].next = head_;
            if (head_ != kNull) nodes_[head_].prev = idx;
            else tail_ = idx;
            head_ = idx;
        }

    public:
        IntrusiveLruTable() = default;
        IntrusiveLruTable(IntrusiveLruTable const&) = default;
        auto operator=(IntrusiveLruTable const&) -> IntrusiveLruTable& = default;
        IntrusiveLruTable(IntrusiveLruTable&& o) noexcept
            : nodes_(std::move(o.nodes_)), index_(std::move(o.index_)),
              size_(std::exchange(o.size_, 0)), head_(std::exchange(o.head_, kNull)),
              tail_(std::exchange(o.tail_, kNull)), free_head_(std::exchange(o.free_head_, kNull)) {}
        auto operator=(IntrusiveLruTable&& o) noexcept -> IntrusiveLruTable& {
            if (this != &o) {
                nodes_ = std::move(o.nodes_); index_ = std::move(o.index_);
                size_ = std::exchange(o.size_, 0); head_ = std::exchange(o.head_, kNull);
                tail_ = std::exchange(o.tail_, kNull); free_head_ = std::exchange(o.free_head_, kNull);
            }
            return *this;
        }
        explicit IntrusiveLruTable(std::size_t reserve_count) {
            if (reserve_count) {
                nodes_.reserve(reserve_count);
                index_.reserve_empty(reserve_count);
            }
        }

        [[nodiscard]] auto size() const noexcept -> std::size_t { return size_; }
        [[nodiscard]] auto empty() const noexcept -> bool { return size_ == 0; }
        [[nodiscard]] auto lru() const noexcept -> std::optional<std::uint32_t> {
            return tail_ == kNull ? std::optional<std::uint32_t>{} : tail_;
        }

        template<class Pred>
        [[nodiscard]] auto find(std::size_t hash, Pred&& matches) const noexcept -> std::optional<std::uint32_t> {
            if (!size_) return {};
            return index_.find(static_cast<std::uint64_t>(hash), [&](std::uint32_t cur) noexcept {
                return nodes_[cur].hash == hash && nodes_[cur].value && matches(*nodes_[cur].value);
            });
        }

        template<class Self>
        [[nodiscard]] auto at(this Self&& self, std::uint32_t idx) noexcept -> decltype(auto) {
            return std::forward_like<Self>(*self.nodes_[idx].value);
        }

        auto promote(std::uint32_t idx) noexcept -> void {
            if (idx == head_) return;
            unlink(idx);
            link_front(idx);
        }

        auto insert_front(std::size_t hash, Entry entry) -> std::uint32_t {
            std::uint32_t idx = 0;
            if (free_head_ != kNull) {
                idx = free_head_;
                free_head_ = nodes_[idx].next;
            } else {
                idx = static_cast<std::uint32_t>(nodes_.size());
                nodes_.emplace_back();
            }
            nodes_[idx].hash = hash;
            try {
                nodes_[idx].value.emplace(std::move(entry));
                index_.insert(static_cast<std::uint64_t>(hash), idx, node_hash());
            } catch (...) {
                nodes_[idx].value.reset();
                nodes_[idx].next = free_head_;
                free_head_ = idx;
                throw;
            }
            link_front(idx);
            ++size_;
            return idx;
        }

        auto erase(std::uint32_t idx) noexcept -> void {
            if (idx >= nodes_.size() || !nodes_[idx].value) return;
            unlink(idx);
            index_.erase(static_cast<std::uint64_t>(nodes_[idx].hash), idx);
            nodes_[idx].value.reset();
            nodes_[idx].next = free_head_;
            free_head_ = idx;
            --size_;
        }

        // Physical slots remain stable across promotions and vector growth.
        // Limit work even when many free slots separate live entries.
        template<class Pred>
        auto sweep(std::size_t& cursor, std::size_t budget, Pred&& expired) noexcept -> void {
            auto left = std::min(budget, nodes_.size());
            while (size_ && left) {
                --left;
                if (cursor >= nodes_.size()) cursor = 0;
                auto idx = static_cast<std::uint32_t>(cursor++);
                if (nodes_[idx].value && expired(*nodes_[idx].value)) erase(idx);
            }
        }

        template<class Fn>
        auto for_each(Fn&& fn) const -> void {
            for (std::uint32_t cur = head_; cur != kNull; cur = nodes_[cur].next) {
                if (nodes_[cur].value) fn(*nodes_[cur].value);
            }
        }

        auto clear() noexcept -> void {
            nodes_.clear();
            index_.reset();
            size_ = 0;
            head_ = kNull;
            tail_ = kNull;
            free_head_ = kNull;
        }
    };

    // O(1) direct-indexed slab keyed by generation-tagged IDs (low SlotBits = slot index).
    // Intrusive active list gives O(active) iteration safe across erasing the current item.
    template<class Id, class Value, std::uint32_t SlotBits = 20>
    class SlotMap {
        static constexpr std::uint32_t kNull = std::numeric_limits<std::uint32_t>::max();
        static constexpr std::uint64_t kSlotMask = (std::uint64_t{1} << SlotBits) - 1;
        struct Slot {
            std::pair<Id, Value> kv{};
            std::uint32_t prev = kNull, next = kNull;
            bool used = false;
        };
        std::vector<Slot> slots_;
        std::size_t size_ = 0;
        std::uint32_t head_ = kNull, tail_ = kNull;

        static constexpr auto slot_index(Id id) noexcept -> std::uint32_t {
            return static_cast<std::uint32_t>(static_cast<std::uint64_t>(id) & kSlotMask);
        }
        auto unlink(std::uint32_t idx) noexcept -> void {
            auto p = slots_[idx].prev, n = slots_[idx].next;
            if (p != kNull) slots_[p].next = n; else head_ = n;
            if (n != kNull) slots_[n].prev = p; else tail_ = p;
            slots_[idx].prev = slots_[idx].next = kNull;
        }
        auto link_back(std::uint32_t idx) noexcept -> void {
            slots_[idx].prev = tail_;
            slots_[idx].next = kNull;
            if (tail_ != kNull) slots_[tail_].next = idx; else head_ = idx;
            tail_ = idx;
        }
        auto erase_idx(std::uint32_t idx) noexcept -> void {
            unlink(idx);
            slots_[idx].used = false;
            slots_[idx].kv = std::pair<Id, Value>{};
            --size_;
        }
    public:
        template<bool IsConst>
        class Iter {
            using Owner = std::conditional_t<IsConst, SlotMap const, SlotMap>;
            using Pair = std::conditional_t<IsConst, std::pair<Id, Value> const, std::pair<Id, Value>>;
            Owner* owner_ = nullptr;
            std::uint32_t idx_ = kNull;
            friend class SlotMap;
        public:
            Iter() = default;
            Iter(Owner* owner, std::uint32_t idx) noexcept : owner_(owner), idx_(idx) {}
            auto operator*() const noexcept -> Pair& { return owner_->slots_[idx_].kv; }
            auto operator->() const noexcept -> Pair* { return &owner_->slots_[idx_].kv; }
            auto operator++() noexcept -> Iter& { idx_ = owner_->slots_[idx_].next; return *this; }
            auto operator++(int) noexcept -> Iter { auto copy = *this; ++(*this); return copy; }
            auto operator==(Iter const& other) const noexcept -> bool { return idx_ == other.idx_; }
        };
        using iterator = Iter<false>;
        using const_iterator = Iter<true>;

        SlotMap() = default;
        SlotMap(SlotMap const&) = default;
        auto operator=(SlotMap const&) -> SlotMap& = default;
        SlotMap(SlotMap&& o) noexcept
            : slots_(std::move(o.slots_)),
              size_(std::exchange(o.size_, 0)),
              head_(std::exchange(o.head_, kNull)),
              tail_(std::exchange(o.tail_, kNull)) {}
        auto operator=(SlotMap&& o) noexcept -> SlotMap& {
            if (this != &o) {
                slots_ = std::move(o.slots_);
                size_ = std::exchange(o.size_, 0);
                head_ = std::exchange(o.head_, kNull);
                tail_ = std::exchange(o.tail_, kNull);
            }
            return *this;
        }

        auto init(std::size_t capacity) -> void { clear(); slots_.resize(capacity); }
        [[nodiscard]] auto size() const noexcept -> std::size_t { return size_; }
        [[nodiscard]] auto empty() const noexcept -> bool { return size_ == 0; }
        [[nodiscard]] auto begin() noexcept -> iterator { return {this, head_}; }
        [[nodiscard]] auto end() noexcept -> iterator { return {this, kNull}; }
        [[nodiscard]] auto begin() const noexcept -> const_iterator { return {this, head_}; }
        [[nodiscard]] auto end() const noexcept -> const_iterator { return {this, kNull}; }
        [[nodiscard]] auto contains(Id id) const noexcept -> bool {
            auto idx = slot_index(id);
            return idx < slots_.size() && slots_[idx].used && slots_[idx].kv.first == id;
        }
        template<class Self>
        [[nodiscard]] auto find(this Self& self, Id id) noexcept
            -> std::conditional_t<std::is_const_v<Self>, const_iterator, iterator> {
            auto idx = slot_index(id);
            return (idx < self.slots_.size() && self.slots_[idx].used && self.slots_[idx].kv.first == id)
                ? std::conditional_t<std::is_const_v<Self>, const_iterator, iterator>{&self, idx}
                : self.end();
        }
        template<class... Args>
        auto emplace(Id id, Args&&... args) -> std::pair<iterator, bool> {
            auto idx = slot_index(id);
            if (idx >= slots_.size()) slots_.resize(static_cast<std::size_t>(idx) + 1);
            if (slots_[idx].used) {
                if (slots_[idx].kv.first == id) return {iterator{this, idx}, false};
                erase_idx(idx);
            }
            slots_[idx].kv.first = id;
            slots_[idx].kv.second = Value(std::forward<Args>(args)...);
            slots_[idx].used = true;
            link_back(idx);
            ++size_;
            return {iterator{this, idx}, true};
        }
        auto operator[](Id id) -> Value& {
            auto it = find(id);
            if (it != end()) return it->second;
            return emplace(id).first->second;
        }
        auto erase(Id id) noexcept -> std::size_t {
            auto idx = slot_index(id);
            if (idx >= slots_.size() || !slots_[idx].used || slots_[idx].kv.first != id) return 0;
            erase_idx(idx);
            return 1;
        }
        auto erase(iterator it) noexcept -> iterator {
            if (it.idx_ == kNull) return end();
            auto nxt = slots_[it.idx_].next;
            erase_idx(it.idx_);
            return {this, nxt};
        }
        auto clear() noexcept -> void {
            for (auto cur = head_; cur != kNull;) {
                auto nxt = slots_[cur].next;
                slots_[cur].used = false;
                slots_[cur].prev = slots_[cur].next = kNull;
                slots_[cur].kv = std::pair<Id, Value>{};
                cur = nxt;
            }
            head_ = tail_ = kNull;
            size_ = 0;
        }
    };
}
