export module containers.flat_id_map;
import containers.swiss_group;
import std;

export namespace containers {
    // Generation-safe O(1) flat open-addressed map keyed by full 64-bit integer IDs.
    // Dense item vector gives O(active) iteration; power-of-2 SwissTable ctrl/slot index
    // probes 16 tags per SIMD step at 87.5% max load (zero per-node heap allocations).
    template<class Id, class Value>
    class FlatIdMap {
        std::vector<std::pair<Id, Value>> items_;
        std::vector<ctrl_t> ctrl_;
        std::vector<std::uint32_t> slots_;
        std::size_t capacity_ = 0;
        std::size_t growth_left_ = 0;

        [[nodiscard]] static constexpr auto hash_id(Id id) noexcept -> std::uint64_t {
            return fast_hash_u64(static_cast<std::uint64_t>(id));
        }

        static auto set_ctrl_buf(ctrl_t* c, std::size_t cap, std::size_t pos, ctrl_t v) noexcept -> void {
            c[pos] = v;
            if (pos < kGroupWidth) c[cap + pos] = v;
        }

        auto set_ctrl(std::size_t pos, ctrl_t c) noexcept -> void {
            set_ctrl_buf(ctrl_.data(), capacity_, pos, c);
        }

        [[nodiscard]] static auto find_first_non_full_in(ctrl_t const* c, std::size_t cap, std::size_t h1_val) noexcept
            -> std::pair<std::size_t, std::size_t> {
            auto const mask = cap - 1;
            for (SwissProbeSeq seq(h1_val, mask); ; seq.next()) {
                if (auto m = SwissGroup(c + seq.offset).match_empty_or_deleted())
                    return {seq.pos(m.lowest_bit()), seq.offset};
            }
        }

        [[nodiscard]] auto find_first_non_full(std::size_t h1_val) const noexcept
            -> std::pair<std::size_t, std::size_t> {
            return find_first_non_full_in(ctrl_.data(), capacity_, h1_val);
        }

        auto allocate_empty(std::size_t cap) -> void {
            std::vector<ctrl_t> next_ctrl(cap + kGroupWidth, kEmpty);
            std::vector<std::uint32_t> next_slots(cap);
            ctrl_ = std::move(next_ctrl);
            slots_ = std::move(next_slots);
            capacity_ = cap;
            growth_left_ = SwissSlotIndex::max_load(cap);
        }

        auto drop_deletes_without_resize() noexcept -> void {
            for (std::size_t i = 0; i < capacity_; i += kGroupWidth)
                SwissGroup(ctrl_.data() + i).convert_special_to_empty_and_full_to_deleted(ctrl_.data() + i);
            std::memcpy(ctrl_.data() + capacity_, ctrl_.data(), kGroupWidth);
            auto const mask = capacity_ - 1;
            for (std::size_t i = 0; i < capacity_; ++i) {
                while (ctrl_[i] == kDeleted) {
                    auto const h = hash_id(items_[slots_[i]].first);
                    auto const tag = h2(h);
                    auto const [new_i, seq_off] = find_first_non_full(h1(h));
                    if (((i - seq_off) & mask) < kGroupWidth) { set_ctrl(i, tag); break; }
                    if (is_empty(ctrl_[new_i])) {
                        slots_[new_i] = slots_[i];
                        set_ctrl(new_i, tag);
                        set_ctrl(i, kEmpty);
                        break;
                    }
                    std::swap(slots_[i], slots_[new_i]);
                    set_ctrl(new_i, tag);
                }
            }
            growth_left_ = SwissSlotIndex::max_load(capacity_) - items_.size();
        }

        auto rehash_to(std::size_t new_cap) -> void {
            std::vector<ctrl_t> next_ctrl(new_cap + kGroupWidth, kEmpty);
            std::vector<std::uint32_t> next_slots(new_cap);
            for (std::uint32_t i = 0; i < items_.size(); ++i) {
                auto const h = hash_id(items_[i].first);
                auto const pos = find_first_non_full_in(next_ctrl.data(), new_cap, h1(h)).first;
                set_ctrl_buf(next_ctrl.data(), new_cap, pos, h2(h));
                next_slots[pos] = i;
            }
            ctrl_ = std::move(next_ctrl);
            slots_ = std::move(next_slots);
            capacity_ = new_cap;
            growth_left_ = SwissSlotIndex::max_load(new_cap) - items_.size();
        }

        auto ensure_insert_space() -> void {
            if (growth_left_ > 0) return;
            if (capacity_ == 0) allocate_empty(kGroupWidth);
            else if (items_.size() < (capacity_ >> 3) * 5) drop_deletes_without_resize();
            else { if (capacity_ >= SwissSlotIndex::kMaxCap) throw std::bad_array_new_length(); rehash_to(capacity_ * 2); }
        }

        [[nodiscard]] auto find_bucket(Id id, std::uint64_t h) const noexcept -> std::size_t {
            if (!capacity_ || items_.empty()) return capacity_;
            auto const tag = h2(h);
            auto const mask = capacity_ - 1;
            for (SwissProbeSeq seq(h1(h), mask); ; seq.next()) {
                SwissGroup g(ctrl_.data() + seq.offset);
                for (auto m = g.match_byte(tag); m; m.clear_lowest()) {
                    auto const pos = seq.pos(m.lowest_bit());
                    if (items_[slots_[pos]].first == id) return pos;
                }
                if (g.match_empty()) return capacity_;
            }
        }

        [[nodiscard]] auto find_bucket(Id id) const noexcept -> std::size_t {
            return find_bucket(id, hash_id(id));
        }

        [[nodiscard]] auto find_bucket_for_slot(Id id, std::uint32_t slot) const noexcept -> std::size_t {
            auto const h = hash_id(id);
            auto const tag = h2(h);
            auto const mask = capacity_ - 1;
            for (SwissProbeSeq seq(h1(h), mask); ; seq.next()) {
                SwissGroup g(ctrl_.data() + seq.offset);
                for (auto m = g.match_byte(tag); m; m.clear_lowest()) {
                    auto const pos = seq.pos(m.lowest_bit());
                    if (slots_[pos] == slot) return pos;
                }
            }
        }

        auto erase_ctrl_at(std::size_t pos) noexcept -> void {
            auto const mask = capacity_ - 1;
            auto const before = SwissGroup(ctrl_.data() + ((pos - kGroupWidth) & mask)).match_empty();
            auto const after = SwissGroup(ctrl_.data() + pos).match_empty();
            bool const never_full = before && after && (before.leading_zeros() + after.lowest_bit() < kGroupWidth);
            set_ctrl(pos, never_full ? kEmpty : kDeleted);
            if (never_full) ++growth_left_;
        }

        auto erase_bucket_at(std::size_t pos) noexcept -> std::uint32_t {
            auto const idx = slots_[pos];
            erase_ctrl_at(pos);
            auto const last = static_cast<std::uint32_t>(items_.size() - 1);
            if (idx != last) {
                auto const moved_id = items_[last].first;
                items_[idx] = std::move(items_[last]);
                slots_[find_bucket_for_slot(moved_id, last)] = idx;
            }
            items_.pop_back();
            return idx;
        }

    public:
        using iterator = typename std::vector<std::pair<Id, Value>>::iterator;
        using const_iterator = typename std::vector<std::pair<Id, Value>>::const_iterator;

        FlatIdMap() noexcept = default;
        FlatIdMap(FlatIdMap const&) = default;
        auto operator=(FlatIdMap const&) -> FlatIdMap& = default;
        FlatIdMap(FlatIdMap&& o) noexcept
            : items_(std::move(o.items_)), ctrl_(std::move(o.ctrl_)), slots_(std::move(o.slots_)),
              capacity_(std::exchange(o.capacity_, 0)), growth_left_(std::exchange(o.growth_left_, 0)) {}
        auto operator=(FlatIdMap&& o) noexcept -> FlatIdMap& {
            if (this != &o) {
                items_ = std::move(o.items_); ctrl_ = std::move(o.ctrl_); slots_ = std::move(o.slots_);
                capacity_ = std::exchange(o.capacity_, 0); growth_left_ = std::exchange(o.growth_left_, 0);
            }
            return *this;
        }

        auto init(std::size_t reserve_count) -> void {
            clear();
            if (!reserve_count) return;
            items_.reserve(reserve_count);
            auto const bsz = SwissSlotIndex::min_capacity_for(reserve_count);
            if (bsz > capacity_) allocate_empty(bsz);
        }

        auto reserve(std::size_t count) -> void {
            if (!count) return;
            items_.reserve(count);
            auto const bsz = SwissSlotIndex::min_capacity_for(count);
            if (bsz <= capacity_) return;
            if (capacity_ == 0) allocate_empty(bsz);
            else rehash_to(bsz);
        }

        auto prepare_insert() -> void {
            ensure_insert_space();
            if (items_.size() == items_.capacity())
                items_.reserve(std::max<std::size_t>(items_.capacity() * 2, kGroupWidth));
        }

        [[nodiscard]] auto size() const noexcept -> std::size_t { return items_.size(); }
        [[nodiscard]] auto empty() const noexcept -> bool { return items_.empty(); }
        [[nodiscard]] auto capacity() const noexcept -> std::size_t { return capacity_; }
        [[nodiscard]] auto begin() noexcept -> iterator { return items_.begin(); }
        [[nodiscard]] auto end() noexcept -> iterator { return items_.end(); }
        [[nodiscard]] auto begin() const noexcept -> const_iterator { return items_.begin(); }
        [[nodiscard]] auto end() const noexcept -> const_iterator { return items_.end(); }
        [[nodiscard]] auto contains(Id id) const noexcept -> bool { return find_bucket(id) < capacity_; }

        [[nodiscard]] auto find(Id id) noexcept -> iterator {
            auto const pos = find_bucket(id);
            return pos < capacity_ ? items_.begin() + static_cast<std::ptrdiff_t>(slots_[pos]) : items_.end();
        }
        [[nodiscard]] auto find(Id id) const noexcept -> const_iterator {
            auto const pos = find_bucket(id);
            return pos < capacity_ ? items_.begin() + static_cast<std::ptrdiff_t>(slots_[pos]) : items_.end();
        }

        template<class... Args>
        auto emplace(Id id, Args&&... args) -> std::pair<iterator, bool> {
            auto const h = hash_id(id);
            if (auto const pos = find_bucket(id, h); pos < capacity_)
                return {items_.begin() + static_cast<std::ptrdiff_t>(slots_[pos]), false};
            ensure_insert_space();
            auto const idx = static_cast<std::uint32_t>(items_.size());
            items_.emplace_back(std::piecewise_construct, std::forward_as_tuple(id),
                                std::forward_as_tuple(std::forward<Args>(args)...));
            auto const pos = find_first_non_full(h1(h)).first;
            if (is_empty(ctrl_[pos])) --growth_left_;
            set_ctrl(pos, h2(h));
            slots_[pos] = idx;
            return {items_.begin() + static_cast<std::ptrdiff_t>(idx), true};
        }

        template<class... Args>
        auto try_emplace(Id id, Args&&... args) -> std::pair<iterator, bool> {
            return emplace(id, std::forward<Args>(args)...);
        }

        auto operator[](Id id) -> Value& {
            return emplace(id).first->second;
        }

        // Remove by ID without a second probe through erase(iterator).
        [[nodiscard]] auto take(Id id) noexcept -> std::optional<Value>
            requires std::is_nothrow_move_constructible_v<Value> {
            auto const pos = find_bucket(id);
            if (pos == capacity_) return std::nullopt;
            std::optional<Value> result(std::in_place, std::move(items_[slots_[pos]].second));
            (void)erase_bucket_at(pos);
            return result;
        }

        auto erase(Id id) noexcept -> std::size_t {
            auto const pos = find_bucket(id);
            if (pos >= capacity_) return 0;
            (void)erase_bucket_at(pos);
            return 1;
        }

        auto erase(iterator it) noexcept -> iterator {
            if (it == items_.end()) return items_.end();
            auto const pos = find_bucket(it->first);
            if (pos >= capacity_) return items_.end();
            auto const idx = erase_bucket_at(pos);
            return items_.begin() + static_cast<std::ptrdiff_t>(idx);
        }

        auto clear() noexcept -> void {
            items_.clear();
            if (capacity_ > 0) {
                std::memset(ctrl_.data(), static_cast<unsigned char>(kEmpty), capacity_ + kGroupWidth);
                growth_left_ = SwissSlotIndex::max_load(capacity_);
            }
        }
    };
}
