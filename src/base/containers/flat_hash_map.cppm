export module containers.flat_hash_map;
import containers.swiss_group;
import std;

export namespace containers {
    struct FlatStringHash {
        using is_avalanching = void;
        using is_transparent = void;
        [[nodiscard]] auto operator()(std::string_view sv) const noexcept -> std::size_t { return static_cast<std::size_t>(fast_hash_bytes(sv)); }
        [[nodiscard]] auto operator()(std::string const& s) const noexcept -> std::size_t { return static_cast<std::size_t>(fast_hash_bytes(std::string_view(s))); }
        [[nodiscard]] auto operator()(char const* s) const noexcept -> std::size_t { return static_cast<std::size_t>(fast_hash_bytes(std::string_view(s))); }
    };

    template<class T>
    struct FlatHash {
        using is_avalanching = void;
        [[nodiscard]] auto operator()(T const& v) const
            noexcept(std::is_integral_v<T> || std::is_enum_v<T> || std::is_pointer_v<T> || noexcept(std::hash<T>{}(v)))
            -> std::size_t {
            if constexpr (std::is_integral_v<T> || std::is_enum_v<T>)
                return static_cast<std::size_t>(fast_hash_u64(static_cast<std::uint64_t>(v)));
            else if constexpr (std::is_pointer_v<T>)
                return static_cast<std::size_t>(fast_hash_u64(reinterpret_cast<std::uintptr_t>(v)));
            else
                return static_cast<std::size_t>(fast_hash_u64(static_cast<std::uint64_t>(std::hash<T>{}(v))));
        }
    };
    template<> struct FlatHash<std::string> : FlatStringHash {};
    template<> struct FlatHash<std::string_view> : FlatStringHash {};

    // Generic SIMD SwissTable flat open-addressed hash map.
    // Single aligned contiguous allocation for ctrl + std::pair<Key const, Value> slots,
    // power-of-2 dynamic growth (no hard cap), 87.5% max load factor, zero per-node heap allocs.
    template<class Key, class Value, class Hash = FlatHash<Key>, class Eq = std::equal_to<Key>>
    class FlatHashMap {
    public:
        using key_type = Key;
        using mapped_type = Value;
        using value_type = std::pair<Key const, Value>;
        using hasher = Hash;
        using key_equal = Eq;
        using size_type = std::size_t;
        using difference_type = std::ptrdiff_t;

    private:
        static constexpr std::size_t kAllocAlign = std::max<std::size_t>(alignof(value_type), 16);

        template<class K>
        static constexpr bool kTransparent =
            !std::same_as<std::remove_cvref_t<K>, Key> &&
            requires { typename Hash::is_transparent; typename Eq::is_transparent; } &&
            requires(Hash const& h, Eq const& eq, Key const& key, K const& k) {
                { h(k) } -> std::convertible_to<std::size_t>;
                { eq(key, k) } -> std::convertible_to<bool>;
            };

        ctrl_t* ctrl_ = nullptr;
        value_type* slots_ = nullptr;
        std::size_t capacity_ = 0, size_ = 0, growth_left_ = 0;
        [[no_unique_address]] Hash hash_{};
        [[no_unique_address]] Eq eq_{};

        static constexpr std::size_t kMaxCap = std::min<std::size_t>(
            std::bit_floor((std::numeric_limits<std::size_t>::max() - kGroupWidth - kAllocAlign) / (sizeof(value_type) + 1)),
            std::size_t{1} << (std::numeric_limits<std::size_t>::digits - 1));
        [[nodiscard]] static constexpr auto max_load(std::size_t cap) noexcept -> std::size_t { return cap - (cap >> 3); }
        [[nodiscard]] static auto min_capacity_for(std::size_t count) -> std::size_t {
            if (count == 0) return 0;
            if (count > max_load(kMaxCap)) throw std::bad_array_new_length();
            return std::bit_ceil(std::max<std::size_t>(kGroupWidth, count + (count - 1) / 7 + 1));
        }
        [[nodiscard]] static constexpr auto ctrl_bytes(std::size_t cap) noexcept -> std::size_t { return (cap + kGroupWidth + kAllocAlign - 1) & ~(kAllocAlign - 1); }
        [[nodiscard]] static auto allocate_raw(std::size_t cap) -> std::pair<ctrl_t*, value_type*> {
            if (cap == 0 || cap > kMaxCap || cap > (std::numeric_limits<std::size_t>::max() - ctrl_bytes(cap)) / sizeof(value_type))
                throw std::bad_array_new_length();
            auto const cbytes = ctrl_bytes(cap);
            auto* mem = static_cast<std::byte*>(::operator new(cbytes + cap * sizeof(value_type), std::align_val_t{kAllocAlign}));
            auto* c = reinterpret_cast<ctrl_t*>(mem);
            std::memset(c, static_cast<unsigned char>(kEmpty), cap + kGroupWidth);
            return {c, reinterpret_cast<value_type*>(mem + cbytes)};
        }
        static auto deallocate_raw(ctrl_t* c) noexcept -> void { if (c) ::operator delete(static_cast<void*>(c), std::align_val_t{kAllocAlign}); }
        template<class Self>
        [[nodiscard]] auto slot_at(this Self& self, std::size_t pos) noexcept
            -> std::conditional_t<std::is_const_v<Self>, value_type const&, value_type&> {
            return *std::launder(self.slots_ + pos);
        }
        static auto set_ctrl_buf(ctrl_t* c, std::size_t cap, std::size_t pos, ctrl_t v) noexcept -> void { c[pos] = v; if (pos < kGroupWidth) c[cap + pos] = v; }
        auto set_ctrl(std::size_t pos, ctrl_t v) noexcept -> void { set_ctrl_buf(ctrl_, capacity_, pos, v); }

        template<class K>
        [[nodiscard]] auto hash_key(K const& k) const noexcept(noexcept(hash_(k))) -> std::uint64_t {
            auto const raw = static_cast<std::uint64_t>(hash_(k));
            if constexpr (requires { typename Hash::is_avalanching; }) return raw;
            else return fast_hash_u64(raw);
        }

        [[nodiscard]] static auto find_first_non_full_in(ctrl_t const* c, std::size_t cap, std::size_t h1_val) noexcept
            -> std::pair<std::size_t, std::size_t> {
            auto const mask = cap - 1;
            for (SwissProbeSeq seq(h1_val, mask); ; seq.next()) {
                if (auto m = SwissGroup(c + seq.offset).match_empty_or_deleted())
                    return {seq.pos(m.lowest_bit()), seq.offset};
            }
        }

        template<class K>
        [[nodiscard]] auto find_pos(K const& k) const -> std::size_t {
            if (!size_) return capacity_;
            auto const h = hash_key(k);
            auto const tag = h2(h);
            auto const mask = capacity_ - 1;
            for (SwissProbeSeq seq(h1(h), mask); ; seq.next()) {
                SwissGroup g(ctrl_ + seq.offset);
                for (auto m = g.match_byte(tag); m; m.clear_lowest()) {
                    auto const pos = seq.pos(m.lowest_bit());
                    if (eq_(slot_at(pos).first, k)) return pos;
                }
                if (g.match_empty()) return capacity_;
            }
        }

        auto destroy_all_slots() noexcept -> void {
            if (!size_) return;
            if constexpr (!std::is_trivially_destructible_v<value_type>) {
                for (std::size_t i = 0; i < capacity_; i += kGroupWidth)
                    for (auto m = SwissGroup(ctrl_ + i).match_full(); m; m.clear_lowest())
                        std::destroy_at(std::launder(slots_ + i + m.lowest_bit()));
            }
        }
        auto destroy_and_deallocate() noexcept -> void {
            destroy_all_slots(); deallocate_raw(ctrl_);
            ctrl_ = nullptr; slots_ = nullptr; capacity_ = size_ = growth_left_ = 0;
        }
        auto rehash_to(std::size_t new_cap) -> void {
            constexpr bool kNothrowMove = std::is_nothrow_copy_constructible_v<Key> &&
                std::is_nothrow_move_constructible_v<Value> && noexcept(hash_key(std::declval<Key const&>()));
            constexpr bool kCopyFallback = !kNothrowMove && std::is_copy_constructible_v<Value>;
            std::vector<std::pair<std::size_t, std::size_t>> moved_pairs;
            std::vector<std::pair<std::size_t, std::uint64_t>> items;
            if constexpr (!kNothrowMove && !kCopyFallback) {
                moved_pairs.reserve(size_); items.reserve(size_);
                for (std::size_t i = 0; i < capacity_; i += kGroupWidth)
                    for (auto m = SwissGroup(ctrl_ + i).match_full(); m; m.clear_lowest()) {
                        auto const idx = i + m.lowest_bit();
                        items.emplace_back(idx, hash_key(slot_at(idx).first));
                    }
            }
            auto [new_ctrl, new_slots] = allocate_raw(new_cap);
            std::size_t moved = 0, cur_old = capacity_;
            try {
                if constexpr (!kNothrowMove && !kCopyFallback) {
                    for (auto const& [old_idx, h] : items) {
                        auto& kv = slot_at(old_idx);
                        auto const pos = find_first_non_full_in(new_ctrl, new_cap, h1(h)).first;
                        Key key_copy(kv.first); cur_old = old_idx;
                        std::construct_at(new_slots + pos, std::piecewise_construct,
                            std::forward_as_tuple(std::move(key_copy)), std::forward_as_tuple(std::move(kv.second)));
                        moved_pairs.emplace_back(old_idx, pos); cur_old = capacity_;
                        set_ctrl_buf(new_ctrl, new_cap, pos, h2(h)); ++moved;
                    }
                } else {
                    for (std::size_t i = 0; i < capacity_; i += kGroupWidth)
                        for (auto m = SwissGroup(ctrl_ + i).match_full(); m; m.clear_lowest()) {
                            auto& kv = slot_at(i + m.lowest_bit());
                            auto const h = hash_key(kv.first);
                            auto const pos = find_first_non_full_in(new_ctrl, new_cap, h1(h)).first;
                            if constexpr (kNothrowMove)
                                std::construct_at(new_slots + pos, std::piecewise_construct, std::forward_as_tuple(kv.first), std::forward_as_tuple(std::move(kv.second)));
                            else
                                std::construct_at(new_slots + pos, std::piecewise_construct, std::forward_as_tuple(kv.first), std::forward_as_tuple(kv.second));
                            set_ctrl_buf(new_ctrl, new_cap, pos, h2(h)); ++moved;
                        }
                }
            } catch (...) {
                if constexpr (!kNothrowMove && !kCopyFallback) {
                    if constexpr (std::is_nothrow_move_assignable_v<Value>) {
                        for (auto it = moved_pairs.rbegin(); it != moved_pairs.rend(); ++it) {
                            slot_at(it->first).second = std::move(std::launder(new_slots + it->second)->second);
                            std::destroy_at(std::launder(new_slots + it->second));
                        }
                        if (cur_old < capacity_) erase_at_pos(cur_old);
                        deallocate_raw(new_ctrl); throw;
                    } else {
                        for (auto const& p : moved_pairs) std::destroy_at(std::launder(new_slots + p.second));
                        deallocate_raw(new_ctrl); destroy_and_deallocate(); throw;
                    }
                } else if constexpr (!std::is_trivially_destructible_v<value_type>) {
                    for (std::size_t i = 0; i < new_cap && moved > 0; i += kGroupWidth)
                        for (auto m = SwissGroup(new_ctrl + i).match_full(); m; m.clear_lowest(), --moved)
                            std::destroy_at(std::launder(new_slots + i + m.lowest_bit()));
                }
                deallocate_raw(new_ctrl); throw;
            }
            destroy_all_slots(); deallocate_raw(ctrl_);
            ctrl_ = new_ctrl; slots_ = new_slots; capacity_ = new_cap; growth_left_ = max_load(new_cap) - size_;
        }
        auto prepare_rehash_for_insert() -> void {
            if (capacity_ == 0) { std::tie(ctrl_, slots_) = allocate_raw(kGroupWidth); capacity_ = kGroupWidth; growth_left_ = max_load(kGroupWidth); }
            else if (size_ < (capacity_ >> 3) * 5) rehash_to(capacity_);
            else { if (capacity_ >= kMaxCap) throw std::bad_array_new_length(); rehash_to(capacity_ * 2); }
        }

        struct ProbeResult { std::size_t pos; ctrl_t tag; bool inserted; bool needs_rehash; };

        template<class K>
        [[nodiscard]] auto find_insert_slot(K const& k, std::uint64_t h) const -> ProbeResult {
            auto const tag = h2(h);
            if (capacity_ > 0) {
                auto const mask = capacity_ - 1;
                std::size_t first_deleted = capacity_;
                for (SwissProbeSeq seq(h1(h), mask); ; seq.next()) {
                    SwissGroup g(ctrl_ + seq.offset);
                    for (auto m = g.match_byte(tag); m; m.clear_lowest()) {
                        auto const pos = seq.pos(m.lowest_bit());
                        if (eq_(slot_at(pos).first, k)) return {pos, tag, false, false};
                    }
                    if (first_deleted == capacity_) {
                        if (auto dm = g.match_empty_or_deleted()) {
                            auto const cand = seq.pos(dm.lowest_bit());
                            if (is_deleted(ctrl_[cand])) first_deleted = cand;
                        }
                    }
                    if (auto em = g.match_empty()) {
                        if (first_deleted != capacity_) return {first_deleted, tag, true, false};
                        if (growth_left_ > 0) return {seq.pos(em.lowest_bit()), tag, true, false};
                        break;
                    }
                }
            }
            return {capacity_, tag, true, true};
        }

        auto erase_at_pos(std::size_t pos) noexcept -> void {
            std::destroy_at(std::launder(slots_ + pos));
            auto const mask = capacity_ - 1;
            auto const before = SwissGroup(ctrl_ + ((pos - kGroupWidth) & mask)).match_empty();
            auto const after = SwissGroup(ctrl_ + pos).match_empty();
            bool const never_full = before && after && (before.leading_zeros() + after.lowest_bit() < kGroupWidth);
            set_ctrl(pos, never_full ? kEmpty : kDeleted);
            if (never_full) ++growth_left_;
            --size_;
        }

    public:
        template<bool IsConst>
        class Iter {
        public:
            using iterator_category = std::forward_iterator_tag;
            using iterator_concept = std::forward_iterator_tag;
            using value_type = typename FlatHashMap::value_type;
            using difference_type = std::ptrdiff_t;
            using pointer = std::conditional_t<IsConst, value_type const*, value_type*>;
            using reference = std::conditional_t<IsConst, value_type const&, value_type&>;

        private:
            ctrl_t const* ctrl_ = nullptr;
            pointer slots_ = nullptr;
            std::size_t idx_ = 0, cap_ = 0;
            friend class FlatHashMap;
            friend class Iter<true>;

            auto skip_empty() noexcept -> void {
                while (idx_ < cap_) {
                    if (auto m = SwissGroup(ctrl_ + idx_).match_full()) {
                        idx_ += m.lowest_bit();
                        if (idx_ > cap_) idx_ = cap_;
                        return;
                    }
                    idx_ += kGroupWidth;
                }
                idx_ = cap_;
            }

            Iter(ctrl_t const* c, pointer s, std::size_t idx, std::size_t cap, bool skip) noexcept
                : ctrl_(c), slots_(s), idx_(idx), cap_(cap) { if (skip) skip_empty(); }

        public:

            Iter() noexcept = default;
            template<bool C> requires (IsConst && !C) Iter(Iter<C> const& o) noexcept : ctrl_(o.ctrl_), slots_(o.slots_), idx_(o.idx_), cap_(o.cap_) {}
            [[nodiscard]] auto operator*() const noexcept -> reference { return *std::launder(slots_ + idx_); }
            [[nodiscard]] auto operator->() const noexcept -> pointer { return std::launder(slots_ + idx_); }
            auto operator++() noexcept -> Iter& { ++idx_; skip_empty(); return *this; }
            auto operator++(int) noexcept -> Iter { auto copy = *this; ++(*this); return copy; }
            [[nodiscard]] friend auto operator==(Iter const& a, Iter const& b) noexcept -> bool { return a.ctrl_ == b.ctrl_ && a.idx_ == b.idx_; }
        };

        using iterator = Iter<false>;
        using const_iterator = Iter<true>;

    private:
        template<class K, class... Args>
        auto try_emplace_impl(K&& key, Args&&... args) -> std::pair<iterator, bool> {
            auto const h = hash_key(key);
            auto slot = find_insert_slot(key, h);
            if (!slot.inserted) return {{ctrl_, slots_, slot.pos, capacity_, false}, false};
            std::size_t pos = slot.pos;
            if (slot.needs_rehash) {
                Key ok(std::forward<K>(key)); Value ov(std::forward<Args>(args)...);
                prepare_rehash_for_insert();
                pos = find_first_non_full_in(ctrl_, capacity_, h1(h)).first;
                std::construct_at(slots_ + pos, std::piecewise_construct, std::forward_as_tuple(std::move(ok)), std::forward_as_tuple(std::move(ov)));
            } else {
                std::construct_at(slots_ + pos, std::piecewise_construct, std::forward_as_tuple(std::forward<K>(key)), std::forward_as_tuple(std::forward<Args>(args)...));
            }
            if (is_empty(ctrl_[pos])) --growth_left_;
            set_ctrl(pos, slot.tag); ++size_;
            return {{ctrl_, slots_, pos, capacity_, false}, true};
        }

        template<class K, class M>
        auto insert_or_assign_impl(K&& key, M&& obj) -> std::pair<iterator, bool> {
            auto const h = hash_key(key);
            auto slot = find_insert_slot(key, h);
            if (!slot.inserted) { slot_at(slot.pos).second = std::forward<M>(obj); return {{ctrl_, slots_, slot.pos, capacity_, false}, false}; }
            std::size_t pos = slot.pos;
            if (slot.needs_rehash) {
                Key ok(std::forward<K>(key)); Value ov(std::forward<M>(obj));
                prepare_rehash_for_insert();
                pos = find_first_non_full_in(ctrl_, capacity_, h1(h)).first;
                std::construct_at(slots_ + pos, std::piecewise_construct, std::forward_as_tuple(std::move(ok)), std::forward_as_tuple(std::move(ov)));
            } else {
                std::construct_at(slots_ + pos, std::piecewise_construct, std::forward_as_tuple(std::forward<K>(key)), std::forward_as_tuple(std::forward<M>(obj)));
            }
            if (is_empty(ctrl_[pos])) --growth_left_;
            set_ctrl(pos, slot.tag); ++size_;
            return {{ctrl_, slots_, pos, capacity_, false}, true};
        }

        template<class A, class B>
        auto emplace_two(A&& a, B&& b) -> std::pair<iterator, bool> {
            if constexpr (std::same_as<std::remove_cvref_t<A>, Key> ||
                          (kTransparent<A> && std::constructible_from<Key, A&&>)) {
                return try_emplace_impl(std::forward<A>(a), std::forward<B>(b));
            } else {
                std::pair<Key, Value> kv(std::forward<A>(a), std::forward<B>(b));
                return try_emplace_impl(std::move(kv.first), std::move(kv.second));
            }
        }

        template<class K>
        auto erase_key_impl(K const& k) -> std::size_t {
            auto const pos = find_pos(k);
            if (pos >= capacity_) return 0;
            erase_at_pos(pos);
            return 1;
        }

    public:
        FlatHashMap() noexcept(std::is_nothrow_default_constructible_v<Hash> && std::is_nothrow_default_constructible_v<Eq>) = default;
        explicit FlatHashMap(std::size_t initial_reserve, Hash const& h = Hash{}, Eq const& eq = Eq{})
            : hash_(h), eq_(eq) { if (initial_reserve) reserve(initial_reserve); }

        FlatHashMap(FlatHashMap const& o) : hash_(o.hash_), eq_(o.eq_) {
            if (!o.size_) return;
            auto const cap = min_capacity_for(o.size_);
            std::tie(ctrl_, slots_) = allocate_raw(cap);
            capacity_ = cap; growth_left_ = max_load(cap);
            try {
                for (std::size_t i = 0; i < o.capacity_; i += kGroupWidth) {
                    for (auto m = SwissGroup(o.ctrl_ + i).match_full(); m; m.clear_lowest()) {
                        auto const& kv = o.slot_at(i + m.lowest_bit());
                        auto const h = hash_key(kv.first);
                        auto const pos = find_first_non_full_in(ctrl_, capacity_, h1(h)).first;
                        std::construct_at(slots_ + pos, kv);
                        set_ctrl(pos, h2(h));
                        --growth_left_; ++size_;
                    }
                }
            } catch (...) { destroy_and_deallocate(); throw; }
        }

        auto operator=(FlatHashMap const& o) -> FlatHashMap& {
            if (this != &o) { FlatHashMap tmp(o); swap(tmp); }
            return *this;
        }
        FlatHashMap(FlatHashMap&& o) noexcept(std::is_nothrow_move_constructible_v<Hash> && std::is_nothrow_move_constructible_v<Eq>)
        try : hash_(std::move(o.hash_)), eq_(std::move(o.eq_)) {
            ctrl_ = std::exchange(o.ctrl_, nullptr); slots_ = std::exchange(o.slots_, nullptr);
            capacity_ = std::exchange(o.capacity_, 0); size_ = std::exchange(o.size_, 0); growth_left_ = std::exchange(o.growth_left_, 0);
        } catch (...) { o.destroy_and_deallocate(); throw; }
        auto operator=(FlatHashMap&& o) noexcept(std::is_nothrow_move_assignable_v<Hash> && std::is_nothrow_move_assignable_v<Eq>) -> FlatHashMap& {
            if (this != &o) {
                destroy_and_deallocate();
                if constexpr (std::is_nothrow_move_assignable_v<Hash> && std::is_nothrow_move_assignable_v<Eq>) {
                    hash_ = std::move(o.hash_); eq_ = std::move(o.eq_);
                } else {
                    try { hash_ = std::move(o.hash_); eq_ = std::move(o.eq_); }
                    catch (...) { o.destroy_and_deallocate(); throw; }
                }
                ctrl_ = std::exchange(o.ctrl_, nullptr); slots_ = std::exchange(o.slots_, nullptr);
                capacity_ = std::exchange(o.capacity_, 0); size_ = std::exchange(o.size_, 0); growth_left_ = std::exchange(o.growth_left_, 0);
            }
            return *this;
        }
        ~FlatHashMap() noexcept { destroy_and_deallocate(); }

        auto swap(FlatHashMap& o) noexcept(std::is_nothrow_swappable_v<Hash> && std::is_nothrow_swappable_v<Eq>) -> void {
            using std::swap;
            if constexpr (std::is_nothrow_swappable_v<Hash> && std::is_nothrow_swappable_v<Eq>) {
                swap(hash_, o.hash_); swap(eq_, o.eq_);
            } else {
                try { swap(hash_, o.hash_); swap(eq_, o.eq_); }
                catch (...) { destroy_and_deallocate(); o.destroy_and_deallocate(); throw; }
            }
            swap(ctrl_, o.ctrl_); swap(slots_, o.slots_); swap(capacity_, o.capacity_);
            swap(size_, o.size_); swap(growth_left_, o.growth_left_);
        }

        [[nodiscard]] auto size() const noexcept -> std::size_t { return size_; }
        [[nodiscard]] auto empty() const noexcept -> bool { return size_ == 0; }
        [[nodiscard]] auto capacity() const noexcept -> std::size_t { return capacity_; }

        auto reserve(std::size_t count) -> void {
            auto const needed = min_capacity_for(count);
            if (needed <= capacity_) return;
            if (capacity_ == 0) {
                std::tie(ctrl_, slots_) = allocate_raw(needed);
                capacity_ = needed; growth_left_ = max_load(needed);
            } else {
                rehash_to(needed);
            }
        }

        auto clear() noexcept -> void {
            if (!capacity_) return;
            destroy_all_slots();
            std::memset(ctrl_, static_cast<unsigned char>(kEmpty), capacity_ + kGroupWidth);
            size_ = 0; growth_left_ = max_load(capacity_);
        }

        [[nodiscard]] auto begin() noexcept -> iterator { return {ctrl_, slots_, 0, capacity_, true}; }
        [[nodiscard]] auto end() noexcept -> iterator { return {ctrl_, slots_, capacity_, capacity_, false}; }
        [[nodiscard]] auto begin() const noexcept -> const_iterator { return {ctrl_, slots_, 0, capacity_, true}; }
        [[nodiscard]] auto end() const noexcept -> const_iterator { return {ctrl_, slots_, capacity_, capacity_, false}; }
        [[nodiscard]] auto cbegin() const noexcept -> const_iterator { return begin(); }
        [[nodiscard]] auto cend() const noexcept -> const_iterator { return end(); }

        [[nodiscard]] auto find(Key const& k) -> iterator { return {ctrl_, slots_, find_pos(k), capacity_, false}; }
        [[nodiscard]] auto find(Key const& k) const -> const_iterator { return {ctrl_, slots_, find_pos(k), capacity_, false}; }
        template<class K> requires kTransparent<K>
        [[nodiscard]] auto find(K const& k) -> iterator { return {ctrl_, slots_, find_pos(k), capacity_, false}; }
        template<class K> requires kTransparent<K>
        [[nodiscard]] auto find(K const& k) const -> const_iterator { return {ctrl_, slots_, find_pos(k), capacity_, false}; }

        [[nodiscard]] auto contains(Key const& k) const -> bool { return find_pos(k) < capacity_; }
        template<class K> requires kTransparent<K>
        [[nodiscard]] auto contains(K const& k) const -> bool { return find_pos(k) < capacity_; }
        [[nodiscard]] auto count(Key const& k) const -> std::size_t { return contains(k) ? 1 : 0; }
        template<class K> requires kTransparent<K>
        [[nodiscard]] auto count(K const& k) const -> std::size_t { return contains(k) ? 1 : 0; }

        template<class... Args> auto try_emplace(Key const& key, Args&&... args) -> std::pair<iterator, bool> { return try_emplace_impl(key, std::forward<Args>(args)...); }
        template<class... Args> auto try_emplace(Key&& key, Args&&... args) -> std::pair<iterator, bool> { return try_emplace_impl(std::move(key), std::forward<Args>(args)...); }
        template<class K, class... Args> requires (kTransparent<K> && std::constructible_from<Key, K&&>)
        auto try_emplace(K&& key, Args&&... args) -> std::pair<iterator, bool> { return try_emplace_impl(std::forward<K>(key), std::forward<Args>(args)...); }
        template<class... Args> auto emplace(Args&&... args) -> std::pair<iterator, bool> {
            if constexpr (sizeof...(Args) == 2) return emplace_two(std::forward<Args>(args)...);
            std::pair<Key, Value> kv(std::forward<Args>(args)...);
            return try_emplace_impl(std::move(kv.first), std::move(kv.second));
        }
        auto insert(value_type const& kv) -> std::pair<iterator, bool> { return try_emplace_impl(kv.first, kv.second); }
        auto insert(value_type&& kv) -> std::pair<iterator, bool> { return try_emplace_impl(kv.first, std::move(kv.second)); }
        template<class P> requires (!std::same_as<std::remove_cvref_t<P>, value_type> && std::constructible_from<std::pair<Key, Value>, P&&>)
        auto insert(P&& kv) -> std::pair<iterator, bool> { std::pair<Key, Value> owned(std::forward<P>(kv)); return try_emplace_impl(std::move(owned.first), std::move(owned.second)); }
        template<class M> auto insert_or_assign(Key const& key, M&& obj) -> std::pair<iterator, bool> { return insert_or_assign_impl(key, std::forward<M>(obj)); }
        template<class M> auto insert_or_assign(Key&& key, M&& obj) -> std::pair<iterator, bool> { return insert_or_assign_impl(std::move(key), std::forward<M>(obj)); }
        template<class K, class M> requires (kTransparent<K> && std::constructible_from<Key, K&&>)
        auto insert_or_assign(K&& key, M&& obj) -> std::pair<iterator, bool> { return insert_or_assign_impl(std::forward<K>(key), std::forward<M>(obj)); }
        auto operator[](Key const& key) -> Value& { return try_emplace_impl(key).first->second; }
        auto operator[](Key&& key) -> Value& { return try_emplace_impl(std::move(key)).first->second; }
        auto erase(const_iterator it) noexcept -> iterator { if (it.idx_ >= capacity_) return end(); erase_at_pos(it.idx_); return {ctrl_, slots_, it.idx_ + 1, capacity_, true}; }
        auto erase(iterator it) noexcept -> iterator { return erase(const_iterator(it)); }
        auto erase(Key const& k) -> std::size_t { return erase_key_impl(k); }
        template<class K> requires kTransparent<K> auto erase(K const& k) -> std::size_t { return erase_key_impl(k); }
        [[nodiscard]] friend auto operator==(FlatHashMap const& a, FlatHashMap const& b) -> bool {
            if (a.size_ != b.size_) return false;
            auto matches = [](FlatHashMap const& lhs, FlatHashMap const& rhs) {
                for (auto const& [k, v] : lhs) {
                    auto it = rhs.find(k);
                    if (it == rhs.end() || !(it->second == v) || !lhs.eq_(k, it->first)) return false;
                }
                return true;
            };
            return matches(a, b) && (std::is_empty_v<Eq> || matches(b, a));
        }
    };
    template<class Value> using FlatStringMap = FlatHashMap<std::string, Value, FlatStringHash, std::equal_to<>>;
    template<class K, class V, class H, class E, class Pred>
    auto erase_if(FlatHashMap<K, V, H, E>& map, Pred pred) -> std::size_t {
        std::size_t removed = 0;
        for (auto it = map.begin(); it != map.end(); ) {
            if (pred(*it)) { it = map.erase(it); ++removed; } else ++it;
        }
        return removed;
    }
}
