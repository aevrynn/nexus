module;
#if defined(__SSE2__) || defined(_M_X64) || (defined(_M_IX86_FP) && _M_IX86_FP >= 2)
#include <immintrin.h>
#define NEXUS_SWISS_SSE2 1
#elif defined(__ARM_NEON) || defined(__aarch64__)
#include <arm_neon.h>
#define NEXUS_SWISS_NEON 1
#endif

export module plugin.sdk.swiss_group;
import std;

export namespace containers {
    using ctrl_t = std::int8_t;
    inline constexpr ctrl_t kEmpty = -128;
    inline constexpr ctrl_t kDeleted = -2;
    inline constexpr ctrl_t kSentinel = -1;
    inline constexpr std::size_t kGroupWidth = 16;

    [[nodiscard]] constexpr auto is_empty(ctrl_t c) noexcept -> bool { return c == kEmpty; }
    [[nodiscard]] constexpr auto is_full(ctrl_t c) noexcept -> bool { return c >= 0; }
    [[nodiscard]] constexpr auto is_deleted(ctrl_t c) noexcept -> bool { return c == kDeleted; }
    [[nodiscard]] constexpr auto h1(std::uint64_t hash) noexcept -> std::size_t { return static_cast<std::size_t>(hash >> 7); }
    [[nodiscard]] constexpr auto h2(std::uint64_t hash) noexcept -> ctrl_t { return static_cast<ctrl_t>(hash & 0x7full); }

    [[nodiscard]] constexpr auto fast_hash_u64(std::uint64_t x) noexcept -> std::uint64_t {
        x += 0x9e3779b97f4a7c15ull;
        x = (x ^ (x >> 30)) * 0xbf58476d1ce4e5b9ull;
        x = (x ^ (x >> 27)) * 0x94d049bb133111ebull;
        return x ^ (x >> 31);
    }

    [[nodiscard]] inline auto mul_mix64(std::uint64_t a, std::uint64_t b) noexcept -> std::uint64_t {
#if defined(__SIZEOF_INT128__)
        __extension__ unsigned __int128 r = static_cast<unsigned __int128>(a) * b;
        return static_cast<std::uint64_t>(r) ^ static_cast<std::uint64_t>(r >> 64);
#else
        a = (a ^ (a >> 30)) * 0xbf58476d1ce4e5b9ull;
        b = (b ^ (b >> 27)) * 0x94d049bb133111ebull;
        auto const x = a ^ b;
        return x ^ (x >> 31);
#endif
    }

    [[nodiscard]] inline auto fast_hash_bytes(std::span<std::uint8_t const> data) noexcept -> std::uint64_t {
        constexpr std::uint64_t kS0 = 0xa0761d6478bd642full, kS1 = 0xe7037ed1a0b428dbull, kS2 = 0x8ebc6af09c88c6e3ull;
        auto const* p = data.data();
        std::size_t const n = data.size();
        std::uint64_t seed = kS0 ^ static_cast<std::uint64_t>(n), a = 0, b = 0;
        auto read8 = [](std::uint8_t const* q) noexcept { std::uint64_t v = 0; std::memcpy(&v, q, 8); return v; };
        auto read4 = [](std::uint8_t const* q) noexcept { std::uint32_t v = 0; std::memcpy(&v, q, 4); return v; };
        if (n <= 16) {
            if (n >= 8) { a = read8(p); b = read8(p + n - 8); }
            else if (n >= 4) { a = read4(p); b = read4(p + n - 4); }
            else if (n > 0) {
                a = (static_cast<std::uint64_t>(p[0]) << 16) |
                    (static_cast<std::uint64_t>(p[n >> 1]) << 8) | static_cast<std::uint64_t>(p[n - 1]);
            }
        } else {
            auto const* cur = p;
            for (std::size_t rem = n; rem > 16; cur += 16, rem -= 16) {
                auto const w0 = read8(cur), w1 = read8(cur + 8);
                seed = mul_mix64(w0 ^ kS1, w1 ^ seed) ^ w0 ^ w1 ^ seed;
            }
            a = read8(p + n - 16);
            b = read8(p + n - 8);
        }
        auto const lo = mul_mix64(a ^ kS1, b ^ seed ^ kS2) ^ a ^ b ^ seed;
        return fast_hash_u64(lo ^ static_cast<std::uint64_t>(n));
    }

    [[nodiscard]] inline auto fast_hash_bytes(std::string_view sv) noexcept -> std::uint64_t {
        return fast_hash_bytes(std::span<std::uint8_t const>{
            reinterpret_cast<std::uint8_t const*>(sv.data()), sv.size()});
    }

    struct SwissMask {
#if defined(NEXUS_SWISS_NEON)
        using Bits = std::uint64_t;
        static constexpr unsigned kShift = 2;
#else
        using Bits = std::uint32_t;
        static constexpr unsigned kShift = 0;
#endif
        Bits bits = 0;

        struct Iterator {
            Bits bits = 0;
            [[nodiscard]] constexpr auto operator*() const noexcept -> std::uint32_t {
                return static_cast<std::uint32_t>(std::countr_zero(bits)) >> kShift;
            }
            constexpr auto operator++() noexcept -> Iterator& { bits &= (bits - 1); return *this; }
            [[nodiscard]] constexpr auto operator==(Iterator const& o) const noexcept -> bool { return bits == o.bits; }
        };

        [[nodiscard]] constexpr explicit operator bool() const noexcept { return bits != 0; }
        [[nodiscard]] constexpr auto empty() const noexcept -> bool { return bits == 0; }
        [[nodiscard]] constexpr auto lowest_bit() const noexcept -> std::uint32_t {
            return static_cast<std::uint32_t>(std::countr_zero(bits)) >> kShift;
        }
        [[nodiscard]] constexpr auto leading_zeros() const noexcept -> std::uint32_t {
#if defined(NEXUS_SWISS_NEON)
            return static_cast<std::uint32_t>(std::countl_zero(bits)) >> 2;
#else
            return static_cast<std::uint32_t>(std::countl_zero(static_cast<std::uint16_t>(bits)));
#endif
        }
        constexpr auto clear_lowest() noexcept -> void { bits &= (bits - 1); }
        [[nodiscard]] constexpr auto begin() const noexcept -> Iterator { return {bits}; }
        [[nodiscard]] constexpr auto end() const noexcept -> Iterator { return {0}; }
    };

    struct SwissGroup {
#if defined(NEXUS_SWISS_SSE2)
        __m128i ctrl_;
        explicit SwissGroup(ctrl_t const* pos) noexcept
            : ctrl_(_mm_loadu_si128(reinterpret_cast<__m128i const*>(pos))) {}
        [[nodiscard]] auto match_byte(ctrl_t tag) const noexcept -> SwissMask {
            return SwissMask{static_cast<std::uint32_t>(
                _mm_movemask_epi8(_mm_cmpeq_epi8(ctrl_, _mm_set1_epi8(static_cast<char>(tag)))))};
        }
        [[nodiscard]] auto match_empty() const noexcept -> SwissMask { return match_byte(kEmpty); }
        [[nodiscard]] auto match_empty_or_deleted() const noexcept -> SwissMask {
            return SwissMask{static_cast<std::uint32_t>(
                _mm_movemask_epi8(_mm_cmpgt_epi8(_mm_set1_epi8(static_cast<char>(kSentinel)), ctrl_)))};
        }
        [[nodiscard]] auto match_full() const noexcept -> SwissMask {
            return SwissMask{static_cast<std::uint32_t>(_mm_movemask_epi8(ctrl_) ^ 0xffff)};
        }
        auto convert_special_to_empty_and_full_to_deleted(ctrl_t* dst) const noexcept -> void {
            auto const msbs = _mm_set1_epi8(static_cast<char>(kEmpty));
            auto const x126 = _mm_set1_epi8(126);
            auto const is_special = _mm_cmpgt_epi8(_mm_setzero_si128(), ctrl_);
            _mm_storeu_si128(reinterpret_cast<__m128i*>(dst), _mm_or_si128(msbs, _mm_andnot_si128(is_special, x126)));
        }
#elif defined(NEXUS_SWISS_NEON)
        int8x16_t ctrl_;
        explicit SwissGroup(ctrl_t const* pos) noexcept : ctrl_(vld1q_s8(pos)) {}
        [[nodiscard]] static auto pack_mask(uint8x16_t cmp) noexcept -> SwissMask {
            auto const narrowed = vshrn_n_u16(vreinterpretq_u16_u8(cmp), 4);
            return SwissMask{vget_lane_u64(vreinterpret_u64_u8(narrowed), 0) & 0x1111111111111111ull};
        }
        [[nodiscard]] auto match_byte(ctrl_t tag) const noexcept -> SwissMask {
            return pack_mask(vceqq_s8(ctrl_, vdupq_n_s8(tag)));
        }
        [[nodiscard]] auto match_empty() const noexcept -> SwissMask { return match_byte(kEmpty); }
        [[nodiscard]] auto match_empty_or_deleted() const noexcept -> SwissMask {
            return pack_mask(vcltq_s8(ctrl_, vdupq_n_s8(kSentinel)));
        }
        [[nodiscard]] auto match_full() const noexcept -> SwissMask {
            return pack_mask(vcgeq_s8(ctrl_, vdupq_n_s8(0)));
        }
        auto convert_special_to_empty_and_full_to_deleted(ctrl_t* dst) const noexcept -> void {
            auto const is_special = vcltq_s8(ctrl_, vdupq_n_s8(0));
            vst1q_s8(dst, vbslq_s8(is_special, vdupq_n_s8(kEmpty), vdupq_n_s8(kDeleted)));
        }
#else
        static constexpr std::uint64_t kMsbs = 0x8080808080808080ull;
        static constexpr std::uint64_t kLsbs = 0x0101010101010101ull;
        static constexpr std::uint64_t kLow7 = 0x7f7f7f7f7f7f7f7full;
        std::uint64_t lo_ = 0, hi_ = 0;

        static auto load8(ctrl_t const* p) noexcept -> std::uint64_t {
            std::uint64_t w = 0; std::memcpy(&w, p, 8);
            if constexpr (std::endian::native == std::endian::big) w = std::byteswap(w);
            return w;
        }
        static auto store8(ctrl_t* p, std::uint64_t w) noexcept -> void {
            if constexpr (std::endian::native == std::endian::big) w = std::byteswap(w);
            std::memcpy(p, &w, 8);
        }
        static constexpr auto pack8(std::uint64_t m) noexcept -> std::uint32_t {
            return static_cast<std::uint32_t>(((m >> 7) * 0x0102040810204080ull) >> 56);
        }
        static constexpr auto swar_eq(std::uint64_t w, ctrl_t tag) noexcept -> std::uint64_t {
            auto const x = w ^ (kLsbs * static_cast<std::uint8_t>(tag));
            return ~(((x & kLow7) + kLow7) | x) & kMsbs;
        }
        static constexpr auto swar_empty(std::uint64_t w) noexcept -> std::uint64_t {
            return ~((w & kLow7) + kLow7) & w & kMsbs;
        }
        static constexpr auto swar_eod(std::uint64_t w) noexcept -> std::uint64_t {
            return w & ~((w & kLow7) + kLsbs) & kMsbs;
        }
        static constexpr auto swar_convert(std::uint64_t w) noexcept -> std::uint64_t {
            auto const full_msb = (~w) & kMsbs;
            return kMsbs | (full_msb - (full_msb >> 6));
        }

        explicit SwissGroup(ctrl_t const* pos) noexcept : lo_(load8(pos)), hi_(load8(pos + 8)) {}
        [[nodiscard]] auto match_byte(ctrl_t tag) const noexcept -> SwissMask {
            return SwissMask{pack8(swar_eq(lo_, tag)) | (pack8(swar_eq(hi_, tag)) << 8)};
        }
        [[nodiscard]] auto match_empty() const noexcept -> SwissMask {
            return SwissMask{pack8(swar_empty(lo_)) | (pack8(swar_empty(hi_)) << 8)};
        }
        [[nodiscard]] auto match_empty_or_deleted() const noexcept -> SwissMask {
            return SwissMask{pack8(swar_eod(lo_)) | (pack8(swar_eod(hi_)) << 8)};
        }
        [[nodiscard]] auto match_full() const noexcept -> SwissMask {
            return SwissMask{pack8((~lo_) & kMsbs) | (pack8((~hi_) & kMsbs) << 8)};
        }
        auto convert_special_to_empty_and_full_to_deleted(ctrl_t* dst) const noexcept -> void {
            store8(dst, swar_convert(lo_));
            store8(dst + 8, swar_convert(hi_));
        }
#endif
    };

    struct SwissProbeSeq {
        std::size_t mask = 0, offset = 0, index = 0;
        constexpr SwissProbeSeq(std::size_t h1_val, std::size_t m) noexcept : mask(m), offset(h1_val & m) {}
        [[nodiscard]] constexpr auto pos(std::size_t i) const noexcept -> std::size_t { return (offset + i) & mask; }
        constexpr auto next() noexcept -> void { index += kGroupWidth; offset = (offset + index) & mask; }
    };

    // Reusable dynamic SwissTable index mapping 64-bit hashes to uint32_t slot indices.
    // Power-of-2 capacities (no hard cap), 87.5% max load factor, mirrored kGroupWidth tail,
    // tombstone-aware in-place drop_deletes_without_resize and doubling growth.
    class SwissSlotIndex {
        std::vector<ctrl_t> ctrl_;
        std::vector<std::uint32_t> slots_;
        std::size_t capacity_ = 0, size_ = 0, growth_left_ = 0, rehashes_ = 0;

        auto set_ctrl(std::size_t pos, ctrl_t c) noexcept -> void {
            ctrl_[pos] = c;
            if (pos < kGroupWidth) ctrl_[capacity_ + pos] = c;
        }

        [[nodiscard]] auto find_first_non_full(std::size_t h1_val) const noexcept
            -> std::pair<std::size_t, std::size_t> {
            auto const mask = capacity_ - 1;
            for (SwissProbeSeq seq(h1_val, mask); ; seq.next()) {
                if (auto m = SwissGroup(ctrl_.data() + seq.offset).match_empty_or_deleted())
                    return {seq.pos(m.lowest_bit()), seq.offset};
            }
        }

        auto allocate_empty(std::size_t cap) -> void {
            ctrl_.assign(cap + kGroupWidth, kEmpty);
            slots_.resize(cap);
            capacity_ = cap;
            size_ = 0;
            growth_left_ = max_load(cap);
            ++rehashes_;
        }

        auto erase_at_pos(std::size_t pos) noexcept -> void {
            auto const mask = capacity_ - 1;
            auto const before = SwissGroup(ctrl_.data() + ((pos - kGroupWidth) & mask)).match_empty();
            auto const after = SwissGroup(ctrl_.data() + pos).match_empty();
            bool const never_full = before && after && (before.leading_zeros() + after.lowest_bit() < kGroupWidth);
            set_ctrl(pos, never_full ? kEmpty : kDeleted);
            if (never_full) ++growth_left_;
            --size_;
        }

        template<class HashOfSlot>
        auto drop_deletes_without_resize(HashOfSlot&& hash_of_slot) noexcept -> void {
            for (std::size_t i = 0; i < capacity_; i += kGroupWidth)
                SwissGroup(ctrl_.data() + i).convert_special_to_empty_and_full_to_deleted(ctrl_.data() + i);
            std::memcpy(ctrl_.data() + capacity_, ctrl_.data(), kGroupWidth);
            auto const mask = capacity_ - 1;
            for (std::size_t i = 0; i < capacity_; ++i) {
                while (ctrl_[i] == kDeleted) {
                    auto const h = fast_hash_u64(static_cast<std::uint64_t>(hash_of_slot(slots_[i])));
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
            growth_left_ = max_load(capacity_) - size_;
            ++rehashes_;
        }

        template<class HashOfSlot>
        auto rehash_to(std::size_t new_cap, HashOfSlot&& hash_of_slot) -> void {
            std::vector<ctrl_t> next_ctrl(new_cap + kGroupWidth, kEmpty);
            std::vector<std::uint32_t> next_slots(new_cap);
            ctrl_.swap(next_ctrl);
            slots_.swap(next_slots);
            auto const old_cap = std::exchange(capacity_, new_cap);
            growth_left_ = max_load(new_cap) - size_;
            ++rehashes_;
            for (std::size_t i = 0; i < old_cap; ++i) {
                if (!is_full(next_ctrl[i])) continue;
                auto const slot = next_slots[i];
                auto const h = fast_hash_u64(static_cast<std::uint64_t>(hash_of_slot(slot)));
                auto const pos = find_first_non_full(h1(h)).first;
                set_ctrl(pos, h2(h));
                slots_[pos] = slot;
            }
        }

    public:
        SwissSlotIndex() noexcept = default;
        SwissSlotIndex(SwissSlotIndex const&) = default;
        auto operator=(SwissSlotIndex const&) -> SwissSlotIndex& = default;
        SwissSlotIndex(SwissSlotIndex&& o) noexcept
            : ctrl_(std::move(o.ctrl_)), slots_(std::move(o.slots_)),
              capacity_(std::exchange(o.capacity_, 0)), size_(std::exchange(o.size_, 0)),
              growth_left_(std::exchange(o.growth_left_, 0)), rehashes_(std::exchange(o.rehashes_, 0)) {}
        auto operator=(SwissSlotIndex&& o) noexcept -> SwissSlotIndex& {
            if (this != &o) {
                ctrl_ = std::move(o.ctrl_); slots_ = std::move(o.slots_);
                capacity_ = std::exchange(o.capacity_, 0); size_ = std::exchange(o.size_, 0);
                growth_left_ = std::exchange(o.growth_left_, 0); rehashes_ = std::exchange(o.rehashes_, 0);
            }
            return *this;
        }

        static constexpr std::size_t kMaxCap = std::size_t{1} << (std::numeric_limits<std::size_t>::digits - 1);
        [[nodiscard]] static constexpr auto max_load(std::size_t cap) noexcept -> std::size_t { return cap - (cap >> 3); }
        [[nodiscard]] static constexpr auto min_capacity_for(std::size_t count) -> std::size_t {
            if (count == 0) return 0;
            if (count > max_load(kMaxCap)) throw std::bad_array_new_length();
            return std::bit_ceil(std::max<std::size_t>(kGroupWidth, count + (count - 1) / 7 + 1));
        }

        [[nodiscard]] auto size() const noexcept -> std::size_t { return size_; }
        [[nodiscard]] auto capacity() const noexcept -> std::size_t { return capacity_; }
        [[nodiscard]] auto empty() const noexcept -> bool { return size_ == 0; }
        [[nodiscard]] auto rehash_count() const noexcept -> std::size_t { return rehashes_; }

        auto reserve_empty(std::size_t count) -> void {
            if (count > 0 && capacity_ == 0) allocate_empty(min_capacity_for(count));
        }

        template<class HashOfSlot>
        auto reserve(std::size_t count, HashOfSlot&& hash_of_slot) -> void {
            auto const needed = min_capacity_for(count);
            if (needed <= capacity_) return;
            if (capacity_ == 0) allocate_empty(needed);
            else rehash_to(needed, std::forward<HashOfSlot>(hash_of_slot));
        }

        template<class Pred>
        [[nodiscard]] auto find(std::uint64_t hash, Pred&& matches) const noexcept -> std::optional<std::uint32_t> {
            if (!size_) return std::nullopt;
            auto const h = fast_hash_u64(hash);
            auto const tag = h2(h);
            auto const mask = capacity_ - 1;
            for (SwissProbeSeq seq(h1(h), mask); ; seq.next()) {
                SwissGroup g(ctrl_.data() + seq.offset);
                for (auto m = g.match_byte(tag); m; m.clear_lowest()) {
                    auto const slot = slots_[seq.pos(m.lowest_bit())];
                    if (matches(slot)) return slot;
                }
                if (g.match_empty()) return std::nullopt;
            }
        }

        template<class HashOfSlot>
        auto insert(std::uint64_t hash, std::uint32_t slot, HashOfSlot&& hash_of_slot) -> void {
            if (growth_left_ == 0) {
                if (capacity_ == 0) allocate_empty(kGroupWidth);
                else if (size_ < (capacity_ >> 3) * 5) drop_deletes_without_resize(std::forward<HashOfSlot>(hash_of_slot));
                else { if (capacity_ >= kMaxCap) throw std::bad_array_new_length(); rehash_to(capacity_ * 2, std::forward<HashOfSlot>(hash_of_slot)); }
            }
            auto const h = fast_hash_u64(hash);
            auto const pos = find_first_non_full(h1(h)).first;
            if (is_empty(ctrl_[pos])) --growth_left_;
            set_ctrl(pos, h2(h));
            slots_[pos] = slot;
            ++size_;
        }

        auto erase(std::uint64_t hash, std::uint32_t slot) noexcept -> bool {
            if (!size_) return false;
            auto const h = fast_hash_u64(hash);
            auto const tag = h2(h);
            auto const mask = capacity_ - 1;
            for (SwissProbeSeq seq(h1(h), mask); ; seq.next()) {
                SwissGroup g(ctrl_.data() + seq.offset);
                for (auto m = g.match_byte(tag); m; m.clear_lowest()) {
                    auto const pos = seq.pos(m.lowest_bit());
                    if (slots_[pos] == slot) { erase_at_pos(pos); return true; }
                }
                if (g.match_empty()) return false;
            }
        }

        auto clear() noexcept -> void {
            if (capacity_ > 0) {
                std::memset(ctrl_.data(), static_cast<unsigned char>(kEmpty), capacity_ + kGroupWidth);
                growth_left_ = max_load(capacity_);
            }
            size_ = 0;
        }

        auto reset() noexcept -> void { ctrl_.clear(); slots_.clear(); capacity_ = size_ = growth_left_ = 0; }
    };
}
