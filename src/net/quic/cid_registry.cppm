export module quic.cid_registry;
import std;
import crypto;

export namespace quic {
    struct SessionHandle {
        std::uint32_t slot=0;
        std::uint64_t generation=0;
        auto operator==(SessionHandle const&) const noexcept -> bool = default;
    };
    enum class CidError { invalid_owner,invalid_cid,collision,capacity,exhausted };
    // One executor owns this shared-port routing table. Sessions == 0 selects
    // dynamic unbounded growth; Sessions > 0 keeps a fixed-capacity table.
    // Reused slots always get a fresh generation.
    template<std::size_t Sessions=64,std::size_t IdsPerSession=8>
    class CidRegistry {
        static_assert((Sessions==0 || Sessions<=65536) && IdsPerSession>=2 && IdsPerSession<=32);
        static constexpr bool kDynamic = (Sessions == 0);
        static constexpr std::size_t StaticMaxIds = kDynamic ? 1 : Sessions * IdsPerSession;
        using Index = std::conditional_t<(!kDynamic && StaticMaxIds < 65535), std::uint16_t, std::uint32_t>;
        static constexpr Index kEmpty = std::numeric_limits<Index>::max();
        static constexpr std::size_t StaticBucketCount = kDynamic ? 1 : std::bit_ceil(StaticMaxIds * 2);

        struct Slot { std::uint64_t generation=0; Index head=kEmpty; Index next_free_slot=kEmpty; std::uint8_t cid_count=0; bool active=false; };
        struct Entry { std::array<std::uint8_t,20> bytes{}; SessionHandle owner{}; Index next_owner=kEmpty; Index next_free=kEmpty; std::uint8_t size=0; };

        using SlotStorage = std::conditional_t<kDynamic, std::vector<Slot>, std::array<Slot, Sessions ? Sessions : 1>>;
        using EntryStorage = std::conditional_t<kDynamic, std::vector<Entry>, std::array<Entry, StaticMaxIds>>;
        using BucketStorage = std::conditional_t<kDynamic, std::vector<Index>, std::array<Index, StaticBucketCount>>;

        SlotStorage slots_{};
        EntryStorage ids_{};
        BucketStorage buckets_{};
        std::uint64_t next_=1;
        std::size_t size_=0;
        std::size_t live_ids_=0;
        std::size_t next_alloc_=0;
        std::uint64_t seed_=0,seed2_=0;
        Index free_head_=kEmpty;
        Index free_slot_head_=kEmpty;

        auto bucket_count() const noexcept -> std::size_t {
            if constexpr (kDynamic) return buckets_.size();
            else return StaticBucketCount;
        }
        auto bucket_mask() const noexcept -> std::size_t { return bucket_count() - 1; }

        static auto mix64(std::uint64_t x) noexcept -> std::uint64_t {
            x^=x>>30;
            x*=0xbf58476d1ce4e5b9ULL;
            x^=x>>27;
            x*=0x94d049bb133111ebULL;
            return x^(x>>31);
        }
        auto hash_cid(std::span<std::uint8_t const> id) const noexcept -> std::size_t {
            auto const n=id.size();
            auto const* p=id.data();
            if (n==8) [[likely]] {
                std::uint64_t v=0;
                std::memcpy(&v,p,8);
                return static_cast<std::size_t>(mix64(mix64(v^seed_)^seed2_));
            }
            std::uint64_t h=seed_^(0x9e3779b97f4a7c15ULL*(n+1));
            if (n>8) {
                std::size_t off=0;
                while (n-off>=8) {
                    std::uint64_t w=0;
                    std::memcpy(&w,p+off,8);
                    h=mix64(h^w^seed2_);
                    off+=8;
                }
                if (off<n) {
                    std::uint64_t tail=0;
                    std::memcpy(&tail,p+n-8,8);
                    h=mix64(h^tail^seed2_);
                }
                return static_cast<std::size_t>(mix64(h^seed_));
            }
            std::uint64_t v=0;
            if (n>=4) {
                std::uint32_t lo=0,hi=0;
                std::memcpy(&lo,p,4);
                std::memcpy(&hi,p+n-4,4);
                v=(static_cast<std::uint64_t>(hi)<<32)|lo;
            } else if (n>0) {
                v=static_cast<std::uint64_t>(p[0])
                    |(static_cast<std::uint64_t>(p[n>>1])<<8)
                    |(static_cast<std::uint64_t>(p[n-1])<<16);
            }
            return static_cast<std::size_t>(mix64(mix64(h^v)^seed2_));
        }
        static auto same(Entry const& entry,std::span<std::uint8_t const> id) noexcept -> bool {
            if (entry.size!=id.size()) return false;
            if (entry.size==8) [[likely]] {
                std::uint64_t a=0,b=0;
                std::memcpy(&a,entry.bytes.data(),8);
                std::memcpy(&b,id.data(),8);
                return a==b;
            }
            return entry.size==0 || std::memcmp(entry.bytes.data(),id.data(),entry.size)==0;
        }
        auto find_bucket(std::span<std::uint8_t const> id) const noexcept -> std::size_t {
            auto const count=bucket_count();
            if (!count) return 0;
            auto const mask=count-1;
            auto pos=hash_cid(id)&mask;
            for (;;) {
                auto idx=buckets_[pos];
                if (idx==kEmpty) return count;
                if (same(ids_[idx],id)) return pos;
                pos=(pos+1)&mask;
            }
        }
        auto erase_bucket(std::size_t hole) noexcept -> void {
            auto const mask=bucket_mask();
            for (auto cur=(hole+1)&mask;; cur=(cur+1)&mask) {
                auto idx=buckets_[cur];
                if (idx==kEmpty) { buckets_[hole]=kEmpty; return; }
                auto const& e=ids_[idx];
                auto ideal=hash_cid(std::span(e.bytes).first(e.size))&mask;
                if (((hole-ideal)&mask)<((cur-ideal)&mask)) {
                    buckets_[hole]=idx;
                    hole=cur;
                }
            }
        }
        auto rehash_dynamic(std::size_t min_buckets) noexcept -> bool requires kDynamic {
            try {
                std::size_t next_cap = std::max<std::size_t>(64, std::bit_ceil(min_buckets));
                std::vector<Index> next_buckets(next_cap, kEmpty);
                auto const mask = next_cap - 1;
                for (auto idx : buckets_) {
                    if (idx == kEmpty) continue;
                    auto const& e = ids_[idx];
                    auto pos = hash_cid(std::span(e.bytes).first(e.size)) & mask;
                    while (next_buckets[pos] != kEmpty) pos = (pos + 1) & mask;
                    next_buckets[pos] = idx;
                }
                buckets_ = std::move(next_buckets);
                return true;
            } catch (...) {
                return false;
            }
        }
    public:
        CidRegistry() noexcept {
            if constexpr (!kDynamic) buckets_.fill(kEmpty);
            std::array<std::uint64_t,2> keys{};
            if (crypto::random_bytes({reinterpret_cast<std::uint8_t*>(keys.data()),sizeof(keys)})) {
                seed_=keys[0]; seed2_=keys[1];
            } else {
                static std::atomic<std::uint64_t> seq{0};
                auto now=static_cast<std::uint64_t>(std::chrono::steady_clock::now().time_since_epoch().count());
                seed_=mix64(now^reinterpret_cast<std::uintptr_t>(this)^seq.fetch_add(1,std::memory_order_relaxed));
                seed2_=mix64(seed_^0x9e3779b97f4a7c15ULL);
            }
        }

        auto live(SessionHandle owner) const noexcept -> bool {
            return owner.slot<slots_.size() && owner.generation && slots_[owner.slot].active && slots_[owner.slot].generation==owner.generation;
        }
        auto reserve() noexcept -> std::expected<SessionHandle,CidError> {
            if (!next_) return std::unexpected(CidError::exhausted);
            if constexpr (kDynamic) {
                if (free_slot_head_ != kEmpty) {
                    auto const idx = free_slot_head_;
                    free_slot_head_ = slots_[idx].next_free_slot;
                    slots_[idx] = {next_++, kEmpty, kEmpty, 0, true};
                    ++size_;
                    return SessionHandle{idx, slots_[idx].generation};
                }
                if (slots_.size() >= static_cast<std::size_t>(kEmpty)) return std::unexpected(CidError::capacity);
                try {
                    auto const idx = static_cast<std::uint32_t>(slots_.size());
                    slots_.push_back({next_++, kEmpty, kEmpty, 0, true});
                    ++size_;
                    return SessionHandle{idx, slots_[idx].generation};
                } catch (...) {
                    --next_;
                    return std::unexpected(CidError::capacity);
                }
            } else {
                for (std::size_t i=0;i<Sessions;++i) if (!slots_[i].active) {
                    slots_[i]={next_++,kEmpty,kEmpty,0,true};
                    ++size_;
                    return SessionHandle{static_cast<std::uint32_t>(i),slots_[i].generation};
                }
                return std::unexpected(CidError::capacity);
            }
        }
        auto insert(SessionHandle owner,std::span<std::uint8_t const> id) noexcept -> std::expected<void,CidError> {
            if (!live(owner)) return std::unexpected(CidError::invalid_owner);
            if (id.empty() || id.size()>20) return std::unexpected(CidError::invalid_cid);
            if constexpr (kDynamic) {
                if (buckets_.empty() || (live_ids_ + 1) * 2 > buckets_.size()) {
                    if (!rehash_dynamic((live_ids_ + 1) * 4)) return std::unexpected(CidError::capacity);
                }
            }
            auto const mask=bucket_mask();
            auto pos=hash_cid(id)&mask;
            for (;;) {
                auto idx=buckets_[pos];
                if (idx==kEmpty) break;
                if (same(ids_[idx],id)) return ids_[idx].owner==owner ? std::expected<void,CidError>{} : std::unexpected(CidError::collision);
                pos=(pos+1)&mask;
            }
            auto& slot=slots_[owner.slot];
            if (slot.cid_count>=IdsPerSession) return std::unexpected(CidError::capacity);
            Index idx=kEmpty;
            if (free_head_!=kEmpty) {
                idx=free_head_;
                free_head_=ids_[idx].next_free;
            } else if constexpr (kDynamic) {
                if (ids_.size() >= static_cast<std::size_t>(kEmpty)) return std::unexpected(CidError::capacity);
                try {
                    idx = static_cast<Index>(ids_.size());
                    ids_.push_back({});
                    next_alloc_ = ids_.size();
                } catch (...) {
                    return std::unexpected(CidError::capacity);
                }
            } else if (next_alloc_<StaticMaxIds) {
                idx=static_cast<Index>(next_alloc_++);
            } else {
                return std::unexpected(CidError::capacity);
            }
            auto& entry=ids_[idx];
            std::memcpy(entry.bytes.data(),id.data(),id.size());
            entry.owner=owner;
            entry.next_owner=slot.head;
            entry.next_free=kEmpty;
            entry.size=static_cast<std::uint8_t>(id.size());
            slot.head=idx;
            ++slot.cid_count;
            ++live_ids_;
            buckets_[pos]=idx;
            return {};
        }
        auto find(std::span<std::uint8_t const> id) const noexcept -> std::optional<SessionHandle> {
            if (id.empty() || id.size()>20 || buckets_.empty()) return {};
            auto const mask=bucket_mask();
            auto pos=hash_cid(id)&mask;
            for (;;) {
                auto idx=buckets_[pos];
                if (idx==kEmpty) return {};
                auto const& entry=ids_[idx];
                if (same(entry,id)) return live(entry.owner) ? std::optional(entry.owner) : std::nullopt;
                pos=(pos+1)&mask;
            }
        }
        auto remove(SessionHandle owner,std::span<std::uint8_t const> id) noexcept -> bool {
            if (!live(owner) || id.empty() || id.size()>20 || buckets_.empty()) return false;
            auto pos=find_bucket(id);
            if (pos==bucket_count()) return false;
            auto idx=buckets_[pos];
            if (ids_[idx].owner!=owner) return false;
            auto& slot=slots_[owner.slot];
            Index* link=&slot.head;
            while (*link!=kEmpty && *link!=idx) link=&ids_[*link].next_owner;
            if (*link==idx) *link=ids_[idx].next_owner;
            --slot.cid_count;
            --live_ids_;
            erase_bucket(pos);
            ids_[idx]={};
            ids_[idx].next_free=free_head_;
            free_head_=idx;
            return true;
        }
        auto release(SessionHandle owner) noexcept -> bool {
            if (!live(owner)) return false;
            auto& slot=slots_[owner.slot];
            for (Index idx=slot.head;idx!=kEmpty;) {
                auto next=ids_[idx].next_owner;
                if (auto pos=find_bucket(std::span(ids_[idx].bytes).first(ids_[idx].size)); pos!=bucket_count()) erase_bucket(pos);
                ids_[idx]={};
                ids_[idx].next_free=free_head_;
                free_head_=idx;
                if (live_ids_) --live_ids_;
                idx=next;
            }
            slot.head=kEmpty;
            slot.cid_count=0;
            slot.active=false;
            if constexpr (kDynamic) {
                slot.next_free_slot = free_slot_head_;
                free_slot_head_ = owner.slot;
            }
            --size_;
            return true;
        }
        auto clear() noexcept -> void {
            if constexpr (kDynamic) {
                buckets_.clear();
                ids_.clear();
                slots_.clear();
                free_slot_head_=kEmpty;
            } else {
                buckets_.fill(kEmpty);
                for (std::size_t i=0;i<next_alloc_;++i) ids_[i]={};
                for (auto& slot:slots_) { slot.active=false; slot.head=kEmpty; slot.cid_count=0; }
            }
            next_alloc_=0;
            free_head_=kEmpty;
            live_ids_=0;
            size_=0;
        }
        auto size() const noexcept -> std::size_t { return size_; }
    };
}
