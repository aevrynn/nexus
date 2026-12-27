export module dns.reverse;
import std;
import utility;
import dns.message;

export namespace dns {
    struct ReverseToken { std::uint64_t generation, epoch; };
    struct ReverseName {
        std::array<char,253> bytes{};
        std::uint8_t size=0;
        [[nodiscard]] auto view() const noexcept -> std::string_view { return {bytes.data(),size}; }
    };
    enum class ReverseRecord { stored, ignored, invalid, stale, unavailable };

    // Optional passive index, owned by one DNS generation. Validated positive
    // answers only: callers establish authenticity, view and remaining TTL.
    // Storage grows lazily from zero upfront allocation on first insertion. A
    // lost observation suspends lookups until it expires.
    class ReverseCache {
        friend class ReverseTransaction;
        enum class State : std::uint8_t { empty, occupied };
        struct Key { std::uint64_t view; std::array<std::uint8_t,16> bytes; std::uint8_t size; };
        static constexpr std::uint32_t no_name=std::numeric_limits<std::uint32_t>::max();
        struct Slot { Key key{}; std::uint64_t expires=0; std::uint32_t name=no_name; State state=State::empty; };
        struct NameEntry { ReverseName name{}; std::uint32_t next=no_name; };
        mutable std::mutex mutex_;
        std::vector<Slot> slots_;
        std::vector<NameEntry> names_;
        std::uint32_t free_name_=no_name;
        std::size_t capacity_, count_=0;
        std::atomic<std::size_t> storage_bytes_{0};
        std::uint64_t generation_, epoch_=1, watermark_=0, suspended_until_=0;
        // Conservative lower bound on every occupied expiry. It may lag after
        // removals, but must never exceed any live expiry.
        std::uint64_t earliest_expiry_=std::numeric_limits<std::uint64_t>::max();
        std::array<std::uint64_t,2> hash_key_;
        bool disabled_=false;

        static auto name_valid(std::string_view name) noexcept -> bool {
            if (name.empty() || name.size()>253) return false;
            std::size_t start=0;
            for (std::size_t i=0;i<=name.size();++i) {
                if (i==name.size() || name[i]=='.') {
                    if (i==start || i-start>63 || name[start]=='-' || name[i-1]=='-') return false;
                    start=i+1;
                } else {
                    char c=name[i];
                    if (!((c>='a' && c<='z') || (c>='A' && c<='Z') || (c>='0' && c<='9') || c=='-')) return false;
                }
            }
            return true;
        }
        static auto lower(char c) noexcept -> char { return c>='A' && c<='Z' ? static_cast<char>(c+('a'-'A')) : c; }
        static auto canonical(Address address) noexcept -> std::optional<Address> {
            if (address.size==4) {
                if (std::any_of(address.bytes.begin()+4,address.bytes.end(),[](auto b) { return b!=0; })) return {};
            } else if (address.size==16) {
                if (std::all_of(address.bytes.begin(),address.bytes.begin()+10,[](auto b) { return b==0; }) &&
                    address.bytes[10]==0xff && address.bytes[11]==0xff) {
                    std::copy(address.bytes.begin()+12,address.bytes.end(),address.bytes.begin());
                    std::fill(address.bytes.begin()+4,address.bytes.end(),0);
                    address.size=4;
                }
            } else return {};
            return address;
        }
        auto hash(Key const& key) const noexcept -> std::size_t {
            utility::SipHash24 h(hash_key_[0], hash_key_[1]);
            h.mix(key.view);
            h.mix(key.size);
            h.mix_bytes(key.bytes);
            return static_cast<std::size_t>(h.finish());
        }
        static auto same(Key const& a,Key const& b) noexcept -> bool {
            return a.view==b.view && a.size==b.size && a.bytes==b.bytes;
        }
        auto update_storage_bytes() noexcept -> void {
            storage_bytes_.store(slots_.capacity()*sizeof(Slot)+names_.capacity()*sizeof(NameEntry),std::memory_order_relaxed);
        }
        template<class Pool> static auto pool_release(Pool& pool,std::uint32_t& head,std::uint32_t index) noexcept -> void {
            if (index!=no_name) { pool[index].next=head; head=index; }
        }
        template<class Pool> static auto pool_reset(Pool& pool,std::uint32_t& head) noexcept -> void {
            for (std::size_t i=0;i<pool.size();++i) pool[i].next=i+1<pool.size() ? static_cast<std::uint32_t>(i+1) : no_name;
            head=pool.empty() ? no_name : 0;
        }
        auto release_name(std::uint32_t i) noexcept -> void { pool_release(names_,free_name_,i); }
        template<class SlotT,class HashFn,class ReleaseFn>
        static auto open_erase_at(std::vector<SlotT>& table,std::size_t& count,std::size_t hole,HashFn&& hfn,ReleaseFn&& rel) noexcept -> void {
            rel(table[hole]); --count;
            auto const mask=table.size()-1;
            std::size_t cur=hole, scan=(hole+1)&mask;
            while (table[scan].state==State::occupied) {
                auto ideal=hfn(table[scan])&mask;
                if (((scan-ideal)&mask)>=((scan-cur)&mask)) { table[cur]=table[scan]; cur=scan; }
                scan=(scan+1)&mask;
            }
            table[cur]=SlotT{};
        }
        template<class SlotT,class EntryT,class HashFn,class ReleaseFn>
        auto open_ensure(std::vector<SlotT>& table,std::vector<EntryT>& pool,std::uint32_t const& free_head,std::size_t cap,
                         std::size_t& count,std::size_t needed,HashFn&& hfn,ReleaseFn&& rel) noexcept -> bool {
            try {
                if (table.empty() || needed*2>table.size()) {
                    auto next_sz=table.empty() ? std::bit_ceil(std::min<std::size_t>(std::max<std::size_t>(cap*2,4),64)) : table.size()*2;
                    std::vector<SlotT> next(next_sz); auto const mask=next_sz-1;
                    for (auto const& s:table) {
                        if (s.state!=State::occupied) continue;
                        if (s.expires<=watermark_) { rel(s); --count; continue; }
                        auto pos=hfn(s)&mask;
                        while (next[pos].state==State::occupied) pos=(pos+1)&mask;
                        next[pos]=s;
                    }
                    table.swap(next);
                }
                if (free_head==no_name && pool.size()==pool.capacity()) {
                    auto target=std::min<std::size_t>(cap,std::max<std::size_t>(pool.capacity()*2,16));
                    if (target<=pool.size()) target=pool.size()+1;
                    pool.reserve(target);
                }
            } catch (std::bad_alloc const&) { update_storage_bytes(); return false; }
            update_storage_bytes();
            return true;
        }
        template<class SlotT,class MatchFn,class EraseFn>
        auto open_find(std::vector<SlotT>& table,std::size_t h,MatchFn&& match,EraseFn&& erase_fn) noexcept
            -> std::pair<std::optional<std::size_t>,std::optional<std::size_t>> {
            if (table.empty()) return {{},{}};
            auto const mask=table.size()-1; std::size_t pos=h&mask;
            for (std::size_t i=0;i<table.size();++i) {
                while (table[pos].state==State::occupied && table[pos].expires<=watermark_) erase_fn(pos);
                if (table[pos].state==State::empty) return {{},pos};
                if (match(table[pos])) return {pos,{}};
                pos=(pos+1)&mask;
            }
            return {{},{}};
        }
        auto erase_at(std::size_t hole) noexcept -> void {
            open_erase_at(slots_,count_,hole,[this](Slot const& s) noexcept { return hash(s.key); },
                [this](Slot const& s) noexcept { release_name(s.name); });
        }
        auto ensure_slot_capacity(std::size_t needed) noexcept -> bool {
            return open_ensure(slots_,names_,free_name_,capacity_,count_,needed,
                [this](Slot const& s) noexcept { return hash(s.key); },
                [this](Slot const& s) noexcept { release_name(s.name); });
        }
        auto advance(std::uint64_t now) noexcept -> void { watermark_=std::max(watermark_,now); }
        auto find(Key const& key) noexcept {
            return open_find(slots_,hash(key),[&](Slot const& s) noexcept { return same(s.key,key); },
                [this](std::size_t pos) noexcept { erase_at(pos); });
        }
        auto sweep() noexcept -> void {
            earliest_expiry_=std::numeric_limits<std::uint64_t>::max();
            for (std::size_t i=0;i<slots_.size();) {
                if (slots_[i].state!=State::occupied) { ++i; continue; }
                if (slots_[i].expires<=watermark_) { erase_at(i); continue; }
                earliest_expiry_=std::min(earliest_expiry_,slots_[i].expires);
                ++i;
            }
        }
    public:
        static constexpr std::size_t default_capacity=65536;
        static constexpr std::size_t max_capacity=std::numeric_limits<std::uint32_t>::max()/2;
        static_assert(max_capacity<no_name);
        explicit ReverseCache(std::size_t capacity,std::uint64_t generation,std::array<std::uint64_t,2> hash_key)
            : capacity_(capacity),generation_(generation),hash_key_(hash_key) {
            if (!capacity || capacity>max_capacity || !generation) throw std::invalid_argument("invalid reverse cache capacity or generation");
        }
        ReverseCache(ReverseCache const&)=delete;
        auto operator=(ReverseCache const&) -> ReverseCache& = delete;
        [[nodiscard]] auto storage_bytes() const noexcept -> std::size_t {
            return storage_bytes_.load(std::memory_order_relaxed);
        }
        [[nodiscard]] auto token() const -> ReverseToken { std::lock_guard lock(mutex_); return {generation_,epoch_}; }
        // A clear invalidates outstanding tokens; overflow disables the cache.
        auto clear() -> bool {
            std::lock_guard lock(mutex_);
            if (epoch_==std::numeric_limits<std::uint64_t>::max()) { disabled_=true; return false; }
            ++epoch_; count_=0; suspended_until_=0;
            earliest_expiry_=std::numeric_limits<std::uint64_t>::max();
            std::fill(slots_.begin(),slots_.end(),Slot{});
            pool_reset(names_,free_name_);
            return true;
        }
        [[nodiscard]] auto record(std::uint64_t view,std::string_view name,std::span<Address const> addresses,
                                  std::uint32_t ttl,std::uint64_t now,ReverseToken token) -> ReverseRecord {
            if (!name_valid(name) || addresses.empty()) return ReverseRecord::invalid;
            for (auto address:addresses) if (!canonical(address)) return ReverseRecord::invalid;
            std::lock_guard lock(mutex_);
            if (disabled_) return ReverseRecord::unavailable;
            if (token.generation!=generation_ || token.epoch!=epoch_) return ReverseRecord::stale;
            advance(now);
            auto duration=std::uint64_t(ttl)*1000;
            auto expires=now>std::numeric_limits<std::uint64_t>::max()-duration ? std::numeric_limits<std::uint64_t>::max() : now+duration;
            if (!ttl || expires<=watermark_) return ReverseRecord::ignored;
            bool lost=false, swept=false;
            for (auto address:addresses) {
                auto normalized=*canonical(address);
                Key key{view,normalized.bytes,normalized.size};
                auto [found,free]=find(key);
                if (!found && count_>=capacity_ && !swept && watermark_>=earliest_expiry_) {
                    sweep(); swept=true; std::tie(found,free)=find(key);
                }
                if (!found) {
                    if (count_>=capacity_) { suspended_until_=std::max(suspended_until_,expires); lost=true; continue; }
                    if (slots_.empty() || (count_+1)*2>slots_.size() || free_name_==no_name) {
                        auto const prev_sz=slots_.size();
                        if (!ensure_slot_capacity(count_+1)) { suspended_until_=std::max(suspended_until_,expires); lost=true; continue; }
                        if (slots_.size()!=prev_sz) std::tie(found,free)=find(key);
                    }
                    if (!free) { suspended_until_=std::max(suspended_until_,expires); lost=true; continue; }
                    std::uint32_t name_index=free_name_;
                    if (name_index!=no_name) { free_name_=names_[name_index].next; }
                    else { name_index=static_cast<std::uint32_t>(names_.size()); names_.emplace_back(); update_storage_bytes(); }
                    slots_[*free]=Slot{key,expires,name_index,State::occupied}; ++count_;
                    earliest_expiry_=std::min(earliest_expiry_,expires);
                    auto& stored=names_[name_index].name;
                    stored=ReverseName{};
                    stored.size=static_cast<std::uint8_t>(name.size());
                    std::transform(name.begin(),name.end(),stored.bytes.begin(),lower);
                    continue;
                }
                auto& slot=slots_[*found];
                if (slot.name!=no_name) {
                    auto const& stored=names_[slot.name].name;
                    if (stored.size!=name.size() ||
                        !std::equal(name.begin(),name.end(),stored.bytes.begin(),[](char a,char b) { return lower(a)==b; })) {
                        release_name(slot.name); slot.name=no_name; // Ambiguous until expiry.
                    }
                }
                slot.expires=std::max(slot.expires,expires);
            }
            return lost ? ReverseRecord::unavailable : ReverseRecord::stored;
        }
        // Scoped IPv6 has no trustworthy scope in a DNS address answer; callers
        // must pass its nonzero scope to avoid using an unscoped mapping.
        [[nodiscard]] auto lookup(std::uint64_t view,Address address,std::uint64_t now,std::uint32_t scope=0)
            -> std::optional<ReverseName> {
            auto normalized=canonical(address);
            if (!normalized || scope) return {};
            std::lock_guard lock(mutex_);
            advance(now);
            if (disabled_ || suspended_until_>watermark_) return {};
            Key key{view,normalized->bytes,normalized->size};
            auto [found,free]=find(key); (void)free;
            if (!found || slots_[*found].name==no_name) return {};
            return names_[slots_[*found].name].name;
        }
    };

    // Stages both families until the resolver has accepted the entire result.
    // `started_ms` must be captured no later than the beginning of the query
    // that produces the answer. This conservatively avoids extending an RR's
    // lifetime while a network query or coalesced waiter is suspended.
    enum class ReverseCommit { published, empty, invalid, stale, unavailable };
    class ReverseTransaction {
        struct Batch {
            std::array<Address,8> small{};
            std::unique_ptr<Address[]> large;
            std::size_t count=0;
            std::uint64_t started=0,expires=0;
            auto addresses() const noexcept -> std::span<Address const> {
                return {large ? large.get() : small.data(),count};
            }
        };
        ReverseCache& cache_;
        ReverseToken token_;
        std::uint64_t view_;
        ReverseName query_{},canonical_{};
        std::array<Batch,2> batches_{};
        std::size_t stages_=0;
        bool valid_=true,finished_=false,canonical_set_=false;
        static auto equal_name(std::string_view a,std::string_view b) noexcept -> bool {
            return a.size()==b.size() && std::equal(a.begin(),a.end(),b.begin(),[](char x,char y) {
                return ReverseCache::lower(x)==ReverseCache::lower(y);
            });
        }
        static auto assign(ReverseName& output,std::string_view name) noexcept -> bool {
            if (!ReverseCache::name_valid(name)) return false;
            output.size=static_cast<std::uint8_t>(name.size());
            std::transform(name.begin(),name.end(),output.bytes.begin(),ReverseCache::lower);
            return true;
        }
    public:
        ReverseTransaction(ReverseCache& cache,std::uint64_t view,std::string_view query)
            : ReverseTransaction(cache,cache.token(),view,query) {}
        ReverseTransaction(ReverseCache& cache,ReverseToken token,std::uint64_t view,std::string_view query)
            : cache_(cache),token_(token),view_(view) { valid_=assign(query_,query); }
        ReverseTransaction(ReverseTransaction const&)=delete;
        auto operator=(ReverseTransaction const&) -> ReverseTransaction& = delete;
        // Answers must already be authenticated and parsed by the resolver.
        // `fresh` is false for optimistic stale cache responses: they can
        // participate in consistency checks but never create a mapping.
        auto stage(AddressAnswer const& answer,bool fresh,std::uint64_t started_ms) noexcept -> bool {
            if (!valid_ || finished_ || stages_==batches_.size()) { valid_=false; return false; }
            auto& batch=batches_[stages_++];
            if (answer.chain.empty() || !equal_name(answer.chain.front(),query_.view()) ||
                !equal_name(answer.chain.back(),answer.canonical_name) ||
                !ReverseCache::name_valid(answer.canonical_name)) {
                valid_=false; return false;
            }
            if (canonical_set_ && !equal_name(canonical_.view(),answer.canonical_name)) { valid_=false; return false; }
            if (!canonical_set_) { (void)assign(canonical_,answer.canonical_name); canonical_set_=true; }
            for (auto address:answer.addresses)
                if (!ReverseCache::canonical(address)) { valid_=false; return false; }
            if (!fresh || !answer.ttl || !*answer.ttl || answer.addresses.empty()) return true;
            auto duration=std::uint64_t(*answer.ttl)*1000;
            batch.started=started_ms;
            batch.expires=started_ms>std::numeric_limits<std::uint64_t>::max()-duration ?
                std::numeric_limits<std::uint64_t>::max() : started_ms+duration;
            batch.count=answer.addresses.size();
            if (batch.count>batch.small.size()) {
                try { batch.large=std::make_unique_for_overwrite<Address[]>(batch.count); }
                catch (std::bad_alloc const&) { valid_=false; return false; }
            }
            std::ranges::copy(answer.addresses,batch.large ? batch.large.get() : batch.small.data());
            return true;
        }
        // `accepted` is true only after all family consistency, cancellation,
        // and validation checks have succeeded. It is one-shot.
        [[nodiscard]] auto finish(bool accepted,std::uint64_t now_ms) -> ReverseCommit {
            if (finished_) return ReverseCommit::invalid;
            finished_=true;
            if (!accepted) return ReverseCommit::empty;
            if (!valid_) return ReverseCommit::invalid;
            for (auto const& batch:batches_) if (batch.count && now_ms<batch.started) return ReverseCommit::invalid;
            bool published=false;
            for (auto const& batch:batches_) {
                if (!batch.count || batch.expires<=now_ms) continue;
                auto remaining=(batch.expires-now_ms)/1000;
                if (!remaining) continue;
                auto status=cache_.record(view_,query_.view(),batch.addresses(),
                                          static_cast<std::uint32_t>(remaining),now_ms,token_);
                if (status==ReverseRecord::stale) return ReverseCommit::stale;
                if (status==ReverseRecord::unavailable) return ReverseCommit::unavailable;
                if (status==ReverseRecord::invalid) return ReverseCommit::invalid;
                published|=status==ReverseRecord::stored;
            }
            return published ? ReverseCommit::published : ReverseCommit::empty;
        }
    };
}
