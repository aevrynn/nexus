export module shadowsocks.udp_common;
import std;

export namespace shadowsocks::udp_detail {
    [[nodiscard]] constexpr auto id_to_u64(std::array<std::uint8_t,8> id) noexcept -> std::uint64_t {
        return std::bit_cast<std::uint64_t>(id);
    }
    [[nodiscard]] constexpr auto u64_to_id(std::uint64_t id) noexcept -> std::array<std::uint8_t,8> {
        return std::bit_cast<std::array<std::uint8_t,8>>(id);
    }
    [[nodiscard]] constexpr auto hash_u64(std::uint64_t x) noexcept -> std::size_t {
        x^=x>>30; x*=0xbf58476d1ce4e5b9ULL;
        x^=x>>27; x*=0x94d049bb133111ebULL;
        x^=x>>31;
        return static_cast<std::size_t>(x);
    }

    // Flat open-addressed uint64_t set with backward-shift erase (zero per-key node mallocs).
    class FlatU64Set {
        std::vector<std::uint64_t> table_;
        std::size_t size_=0;
        bool has_zero_=false;
        auto rehash(std::size_t cap) -> void {
            std::vector<std::uint64_t> next(cap,0);
            std::size_t const mask=cap-1;
            for (auto k:table_) {
                if (!k) continue;
                auto pos=hash_u64(k)&mask;
                while (next[pos]) pos=(pos+1)&mask;
                next[pos]=k;
            }
            table_.swap(next);
        }
    public:
        [[nodiscard]] auto size() const noexcept -> std::size_t { return size_; }
        [[nodiscard]] auto contains(std::uint64_t k) const noexcept -> bool {
            if (!k) return has_zero_;
            if (table_.empty()) return false;
            std::size_t const mask=table_.size()-1;
            auto pos=hash_u64(k)&mask;
            for (;;) {
                auto cur=table_[pos];
                if (cur==k) return true;
                if (!cur) return false;
                pos=(pos+1)&mask;
            }
        }
        auto insert(std::uint64_t k) -> bool {
            if (!k) { if (has_zero_) return false; has_zero_=true; ++size_; return true; }
            if (table_.empty()) rehash(32);
            else if ((size_+1)*2>table_.size()) rehash(table_.size()*2);
            std::size_t const mask=table_.size()-1;
            auto pos=hash_u64(k)&mask;
            for (;;) {
                auto cur=table_[pos];
                if (cur==k) return false;
                if (!cur) { table_[pos]=k; ++size_; return true; }
                pos=(pos+1)&mask;
            }
        }
        auto erase(std::uint64_t k) noexcept -> bool {
            if (!k) { if (!has_zero_) return false; has_zero_=false; --size_; return true; }
            if (table_.empty()) return false;
            std::size_t const mask=table_.size()-1;
            auto pos=hash_u64(k)&mask;
            for (;;) {
                auto cur=table_[pos];
                if (!cur) return false;
                if (cur==k) break;
                pos=(pos+1)&mask;
            }
            --size_;
            std::size_t hole=pos;
            for (;;) {
                std::size_t cur_pos=(hole+1)&mask;
                for (;;) {
                    auto cur=table_[cur_pos];
                    if (!cur) { table_[hole]=0; return true; }
                    auto ideal=hash_u64(cur)&mask;
                    if (((hole-ideal)&mask)<((cur_pos-ideal)&mask)) {
                        table_[hole]=cur;
                        hole=cur_pos;
                        break;
                    }
                    cur_pos=(cur_pos+1)&mask;
                }
            }
        }
        auto swap(FlatU64Set& other) noexcept -> void {
            table_.swap(other.table_); std::swap(size_,other.size_); std::swap(has_zero_,other.has_zero_);
        }
    };

    // Pointer-stable chunked intrusive LRU/FIFO table keyed by uint64_t with
    // O(1) flat open-addressed lookup and backward-shift deletion (supports
    // non-movable entries like UdpReplayWindow and net::UdpDialSockets).
    template<class Entry>
    class IntrusiveU64Table {
    public:
        static constexpr std::uint32_t kNull=std::numeric_limits<std::uint32_t>::max();
    private:
        struct Node {
            std::optional<Entry> value;
            std::uint64_t key=0;
            std::uint32_t prev=kNull,next=kNull;
        };
        // A replay window alone is 1 KiB. Size slabs by entry weight so a
        // single session does not reserve 64 full windows and AEAD contexts.
        // Defer sizeof(Node) until access. Instantiating optional<Entry> while
        // Entry's enclosing class is incomplete can cache incorrect traits.
        static consteval auto block_size() noexcept -> std::size_t {
            return std::bit_floor(std::clamp<std::size_t>(16384/sizeof(Node),1,64));
        }
        std::vector<std::unique_ptr<Node[]>> blocks_;
        std::vector<std::uint32_t> buckets_;
        std::size_t bucket_mask_=0,size_=0,next_alloc_=0;
        std::uint32_t head_=kNull,tail_=kNull,free_head_=kNull;

        [[nodiscard]] auto node(std::uint32_t idx) noexcept -> Node& { return blocks_[idx/block_size()][idx%block_size()]; }
        [[nodiscard]] auto node(std::uint32_t idx) const noexcept -> Node const& { return blocks_[idx/block_size()][idx%block_size()]; }

        auto ensure_buckets(std::size_t target) -> void {
            if (!buckets_.empty() && target*2<=buckets_.size()) return;
            std::size_t cap=buckets_.empty() ? 16 : buckets_.size();
            while (cap<target*2) cap<<=1;
            std::vector<std::uint32_t> next(cap,kNull);
            std::size_t const mask=cap-1;
            for (std::uint32_t cur=head_;cur!=kNull;cur=node(cur).next) {
                auto pos=hash_u64(node(cur).key)&mask;
                while (next[pos]!=kNull) pos=(pos+1)&mask;
                next[pos]=cur;
            }
            buckets_.swap(next);
            bucket_mask_=mask;
        }
        auto insert_bucket(std::uint64_t key,std::uint32_t idx) noexcept -> void {
            auto pos=hash_u64(key)&bucket_mask_;
            while (buckets_[pos]!=kNull) pos=(pos+1)&bucket_mask_;
            buckets_[pos]=idx;
        }
        auto erase_bucket(std::uint64_t key,std::uint32_t idx) noexcept -> void {
            if (buckets_.empty()) return;
            auto pos=hash_u64(key)&bucket_mask_;
            for (;;) {
                auto cur=buckets_[pos];
                if (cur==kNull) return;
                if (cur==idx) break;
                pos=(pos+1)&bucket_mask_;
            }
            std::size_t hole=pos;
            for (;;) {
                std::size_t cur_pos=(hole+1)&bucket_mask_;
                for (;;) {
                    auto cur=buckets_[cur_pos];
                    if (cur==kNull) { buckets_[hole]=kNull; return; }
                    auto ideal=hash_u64(node(cur).key)&bucket_mask_;
                    if (((hole-ideal)&bucket_mask_)<((cur_pos-ideal)&bucket_mask_)) {
                        buckets_[hole]=cur;
                        hole=cur_pos;
                        break;
                    }
                    cur_pos=(cur_pos+1)&bucket_mask_;
                }
            }
        }
        auto unlink(std::uint32_t idx) noexcept -> void {
            auto& n=node(idx);
            if (n.prev!=kNull) node(n.prev).next=n.next; else head_=n.next;
            if (n.next!=kNull) node(n.next).prev=n.prev; else tail_=n.prev;
            n.prev=n.next=kNull;
        }
        auto link_front(std::uint32_t idx) noexcept -> void {
            auto& n=node(idx);
            n.prev=kNull; n.next=head_;
            if (head_!=kNull) node(head_).prev=idx; else tail_=idx;
            head_=idx;
        }
        auto link_back(std::uint32_t idx) noexcept -> void {
            auto& n=node(idx);
            n.next=kNull; n.prev=tail_;
            if (tail_!=kNull) node(tail_).next=idx; else head_=idx;
            tail_=idx;
        }
        auto alloc_slot() -> std::uint32_t {
            if (free_head_!=kNull) {
                auto idx=free_head_;
                free_head_=node(idx).next;
                node(idx).next=kNull;
                return idx;
            }
            if (next_alloc_%block_size()==0) blocks_.push_back(std::make_unique_for_overwrite<Node[]>(block_size()));
            return static_cast<std::uint32_t>(next_alloc_++);
        }
    public:
        IntrusiveU64Table()=default;
        IntrusiveU64Table(IntrusiveU64Table const&)=delete;
        auto operator=(IntrusiveU64Table const&) -> IntrusiveU64Table& = delete;

        [[nodiscard]] auto size() const noexcept -> std::size_t { return size_; }
        [[nodiscard]] auto empty() const noexcept -> bool { return size_==0; }
        [[nodiscard]] auto head() const noexcept -> std::uint32_t { return head_; }
        [[nodiscard]] auto tail() const noexcept -> std::uint32_t { return tail_; }
        [[nodiscard]] auto next_of(std::uint32_t idx) const noexcept -> std::uint32_t { return node(idx).next; }
        [[nodiscard]] auto prev_of(std::uint32_t idx) const noexcept -> std::uint32_t { return node(idx).prev; }
        [[nodiscard]] auto key_of(std::uint32_t idx) const noexcept -> std::uint64_t { return node(idx).key; }
        [[nodiscard]] auto at(std::uint32_t idx) noexcept -> Entry& { return *node(idx).value; }
        [[nodiscard]] auto at(std::uint32_t idx) const noexcept -> Entry const& { return *node(idx).value; }

        [[nodiscard]] auto find(std::uint64_t key) const noexcept -> std::optional<std::uint32_t> {
            if (buckets_.empty() || !size_) return std::nullopt;
            auto pos=hash_u64(key)&bucket_mask_;
            for (;;) {
                auto cur=buckets_[pos];
                if (cur==kNull) return std::nullopt;
                if (node(cur).key==key && node(cur).value) return cur;
                pos=(pos+1)&bucket_mask_;
            }
        }
        template<class... Args>
        auto emplace_front(std::uint64_t key,Args&&... args) -> std::uint32_t {
            ensure_buckets(size_+1);
            auto idx=alloc_slot();
            auto& n=node(idx);
            try { n.value.emplace(std::forward<Args>(args)...); }
            catch (...) { n.next=free_head_; free_head_=idx; throw; }
            n.key=key;
            link_front(idx);
            insert_bucket(key,idx);
            ++size_;
            return idx;
        }
        template<class... Args>
        auto emplace_back(std::uint64_t key,Args&&... args) -> std::uint32_t {
            ensure_buckets(size_+1);
            auto idx=alloc_slot();
            auto& n=node(idx);
            try { n.value.emplace(std::forward<Args>(args)...); }
            catch (...) { n.next=free_head_; free_head_=idx; throw; }
            n.key=key;
            link_back(idx);
            insert_bucket(key,idx);
            ++size_;
            return idx;
        }
        auto promote(std::uint32_t idx) noexcept -> void {
            if (idx==head_) return;
            unlink(idx);
            link_front(idx);
        }
        auto move_before(std::uint32_t idx,std::uint32_t target) noexcept -> void {
            if (idx==target) return;
            unlink(idx);
            if (target==head_) { link_front(idx); return; }
            auto& n=node(idx);
            auto p=node(target).prev;
            n.prev=p; n.next=target;
            node(p).next=idx;
            node(target).prev=idx;
        }
        auto erase(std::uint32_t idx) noexcept -> void {
            auto& n=node(idx);
            if (!n.value) return;
            unlink(idx);
            erase_bucket(n.key,idx);
            n.value.reset();
            n.next=free_head_;
            free_head_=idx;
            --size_;
        }
        auto clear() noexcept -> void {
            for (std::uint32_t cur=head_;cur!=kNull;) {
                auto next=node(cur).next;
                node(cur).value.reset();
                cur=next;
            }
            blocks_.clear(); buckets_.clear();
            bucket_mask_=size_=next_alloc_=0;
            head_=tail_=free_head_=kNull;
        }
        auto swap(IntrusiveU64Table& other) noexcept -> void {
            blocks_.swap(other.blocks_); buckets_.swap(other.buckets_);
            std::swap(bucket_mask_,other.bucket_mask_); std::swap(size_,other.size_);
            std::swap(next_alloc_,other.next_alloc_); std::swap(head_,other.head_);
            std::swap(tail_,other.tail_); std::swap(free_head_,other.free_head_);
        }
    };
}
