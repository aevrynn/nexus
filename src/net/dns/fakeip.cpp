module dns.fakeip;
import std;
import containers.swiss_group;
import utility;
namespace dns {
    namespace {
        auto canonicalize_to(std::string_view input,std::array<char,255>& storage) noexcept
            -> std::optional<std::string_view> {
            if (input.ends_with('.')) input.remove_suffix(1);
            if (input.empty() || input.size()>253) return {};
            std::size_t out=0, label=0;
            for (unsigned char c:input) {
                if (c=='.') { if (!label || label>63) return {}; label=0; storage[out++]='.'; continue; }
                if (!((c>='a' && c<='z') || (c>='A' && c<='Z') || (c>='0' && c<='9') || c=='-' || c=='_')) return {};
                ++label;
                storage[out++]=c>='A' && c<='Z' ? static_cast<char>(c+('a'-'A')) : static_cast<char>(c);
            }
            if (!label || label>63) return {};
            return std::string_view(storage.data(),out);
        }

        template<class HashFn>
        auto table_insert(std::vector<std::uint32_t>& table, std::uint32_t empty_val,
                          std::uint32_t idx, HashFn&& hash_of) noexcept -> void {
            auto const mask=table.size()-1;
            auto slot=hash_of(idx)&mask;
            while (table[slot]!=empty_val) {
                if (table[slot]==idx) return;
                slot=(slot+1)&mask;
            }
            table[slot]=idx;
        }

        template<class HashFn>
        auto table_erase(std::vector<std::uint32_t>& table, std::uint32_t empty_val,
                         std::uint32_t idx, HashFn&& hash_of) noexcept -> void {
            if (table.empty()) return;
            auto const mask=table.size()-1;
            auto slot=hash_of(idx)&mask;
            while (table[slot]!=empty_val && table[slot]!=idx) slot=(slot+1)&mask;
            if (table[slot]==empty_val) return;
            auto hole=slot;
            for (;;) {
                slot=(slot+1)&mask;
                auto moved=table[slot];
                if (moved==empty_val) { table[hole]=empty_val; return; }
                auto home=hash_of(moved)&mask;
                if (((hole-home)&mask)<((slot-home)&mask)) {
                    table[hole]=moved;
                    hole=slot;
                }
            }
        }
    }
    auto FakeIpPool::forward_hash(std::uint64_t view,std::string_view domain) const noexcept -> std::size_t {
        utility::SipHash24 h(hash_key_[0], hash_key_[1]);
        h.mix(view);
        h.mix_bytes(domain);
        return static_cast<std::size_t>(h.finish());
    }
    auto FakeIpPool::offset_hash(std::uint32_t offset) noexcept -> std::size_t {
        return static_cast<std::size_t>(containers::fast_hash_u64(offset));
    }
    auto FakeIpPool::domain_find(std::uint64_t view,std::string_view domain) const noexcept
        -> std::optional<std::uint32_t> {
        if (domain_index_.empty()) return std::nullopt;
        auto const mask=domain_index_.size()-1;
        auto slot=forward_hash(view,domain)&mask;
        for (;;) {
            auto idx=domain_index_[slot];
            if (idx==empty_slot) return std::nullopt;
            auto const& e=entries_[idx];
            if (e.view==view && e.domain==domain) return idx;
            slot=(slot+1)&mask;
        }
    }
    auto FakeIpPool::offset_find(std::uint32_t offset) const noexcept -> std::optional<std::uint32_t> {
        if (offset_index_.empty()) return std::nullopt;
        auto const mask=offset_index_.size()-1;
        auto slot=offset_hash(offset)&mask;
        for (;;) {
            auto idx=offset_index_[slot];
            if (idx==empty_slot) return std::nullopt;
            if (entries_[idx].offset==offset) return idx;
            slot=(slot+1)&mask;
        }
    }
    auto FakeIpPool::ensure_index_capacity(std::size_t desired) -> void {
        auto need_cap=std::bit_ceil(std::max<std::size_t>(64,(desired*10+6)/7));
        if (domain_index_.empty() || desired*10>=domain_index_.size()*7) {
            std::vector<std::uint32_t> next(need_cap,empty_slot);
            for (std::uint32_t i=0;i<entries_.size();++i) {
                if (!entries_[i].generation) continue;
                table_insert(next,empty_slot,i,[&](std::uint32_t idx) noexcept {
                    return forward_hash(entries_[idx].view,entries_[idx].domain);
                });
            }
            domain_index_.swap(next);
        }
        if (offset_index_.empty() || desired*10>=offset_index_.size()*7) {
            std::vector<std::uint32_t> next(need_cap,empty_slot);
            for (std::uint32_t i=0;i<entries_.size();++i) {
                if (!entries_[i].generation) continue;
                table_insert(next,empty_slot,i,[&](std::uint32_t idx) noexcept {
                    return offset_hash(entries_[idx].offset);
                });
            }
            offset_index_.swap(next);
        }
    }
    auto FakeIpPool::domain_insert(std::uint32_t entry_idx) noexcept -> void {
        table_insert(domain_index_,empty_slot,entry_idx,[&](std::uint32_t idx) noexcept {
            return forward_hash(entries_[idx].view,entries_[idx].domain);
        });
    }
    auto FakeIpPool::domain_erase(std::uint32_t entry_idx) noexcept -> void {
        table_erase(domain_index_,empty_slot,entry_idx,[&](std::uint32_t idx) noexcept {
            return forward_hash(entries_[idx].view,entries_[idx].domain);
        });
    }
    auto FakeIpPool::offset_insert(std::uint32_t entry_idx) noexcept -> void {
        table_insert(offset_index_,empty_slot,entry_idx,[&](std::uint32_t idx) noexcept {
            return offset_hash(entries_[idx].offset);
        });
    }
    auto FakeIpPool::offset_erase(std::uint32_t entry_idx) noexcept -> void {
        table_erase(offset_index_,empty_slot,entry_idx,[&](std::uint32_t idx) noexcept {
            return offset_hash(entries_[idx].offset);
        });
    }
    auto FakeIpPool::next_gen() noexcept -> std::uint64_t {
        auto generation=next_generation_;
        if (generation==std::numeric_limits<std::uint64_t>::max()) generation_exhausted_=true;
        else ++next_generation_;
        return generation;
    }
    FakeIpPool::FakeIpPool(std::uint32_t first,std::uint32_t capacity,std::chrono::seconds ttl,std::chrono::seconds grace)
        : first_(first),capacity_(capacity),ttl_(ttl),grace_(grace) {
        auto mix64=[](std::uint64_t x) noexcept {
            x=(x^(x>>30))*0xbf58476d1ce4e5b9ull;
            x=(x^(x>>27))*0x94d049bb133111ebull;
            return x^(x>>31);
        };
        auto t=static_cast<std::uint64_t>(Clock::now().time_since_epoch().count());
        hash_key_={mix64(t^reinterpret_cast<std::uintptr_t>(this)),mix64(t^0x9e3779b97f4a7c15ull)};
        try {
            std::random_device rd;
            hash_key_[0]^=(static_cast<std::uint64_t>(rd())<<32)|rd();
            hash_key_[1]^=(static_cast<std::uint64_t>(rd())<<32)|rd();
        } catch (...) {}
    }
    auto FakeIpPool::create(std::uint32_t first,std::uint32_t last,std::chrono::seconds ttl,std::chrono::seconds grace)
        -> std::expected<std::unique_ptr<FakeIpPool>,FakeIpError> {
        if (last<first || static_cast<std::uint64_t>(last)-first+1>(1ull<<24) || ttl.count()<=0 || grace.count()<0 ||
            ttl.count()>std::chrono::seconds::max().count()-grace.count()) return std::unexpected(FakeIpError::invalid_config);
        // Avoid overflowing steady_clock duration conversion or time addition.
        auto max_seconds=std::chrono::duration_cast<std::chrono::seconds>(Clock::duration::max()).count();
        if (ttl.count()+grace.count()>max_seconds) return std::unexpected(FakeIpError::invalid_config);
        return std::unique_ptr<FakeIpPool>(new FakeIpPool(first,static_cast<std::uint32_t>(static_cast<std::uint64_t>(last)-first+1),ttl,grace));
    }
    auto FakeIpPool::advance(Clock::time_point now) noexcept -> bool {
        if (last_ && now<*last_) return false;
        last_=now; return true;
    }
    auto FakeIpPool::restore(std::uint32_t address,std::uint64_t view,std::string_view domain) -> bool {
        if (!contains(address)) return false;
        std::array<char,255> canonical_buf;
        auto canonical=canonicalize_to(domain,canonical_buf);
        if (!canonical) return false;
        auto offset=static_cast<std::uint32_t>(address-first_);
        if (offset_find(offset) || domain_find(view,*canonical)) return false;
        std::string owned(*canonical);
        ensure_index_capacity(active_count_+1);
        std::uint32_t slot=0;
        if (free_head_!=empty_slot) {
            slot=free_head_;
            free_head_=entries_[slot].next_free;
        } else {
            if (entries_.size()>=capacity_) return false;
            if (entries_.size()==entries_.capacity())
                entries_.reserve(std::min<std::size_t>(capacity_,std::max<std::size_t>(64,entries_.capacity()*2)));
            slot=static_cast<std::uint32_t>(entries_.size());
            entries_.emplace_back();
        }
        entries_[slot]=Entry{std::move(owned),view,1,{},0,offset,empty_slot};
        if (next_generation_==1) next_generation_=2;
        domain_insert(slot);
        offset_insert(slot);
        ++active_count_;
        return true;
    }
    auto FakeIpPool::publish(std::string_view domain,std::uint64_t view,Clock::time_point now)
        -> std::expected<FakeIpLease,FakeIpError> {
        std::array<char,255> canonical_buf;
        auto canonical=canonicalize_to(domain,canonical_buf);
        if (!canonical) return std::unexpected(FakeIpError::invalid_name);
        if (!advance(now)) return std::unexpected(FakeIpError::time_reversed);
        auto duration=std::chrono::duration_cast<Clock::duration>(ttl_+grace_);
        if (now>Clock::time_point::max()-duration) return std::unexpected(FakeIpError::time_overflow);
        auto until=now+duration;
        auto grow_entries=[&] {
            if (entries_.size()==entries_.capacity())
                entries_.reserve(std::min<std::size_t>(capacity_,std::max<std::size_t>(64,entries_.capacity()*2)));
        };
        if (durable_assign_) {
            auto address=durable_assign_(durable_store_,*canonical,view);
            if (!address || !contains(*address)) return std::unexpected(FakeIpError::full);
            auto offset=static_cast<std::uint32_t>(*address-first_);
            if (auto found=offset_find(offset)) {
                auto& entry=entries_[*found];
                if (entry.view==view && entry.domain==*canonical) {
                    entry.reusable=std::max(entry.reusable,until);
                    return FakeIpLease{*address,entry.generation,this};
                }
                if (entry.pins) return std::unexpected(FakeIpError::full);
                if (generation_exhausted_) return std::unexpected(FakeIpError::exhausted);
                if (auto old_dom=domain_find(view,*canonical)) {
                    if (*old_dom!=*found) {
                        if (entries_[*old_dom].pins) return std::unexpected(FakeIpError::full);
                        domain_erase(*old_dom);
                        offset_erase(*old_dom);
                        entries_[*old_dom].generation=0;
                        entries_[*old_dom].domain.clear();
                        entries_[*old_dom].next_free=free_head_;
                        free_head_=*old_dom;
                        --active_count_;
                    }
                }
                std::string owned(*canonical);
                auto generation=next_gen();
                domain_erase(*found);
                entry.domain=std::move(owned);
                entry.view=view;
                entry.generation=generation;
                entry.reusable=until;
                entry.pins=0;
                domain_insert(*found);
                return FakeIpLease{*address,generation,this};
            }
            if (auto old_dom=domain_find(view,*canonical)) {
                if (entries_[*old_dom].pins) return std::unexpected(FakeIpError::full);
                domain_erase(*old_dom);
                offset_erase(*old_dom);
                entries_[*old_dom].generation=0;
                entries_[*old_dom].domain.clear();
                entries_[*old_dom].next_free=free_head_;
                free_head_=*old_dom;
                --active_count_;
            }
            if (generation_exhausted_) return std::unexpected(FakeIpError::exhausted);
            std::string owned(*canonical);
            ensure_index_capacity(active_count_+1);
            std::uint32_t slot=0;
            if (free_head_!=empty_slot) {
                slot=free_head_;
                free_head_=entries_[slot].next_free;
                entries_[slot]=Entry{std::move(owned),view,next_gen(),until,0,offset,empty_slot};
            } else {
                if (entries_.size()>=capacity_) return std::unexpected(FakeIpError::full);
                grow_entries();
                slot=static_cast<std::uint32_t>(entries_.size());
                entries_.push_back(Entry{std::move(owned),view,next_gen(),until,0,offset,empty_slot});
            }
            domain_insert(slot);
            offset_insert(slot);
            ++active_count_;
            return FakeIpLease{*address,entries_[slot].generation,this};
        }
        if (auto found=domain_find(view,*canonical)) {
            auto& e=entries_[*found];
            e.reusable=std::max(e.reusable,until);
            return FakeIpLease{static_cast<std::uint32_t>(first_+e.offset),e.generation,this};
        }
        if (generation_exhausted_) return std::unexpected(FakeIpError::exhausted);
        if (free_head_!=empty_slot) {
            std::string owned(*canonical);
            ensure_index_capacity(active_count_+1);
            auto slot=free_head_;
            free_head_=entries_[slot].next_free;
            auto offset=entries_[slot].offset;
            auto generation=next_gen();
            entries_[slot]=Entry{std::move(owned),view,generation,until,0,offset,empty_slot};
            domain_insert(slot);
            offset_insert(slot);
            ++active_count_;
            return FakeIpLease{static_cast<std::uint32_t>(first_+offset),generation,this};
        }
        while (next_fresh_offset_<capacity_ && offset_find(next_fresh_offset_)) ++next_fresh_offset_;
        if (next_fresh_offset_<capacity_) {
            std::string owned(*canonical);
            ensure_index_capacity(active_count_+1);
            grow_entries();
            auto offset=next_fresh_offset_++;
            auto generation=next_gen();
            auto slot=static_cast<std::uint32_t>(entries_.size());
            entries_.push_back(Entry{std::move(owned),view,generation,until,0,offset,empty_slot});
            domain_insert(slot);
            offset_insert(slot);
            ++active_count_;
            return FakeIpLease{static_cast<std::uint32_t>(first_+offset),generation,this};
        }
        for (std::size_t n=0;n<entries_.size();++n) {
            auto i=(evict_cursor_+n)%entries_.size(); auto& e=entries_[i];
            if (!e.generation || e.pins || now<e.reusable) continue;
            std::string owned(*canonical);
            auto generation=next_gen();
            domain_erase(static_cast<std::uint32_t>(i));
            e.domain=std::move(owned);
            e.view=view;
            e.generation=generation;
            e.reusable=until;
            e.pins=0;
            domain_insert(static_cast<std::uint32_t>(i));
            evict_cursor_=(i+1)%entries_.size();
            return FakeIpLease{static_cast<std::uint32_t>(first_+e.offset),generation,this};
        }
        return std::unexpected(FakeIpError::full);
    }
    auto FakeIpPool::lookup(std::uint32_t address,Clock::time_point now)
        -> std::expected<std::optional<FakeIpMapping>,FakeIpError> {
        if (!advance(now)) return std::unexpected(FakeIpError::time_reversed);
        if (!contains(address)) return std::optional<FakeIpMapping>{};
        auto found=offset_find(static_cast<std::uint32_t>(address-first_));
        if (!found) return std::optional<FakeIpMapping>{};
        auto const& e=entries_[*found];
        return std::optional{FakeIpMapping{{address,e.generation,this},e.domain,e.view}};
    }
    auto FakeIpPool::pin(FakeIpLease lease,Clock::time_point now) -> std::expected<void,FakeIpError> {
        if (!advance(now)) return std::unexpected(FakeIpError::time_reversed);
        if (lease.owner!=this || !contains(lease.address)) return std::unexpected(FakeIpError::stale);
        auto found=offset_find(static_cast<std::uint32_t>(lease.address-first_));
        if (!found) return std::unexpected(FakeIpError::stale);
        auto& e=entries_[*found];
        if (!e.generation || e.generation!=lease.generation) return std::unexpected(FakeIpError::stale);
        if (e.pins==std::numeric_limits<std::size_t>::max()) return std::unexpected(FakeIpError::exhausted);
        ++e.pins; return {};
    }
    auto FakeIpPool::unpin(FakeIpLease lease,Clock::time_point now) -> std::expected<void,FakeIpError> {
        if (!advance(now)) return std::unexpected(FakeIpError::time_reversed);
        if (lease.owner!=this || !contains(lease.address)) return std::unexpected(FakeIpError::stale);
        auto found=offset_find(static_cast<std::uint32_t>(lease.address-first_));
        if (!found) return std::unexpected(FakeIpError::stale);
        auto& e=entries_[*found];
        if (!e.generation || e.generation!=lease.generation) return std::unexpected(FakeIpError::stale);
        if (!e.pins) return std::unexpected(FakeIpError::pinned);
        --e.pins; return {};
    }
    auto FakeIpPool::finish_publication(FakeIpLease lease,Clock::time_point now) -> std::expected<void,FakeIpError> {
        if (!advance(now)) return std::unexpected(FakeIpError::time_reversed);
        if (lease.owner!=this || !contains(lease.address)) return std::unexpected(FakeIpError::stale);
        auto found=offset_find(static_cast<std::uint32_t>(lease.address-first_));
        if (!found) return std::unexpected(FakeIpError::stale);
        auto& e=entries_[*found];
        if (!e.generation || e.generation!=lease.generation) return std::unexpected(FakeIpError::stale);
        if (!e.pins) return std::unexpected(FakeIpError::pinned);
        auto duration=std::chrono::duration_cast<Clock::duration>(ttl_+grace_);
        if (now>Clock::time_point::max()-duration) return std::unexpected(FakeIpError::time_overflow);
        e.reusable=std::max(e.reusable,now+duration);
        --e.pins; return {};
    }
    auto FakeIpPool::flush_unpinned() noexcept -> std::size_t {
        std::size_t flushed=0;
        bool any_pinned=false;
        for (std::size_t i=0;i<entries_.size();++i) {
            auto& e=entries_[i];
            if (!e.generation) continue;
            if (e.pins) { any_pinned=true; continue; }
            auto slot=static_cast<std::uint32_t>(i);
            domain_erase(slot);
            offset_erase(slot);
            e.domain.clear();
            e.domain.shrink_to_fit();
            e.view=0;
            e.generation=0;
            e.reusable={};
            e.next_free=free_head_;
            free_head_=slot;
            --active_count_;
            ++flushed;
        }
        if (!any_pinned) {
            entries_.clear(); entries_.shrink_to_fit();
            domain_index_.clear(); domain_index_.shrink_to_fit();
            offset_index_.clear(); offset_index_.shrink_to_fit();
            active_count_=0;
            next_fresh_offset_=0;
            free_head_=empty_slot;
            evict_cursor_=0;
        }
        return flushed;
    }
}
