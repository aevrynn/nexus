export module hysteria2.sessions;
import std;
import containers.swiss_group;
import containers.flat_id_map;

export namespace hysteria2 {
    using UdpClock=std::chrono::steady_clock;
    struct UdpSessionHandle {
        std::uint32_t slot=0;
        std::uint64_t generation=0;
        auto operator==(UdpSessionHandle const&) const noexcept -> bool = default;
    };
    struct UdpAdmission { UdpSessionHandle handle; bool created=false; };
    enum class UdpSessionError { full,expired,exhausted,clock };
    // One QUIC connection owns a separate table. An expired ID is admitted as
    // a new generation only after expire() reports the old binding to its
    // owner. Callbacks release external UDP ports; they must not reenter this
    // table. Wire Session ID 0 is valid. Capacity == 0 is dynamically unbounded.
    template<std::size_t Capacity=64>
    class UdpSessions {
        static_assert(Capacity<=65536);
        static constexpr bool kDynamic=(Capacity==0);
        // One-based links leave zero as the end marker. Inactive entries
        // reuse their bucket link for the free list and have generation zero.
        struct Entry {
            std::uint64_t generation=0;
            UdpClock::time_point touched{};
            std::uint32_t id=0,link=0;
        };
        using Storage=std::conditional_t<kDynamic,std::vector<Entry>,std::array<Entry,Capacity>>;
        using Index=std::conditional_t<kDynamic,containers::FlatIdMap<std::uint32_t,std::uint32_t>,
            std::array<std::uint32_t,Capacity>>;
        Storage entries_{};
        Index index_{};
        std::uint32_t free_=0;
        std::chrono::milliseconds idle_;
        std::uint64_t next_=1;
        std::size_t size_=0;
        std::optional<UdpClock::time_point> observed_;
        // Touching or removing the oldest entry can only move the minimum
        // forward. Its old timestamp still rules out expiry until then.
        mutable UdpClock::time_point oldest_{};
        mutable bool oldest_exact_=false;
        auto refresh(Entry& entry,UdpClock::time_point now) noexcept -> void {
            if (entry.touched==now) return;
            if (size_==1) {oldest_=now;oldest_exact_=true;}
            else if (entry.touched==oldest_) oldest_exact_=false;
            entry.touched=now;
        }
        auto observe(UdpClock::time_point now) noexcept -> bool {
            if (observed_ && now<*observed_) return false;
            observed_=now; return true;
        }
        static auto bucket(std::uint32_t id) noexcept -> std::size_t requires (!kDynamic) {
            return containers::fast_hash_u64(id)%Capacity;
        }
        auto lookup(std::uint32_t id) const noexcept -> std::optional<std::uint32_t> {
            if constexpr (kDynamic) {
                auto it=index_.find(id);
                if (it!=index_.end()) return it->second;
            } else {
                for (auto link=index_[bucket(id)];link;link=entries_[link-1].link)
                    if (entries_[link-1].id==id) return link-1;
            }
            return {};
        }
        auto deactivate(std::uint32_t slot) noexcept -> void {
            auto& entry=entries_[slot];
            if constexpr (kDynamic) index_.erase(entry.id);
            else {
                auto* link=&index_[bucket(entry.id)];
                while (*link!=slot+1) link=&entries_[*link-1].link;
                *link=entry.link;
            }
            if (entry.touched==oldest_) oldest_exact_=false;
            entry.generation=0;
            entry.link=free_;
            free_=slot+1;
            --size_;
        }
    public:
        explicit UdpSessions(std::chrono::milliseconds idle=std::chrono::minutes(5)) : idle_(idle) {
            if (idle.count()<1 || idle>std::chrono::hours(24)) throw std::invalid_argument("invalid Hy2 UDP session timeout");
            if constexpr (!kDynamic) {
                for (std::uint32_t i=Capacity;i;--i) entries_[i-1].link=std::exchange(free_,i);
            }
        }
        UdpSessions(UdpSessions const&)=delete;
        auto operator=(UdpSessions const&) -> UdpSessions& = delete;
        auto valid(UdpSessionHandle handle) const noexcept -> bool {
            return handle.slot<entries_.size() && handle.generation &&
                entries_[handle.slot].generation==handle.generation;
        }
        auto live(UdpSessionHandle handle,UdpClock::time_point now) const noexcept -> bool {
            return valid(handle) && now>=entries_[handle.slot].touched && now-entries_[handle.slot].touched<idle_;
        }
        auto id(UdpSessionHandle handle) const noexcept -> std::optional<std::uint32_t> {
            return valid(handle) ? std::optional(entries_[handle.slot].id) : std::nullopt;
        }
        auto acquire(std::uint32_t id,UdpClock::time_point now,bool allow_create=true) noexcept -> std::expected<UdpAdmission,UdpSessionError> {
            if (!observe(now)) return std::unexpected(UdpSessionError::clock);
            if (auto existing=lookup(id)) {
                auto& entry=entries_[*existing];
                UdpSessionHandle handle{*existing,entry.generation};
                if (!live(handle,now)) return std::unexpected(UdpSessionError::expired);
                refresh(entry,now);
                return UdpAdmission{handle,false};
            }
            if (!allow_create) return std::unexpected(UdpSessionError::expired);
            if (!next_) return std::unexpected(UdpSessionError::exhausted);
            auto slot=free_ ? free_-1 : static_cast<std::uint32_t>(entries_.size());
            std::uint32_t link=0;
            if constexpr (kDynamic) {
                if (!free_ && entries_.size()>=std::numeric_limits<std::uint32_t>::max())
                    return std::unexpected(UdpSessionError::exhausted);
                try {
                    index_.prepare_insert();
                    if (!free_) entries_.emplace_back();
                    index_.emplace(id,slot);
                } catch (...) {
                    if (!free_ && slot<entries_.size()) entries_.pop_back();
                    return std::unexpected(UdpSessionError::full);
                }
            } else {
                if (!free_) return std::unexpected(UdpSessionError::full);
                link=std::exchange(index_[bucket(id)],slot+1);
            }
            free_=entries_[slot].link;
            entries_[slot]={next_++,now,id,link};
            if (!size_) {oldest_=now;oldest_exact_=true;}
            ++size_;
            return UdpAdmission{{slot,entries_[slot].generation},true};
        }
        auto touch(UdpSessionHandle handle,UdpClock::time_point now) noexcept -> bool {
            if (!observe(now) || !live(handle,now)) return false;
            refresh(entries_[handle.slot],now); return true;
        }
        auto release(UdpSessionHandle handle) noexcept -> bool {
            if (!valid(handle)) return false;
            deactivate(handle.slot); return true;
        }
        template<class Expired>
        auto expire(UdpClock::time_point now,Expired&& expired) -> std::optional<std::size_t> {
            if (!observe(now)) return std::nullopt;
            if (!size_ || now-oldest_<idle_) return 0;
            auto oldest=UdpClock::time_point::max();
            std::size_t removed=0,seen=0,target=size_;
            for (std::size_t i=0;i<entries_.size() && seen<target;++i) {
                auto& entry=entries_[i];
                if (!entry.generation) continue;
                ++seen;
                if (now-entry.touched<idle_) {
                    oldest=std::min(oldest,entry.touched);
                    continue;
                }
                auto handle=UdpSessionHandle{static_cast<std::uint32_t>(i),entry.generation}; auto id=entry.id;
                deactivate(static_cast<std::uint32_t>(i)); ++removed; expired(handle,id);
            }
            oldest_=oldest;oldest_exact_=true;
            return removed;
        }
        template<class Closed>
        auto close(Closed&& closed) -> void {
            if (!size_) return;
            for (std::size_t i=0;i<entries_.size() && size_;++i) if (entries_[i].generation) {
                auto handle=UdpSessionHandle{static_cast<std::uint32_t>(i),entries_[i].generation}; auto id=entries_[i].id;
                deactivate(static_cast<std::uint32_t>(i)); closed(handle,id);
            }
        }
        auto size() const noexcept -> std::size_t { return size_; }
        auto find(std::uint32_t id,UdpClock::time_point now) const noexcept -> std::optional<UdpSessionHandle> {
            if (!size_ || (observed_ && now<*observed_)) return {};
            auto slot=lookup(id);
            if (!slot) return {};
            UdpSessionHandle handle{*slot,entries_[*slot].generation};
            return live(handle,now) ? std::optional{handle} : std::nullopt;
        }
        auto expiry() const noexcept -> std::optional<UdpClock::time_point> {
            if (!size_) return {};
            if (!oldest_exact_) {
                oldest_=UdpClock::time_point::max();
                std::size_t seen=0;
                for (auto const& entry:entries_) if (entry.generation) {
                    oldest_=std::min(oldest_,entry.touched);
                    if (++seen==size_) break;
                }
                oldest_exact_=true;
            }
            auto limit=UdpClock::time_point::max();
            return oldest_>limit-idle_ ? limit : oldest_+idle_;
        }
    };
}

