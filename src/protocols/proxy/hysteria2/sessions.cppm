export module hysteria2.sessions;
import std;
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
        struct Entry {
            std::uint32_t id=0;
            std::uint64_t generation=0;
            UdpClock::time_point touched{};
            bool active=false;
        };
        using Storage=std::conditional_t<kDynamic,std::vector<Entry>,std::array<Entry,Capacity ? Capacity : 1>>;
        Storage entries_{};
        [[no_unique_address]] std::conditional_t<kDynamic,std::vector<std::uint32_t>,std::monostate> free_slots_{};
        [[no_unique_address]] std::conditional_t<kDynamic,containers::FlatIdMap<std::uint32_t,std::uint32_t>,std::monostate> id_to_slot_{};
        std::chrono::milliseconds idle_;
        std::uint64_t next_=1;
        std::size_t size_=0;
        std::optional<UdpClock::time_point> observed_;
        auto observe(UdpClock::time_point now) noexcept -> bool {
            if (observed_ && now<*observed_) return false;
            observed_=now; return true;
        }
        auto deactivate(std::uint32_t slot) noexcept -> void {
            auto id=entries_[slot].id;
            entries_[slot].active=false;
            --size_;
            if constexpr (kDynamic) {
                id_to_slot_.erase(id);
                try { free_slots_.push_back(slot); } catch (...) {}
            }
        }
    public:
        explicit UdpSessions(std::chrono::milliseconds idle=std::chrono::minutes(5)) : idle_(idle) {
            if (idle.count()<1 || idle>std::chrono::hours(24)) throw std::invalid_argument("invalid Hy2 UDP session timeout");
        }
        UdpSessions(UdpSessions const&)=delete;
        auto operator=(UdpSessions const&) -> UdpSessions& = delete;
        auto valid(UdpSessionHandle handle) const noexcept -> bool {
            return handle.slot<entries_.size() && handle.generation && entries_[handle.slot].active &&
                entries_[handle.slot].generation==handle.generation;
        }
        auto live(UdpSessionHandle handle,UdpClock::time_point now) const noexcept -> bool {
            return valid(handle) && now>=entries_[handle.slot].touched && now-entries_[handle.slot].touched<idle_;
        }
        auto id(UdpSessionHandle handle) const noexcept -> std::optional<std::uint32_t> {
            return valid(handle) ? std::optional(entries_[handle.slot].id) : std::nullopt;
        }
        auto acquire(std::uint32_t id,UdpClock::time_point now) noexcept -> std::expected<UdpAdmission,UdpSessionError> {
            if (!observe(now)) return std::unexpected(UdpSessionError::clock);
            if constexpr (kDynamic) {
                if (auto it=id_to_slot_.find(id); it!=id_to_slot_.end()) {
                    auto slot=it->second;
                    auto& entry=entries_[slot];
                    UdpSessionHandle handle{slot,entry.generation};
                    if (!live(handle,now)) return std::unexpected(UdpSessionError::expired);
                    entry.touched=now; return UdpAdmission{handle,false};
                }
                if (!next_) return std::unexpected(UdpSessionError::exhausted);
                std::uint32_t slot=0;
                bool reused=false;
                try {
                    id_to_slot_.prepare_insert();
                    if (!free_slots_.empty()) {
                        slot=free_slots_.back();
                        reused=true;
                    } else {
                        if (entries_.size()>=std::numeric_limits<std::uint32_t>::max())
                            return std::unexpected(UdpSessionError::exhausted);
                        slot=static_cast<std::uint32_t>(entries_.size());
                        entries_.emplace_back();
                    }
                    if (reused) free_slots_.pop_back();
                    auto generation=next_++;
                    entries_[slot]={id,generation,now,true};
                    id_to_slot_.emplace(id,slot);
                    ++size_;
                    return UdpAdmission{{slot,generation},true};
                } catch (...) {
                    return std::unexpected(UdpSessionError::full);
                }
            } else {
                for (std::size_t i=0;i<entries_.size();++i) {
                    auto& entry=entries_[i];
                    if (!entry.active || entry.id!=id) continue;
                    UdpSessionHandle handle{static_cast<std::uint32_t>(i),entry.generation};
                    if (!live(handle,now)) return std::unexpected(UdpSessionError::expired);
                    entry.touched=now; return UdpAdmission{handle,false};
                }
                if (size_==entries_.size()) return std::unexpected(UdpSessionError::full);
                if (!next_) return std::unexpected(UdpSessionError::exhausted);
                for (std::size_t i=0;i<entries_.size();++i) if (!entries_[i].active) {
                    auto generation=next_++;
                    entries_[i]={id,generation,now,true}; ++size_;
                    return UdpAdmission{{static_cast<std::uint32_t>(i),generation},true};
                }
                return std::unexpected(UdpSessionError::full);
            }
        }
        auto touch(UdpSessionHandle handle,UdpClock::time_point now) noexcept -> bool {
            if (!observe(now) || !live(handle,now)) return false;
            entries_[handle.slot].touched=now; return true;
        }
        auto release(UdpSessionHandle handle) noexcept -> bool {
            if (!valid(handle)) return false;
            deactivate(handle.slot); return true;
        }
        template<class Expired>
        auto expire(UdpClock::time_point now,Expired&& expired) -> std::size_t {
            if (!observe(now)) return 0;
            if (!size_) return 0;
            std::size_t removed=0,seen=0,target=size_;
            for (std::size_t i=0;i<entries_.size() && seen<target;++i) {
                auto& entry=entries_[i];
                if (!entry.active) continue;
                ++seen;
                if (now<entry.touched || now-entry.touched<idle_) continue;
                auto handle=UdpSessionHandle{static_cast<std::uint32_t>(i),entry.generation}; auto id=entry.id;
                deactivate(static_cast<std::uint32_t>(i)); ++removed; expired(handle,id);
            }
            return removed;
        }
        template<class Closed>
        auto close(Closed&& closed) -> void {
            if (!size_) return;
            for (std::size_t i=0;i<entries_.size() && size_;++i) if (entries_[i].active) {
                auto handle=UdpSessionHandle{static_cast<std::uint32_t>(i),entries_[i].generation}; auto id=entries_[i].id;
                deactivate(static_cast<std::uint32_t>(i)); closed(handle,id);
            }
        }
        auto size() const noexcept -> std::size_t { return size_; }
        auto find(std::uint32_t id,UdpClock::time_point now) const noexcept -> std::optional<UdpSessionHandle> {
            if (!size_ || (observed_ && now<*observed_)) return {};
            if constexpr (kDynamic) {
                auto it=id_to_slot_.find(id);
                if (it==id_to_slot_.end()) return {};
                auto slot=it->second;
                UdpSessionHandle handle{slot,entries_[slot].generation};
                return live(handle,now) ? std::optional{handle} : std::nullopt;
            } else {
                for (std::size_t i=0;i<Capacity;++i) if (entries_[i].active && entries_[i].id==id) {
                    UdpSessionHandle handle{static_cast<std::uint32_t>(i),entries_[i].generation};if(live(handle,now))return handle;
                }return {};
            }
        }
        auto expiry() const noexcept -> std::optional<UdpClock::time_point> {
            if (!size_) return {};
            std::optional<UdpClock::time_point> result;
            std::size_t seen=0;
            for(auto const& entry:entries_)if(entry.active){
                auto value=entry.touched>UdpClock::time_point::max()-idle_ ? UdpClock::time_point::max() : entry.touched+idle_;
                if(!result || value<*result)result=value;
                if(++seen==size_) break;
            }return result;
        }
    };
}

