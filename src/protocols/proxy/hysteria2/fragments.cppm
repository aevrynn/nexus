export module hysteria2.fragments;
import std;
import containers.ring_queue;
import hysteria2.wire;
import hysteria2.udp;
import hysteria2.sessions;

export namespace hysteria2 {
    // Shared across executors. This accounts for admitted dynamic UDP payload
    // storage, including both old and new buffers during a growth operation.
    class UdpMemoryBudget {
        std::atomic<std::size_t> used_{0};
        std::size_t const limit_;
    public:
        explicit UdpMemoryBudget(std::size_t limit) noexcept :limit_(limit) {}
        UdpMemoryBudget(UdpMemoryBudget const&)=delete;
        auto operator=(UdpMemoryBudget const&) -> UdpMemoryBudget& = delete;
        [[nodiscard]] auto acquire(std::size_t size) noexcept -> bool {
            auto used=used_.load(std::memory_order_relaxed);
            for (;;) {
                if (size>limit_ || used>limit_-size) return false;
                if (used_.compare_exchange_weak(used,used+size,std::memory_order_acquire,std::memory_order_relaxed)) return true;
            }
        }
        auto release(std::size_t size) noexcept -> void {used_.fetch_sub(size,std::memory_order_release);}
        [[nodiscard]] auto used() const noexcept -> std::size_t {return used_.load(std::memory_order_acquire);}
        [[nodiscard]] auto limit() const noexcept -> std::size_t {return limit_;}
    };
    inline auto default_udp_memory_budget() noexcept -> UdpMemoryBudget& {
        static UdpMemoryBudget budget(32*1024*1024);return budget;
    }
    enum class ReassemblyStatus { incomplete,accepted,duplicate,expired,malformed,too_large,full,backpressure,session,clock,allocation_failed,closed };
    struct ReassembledPacket {
        UdpSessionHandle owner;
        std::uint32_t session;
        std::string_view address;
        std::span<std::uint8_t const> payload;
    };
    // The table and caller's clock outlive this owner. Slots and fragment
    // metadata are fixed; only admitted fragment payloads allocate. Their
    // allowance counts each retained fragment byte. Metadata and the first
    // completed packet buffer add sizeof(owner) storage, not an RSS claim.
    // Additional ready buffers grow to the required packet size and are
    // reused while the queue is nonempty; draining releases their budget.
    // Failed or expired packet keys occupy a slot until twice their original
    // lifetime. Late fragments never extend that bounded discard interval.
    template<class Sessions,std::size_t PacketCapacity=64,std::size_t ReadyCapacity=1>
    class UdpReassembler {
        static_assert(PacketCapacity>0 && PacketCapacity<=256 && ReadyCapacity>0 && ReadyCapacity<=64);
        static_assert(max_udp_payload<=std::numeric_limits<std::uint16_t>::max());
        struct Packet {
            // An empty fragment is still present. Store lengths separately
            // to avoid padding every fragment to pointer alignment.
            std::array<std::unique_ptr<std::uint8_t[]>,255> fragments;
            std::array<std::uint16_t,255> lengths;
            std::bitset<255> present;
            std::array<char,max_address_bytes> address{};
            UdpSessionHandle owner;
            UdpClock::time_point started{};
            std::uint32_t session=0;
            std::uint16_t id=0;
            std::uint8_t count=0;
            std::size_t address_size=0,received=0,bytes=0;
            bool discarded=false;
        };
        Sessions& sessions_;
        std::array<Packet,PacketCapacity> packets_;
        // The prefix indexes live packets, the remainder is the free list.
        // Moving a byte on removal keeps the fragment buffers in their slots.
        std::array<std::uint8_t,PacketCapacity> order_;
        struct Ready {
            std::array<char,max_address_bytes> address{};
            UdpSessionHandle owner;
            std::uint32_t session=0;
            std::size_t size=0,address_size=0;
        };
        std::array<Ready,ReadyCapacity> ready_{};
        std::array<std::uint8_t,max_udp_payload> first_ready_{};
        struct ExtraReady {std::unique_ptr<std::uint8_t[]> bytes;std::size_t capacity=0;};
        std::array<ExtraReady,ReadyCapacity-1> extra_ready_{};
        containers::RingQueue<ReadyCapacity> ready_slots_;
        std::size_t buffered_=0,active_=0;
        std::size_t max_bytes_,max_packet_;
        UdpMemoryBudget* budget_;
        std::chrono::milliseconds lifetime_;
        std::optional<UdpClock::time_point> observed_;
        // Completing a packet or discarding its bytes can only move the
        // next cleanup later, so no scan is needed to update this bound.
        UdpClock::time_point check_after_{};
        auto deadline(Packet const& packet) const noexcept -> UdpClock::time_point {
            auto duration=packet.discarded ? lifetime_*2 : lifetime_;
            auto limit=UdpClock::time_point::max();
            return packet.started>limit-duration ? limit : packet.started+duration;
        }
        bool closed_=false;
        // The ring starts at the inline slot after every drain. Track the
        // allocated prefix across wraparound, including empty datagram holes.
        std::uint8_t extra_extent_=0;
        auto next_ready() noexcept -> Ready& {return ready_[ready_slots_.tail()];}
        auto ensure_ready(std::size_t size) noexcept -> ReassemblyStatus {
            auto index=ready_slots_.tail();if (!index || extra_ready_[index-1].capacity>=size) return ReassemblyStatus::accepted;
            auto& extra=extra_ready_[index-1];
            if (budget_ && !budget_->acquire(size)) return ReassemblyStatus::full;
            try {extra.bytes=std::make_unique_for_overwrite<std::uint8_t[]>(size);}
            catch (std::bad_alloc const&) {if (budget_) budget_->release(size);return ReassemblyStatus::allocation_failed;}
            if (budget_ && extra.capacity) budget_->release(extra.capacity);
            extra.capacity=size;
            if (index>extra_extent_) extra_extent_=static_cast<std::uint8_t>(index);
            return ReassemblyStatus::accepted;
        }
        auto ready_bytes(std::size_t index) noexcept -> std::uint8_t* {return index ? extra_ready_[index-1].bytes.get() : first_ready_.data();}
        auto ready_bytes(std::size_t index) const noexcept -> std::uint8_t const* {return index ? extra_ready_[index-1].bytes.get() : first_ready_.data();}
        auto release_extra() noexcept -> void {
            if (!extra_extent_) return;
            std::size_t released=0;
            while (extra_extent_) {
                auto& extra=extra_ready_[--extra_extent_];
                extra.bytes.reset();
                released+=std::exchange(extra.capacity,0);
            }
            if (budget_) budget_->release(released);
        }
        auto discard_ready() noexcept -> void {
            if (!ready_slots_.empty()) ready_slots_.consume();
            if (ready_slots_.empty()) release_extra();
        }
        auto release_fragments(Packet& packet) noexcept -> void {
            buffered_-=packet.bytes;
            for (std::size_t i=0;i<packet.count;++i) packet.fragments[i].reset();
            packet.present.reset();
            if (budget_ && packet.bytes) budget_->release(packet.bytes);
            packet.bytes=packet.received=packet.count=0;
        }
        auto clear(std::size_t index) noexcept -> void {
            auto& packet=packets_[order_[index]];
            release_fragments(packet);
            packet.discarded=false;
            std::swap(order_[index],order_[--active_]);
        }
        auto discard(Packet& packet) noexcept -> void {
            release_fragments(packet);
            packet.discarded=true;
        }
        auto same_address(Packet const& packet,std::string_view address) const noexcept -> bool {
            return address==std::string_view(packet.address.data(),packet.address_size);
        }
    public:
        UdpReassembler(Sessions& sessions,std::size_t bytes=1024*1024,std::size_t packet_bytes=max_udp_payload,
            std::chrono::milliseconds lifetime=std::chrono::seconds(5),UdpMemoryBudget* budget=nullptr)
            : sessions_(sessions),max_bytes_(bytes),max_packet_(packet_bytes),budget_(budget),lifetime_(lifetime) {
            if (!bytes || bytes>16*1024*1024 || !packet_bytes || packet_bytes>max_udp_payload ||
                lifetime.count()<1 || lifetime>std::chrono::minutes(1)) throw std::invalid_argument("invalid Hy2 reassembly limits");
            std::iota(order_.begin(),order_.end(),std::size_t{0});
        }
        UdpReassembler(UdpReassembler const&)=delete;
        auto operator=(UdpReassembler const&) -> UdpReassembler& = delete;
        ~UdpReassembler() {close();}
        auto prune(UdpClock::time_point now,bool verify_owners=true) noexcept -> bool {
            if (observed_ && now<*observed_) {
                check_after_=UdpClock::time_point::min();
                return false;
            }
            observed_=now;
            if (active_ && (verify_owners || now>=check_after_)) {
                check_after_=UdpClock::time_point::max();
                for (std::size_t i=0;i<active_;) {
                    auto& packet=packets_[order_[i]];
                    if (!sessions_.live(packet.owner,now) || now-packet.started>=lifetime_*2) {
                        clear(i);
                        continue;
                    }
                    if (!packet.discarded && now-packet.started>=lifetime_) discard(packet);
                    check_after_=std::min(check_after_,deadline(packet));
                    ++i;
                }
            }
            while(!ready_slots_.empty() && !sessions_.live(ready_[ready_slots_.front()].owner,now))discard_ready();
            return true;
        }
        auto feed(UdpSessionHandle owner,UdpPacket const& input,UdpClock::time_point now) noexcept -> ReassemblyStatus {
            if (closed_) return ReassemblyStatus::closed;
            if (!prune(now)) return ReassemblyStatus::clock;
            return feed_after_prune(owner,input);
        }
        // Use the timestamp of the immediately preceding prune. UdpReceiver
        // already prunes before admitting or refreshing the wire session.
        auto feed_after_prune(UdpSessionHandle owner,UdpPacket const& input) noexcept -> ReassemblyStatus {
            if (closed_) return ReassemblyStatus::closed;
            if (!observed_) return ReassemblyStatus::clock;
            auto const now=*observed_;
            if (ready_slots_.full()) return ReassemblyStatus::backpressure;
            if (!sessions_.live(owner,now) || sessions_.id(owner)!=input.session) return ReassemblyStatus::session;
            if (input.address.empty() || input.address.size()>max_address_bytes || !valid_fragment(input.fragment,input.count)) return ReassemblyStatus::malformed;
            if (input.payload.size()>max_packet_) return ReassemblyStatus::too_large;
            if (input.count==1) {
                auto capacity=ensure_ready(input.payload.size());if (capacity!=ReassemblyStatus::accepted) return capacity;
                auto& ready=next_ready();if (!input.payload.empty()) std::ranges::copy(input.payload,ready_bytes(ready_slots_.tail()));
                std::ranges::copy(input.address,ready.address.begin());
                ready.owner=owner;ready.session=input.session;ready.size=input.payload.size();ready.address_size=input.address.size();ready_slots_.commit();
                return ReassemblyStatus::accepted;
            }
            std::size_t index=0;
            for (;index<active_;++index) {
                auto const& packet=packets_[order_[index]];
                if (packet.owner==owner && packet.id==input.packet) break;
            }
            if (index==PacketCapacity) return ReassemblyStatus::full;
            auto* selected=index<active_ ? &packets_[order_[index]] : nullptr;
            if (selected && selected->discarded) return ReassemblyStatus::expired;
            if (selected && (selected->session!=input.session || selected->count!=input.count || !same_address(*selected,input.address))) {
                discard(*selected); return ReassemblyStatus::malformed;
            }
            if (selected && selected->present[input.fragment]) {
                auto const& previous=selected->fragments[input.fragment];
                if (selected->lengths[input.fragment]!=input.payload.size() ||
                    (!input.payload.empty() && !std::equal(input.payload.begin(),input.payload.end(),previous.get()))) {
                    discard(*selected); return ReassemblyStatus::malformed;
                }
                return ReassemblyStatus::duplicate;
            }
            if (selected && input.payload.size()>max_packet_-selected->bytes) { discard(*selected); return ReassemblyStatus::too_large; }
            if (input.payload.size()>max_bytes_-buffered_) return ReassemblyStatus::full;
            // The completing fragment is borrowed until feed returns. Prepare
            // the output first so a failed growth leaves all prior parts intact.
            if (selected && selected->received+1==selected->count) {
                auto size=selected->bytes+input.payload.size();
                auto capacity=ensure_ready(size);
                if (capacity!=ReassemblyStatus::accepted) return capacity;
                auto* output=ready_bytes(ready_slots_.tail());
                for (std::size_t i=0;i<selected->count;++i) {
                    auto part=i==input.fragment ? input.payload :
                        std::span<std::uint8_t const>(selected->fragments[i].get(),selected->lengths[i]);
                    if (!part.empty()) output=std::ranges::copy(part,output).out;
                }
                auto& ready=next_ready();
                std::copy_n(selected->address.begin(),selected->address_size,ready.address.begin());
                ready.address_size=selected->address_size;
                ready.owner=selected->owner;
                ready.session=selected->session;
                ready.size=size;
                ready_slots_.commit();
                clear(index);
                return ReassemblyStatus::accepted;
            }
            std::unique_ptr<std::uint8_t[]> bytes;
            if (!input.payload.empty()) {
                if (budget_ && !budget_->acquire(input.payload.size())) return ReassemblyStatus::full;
                try { bytes=std::make_unique_for_overwrite<std::uint8_t[]>(input.payload.size()); }
                catch (std::bad_alloc const&) {if (budget_) budget_->release(input.payload.size());return ReassemblyStatus::allocation_failed; }
                std::ranges::copy(input.payload,bytes.get());
            }
            if (!selected) {
                selected=&packets_[order_[active_]];
                selected->owner=owner; selected->session=input.session; selected->id=input.packet;
                selected->count=input.count; selected->started=now; selected->address_size=input.address.size();
                std::ranges::copy(input.address,selected->address.begin());
                auto due=deadline(*selected);
                check_after_=active_ ? std::min(check_after_,due) : due;
                ++active_;
            }
            selected->fragments[input.fragment]=std::move(bytes);
            selected->lengths[input.fragment]=static_cast<std::uint16_t>(input.payload.size());
            selected->present[input.fragment]=true;
            ++selected->received; selected->bytes+=input.payload.size(); buffered_+=input.payload.size();
            return ReassemblyStatus::incomplete;
        }
        auto full() const noexcept -> bool {return ready_slots_.full();}
        auto packet(UdpClock::time_point now) const noexcept -> std::optional<ReassembledPacket> {
            if (ready_slots_.empty() || (observed_ && now<*observed_)) return {};
            auto const& ready=ready_[ready_slots_.front()];if(!sessions_.live(ready.owner,now))return {};
            return ReassembledPacket{ready.owner,ready.session,{ready.address.data(),ready.address_size},{ready_bytes(ready_slots_.front()),ready.size}};
        }
        auto consume() noexcept -> bool {
            if (ready_slots_.empty()) return false;
            discard_ready();return true;
        }
        auto close() noexcept -> void {
            while (active_) clear(active_-1);
            ready_slots_.reset();release_extra();closed_=true;
        }
        auto buffered_bytes() const noexcept -> std::size_t { return buffered_; }
        auto pending_packets() const noexcept -> std::size_t { return active_; }
        auto expiry() const noexcept -> std::optional<UdpClock::time_point> {
            if (!active_) return {};
            std::optional<UdpClock::time_point> result;
            for(std::size_t i=0;i<active_;++i) {
                auto value=deadline(packets_[order_[i]]);
                if(!result || value<*result)result=value;
            }return result;
        }
    };
}

