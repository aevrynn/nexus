export module quic.datagram_port;
import std;
import crypto;
import net.datagram_driver;
import quic.cid_registry;
import ngtcp2;
import corosio;

export namespace quic {
    enum class DatagramPortError { state,random,exhausted,invalid_output,invalid_token };
    template<class Factory> struct DatagramPortFailure { using type=DatagramPortError; };
    template<class Factory> requires requires { typename Factory::ControlFailure; } struct DatagramPortFailure<Factory> {
        using type=std::variant<DatagramPortError,typename Factory::ControlFailure>;
    };
    template<class Failure,bool Enabled> struct GracefulFailureState {};
    template<class Failure> struct GracefulFailureState<Failure,true> {std::optional<Failure> failure;};
    // A single generic UDP driver supplies all I/O. Factory retains concrete
    // sessions and their application roots; this port stores routing/pin state,
    // never erased owner bytes or a per-session forwarding coroutine.
    template<class Factory,std::size_t Capacity=64,std::size_t IdsPerSession=8,std::size_t ShortCidBytes=8,bool Graceful=false>
    class DatagramPort {
        static_assert(ShortCidBytes>=8 && ShortCidBytes<=20);
    public:
        using Registry=CidRegistry<Capacity,IdsPerSession>;
        using Session=typename Factory::Session;
        using Failure=typename DatagramPortFailure<Factory>::type;
    private:
        static constexpr bool kDynamic = (Capacity == 0);
        static constexpr std::uint32_t kNoPos = std::numeric_limits<std::uint32_t>::max();
        struct Slot {
            Session* session=nullptr;
            SessionHandle owner;
            net::DatagramDeadline expiry{};
            bool retiring=false,close_started=false,wr_queued=false;
            std::uint32_t active_pos=kNoPos,heap_pos=kNoPos,wr_prev=kNoPos,wr_next=kNoPos;
        };
        struct Pending { SessionHandle owner;std::uint64_t session_token,token; };
        using SlotStorage = std::conditional_t<kDynamic, std::vector<Slot>, std::array<Slot, Capacity ? Capacity : 1>>;
        using ActiveStorage = std::conditional_t<kDynamic, std::vector<std::uint32_t>, std::array<std::uint32_t, Capacity ? Capacity : 1>>;
        Factory& factory_;
        Registry registry_;
        SlotStorage slots_{};
        ActiveStorage active_slots_{};
        ActiveStorage retiring_slots_{};
        ActiveStorage expiry_heap_{};
        ActiveStorage due_scratch_{};
        std::size_t active_count_=0,retiring_count_=0,expiry_count_=0,wr_count_=0;
        std::uint32_t wr_head_=kNoPos,wr_tail_=kNoPos;
        std::optional<Pending> pending_;
        [[no_unique_address]] GracefulFailureState<typename Session::Failure,Graceful> shutdown_failure_;
        std::uint64_t token_=0;
        std::size_t cursor_=0;
        std::uint8_t cid_worker_index_=0;
        std::uint16_t cid_worker_count_=1;
        bool busy_=false,stopped_=false,joined_=false,quiescing_=false,shutdown_unsent_=false,writable_tracking_=false;
        struct Call {
            DatagramPort& owner;
            ~Call(){owner.busy_=false;owner.maintain();}
        };
        auto ensure_slot(std::size_t idx) noexcept -> bool {
            if constexpr (kDynamic) {
                auto const needed = std::max(idx + 1, slots_.size());
                if (idx >= slots_.size() || active_slots_.size() < needed || retiring_slots_.size() < needed ||
                    expiry_heap_.size() < needed || due_scratch_.size() < needed) {
                    try {
                        if (active_slots_.size() < needed) active_slots_.resize(needed);
                        if (retiring_slots_.size() < needed) retiring_slots_.resize(needed);
                        if (expiry_heap_.size() < needed) expiry_heap_.resize(needed);
                        if (due_scratch_.size() < needed) due_scratch_.resize(needed);
                        if (slots_.size() < needed) slots_.resize(needed);
                    } catch (...) {
                        return false;
                    }
                }
                return true;
            } else {
                return idx < Capacity;
            }
        }
        auto heap_swap(std::size_t i,std::size_t j) noexcept -> void {
            auto const a=expiry_heap_[i],b=expiry_heap_[j];
            expiry_heap_[i]=b;expiry_heap_[j]=a;
            slots_[b].heap_pos=static_cast<std::uint32_t>(i);
            slots_[a].heap_pos=static_cast<std::uint32_t>(j);
        }
        auto heap_sift_up(std::size_t i) noexcept -> void {
            while(i>0){
                auto const p=(i-1)/2;
                if(!(*slots_[expiry_heap_[i]].expiry<*slots_[expiry_heap_[p]].expiry))break;
                heap_swap(i,p);i=p;
            }
        }
        auto heap_sift_down(std::size_t i) noexcept -> void {
            for(;;){
                auto const l=2*i+1,r=l+1;auto best=i;
                if(l<expiry_count_ && *slots_[expiry_heap_[l]].expiry<*slots_[expiry_heap_[best]].expiry)best=l;
                if(r<expiry_count_ && *slots_[expiry_heap_[r]].expiry<*slots_[expiry_heap_[best]].expiry)best=r;
                if(best==i)break;
                heap_swap(i,best);i=best;
            }
        }
        auto heap_remove(std::uint32_t idx) noexcept -> void {
            auto const pos=slots_[idx].heap_pos;
            if(pos>=expiry_count_)return;
            auto const last=expiry_heap_[--expiry_count_];
            slots_[idx].heap_pos=kNoPos;
            slots_[idx].expiry={};
            if(pos<expiry_count_){
                expiry_heap_[pos]=last;
                slots_[last].heap_pos=pos;
                heap_sift_up(pos);
                heap_sift_down(slots_[last].heap_pos);
            }
        }
        auto sync_expiry(std::uint32_t idx) noexcept -> void {
            auto& entry=slots_[idx];
            if(!entry.session || entry.retiring || entry.active_pos>=active_count_){heap_remove(idx);return;}
            auto const next=entry.session->next_expiry();
            if(!next){heap_remove(idx);return;}
            if(entry.heap_pos<expiry_count_){
                auto const prev=*entry.expiry;
                if (*next==prev) return;
                entry.expiry=next;
                if(*next<prev)heap_sift_up(entry.heap_pos);
                else heap_sift_down(entry.heap_pos);
            } else {
                entry.expiry=next;
                entry.heap_pos=static_cast<std::uint32_t>(expiry_count_);
                expiry_heap_[expiry_count_++]=idx;
                heap_sift_up(entry.heap_pos);
            }
        }
        auto wr_push(std::uint32_t idx) noexcept -> void {
            auto& s=slots_[idx];
            if(!writable_tracking_ || s.wr_queued || !s.session || s.retiring || s.active_pos>=active_count_)return;
            s.wr_queued=true;s.wr_prev=wr_tail_;s.wr_next=kNoPos;
            if(wr_tail_!=kNoPos)slots_[wr_tail_].wr_next=idx;else wr_head_=idx;
            wr_tail_=idx;++wr_count_;
        }
        auto wr_remove(std::uint32_t idx) noexcept -> void {
            auto& s=slots_[idx];
            if(!s.wr_queued)return;
            if(s.wr_prev!=kNoPos)slots_[s.wr_prev].wr_next=s.wr_next;else wr_head_=s.wr_next;
            if(s.wr_next!=kNoPos)slots_[s.wr_next].wr_prev=s.wr_prev;else wr_tail_=s.wr_prev;
            s.wr_prev=s.wr_next=kNoPos;s.wr_queued=false;--wr_count_;
        }
        auto activate_slot(std::size_t idx) noexcept -> void {
            auto const u=static_cast<std::uint32_t>(idx);
            slots_[idx].active_pos=static_cast<std::uint32_t>(active_count_);
            active_slots_[active_count_++]=u;
            sync_expiry(u);wr_push(u);
        }
        auto deactivate_slot(Slot& entry) noexcept -> void {
            auto const idx=static_cast<std::uint32_t>(&entry-slots_.data());
            heap_remove(idx);wr_remove(idx);
            if(entry.active_pos>=active_count_)return;
            auto const pos=entry.active_pos;
            auto const last_idx=active_slots_[--active_count_];
            if(pos<active_count_){active_slots_[pos]=last_idx;slots_[last_idx].active_pos=pos;}
            entry.active_pos=kNoPos;
        }
        auto slot(SessionHandle owner) noexcept -> Slot* {
            if(!registry_.live(owner) || owner.slot>=slots_.size() || !slots_[owner.slot].session || slots_[owner.slot].owner!=owner)return nullptr;
            return &slots_[owner.slot];
        }
        auto retire(Slot& entry) noexcept -> void {
            if(std::exchange(entry.retiring,true))return;
            deactivate_slot(entry);
            retiring_slots_[retiring_count_++]=static_cast<std::uint32_t>(&entry-slots_.data());
            static_assert(noexcept(entry.session->request_stop()));entry.session->request_stop();
        }
        auto failed(Slot& entry,typename Session::Failure failure) noexcept -> void {
            static_assert(noexcept(factory_.failed(entry.owner,failure)));
            factory_.failed(entry.owner,failure);retire(entry);
        }
        auto enter() noexcept -> bool {if(busy_)return false;busy_=true;return true;}
    public:
        explicit DatagramPort(Factory& factory) noexcept:factory_(factory){}
        DatagramPort(DatagramPort const&)=delete;
        auto operator=(DatagramPort const&) -> DatagramPort& = delete;
        ~DatagramPort(){request_stop();if(registry_.size() || pending_)std::terminate();}
        auto registry() noexcept -> Registry& {return registry_;}
        auto set_cid_worker(std::uint8_t index,std::uint16_t count) noexcept -> void {cid_worker_index_=index;cid_worker_count_=count;}
        auto enable_writable_tracking() noexcept -> void {writable_tracking_=true;for(std::size_t i=0;i<active_count_;++i)wr_push(active_slots_[i]);}
        auto mark_writable(SessionHandle owner) noexcept -> void {if(auto* entry=slot(owner);entry && !entry->retiring)wr_push(static_cast<std::uint32_t>(entry-slots_.data()));}
        auto size() const noexcept -> std::size_t {return registry_.size();}
        auto live(SessionHandle owner) const noexcept -> bool {return registry_.live(owner);}
        auto pinned(SessionHandle owner) const noexcept -> bool {return pending_ && pending_->owner==owner;}
        auto active(SessionHandle owner) noexcept -> bool {auto* entry=slot(owner);return entry && !entry->retiring && !stopped_ && (!Graceful || !quiescing_);}
        // Outgoing clients reserve/register their CID before attachment, then
        // use the same shared socket and native CID routing as admitted peers.
        auto attach(SessionHandle owner,Session& session) noexcept -> bool {
            if(stopped_ || (Graceful && quiescing_) || busy_ || !registry_.live(owner) || !ensure_slot(owner.slot) || slots_[owner.slot].session)return false;
            slots_[owner.slot]={&session,owner,{},false,false,false,kNoPos,kNoPos,kNoPos,kNoPos};
            activate_slot(owner.slot);
            return true;
        }
        auto request_retire(SessionHandle owner) noexcept -> bool {
            auto* entry=slot(owner);if(!entry)return false;retire(*entry);return true;
        }
        // Call only at a port maintenance boundary, after application task
        // roots have joined. Native callback stacks cannot run this method.
        // A sealed packet pins its session from output return until actual
        // transmitted or until global joined cancellation clears that pin.
        auto maintain() noexcept -> void {
            if(!retiring_count_ || busy_ || (stopped_ && !joined_))return;
            busy_=true;struct Guard{bool& busy;~Guard(){busy=false;}}guard{busy_};
            for(std::size_t i=0;i<retiring_count_;){
                auto& entry=slots_[retiring_slots_[i]];
                if(!entry.session || !entry.retiring){retiring_slots_[i]=retiring_slots_[--retiring_count_];continue;}
                if(pinned(entry.owner)){++i;continue;}
                static_assert(noexcept(factory_.application_drained(entry.owner,*entry.session)));
                if(!factory_.application_drained(entry.owner,*entry.session)){++i;continue;}
                static_assert(noexcept(entry.session->stop()) && noexcept(entry.session->drain()) && noexcept(factory_.destroy(entry.owner,*entry.session)));
                entry.session->stop();entry.session->drain();
                // Invalid routing/generation state precedes object reuse.
                registry_.release(entry.owner);auto* session=std::exchange(entry.session,nullptr);factory_.destroy(entry.owner,*session);entry={};
                retiring_slots_[i]=retiring_slots_[--retiring_count_];
            }
        }
        // Graceful shutdown keeps the UDP driver alive until one authenticated
        // close packet per live connection is actually sent, or its caller
        // invokes request_stop on deadline/error. Business is canceled first.
        auto begin_shutdown() noexcept -> void requires (Graceful && requires(Session& session,std::span<std::uint8_t> bytes,net::DatagramClock::time_point now) {session.close_output(bytes,now);}) {
            if(stopped_ || std::exchange(quiescing_,true))return;
            if constexpr(requires{factory_.control_request_stop();})factory_.control_request_stop();
            for(std::size_t i=0;i<active_count_;++i)slots_[active_slots_[i]].session->request_stop();
        }
        auto quiescent() const noexcept -> bool requires Graceful {return quiescing_ && !registry_.size() && !pending_;}
        auto shutdown_failure() const noexcept -> std::optional<typename Session::Failure> const& requires Graceful {return shutdown_failure_.failure;}
        auto shutdown_unsent() const noexcept -> bool requires Graceful {return shutdown_unsent_;}
        auto request_stop() noexcept -> void {
            if(std::exchange(stopped_,true))return;
            if constexpr(requires{factory_.control_request_stop();}){static_assert(noexcept(factory_.control_request_stop()));factory_.control_request_stop();}
            while(active_count_)retire(slots_[active_slots_[active_count_-1]]);
        }
        // The generic driver calls these only after its three tasks join.
        // If a business root is still unwinding, native teardown waits for a
        // subsequent maintain()/drain() after that root's join; it never lies
        // about port.drained(), which includes actual factory/native release.
        auto stop() noexcept -> void {
            joined_=true;pending_.reset();
            if constexpr(requires{factory_.control_stop();}){static_assert(noexcept(factory_.control_stop()));factory_.control_stop();}
            maintain();
        }
        auto drain() noexcept -> void {maintain();}
        auto drained() const noexcept -> bool {
            if constexpr(requires{factory_.control_drained();})if(!factory_.control_drained())return false;
            return stopped_ && joined_ && !registry_.size() && !pending_;
        }
        auto receive(corosio::endpoint const& peer,std::span<std::uint8_t const> bytes,net::DatagramClock::time_point now) -> std::expected<void,Failure> {
            if(stopped_ || (Graceful && quiescing_))return {};
            if(!enter())return std::unexpected(Failure{DatagramPortError::state});Call call{*this};
            ngtcp2::ngtcp2_version_cid parsed{};
            if(ngtcp2::ngtcp2_pkt_decode_version_cid(&parsed,bytes.data(),bytes.size(),ShortCidBytes))return {};
            auto found=registry_.find({parsed.dcid,parsed.dcidlen});Slot* entry=found?slot(*found):nullptr;
            if(!entry){
                ngtcp2::ngtcp2_pkt_hd initial{};
                if(bytes.size()<1200 || parsed.version!=ngtcp2::proto_ver_v1 || ngtcp2::ngtcp2_accept(&initial,bytes.data(),bytes.size()))return {};
                if constexpr(requires{factory_.admit(initial,peer,now,bytes.size());}){
                    static_assert(noexcept(factory_.admit(initial,peer,now,bytes.size())));
                    if(!factory_.admit(initial,peer,now,bytes.size())){
                        if constexpr(requires{factory_.control_failure();})if(auto failure=factory_.control_failure())return std::unexpected(Failure{*failure});
                        return {};
                    }
                }else{
                    static_assert(noexcept(factory_.admit(initial,peer,now)));
                    if(!factory_.admit(initial,peer,now))return {};
                }
                auto owner=registry_.reserve();if(!owner)return {};
                if(!ensure_slot(owner->slot)){registry_.release(*owner);return {};}
                std::array<std::uint8_t,ShortCidBytes> source{};
                if(!crypto::random_bytes(source)){registry_.release(*owner);return std::unexpected(Failure{DatagramPortError::random});}
                if(cid_worker_count_>1)source[0]=cid_worker_index_;
                if(initial.dcid.datalen>20){registry_.release(*owner);return {};}
                auto initial_id=std::span(initial.dcid.data).first(initial.dcid.datalen);
                if(!registry_.insert(*owner,initial_id) || !registry_.insert(*owner,source)){registry_.release(*owner);return {};}
                static_assert(noexcept(factory_.create(*owner,registry_,source,initial,peer,now)));
                auto created=factory_.create(*owner,registry_,source,initial,peer,now);
                if(!created || !*created){registry_.release(*owner);return {};}
                entry=&slots_[owner->slot];*entry={*created,*owner,{},false,false,false,kNoPos,kNoPos,kNoPos,kNoPos};
                activate_slot(owner->slot);
            }
            if(entry->retiring)return {};
            auto const idx=static_cast<std::uint32_t>(entry-slots_.data());
            auto result=entry->session->receive(peer,bytes,now);
            if(!result)failed(*entry,result.error());else if(entry->session->stopping())retire(*entry);else {sync_expiry(idx);wr_push(idx);}
            return {};
        }
        auto output(std::span<std::uint8_t> bytes,net::DatagramClock::time_point now) -> std::expected<std::optional<net::DatagramOutput>,Failure> {
            if(stopped_)return std::optional<net::DatagramOutput>{};
            if(pending_ || !enter())return std::unexpected(Failure{DatagramPortError::state});Call call{*this};
            if constexpr(Graceful)if(quiescing_){
                if(active_count_){
                    std::size_t remaining=active_count_,pos=cursor_%active_count_;
                    while(remaining && active_count_){
                        if(pos>=active_count_)pos=0;
                        auto const idx=active_slots_[pos];
                        auto& entry=slots_[idx];
                        --remaining;
                        if(entry.close_started){++pos;continue;}
                        auto const before=active_count_;
                        entry.close_started=true;auto packet=entry.session->close_output(bytes,now);
                        if(!packet){if(!shutdown_failure_.failure)shutdown_failure_.failure=packet.error();failed(entry,packet.error());continue;}
                        if(!*packet){shutdown_unsent_=true;retire(entry);continue;}
                        sync_expiry(idx);
                        cursor_=pos+1;
                        if(active_count_==before)++pos;
                        if((**packet).size>bytes.size())return std::unexpected(Failure{DatagramPortError::invalid_output});
                        if(token_==std::numeric_limits<std::uint64_t>::max())return std::unexpected(Failure{DatagramPortError::exhausted});
                        pending_=Pending{entry.owner,(**packet).token,++token_};(**packet).token=token_;return *packet;
                    }
                }
                return std::optional<net::DatagramOutput>{};
            }
            if constexpr(requires{factory_.control_output(bytes,now);}){
                auto packet=factory_.control_output(bytes,now);
                if(!packet)return std::unexpected(Failure{packet.error()});
                if(*packet){
                    if((**packet).size>bytes.size())return std::unexpected(Failure{DatagramPortError::invalid_output});
                    if(token_==std::numeric_limits<std::uint64_t>::max())return std::unexpected(Failure{DatagramPortError::exhausted});
                    // Generation0 is never a valid native session. It marks
                    // stateless control output without adding an owner field.
                    pending_=Pending{SessionHandle{},(**packet).token,++token_};(**packet).token=token_;return *packet;
                }
            }
            if(writable_tracking_){
                auto remaining=wr_count_;
                while(remaining-- && wr_count_){
                    auto const idx=wr_head_;wr_remove(idx);auto& entry=slots_[idx];
                    auto packet=entry.session->output(bytes,now);
                    if(!packet){failed(entry,packet.error());continue;}
                    if(entry.session->stopping()){retire(entry);continue;}
                    sync_expiry(idx); if(!*packet)continue; wr_push(idx);
                    if((**packet).size>bytes.size())return std::unexpected(Failure{DatagramPortError::invalid_output});
                    if(token_==std::numeric_limits<std::uint64_t>::max())return std::unexpected(Failure{DatagramPortError::exhausted});
                    pending_=Pending{entry.owner,(**packet).token,++token_};(**packet).token=token_;
                    return *packet;
                }
            } else if(active_count_){
                std::size_t remaining=active_count_,pos=cursor_%active_count_;
                while(remaining && active_count_){
                    if(pos>=active_count_)pos=0;
                    auto const idx=active_slots_[pos];
                    auto& entry=slots_[idx];
                    auto const before=active_count_;
                    --remaining;
                    auto packet=entry.session->output(bytes,now);
                    if(!packet){failed(entry,packet.error());continue;}
                    if(entry.session->stopping()){retire(entry);continue;}
                    sync_expiry(idx);
                    cursor_=pos+1;
                    if(active_count_==before)++pos;
                    if(!*packet)continue;
                    if((**packet).size>bytes.size())return std::unexpected(Failure{DatagramPortError::invalid_output});
                    if(token_==std::numeric_limits<std::uint64_t>::max())return std::unexpected(Failure{DatagramPortError::exhausted});
                    pending_=Pending{entry.owner,(**packet).token,++token_};(**packet).token=token_;
                    return *packet;
                }
            }
            return std::optional<net::DatagramOutput>{};
        }
        auto output_batch(std::span<std::uint8_t> slab,net::DatagramClock::time_point now) -> std::expected<std::optional<net::DatagramBatchOutput>,Failure> {
            auto wrap=[](std::expected<std::optional<net::DatagramOutput>,Failure>&& single) -> std::expected<std::optional<net::DatagramBatchOutput>,Failure> {
                if(!single)return std::unexpected(std::move(single.error()));
                if(!*single)return std::optional<net::DatagramBatchOutput>{};
                auto const& p=**single;
                return net::DatagramBatchOutput{p.peer,p.size,static_cast<std::uint16_t>(p.size),p.token,p.mtu_probe,p.mtu_recoverable};
            };
            if(stopped_)return std::optional<net::DatagramBatchOutput>{};
            if constexpr(Graceful)if(quiescing_)return wrap(output(slab.first(std::min<std::size_t>(slab.size(),1500)),now));
            if(pending_ || !enter())return std::unexpected(Failure{DatagramPortError::state});Call call{*this};
            if constexpr(requires{factory_.control_output(slab,now);}){
                auto packet=factory_.control_output(slab.first(std::min<std::size_t>(slab.size(),1500)),now);
                if(!packet)return std::unexpected(Failure{packet.error()});
                if(*packet){
                    if((**packet).size>slab.size())return std::unexpected(Failure{DatagramPortError::invalid_output});
                    if(token_==std::numeric_limits<std::uint64_t>::max())return std::unexpected(Failure{DatagramPortError::exhausted});
                    pending_=Pending{SessionHandle{},(**packet).token,++token_};
                    return net::DatagramBatchOutput{(**packet).peer,(**packet).size,static_cast<std::uint16_t>((**packet).size),token_,(**packet).mtu_probe,(**packet).mtu_recoverable};
                }
            }
            if(writable_tracking_){
                auto remaining=wr_count_;
                while(remaining-- && wr_count_){
                    auto const idx=wr_head_;wr_remove(idx);auto& entry=slots_[idx];
                    if constexpr(requires{entry.session->output_batch(slab,now);}){
                        auto batch=entry.session->output_batch(slab,now);
                        if(!batch){failed(entry,batch.error());continue;}
                        if(entry.session->stopping()){retire(entry);continue;}
                        sync_expiry(idx); if(!*batch)continue; wr_push(idx);
                        if((**batch).total_size>slab.size())return std::unexpected(Failure{DatagramPortError::invalid_output});
                        if(token_==std::numeric_limits<std::uint64_t>::max())return std::unexpected(Failure{DatagramPortError::exhausted});
                        pending_=Pending{entry.owner,(**batch).token,++token_};(**batch).token=token_;
                        return *batch;
                    } else {
                        auto packet=entry.session->output(slab.first(std::min<std::size_t>(slab.size(),1500)),now);
                        if(!packet){failed(entry,packet.error());continue;}
                        if(entry.session->stopping()){retire(entry);continue;}
                        sync_expiry(idx); if(!*packet)continue; wr_push(idx);
                        if((**packet).size>slab.size())return std::unexpected(Failure{DatagramPortError::invalid_output});
                        if(token_==std::numeric_limits<std::uint64_t>::max())return std::unexpected(Failure{DatagramPortError::exhausted});
                        pending_=Pending{entry.owner,(**packet).token,++token_};
                        return net::DatagramBatchOutput{(**packet).peer,(**packet).size,static_cast<std::uint16_t>((**packet).size),token_,(**packet).mtu_probe,(**packet).mtu_recoverable};
                    }
                }
            } else if(active_count_){
                std::size_t remaining=active_count_,pos=cursor_%active_count_;
                while(remaining && active_count_){
                    if(pos>=active_count_)pos=0;
                    auto const idx=active_slots_[pos];
                    auto& entry=slots_[idx];
                    auto const before=active_count_;
                    --remaining;
                    if constexpr(requires{entry.session->output_batch(slab,now);}){
                        auto batch=entry.session->output_batch(slab,now);
                        if(!batch){failed(entry,batch.error());continue;}
                        if(entry.session->stopping()){retire(entry);continue;}
                        sync_expiry(idx);
                        cursor_=pos+1;if(active_count_==before)++pos;
                        if(!*batch)continue;
                        if((**batch).total_size>slab.size())return std::unexpected(Failure{DatagramPortError::invalid_output});
                        if(token_==std::numeric_limits<std::uint64_t>::max())return std::unexpected(Failure{DatagramPortError::exhausted});
                        pending_=Pending{entry.owner,(**batch).token,++token_};(**batch).token=token_;
                        return *batch;
                    } else {
                        auto packet=entry.session->output(slab.first(std::min<std::size_t>(slab.size(),1500)),now);
                        if(!packet){failed(entry,packet.error());continue;}
                        if(entry.session->stopping()){retire(entry);continue;}
                        sync_expiry(idx);
                        cursor_=pos+1;if(active_count_==before)++pos;
                        if(!*packet)continue;
                        if((**packet).size>slab.size())return std::unexpected(Failure{DatagramPortError::invalid_output});
                        if(token_==std::numeric_limits<std::uint64_t>::max())return std::unexpected(Failure{DatagramPortError::exhausted});
                        pending_=Pending{entry.owner,(**packet).token,++token_};
                        return net::DatagramBatchOutput{(**packet).peer,(**packet).size,static_cast<std::uint16_t>((**packet).size),token_,(**packet).mtu_probe,(**packet).mtu_recoverable};
                    }
                }
            }
            return std::optional<net::DatagramBatchOutput>{};
        }
        auto transmitted(std::uint64_t token,net::DatagramClock::time_point now) -> std::expected<void,Failure> {
            if(!pending_ || pending_->token!=token || !enter())return std::unexpected(Failure{DatagramPortError::invalid_token});Call call{*this};
            auto pending=*pending_;
            if constexpr(requires{factory_.control_transmitted(pending.session_token,now);})if(!pending.owner.generation){
                pending_.reset();auto result=factory_.control_transmitted(pending.session_token,now);
                if(!result)return std::unexpected(Failure{result.error()});return {};
            }
            auto* entry=slot(pending.owner);if(!entry)return std::unexpected(Failure{DatagramPortError::invalid_token});
            // Clear the pin only after entering this synchronous callback;
            // maintenance remains barred until the native commit returns.
            auto const idx=static_cast<std::uint32_t>(entry-slots_.data());
            pending_.reset();auto result=entry->session->transmitted(pending.session_token,now);
            if(!result)failed(*entry,result.error());else if(entry->session->stopping() && (!Graceful || !quiescing_ || entry->close_started))retire(*entry);else {sync_expiry(idx);wr_push(idx);}
            return {};
        }
        auto mtu_rejected(std::uint64_t token,net::DatagramClock::time_point now) -> std::expected<void,Failure> {
            if(!pending_ || pending_->token!=token || !pending_->owner.generation || !enter())return std::unexpected(Failure{DatagramPortError::invalid_token});Call call{*this};
            auto pending=*pending_;auto* entry=slot(pending.owner);
            if(!entry)return std::unexpected(Failure{DatagramPortError::invalid_token});
            if constexpr(requires {entry->session->mtu_rejected(pending.session_token,now);}) {
                auto const idx=static_cast<std::uint32_t>(entry-slots_.data());
                pending_.reset();auto result=entry->session->mtu_rejected(pending.session_token,now);
                if(!result)failed(*entry,result.error());else if(entry->session->stopping() && (!Graceful || !quiescing_ || entry->close_started))retire(*entry);else {sync_expiry(idx);wr_push(idx);}
                return {};
            } else return std::unexpected(Failure{DatagramPortError::invalid_token});
        }
        auto next_expiry() const noexcept -> net::DatagramDeadline {
            net::DatagramDeadline next;
            if constexpr(requires{factory_.control_next_expiry();})next=factory_.control_next_expiry();
            if(expiry_count_){
                auto const top=slots_[expiry_heap_[0]].expiry;
                if(top && (!next || *top<*next))next=top;
            }
            return next;
        }
        auto expire(net::DatagramClock::time_point now) -> std::expected<void,Failure> {
            if(stopped_)return {};
            if(!enter())return std::unexpected(Failure{DatagramPortError::state});Call call{*this};
            if constexpr(requires{factory_.control_expire(now);}){auto result=factory_.control_expire(now);if(!result)return std::unexpected(Failure{result.error()});}
            std::size_t due_count=0;
            while(expiry_count_ && *slots_[expiry_heap_[0]].expiry<=now){
                auto const idx=expiry_heap_[0];
                heap_remove(idx);
                due_scratch_[due_count++]=idx;
            }
            for(std::size_t i=0;i<due_count;++i){
                auto const idx=due_scratch_[i];
                auto& entry=slots_[idx];
                if(!entry.session || entry.retiring)continue;
                auto result=entry.session->expire(now);
                if(!result)failed(entry,result.error());else if(entry.session->stopping())retire(entry);else {sync_expiry(idx);wr_push(idx);}
            }
            return {};
        }
    };
}
