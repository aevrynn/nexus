export module dns.message_cache;
import std;
import utility;
import containers.cache_index;
import containers.swiss_group;
import dns.message;
import dns.message_wire;
import dns.input_budget;
import dns.corosio_resolver;
import capy;
import dns.response_cache;
import dns.cache_types;
import dns.response_match;
import dns.local_config;
import corosio;

export namespace dns {
    // Executor-owned. The encoded query includes flags, class, case, EDNS
    // payload and DO; only its transaction ID is removed from the key.
    class MessageCache : public std::enable_shared_from_this<MessageCache> {
        using Clock=std::chrono::steady_clock;
    public:
        struct View {
            std::size_t upstream;std::array<std::uint8_t,16> address{};
            std::uint64_t policy_view;
            std::uint32_t scope=0;
            std::uint16_t port;bool ipv6,tcp,local;
            std::weak_ptr<LocalSnapshot const> snapshot;
            View(std::size_t index,corosio::endpoint endpoint,bool use_tcp,
                std::shared_ptr<LocalSnapshot const> const& source,std::uint64_t generation=0,std::uint32_t cache_scope=0)
                :upstream(index),policy_view(generation),scope(cache_scope),port(endpoint.port()),ipv6(endpoint.address().is_v6()),tcp(use_tcp),local(bool(source)),snapshot(source) {
                if(ipv6)address=endpoint.address().to_v6().to_bytes();
                else {auto bytes=endpoint.address().to_v4().to_bytes();std::ranges::copy(bytes,address.begin());}
            }
            auto matches(View const& other) const noexcept -> bool {
                return upstream==other.upstream && policy_view==other.policy_view && scope==other.scope &&
                    address==other.address && port==other.port && ipv6==other.ipv6 && tcp==other.tcp && local==other.local &&
                    (!local || (!snapshot.expired() && !other.snapshot.expired() &&
                        !snapshot.owner_before(other.snapshot) && !other.snapshot.owner_before(snapshot)));
            }
        };
        struct Ticket { std::uint64_t sequence; };

        class QueryFlight {
        public:
            using Result=std::expected<Bytes,detail::ResolveError>;
            Ticket ticket{};
            Clock::time_point deadline;
            capy::async_event changed;
            std::stop_source stop;
            std::optional<InputBudget::Lease> retained;
            std::optional<Result> result;
            std::size_t waiters=0;
            bool published=false;

            explicit QueryFlight(Clock::time_point until):deadline(until) {}

            auto complete(Result response) -> void {
                if (result) return;
                if (response) {
                    auto lease=default_upstream_receive_budget().acquire(response->capacity());
                    if (lease) retained.emplace(std::move(*lease));
                    else response=std::unexpected(detail::ResolveError::budget_exhausted);
                }
                result.emplace(std::move(response));
                changed.set();
            }
        };

        struct JoinedQuery { std::shared_ptr<QueryFlight> flight;bool launch; };

    private:
        struct Key { View view;Bytes query; };
        // A hit only needs the validated wire and the offsets of real TTL fields.
        // Keep small answers inline without limiting the number of records.
        struct CachedWire {
            Bytes wire;
            std::array<std::uint16_t,4> small{};
            std::unique_ptr<std::uint16_t[]> extra;
            std::uint16_t count=0;
            bool stale_allowed=false;

            auto assign(Response& r,Question const& question) -> bool {
                if (r.wire.size()>65535 || !valid_record_headers(r,r.wire)) return false;
                if (r.records.size()>small.size())
                    extra=std::make_unique_for_overwrite<std::uint16_t[]>(r.records.size());
                auto offsets=extra ? extra.get() : small.data();
                for (auto const& record:r.records) {
                    if (record.type==41) continue;
                    offsets[count++]=static_cast<std::uint16_t>(record.data_offset-6);
                    if (!r.rcode && record.section==Section::answer && record.type==question.type &&
                        record.klass==question.klass) stale_allowed=true;
                }
                if (r.wire.capacity()>2*r.wire.size()+512) wire.assign(r.wire.begin(),r.wire.end());
                else wire=std::move(r.wire);
                return true;
            }
            auto reply(Bytes& out,std::uint64_t elapsed,std::uint16_t id,std::uint32_t limit,bool stale=false) const -> void {
                out.assign(wire.begin(),wire.end());
                out[0]=static_cast<std::uint8_t>(id>>8);out[1]=static_cast<std::uint8_t>(id);
                auto offsets=extra ? extra.get() : small.data();
                for (std::size_t i=0;i<count;++i) {
                    auto pos=offsets[i];
                    auto original=message_wire::get32(wire,pos);
                    auto ttl=elapsed>=original ? (stale && original ? limit : 0u)
                        : std::min(limit,original-static_cast<std::uint32_t>(elapsed));
                    for (unsigned j=0;j<4;++j) out[pos+j]=static_cast<std::uint8_t>(ttl>>(24-8*j));
                }
            }
        };
        struct Entry { Key key;CachedWire response;Clock::time_point stored,expires,refresh_after{};std::size_t cost=0; };
        struct Pending { Key key;std::uint64_t sequence;std::weak_ptr<QueryFlight> flight; };
        containers::IntrusiveLruTable<Entry> entries_;
        detail::PendingIndex<Pending> pending_;
        std::vector<std::weak_ptr<QueryFlight>> flights_;
        std::size_t sweep_after_=0;
        std::uint64_t sequence_=0, network_epoch_=0;
        std::size_t bytes_ = 0;
        std::size_t capacity_ = default_capacity;
        std::size_t byte_capacity_ = default_byte_capacity;
        std::size_t max_pending_ = default_max_pending;
        std::chrono::seconds stale_window_;
        std::stop_source refresh_stop_;
        std::array<std::uint64_t, 2> hash_key_{};

        static auto init_hash_key(void const* self) noexcept -> std::array<std::uint64_t, 2> {
            auto mix64 = [](std::uint64_t x) noexcept {
                x = (x ^ (x >> 30)) * 0xbf58476d1ce4e5b9ull;
                x = (x ^ (x >> 27)) * 0x94d049bb133111ebull;
                return x ^ (x >> 31);
            };
            auto t = static_cast<std::uint64_t>(Clock::now().time_since_epoch().count());
            std::array<std::uint64_t, 2> k{mix64(t ^ reinterpret_cast<std::uintptr_t>(self)),
                                           mix64(t ^ 0x9e3779b97f4a7c15ull)};
            try {
                std::random_device rd;
                k[0] ^= (static_cast<std::uint64_t>(rd()) << 32) | rd();
                k[1] ^= (static_cast<std::uint64_t>(rd()) << 32) | rd();
            } catch (...) {}
            return k;
        }

        auto stale_until(Entry const& entry) const noexcept -> Clock::time_point {
            auto const max_tp = Clock::time_point::max();
            auto const span = std::chrono::duration_cast<Clock::duration>(stale_window_);
            if (span > max_tp - entry.expires) return max_tp;
            return entry.expires + span;
        }
        static auto same(Key const& a,View const& view,std::span<std::uint8_t const> query) noexcept -> bool {
            return a.view.matches(view) && std::ranges::equal(a.query,query);
        }
        static auto same(Key const& a,Key const& b) noexcept -> bool {
            return same(a,b.view,b.query);
        }
        auto hash_key(View const& view,std::span<std::uint8_t const> query) const noexcept -> std::size_t {
            auto load64 = [](std::uint8_t const* p) noexcept -> std::uint64_t {
                std::uint64_t v = 0; std::memcpy(&v, p, 8); return v;
            };
            utility::SipHash24 h(hash_key_[0], hash_key_[1]);
            h.mix(static_cast<std::uint64_t>(view.upstream));
            h.mix(view.policy_view);
            h.mix((static_cast<std::uint64_t>(view.scope) << 32) | (static_cast<std::uint64_t>(view.port) << 3) |
                (static_cast<std::uint64_t>(view.ipv6) << 2) | (static_cast<std::uint64_t>(view.tcp) << 1) |
                static_cast<std::uint64_t>(view.local));
            h.mix(load64(view.address.data()));
            h.mix(load64(view.address.data() + 8));
            h.mix_bytes(query);
            return static_cast<std::size_t>(h.finish());
        }
        auto hash_key(Key const& k) const noexcept -> std::size_t {
            return hash_key(k.view,k.query);
        }
        static auto cacheable_query(QueryMessage const& query) -> bool {
            // ECS is keyed by its exact source prefix; transaction-specific
            // options (e.g. COOKIE) are not reusable.
            return !(query.edns && !query.edns->options.empty() &&
                (query.edns->options.size()!=1 || query.edns->options[0].code!=8 || !query_client_subnet(*query.edns)));
        }
        enum class EncodeStatus { ok, invalid, too_large };
        static auto encode_query_into(QueryMessage const& query,std::span<std::uint8_t,512> buf,
            std::size_t& out_len) -> EncodeStatus {
            constexpr std::uint16_t kQueryFlags=0x0100 | checking_disabled_flag | authenticated_data_flag;
            if((query.flags & ~kQueryFlags)!=0 || !query.question.type || !query.question.klass)
                return EncodeStatus::invalid;
            std::size_t pos=0;
            auto put16=[&](std::uint16_t v) noexcept {
                buf[pos++]=static_cast<std::uint8_t>(v >> 8);
                buf[pos++]=static_cast<std::uint8_t>(v & 0xffu);
            };
            put16(0); put16(query.flags); put16(1);
            put16(0); put16(0); put16(query.edns ? 1 : 0);
            if(!message_wire::visit_labels(query.question.name,[&](std::string_view label) {
                buf[pos++]=static_cast<std::uint8_t>(label.size());
                for(unsigned char c:label) buf[pos++]=message_wire::lower(c);
            })) return EncodeStatus::invalid;
            buf[pos++]=0;
            put16(query.question.type); put16(query.question.klass);
            if(query.edns) {
                if(query.edns->options.size()>128) return EncodeStatus::invalid;
                std::size_t length=0;
                for(auto const& option:query.edns->options) {
                    if(option.data.size()>65535 || length+4+option.data.size()>65535) return EncodeStatus::invalid;
                    length+=4+option.data.size();
                }
                if(pos+11+length>65535) return EncodeStatus::invalid;
                if(pos+11+length>buf.size()) return EncodeStatus::too_large;
                buf[pos++]=0; put16(41); put16(query.edns->udp_payload_size);
                put16(query.edns->version); put16(query.edns->dnssec_ok ? 0x8000 : 0); put16(static_cast<std::uint16_t>(length));
                for(auto const& option:query.edns->options) {
                    put16(option.code); put16(static_cast<std::uint16_t>(option.data.size()));
                    if(!option.data.empty()) { std::memcpy(buf.data()+pos,option.data.data(),option.data.size()); pos+=option.data.size(); }
                }
            }
            out_len=pos;
            return EncodeStatus::ok;
        }
        static auto key_wire(QueryMessage const& query,std::array<std::uint8_t,512>& stack_buf,
            std::optional<Bytes>& heap_buf) -> std::optional<std::span<std::uint8_t const>> {
            if(!cacheable_query(query)) return {};
            std::size_t len=0;
            auto status=encode_query_into(query,stack_buf,len);
            if(status==EncodeStatus::ok) return std::span<std::uint8_t const>(stack_buf.data(),len);
            if(status==EncodeStatus::invalid) return {};
            auto wire=encode_query(query);
            if(!wire) return {};
            (*wire)[0]=0; (*wire)[1]=0;
            heap_buf.emplace(std::move(*wire));
            return std::span<std::uint8_t const>(*heap_buf);
        }
        // Borrow the lookup bytes until a new pending record actually needs ownership.
        static auto own_key(View const& view,std::span<std::uint8_t const> wire,std::optional<Bytes>& heap) -> Key {
            return Key{view,heap ? std::move(*heap) : Bytes(wire.begin(),wire.end())};
        }
        auto erase_idx(std::uint32_t idx) noexcept -> void { bytes_-=entries_.at(idx).cost; entries_.erase(idx); }
    public:
        static constexpr std::size_t default_capacity = 65536;
        static constexpr std::size_t max_capacity = std::numeric_limits<std::uint32_t>::max() / 2;
        static constexpr std::size_t default_byte_capacity = 64ull * 1024u * 1024u;
        static constexpr std::size_t default_max_pending = 4096;
        static constexpr std::size_t max_pending_limit = std::numeric_limits<std::uint32_t>::max() / 2;
        static constexpr std::size_t max_waiters_per_flight = 1024;
        struct StaleReply { Bytes wire;std::optional<Ticket> refresh; };

        explicit MessageCache(std::chrono::seconds stale_window = {},
                              std::size_t capacity = default_capacity,
                              std::size_t byte_capacity = default_byte_capacity,
                              std::size_t max_pending = default_max_pending)
            : capacity_(std::clamp<std::size_t>(capacity, 1, max_capacity)),
              byte_capacity_(std::max<std::size_t>(byte_capacity, 4096)),
              max_pending_(std::clamp<std::size_t>(max_pending, 1, max_pending_limit)),
              stale_window_(std::max(stale_window, std::chrono::seconds::zero())),
              refresh_stop_(stale_window_.count() > 0 ? std::stop_source{} : std::stop_source{std::nostopstate}),
              hash_key_(init_hash_key(this)) {}
        [[nodiscard]] auto capacity() const noexcept -> std::size_t { return capacity_; }
        [[nodiscard]] auto byte_capacity() const noexcept -> std::size_t { return byte_capacity_; }
        [[nodiscard]] auto max_pending() const noexcept -> std::size_t { return max_pending_; }
        auto optimistic() const noexcept -> bool {return stale_window_.count()>0 && !refresh_stop_.stop_requested();}
        [[nodiscard]] auto entry_count() const noexcept -> std::size_t { return entries_.size(); }
        auto clear_entries() noexcept -> void { entries_={}; bytes_=0; }
        auto refresh_token() const noexcept -> std::stop_token {return refresh_stop_.get_token();}
        auto stop_refreshes() noexcept -> void {refresh_stop_.request_stop();}
        template<class Include,class Emit>
        auto checkpoint(Clock::time_point now,std::size_t bytes_left,std::size_t overhead,
            Include include,Emit emit) -> void {
            Bytes scratch;
            // Reclaim dead entries during the existing snapshot walk. Stale
            // answers stay available for refresh but never go back on disk.
            entries_.erase_if([&](Entry const& entry) {
                auto const& view=entry.key.view;
                if ((view.local && view.snapshot.expired()) ||
                    (now>=entry.expires && (!entry.response.stale_allowed || now>=stale_until(entry)))) {
                    bytes_-=entry.cost;
                    return true;
                }
                if (now>=entry.expires || !include(view)) return false;
                auto cost=overhead+entry.key.query.size()+entry.response.wire.size();
                if (cost>bytes_left || entry.key.query.size()>65535) return false;
                auto remaining=std::chrono::duration_cast<std::chrono::seconds>(entry.expires-now).count();
                if (remaining<=0) return false;
                auto elapsed=std::chrono::ceil<std::chrono::seconds>(now-entry.stored).count();
                auto ttl=static_cast<std::uint32_t>(remaining);
                entry.response.reply(scratch,static_cast<std::uint64_t>(std::max<std::int64_t>(elapsed,0)),0,ttl);
                emit(entry.key.view,entry.key.query,scratch,ttl);
                bytes_left-=cost;
                return false;
            });
            if (entries_.empty()) clear_entries();
        }

        auto restore(this MessageCache& self,View const& view,std::span<std::uint8_t const> question,
            Bytes answer,std::uint32_t remaining,std::uint32_t elapsed,Clock::time_point now) -> bool {
            auto query=parse_query(question);
            if (!query || query->id) return false;
            auto parsed=parse_owned_response(std::move(answer),0,query->question);
            if (!parsed || !validate_response_ecs(*query,*parsed)) return false;
            if (elapsed>=remaining) return true;
            if (!age_response(*parsed,elapsed,0,remaining-elapsed)) return false;
            auto ticket=self.begin(view,*query);
            if (!ticket) return false;
            self.publish(*ticket,*query,std::move(*parsed),now);
            return true;
        }
        auto clear() noexcept -> void {clear_entries();pending_.clear();flights_.clear();sweep_after_=0;}
        [[nodiscard]] auto network_epoch() const noexcept -> std::uint64_t { return network_epoch_; }
        auto cancel_and_clear() noexcept -> void {
            ++network_epoch_;
            auto live=std::move(flights_);
            flights_.clear();sweep_after_=0;
            clear_entries();
            pending_.clear();
            if (optimistic()) {
                refresh_stop_.request_stop();
                try { refresh_stop_=std::stop_source{}; } catch (...) {}
            }
            for (auto const& weak : live) {
                if (auto flight=weak.lock()) {
                    if (!flight->result) flight->result.emplace(std::unexpected(detail::ResolveError::canceled));
                    flight->stop.request_stop();
                    flight->changed.set();
                }
            }
        }
        [[nodiscard]] auto size() const noexcept -> std::size_t { return entries_.size(); }
        [[nodiscard]] auto lookup(View const& view,QueryMessage const& query,Clock::time_point now) -> std::optional<Bytes> {
            std::array<std::uint8_t,512> stack_buf;
            std::optional<Bytes> heap_buf;
            auto qwire=key_wire(query,stack_buf,heap_buf);if(!qwire)return {};
            auto idx=entries_.find(hash_key(view,*qwire),[&](Entry const& entry){return same(entry.key,view,*qwire);});
            if(!idx)return {};
            if(now>=entries_.at(*idx).expires) {
                if (!entries_.at(*idx).response.stale_allowed || now>=stale_until(entries_.at(*idx))) erase_idx(*idx);
                return {};
            }
            entries_.promote(*idx);
            auto const& entry=entries_.at(*idx);
            auto elapsed=std::chrono::ceil<std::chrono::seconds>(now-entry.stored).count();
            auto remaining=std::chrono::duration_cast<std::chrono::seconds>(entry.expires-now).count();
            Bytes wire;
            entry.response.reply(wire,static_cast<std::uint64_t>(std::max<std::int64_t>(elapsed,0)),query.id,
                static_cast<std::uint32_t>(std::max<std::int64_t>(remaining,0)));
            return wire;
        }
        [[nodiscard]] auto lookup_stale(View const& view,QueryMessage const& query,Clock::time_point now)
            -> std::optional<StaleReply> {
            if (!optimistic() || !(query.flags&0x0100) || (query.edns && query.edns->dnssec_ok)) return {};
            std::array<std::uint8_t,512> stack_buf;
            std::optional<Bytes> heap_buf;
            auto qwire=key_wire(query,stack_buf,heap_buf);
            if (!qwire) return {};
            auto const h=hash_key(view,*qwire);
            auto idx=entries_.find(h,[&](Entry const& item) {return same(item.key,view,*qwire);});
            if (!idx) return {};
            auto& entry=entries_.at(*idx);
            if (now<entry.expires || !entry.response.stale_allowed) return {};
            auto remaining=std::chrono::duration_cast<std::chrono::seconds>(stale_until(entry)-now).count();
            if (remaining<1) return {};
            auto ttl=static_cast<std::uint32_t>(std::min<std::int64_t>(remaining,30));
            auto elapsed=std::chrono::ceil<std::chrono::seconds>(now-entry.stored).count();
            Bytes wire;
            entry.response.reply(wire,static_cast<std::uint64_t>(elapsed),query.id,ttl,true);
            wire[3]&=static_cast<std::uint8_t>(~authenticated_data_flag);
            std::optional<Ticket> refresh;
            if (now>=entry.refresh_after && !pending_.has_key(h,[&](Pending const& item) {return same(item.key,view,*qwire);})) {
                refresh=begin(view,query);
                if (refresh) entry.refresh_after=now+std::chrono::seconds(1);
            }
            return StaleReply{std::move(wire),refresh};
        }

        [[nodiscard]] auto join(View const& view,QueryMessage const& query,Clock::time_point deadline)
            -> std::expected<std::optional<JoinedQuery>,detail::ResolveError> {
            std::array<std::uint8_t,512> scratch;
            std::optional<Bytes> heap;
            auto wire=key_wire(query,scratch,heap);
            if (!wire) return std::optional<JoinedQuery>{};
            auto const h=hash_key(view,*wire);
            auto pending=pending_.find_key(h,[&](Pending const& slot) {return same(slot.key,view,*wire);});
            if (pending) {
                auto existing=pending_.at(*pending).flight.lock();
                if (existing && !existing->result && existing->deadline>Clock::now() && !existing->stop.stop_requested()) {
                    if (existing->waiters>=max_waiters_per_flight) return std::unexpected(detail::ResolveError::limit);
                    return JoinedQuery{std::move(existing),false};
                }
            }
            if (sequence_==std::numeric_limits<std::uint64_t>::max() || (!pending && pending_.size()>=max_pending_))
                return std::unexpected(detail::ResolveError::limit);
            auto flight=std::make_shared<QueryFlight>(deadline);
            // Replaced flights can remain live until their callers drain. Avoid
            // scanning all live waiters on every new query during that interval.
            while (!flights_.empty() && flights_.back().expired()) flights_.pop_back();
            if (flights_.size()>pending_.size() && flights_.size()>=sweep_after_) {
                std::erase_if(flights_,[](auto const& w){return w.expired();});
                sweep_after_=flights_.size()+flights_.size()/2+1;
            }
            flights_.push_back(flight);
            auto next_seq=sequence_+1;
            if (!pending) pending_.emplace(next_seq,h,Pending{own_key(view,*wire,heap),next_seq,flight});
            else {
                pending_.rekey_query(*pending,next_seq);
                pending_.at(*pending).sequence=next_seq;
                pending_.at(*pending).flight=flight;
            }
            sequence_=next_seq;
            flight->ticket=Ticket{sequence_};
            return JoinedQuery{std::move(flight),true};
        }

        [[nodiscard]] auto begin(View const& view,QueryMessage const& query) -> std::optional<Ticket> {
            std::array<std::uint8_t,512> scratch;
            std::optional<Bytes> heap;
            auto wire=key_wire(query,scratch,heap);if(!wire || sequence_==std::numeric_limits<std::uint64_t>::max())return {};
            auto const h=hash_key(view,*wire);
            auto it=pending_.find_key(h,[&](Pending const& pending){return same(pending.key,view,*wire);});
            if(!it && pending_.size()>=max_pending_)return {};
            auto sequence=sequence_+1;
            if(!it) pending_.emplace(sequence,h,Pending{own_key(view,*wire,heap),sequence,{}});
            else {
                pending_.rekey_query(*it,sequence);
                pending_.at(*it).sequence=sequence;
                pending_.at(*it).flight.reset();
            }
            sequence_=sequence;
            return Ticket{sequence};
        }
        auto cancel(Ticket const& ticket) noexcept -> void {
            if(auto idx=pending_.find_query(ticket.sequence)) pending_.erase(*idx);
        }
        auto publish(Ticket const& ticket,QueryMessage const& query,Response response,Clock::time_point now) -> void {
            auto idx=pending_.find_query(ticket.sequence);
            if(!idx)return;
            Key k=std::move(pending_.at(*idx).key);pending_.erase(*idx);
            if(response.flags&0x0200 || !validate_response_ecs(query,response))return;
            bool ecs=query.edns && query.edns->options.size()==1 && query.edns->options[0].code==8;
            if(!edns_options_allowed(response, ecs, ecs)) return;
            auto ttl=ResponseCache::lifetime(response,query.question);
            auto h=hash_key(k);
            if(auto old=entries_.find(h,[&](Entry const& value){return same(value.key,k);})) erase_idx(*old);
            if(!ttl)return;
            Entry entry{std::move(k),{},now,now+std::chrono::seconds(*ttl)};
            if (!entry.response.assign(response,query.question)) return;
            entry.cost=sizeof(Entry)+entry.key.query.capacity()+entry.response.wire.capacity();
            if (entry.response.extra) entry.cost+=response.records.size()*sizeof(std::uint16_t);
            if(entry.cost>byte_capacity_)return;
            while(!entries_.empty() && (entries_.size()>=capacity_ || bytes_>byte_capacity_-entry.cost)) {
                erase_idx(*entries_.lru());
            }
            auto const cost=entry.cost;
            (void)entries_.insert_front(h,std::move(entry));
            bytes_+=cost;
        }
    };
}
