export module http2.client;
import std;
export import http2.client_types;
import http2.client_state;
import http2.session_core;
import memory.budget;
import nghttp2;

export namespace http2 {
    namespace detail { struct ClientTest; }
    // Synchronous state only. One external driver owns receive/output and its
    // transport; caller body spans remain borrowed until tx_consumed is true.
    class Client {
        friend struct detail::ClientTest;
        using Policy=detail::ClientPolicy;
        using Core=detail::SessionCore<Policy,detail::SharedAccounting>;
        Core core_;
        static auto settings(ClientLimits const& limits) noexcept -> detail::CoreLimits {
            auto max_s=limits.max_concurrent_streams.value_or(0u);
            auto advertised=max_s==0 ? std::uint32_t{250u} : std::min(max_s,std::uint32_t{0x7fffffffu});
            return {limits.connection_window,limits.stream_window,limits.header_fields,limits.header_bytes,
                advertised,limits.decoder_table,limits.encoder_table,limits.outbound_ack,limits.outbound_queue_limit};
        }
        explicit Client(ClientLimits limits,std::shared_ptr<memory::Budget> budget)
            : core_(settings(limits),
                detail::SharedAccounting(limits.library_bytes,std::move(budget)),limits) {}
        auto failure_or_state() const noexcept -> ClientFailure { return failure().value_or(ClientFailure{ClientError::state}); }
        auto stop_native(ClientFailure reason) noexcept -> void {
            core_.abort_native();
            auto& state=core_.policy();state.local_draining=true;
            if(!state.connection_failure)state.connection_failure=reason;
            for(auto& slot:state.slots)if(slot.stream){
                if(!slot.stream->closed&&!slot.stream->failure)slot.stream->failure=ClientFailure{reason.error,reason.code,slot.stream->id};
                slot.stream->closed=true;state.release_stream_body(*slot.stream);
            }
            state.active_streams=0;
        }
        struct Request {
            bool head=false;
            std::optional<std::size_t> length;
        };
        auto request(std::span<FieldView const> fields) const noexcept -> std::expected<Request,ClientFailure> {
            auto const& limits=core_.policy().limits;
            if (fields.size()>limits.header_fields) return std::unexpected(ClientFailure{ClientError::limit});
            bool method=false,scheme=false,path=false,authority=false,regular=false,length_seen=false;
            bool connect=false; Request result; std::size_t total=0;
            for (auto [name,value]:fields) {
                if (name.empty() || name.size()>limits.header_bytes-total || value.size()>limits.header_bytes-total-name.size() ||
                    32>limits.header_bytes-total-name.size()-value.size()) return std::unexpected(ClientFailure{ClientError::headers});
                total+=name.size()+value.size()+32;
                if (!nghttp2::nghttp2_check_header_name(reinterpret_cast<std::uint8_t const*>(name.data()),name.size()) ||
                    !nghttp2::nghttp2_check_header_value_rfc9113(reinterpret_cast<std::uint8_t const*>(value.data()),value.size()) ||
                    std::ranges::any_of(name,[](char c) { return c>='A' && c<='Z'; })) return std::unexpected(ClientFailure{ClientError::headers});
                if (name.front()==':') {
                    if (regular) return std::unexpected(ClientFailure{ClientError::headers});
                    auto bytes=reinterpret_cast<std::uint8_t const*>(value.data());
                    if (name==":method" && !method && nghttp2::nghttp2_check_method(bytes,value.size())) { method=true; connect=value=="CONNECT"; result.head=value=="HEAD"; }
                    else if (name==":scheme" && !scheme && (value=="http" || value=="https")) scheme=true;
                    else if (name==":path" && !path && !value.empty() && (value.front()=='/' || value=="*") && nghttp2::nghttp2_check_path(bytes,value.size())) path=true;
                    else if (name==":authority" && !authority && !value.empty() && value.find('@')==value.npos && nghttp2::nghttp2_check_authority(bytes,value.size())) authority=true;
                    else return std::unexpected(ClientFailure{ClientError::headers});
                } else {
                    regular=true;
                    if (name=="connection" || name=="proxy-connection" || name=="keep-alive" || name=="transfer-encoding" ||
                        name=="upgrade" || (name=="te" && value!="trailers")) return std::unexpected(ClientFailure{ClientError::headers});
                    if (name=="content-length") {
                        std::size_t length=0;
                        if (length_seen || !Policy::unsigned_field(value,length)) return std::unexpected(ClientFailure{ClientError::headers});
                        length_seen=true; result.length=length;
                    }
                }
            }
            if (!method || !authority || (connect ? scheme || path : !scheme || !path)) return std::unexpected(ClientFailure{ClientError::headers});
            return result;
        }
    public:
        Client(Client const&)=delete;
        auto operator=(Client const&) -> Client& = delete;
        static auto create(ClientLimits limits={},std::shared_ptr<memory::Budget> budget={})
            -> std::expected<std::unique_ptr<Client>,ClientFailure> {
            auto capacity=std::max(limits.stream_window,std::size_t{65535});
            if (!limits.stream_window || limits.stream_window>std::size_t(std::numeric_limits<std::int32_t>::max()) ||
                !limits.header_fields || limits.header_fields>100 ||
                limits.header_bytes<32 || !limits.library_bytes || !limits.shared_bytes || !limits.outbound_ack || !limits.outbound_queue_limit || !limits.max_body_chunk)
                return std::unexpected(ClientFailure{ClientError::limit});
            if (!limits.connection_window) {
                auto max_s=limits.max_concurrent_streams.value_or(0u);
                auto mult=max_s==0 ? std::size_t{16} : std::clamp<std::size_t>(max_s,1,32);
                auto scaled=capacity>std::size_t(std::numeric_limits<std::int32_t>::max())/mult
                    ? std::size_t(std::numeric_limits<std::int32_t>::max()) : capacity*mult;
                limits.connection_window=std::max(capacity,std::min<std::size_t>(scaled,32*1024*1024));
            }
            if (limits.connection_window<capacity || limits.connection_window>std::size_t(std::numeric_limits<std::int32_t>::max()) ||
                limits.shared_bytes<sizeof(Client) || (budget && budget->limit()!=limits.shared_bytes)) return std::unexpected(ClientFailure{ClientError::limit});
            std::unique_ptr<Client> self;
            try {
                if (!budget) budget=std::make_shared<memory::Budget>(limits.shared_bytes);
                self.reset(new Client(limits,std::move(budget)));
            } catch (...) { return std::unexpected(ClientFailure{ClientError::allocation}); }
            auto started=self->core_.start(detail::Role::client,settings(limits));
            if (!started) return std::unexpected(started.error()); return self;
        }
        auto failure() const noexcept -> std::optional<ClientFailure> { return core_.policy().application_failure(core_.fragment_pending()); }
        auto goaway() const noexcept -> std::optional<Goaway> { auto const& state=core_.policy();return state.goaway?state.goaway:state.local_goaway; }
        auto library_used() const noexcept -> std::size_t { return core_.library_used(); }
        auto library_peak() const noexcept -> std::size_t { return core_.library_peak(); }
        [[nodiscard]] auto outbound_queue_size() const noexcept -> std::size_t { return core_.outbound_queue_size(); }
        auto memory_charge() const noexcept -> std::size_t { return core_.memory_charge(); }
        auto write_pending() const noexcept -> bool { return core_.write_pending(); }
        auto draining() const noexcept -> bool {auto const& state=core_.policy();return state.local_draining||state.goaway.has_value();}
        auto all_closed() const noexcept -> bool {return core_.policy().active_streams==0;}
        [[nodiscard]] auto available() const noexcept -> bool {
            if (!core_.usable() || failure()) return false;
            auto const& state=core_.policy();
            if (state.goaway || state.local_draining || state.last_id==std::numeric_limits<std::int32_t>::max()) return false;
            auto const local_cap=state.limits.max_concurrent_streams.value_or(0u);
            if (local_cap>0 && state.active_streams>=local_cap) return false;
            auto const remote_cap=nghttp2::nghttp2_session_get_remote_settings(
                core_.native(),nghttp2::NGHTTP2_SETTINGS_MAX_CONCURRENT_STREAMS);
            return state.active_streams<remote_cap;
        }
        auto receive(std::span<std::uint8_t const> bytes) noexcept -> std::expected<std::size_t,ClientFailure> {
            auto result = core_.receive(bytes);
            if (result && !core_.policy().reclaim_retired(core_)) result = std::unexpected(failure_or_state());
            if (!result && core_.failure()) stop_native(*core_.failure());
            return result;
        }
        auto output(std::span<std::uint8_t> bytes) noexcept -> std::expected<std::size_t,ClientFailure> {
            auto& state=core_.policy();
            if(state.local_draining&&!state.local_goaway&&!state.active_streams&&!core_.failure()){
                auto last=nghttp2::nghttp2_session_get_last_proc_stream_id(core_.native());
                auto rc=nghttp2::nghttp2_submit_goaway(core_.native(),0,last,nghttp2::NGHTTP2_NO_ERROR,nullptr,0);
                if(rc){state.core_fail(detail::CoreError::http2,rc);stop_native(*core_.failure());return std::unexpected(*core_.failure());}
                state.local_goaway=Goaway{last,0};
            }
            auto result = core_.output(bytes);
            if (result && !state.reclaim_retired(core_)) result = std::unexpected(failure_or_state());
            if (!result && core_.failure()) stop_native(*core_.failure());
            return result;
        }
        auto cancel(ClientFailure reason={ClientError::canceled}) noexcept -> void { if(!core_.active())stop_native(reason); }
        auto shutdown() noexcept -> std::expected<void,ClientFailure> {
            if(!core_.usable()||failure())return std::unexpected(failure_or_state());core_.policy().local_draining=true;return {};
        }
        auto submit(std::span<FieldView const> fields,BodyView body={}) noexcept -> std::expected<StreamTicket,ClientFailure> {
            if (!core_.usable()) return std::unexpected(failure_or_state());
            auto& state=core_.policy();
            if (state.goaway || state.local_draining) return std::unexpected(ClientFailure{ClientError::goaway});
            body.normalize();
            auto const local_cap=state.limits.max_concurrent_streams.value_or(0u);
            if (body.tail.size() > std::numeric_limits<std::size_t>::max() - body.bytes.size())
                return std::unexpected(ClientFailure{ClientError::limit});
            if (state.last_id==std::numeric_limits<std::int32_t>::max() || body.size()>state.limits.max_body_chunk ||
                (local_cap>0 && state.active_streams>=local_cap) ||
                state.active_streams>=nghttp2::nghttp2_session_get_remote_settings(core_.native(),nghttp2::NGHTTP2_SETTINGS_MAX_CONCURRENT_STREAMS))
                return std::unexpected(ClientFailure{ClientError::limit});
            auto checked=request(fields); if (!checked) return std::unexpected(checked.error());
            if (checked->length && (body.size()>*checked->length || (body.end_stream && body.size()!=*checked->length)))
                return std::unexpected(ClientFailure{ClientError::headers});
            auto capacity=std::max(state.limits.stream_window,std::size_t{65535});
            if (capacity>core_.available() || body.size()>core_.available()-capacity) return std::unexpected(ClientFailure{ClientError::limit});
            while (!state.free_slots.empty() && state.slots[state.free_slots.front()].generation==std::numeric_limits<std::uint32_t>::max())
                state.free_slots.pop_front();
            bool const reused=!state.free_slots.empty();
            std::uint32_t selected=0;
            try {
                state.id_to_slot.prepare_insert();
                if (reused) {
                    selected=state.free_slots.front();
                } else {
                    if (state.slots.size()>=std::numeric_limits<std::uint32_t>::max() ||
                        state.base_generation==std::numeric_limits<std::uint32_t>::max())
                        return std::unexpected(ClientFailure{ClientError::limit});
                    selected=static_cast<std::uint32_t>(state.slots.size());
                    state.slots.emplace_back(Policy::Slot{.generation=state.base_generation});
                }
                state.pending_charge=capacity+body.size();
                state.slots[selected].stream.emplace(capacity,body);
                state.add_charge(state.slots[selected].stream->charge());
                state.pending_charge=0;
            } catch (...) {
                state.pending_charge=0;
                if (!reused && selected<state.slots.size()) state.slots.pop_back();
                return std::unexpected(ClientFailure{ClientError::allocation});
            }
            auto& stream=*state.slots[selected].stream; stream.head=checked->head; stream.request_length=checked->length;
            std::array<nghttp2::nghttp2_nv,100> headers{};
            std::ranges::transform(fields,headers.begin(),[](auto field) { return Core::nv(field.name,field.value); });
            auto provider=core_.provider(&stream);
            auto id=nghttp2::nghttp2_submit_request2(core_.native(),nullptr,headers.data(),fields.size(),body.bytes.empty() && body.end_stream ? nullptr : &provider,&stream);
            if (id<0) {
                state.sub_charge(state.slots[selected].stream->charge());
                state.slots[selected].stream.reset();
                if (!reused) state.slots.pop_back();
                if (nghttp2::nghttp2_is_fatal(id)) {state.core_fail(detail::CoreError::http2,id);stop_native(*core_.failure());}
                return std::unexpected(ClientFailure{ClientError::http2,id});
            }
            if (!(id&1) || id<=state.last_id) {
                state.sub_charge(state.slots[selected].stream->charge());
                state.slots[selected].stream.reset();
                if (!reused) state.slots.pop_back();
                state.core_fail(detail::CoreError::state);stop_native(*core_.failure());return std::unexpected(*failure());
            }
            if (reused) state.free_slots.pop_front();
            stream.id=id; state.last_id=id; state.id_to_slot.emplace(id,selected);
            if (state.keepalive.enabled()) state.keepalive.on_stream_opened(state.active_streams == 0);
            ++state.active_streams; ++state.live_slots; ++state.slots[selected].generation;
            return StreamTicket{selected,state.slots[selected].generation,id};
        }
        auto keepalive_enabled() const noexcept -> bool { return core_.policy().keepalive.enabled(); }
        auto check_keepalive(std::chrono::steady_clock::time_point now) noexcept {
            auto& policy = core_.policy();
            return policy.keepalive.check(core_.native(), policy.active_streams != 0, now);
        }
        auto next_keepalive_deadline() const noexcept {
            auto const& policy = core_.policy();
            return policy.keepalive.next_deadline(policy.active_streams != 0);
        }
        auto ping_in_flight_deadline() const noexcept { return core_.policy().keepalive.in_flight_deadline(); }

        auto provide(StreamTicket ticket,BodyView body) noexcept -> std::expected<bool,ClientFailure> {
            if (!core_.usable() || failure()) return std::unexpected(failure_or_state());
            auto& state=core_.policy(); auto stream=state.ticket(ticket);
            if (!stream || stream->closed || stream->cancel_requested || stream->end_requested) return std::unexpected(ClientFailure{ClientError::state});
            if (!stream->body.empty()) return false;
            auto allowance = std::min({state.limits.max_body_chunk, core_.available(),
                std::numeric_limits<std::size_t>::max() - stream->provided});
            if (body.bytes.size() > allowance || body.tail.size() > allowance - body.bytes.size())
                return std::unexpected(ClientFailure{ClientError::limit});
            body.normalize();
            auto total = stream->provided + body.size();
            if (stream->request_length && (total>*stream->request_length || (body.end_stream && total!=*stream->request_length)))
                return std::unexpected(ClientFailure{ClientError::headers});
            stream->body = body.bytes;
            stream->body_tail = body.tail;
            stream->body_offset = 0;
            state.set_stream_body_reserved(*stream, body.size());
            stream->end_requested = body.end_stream;
            stream->provided = total;
            if (stream->deferred) {
                auto rc=nghttp2::nghttp2_session_resume_data(core_.native(),stream->id);
                if (rc) { state.core_fail(detail::CoreError::http2,rc);stop_native(*core_.failure());return std::unexpected(*failure()); }
                stream->deferred=false;
            }
            return true;
        }
        auto written() noexcept -> void {
            if (!core_.fragment_pending()) ++core_.policy().written_epoch;
        }
        auto writes_flushed(StreamTicket ticket) noexcept -> bool {
            auto& state = core_.policy();
            auto* stream = state.ticket(ticket);
            return stream && !stream->failure && stream->body.empty() && stream->write_epoch <= state.written_epoch;
        }
        auto tx_consumed(StreamTicket ticket) noexcept -> std::expected<bool,ClientFailure> {
            if (core_.active()) return std::unexpected(ClientFailure{ClientError::state});
            auto stream=core_.policy().ticket(ticket); if (!stream) return std::unexpected(ClientFailure{ClientError::state});
            return stream->body.empty();
        }
        auto response(StreamTicket ticket) noexcept -> std::expected<ResponseView,ClientFailure> {
            if (core_.active()) return std::unexpected(ClientFailure{ClientError::state});
            auto stream=core_.policy().ticket(ticket); if (!stream) return std::unexpected(ClientFailure{ClientError::state});
            return ResponseView{stream->status,stream->headers,stream->trailers,stream->local_end,stream->remote_end,stream->closed,
                stream->body.empty(),stream->failure ? stream->failure : failure(),stream->headers_end};
        }
        auto peek(StreamTicket ticket) noexcept -> std::expected<std::span<std::uint8_t const>,ClientFailure> {
            if (core_.active()) return std::unexpected(ClientFailure{ClientError::state});
            auto stream=core_.policy().ticket(ticket); if (!stream) return std::unexpected(ClientFailure{ClientError::state});
            if (stream->failure || failure()) return std::unexpected(stream->failure ? *stream->failure : *failure());
            return stream->input.peek();
        }
        auto peek_segments(StreamTicket ticket) noexcept -> std::expected<InputView, ClientFailure> {
            if (core_.active()) return std::unexpected(ClientFailure{ClientError::state});
            auto* stream = core_.policy().ticket(ticket);
            if (!stream) return std::unexpected(ClientFailure{ClientError::state});
            if (stream->failure || failure()) return std::unexpected(stream->failure ? *stream->failure : *failure());
            return stream->input.segments();
        }
        auto consume(StreamTicket ticket,std::size_t count) noexcept -> std::expected<void,ClientFailure> {
            if (!core_.usable()) return std::unexpected(failure_or_state());
            auto& state=core_.policy(); auto stream=state.ticket(ticket);
            if (!stream || stream->failure || count>stream->input.size()) return std::unexpected(ClientFailure{ClientError::state});
            auto rc=stream->closed ? nghttp2::nghttp2_session_consume_connection(core_.native(),count) :
                nghttp2::nghttp2_session_consume(core_.native(),stream->id,count);
            if (rc) { state.core_fail(detail::CoreError::http2,rc);stop_native(*core_.failure());return std::unexpected(*failure()); }
            stream->consume_input(count); state.credited_connection+=count; if (!stream->closed) state.credited_stream+=count; return {};
        }
        auto reset(StreamTicket ticket,std::uint32_t code=nghttp2::NGHTTP2_CANCEL) noexcept -> std::expected<void,ClientFailure> {
            if (!core_.usable()) return std::unexpected(failure_or_state());
            auto& state=core_.policy(); auto stream=state.ticket(ticket); if (!stream) return std::unexpected(ClientFailure{ClientError::state});
            if (state.reject(core_,*stream,ClientError::reset,code)) {stop_native(*core_.failure());return std::unexpected(*failure());}return {};
        }
        // False means a reset is queued but nghttp2 still retains its provider.
        // Continue draining output/receiving before releasing caller storage.
        auto release(StreamTicket ticket) noexcept -> std::expected<bool,ClientFailure> {
            if (core_.active()) return std::unexpected(ClientFailure{ClientError::state});
            auto& state=core_.policy(); auto stream=state.ticket(ticket); if (!stream) return std::unexpected(ClientFailure{ClientError::state});
            if (!stream->closed && !core_.failure()) {
                auto rejected=reset(ticket); if (!rejected) return std::unexpected(rejected.error()); return false;
            }
            if (!core_.failure() && !state.discard_input(core_,*stream)) return std::unexpected(*failure());
            state.free_slot(ticket.slot); return true;
        }
        // Hand back the application lease synchronously. If nghttp2 still
        // holds the provider, the session reclaims it after the close callback.
        auto abandon(StreamTicket ticket) noexcept -> void {
            if (core_.active()) return;
            auto& state = core_.policy();
            auto* stream = state.ticket(ticket);
            if (!stream || state.slots[ticket.slot].released) return;
            auto result = release(ticket);
            if (result && !*result) state.slots[ticket.slot].released = true;
        }
        auto finish_input() noexcept -> std::expected<void,ClientFailure> {
            if (!core_.usable()) return std::unexpected(failure_or_state());
            auto& state=core_.policy(); state.local_draining=true;
            bool truncated=false;
            for (auto& slot:state.slots) if (slot.stream && !slot.stream->closed) {
                truncated=true; slot.stream->failure=ClientFailure{ClientError::truncated,0,slot.stream->id};
            }
            if (truncated) {stop_native({ClientError::truncated});return std::unexpected(*failure());}
            return {};
        }
    };
}
