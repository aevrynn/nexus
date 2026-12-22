export module hysteria2.application;
import std;
import hysteria2.auth;
import hysteria2.dispatch;
import hysteria2.wire;
import hysteria2.stream_state;
import quic.connection;
import quic.http3;
import http.header;
import ngtcp2;
import nghttp3;

export namespace hysteria2 {
    // One executor, borrowed immutable auth profile and concrete hooks; Streams==0 grows dynamically.
    template<class Tls,class Hooks,std::size_t Streams=16,std::size_t Window=16384>
    class Application {
        static_assert((Streams==0 || Streams<=65535) && Window>=8192);
        static constexpr bool kDynamicStreams = (Streams == 0);
        static constexpr std::size_t kInitialStreams = Streams ? Streams : std::size_t{1024};
        using State=StreamState<Window>;
        using StreamStorage = std::conditional_t<kDynamicStreams, std::vector<std::unique_ptr<State>>, std::array<std::unique_ptr<State>, Streams ? Streams : 1>>;
        using ActiveStorage = std::conditional_t<kDynamicStreams, std::vector<std::uint32_t>, std::array<std::uint32_t, Streams ? Streams : 1>>;
    public:
        using Transport=quic::Connection<Tls,Application>;
        using Http3=quic::Http3<Application>;
        static constexpr std::size_t stream_capacity=Streams,window_bytes=Window;
    private:
        Tls& tls_; Hooks& hooks_; nghttp3::nghttp3_mem memory_; Http3 http3_{*this}; Transport* transport_=nullptr;
        StreamStorage streams_{}; ActiveStorage active_slots_{}; std::vector<std::uint32_t> free_slots_{};
        TxReadyQueue tx_ready_{};
        std::uint64_t next_generation_=1,time_=0;
        std::size_t active_count_=0,pending_requests_=0,pending_masquerades_=0,receive_limit_;
        std::int64_t auth_stream_=-1; std::optional<ClientAuthHeaders> client_auth_;
        ServerAuth local_auth_{false,true,0}; std::optional<ServerAuth> peer_auth_;
        std::optional<CongestionPolicy> congestion_; std::optional<std::pair<std::uint64_t,bool>> pending_congestion_;
        bool server_,handshake_=false,authenticated_=false,stopping_=false,io_joined_=false; std::uint8_t output_turn_=0;
        auto signal() noexcept -> void { static_assert(noexcept(hooks_.changed())); hooks_.changed(); }
        auto stream_progress() noexcept -> void {
            if constexpr (requires { hooks_.stream_progress(); }) hooks_.stream_progress();
            else signal();
        }
        auto stop_business() noexcept -> void { if (std::exchange(stopping_,true)) return; if constexpr (requires {hooks_.stopping();}) hooks_.stopping(); signal(); }
        auto set_phase(State& s,StreamPhase p) noexcept -> void {
            if (s.tcp && s.phase==StreamPhase::request) --pending_requests_;
            if (!s.tcp && s.masquerade_pending && s.phase==StreamPhase::masquerade) --pending_masquerades_;
            s.phase=p;
            if (s.tcp && s.phase==StreamPhase::request) ++pending_requests_;
            if (!s.tcp && s.masquerade_pending && s.phase==StreamPhase::masquerade) ++pending_masquerades_;
        }
        auto set_masquerade_pending(State& s,bool v) noexcept -> void {
            if (!s.tcp && s.masquerade_pending && s.phase==StreamPhase::masquerade) --pending_masquerades_;
            s.masquerade_pending=v;
            if (!s.tcp && s.masquerade_pending && s.phase==StreamPhase::masquerade) ++pending_masquerades_;
        }
        auto free_slot(std::size_t sl) noexcept -> void {
            auto& st=streams_[sl]; if (!st) return;
            tx_ready_.remove(streams_,static_cast<std::uint32_t>(sl));
            set_phase(*st,StreamPhase::closed); set_masquerade_pending(*st,false);
            auto const pos=st->active_pos; auto const last=active_slots_[--active_count_];
            if (pos<active_count_) { active_slots_[pos]=last; streams_[last]->active_pos=pos; }
            st.reset();
            if constexpr (kDynamicStreams) try { free_slots_.push_back(static_cast<std::uint32_t>(sl)); } catch (...) {}
        }
        auto find(std::int64_t id) noexcept -> State* { for (std::size_t i=0;i<active_count_;++i) if (auto& s=streams_[active_slots_[i]]; s->id==id) return &*s; return nullptr; }
        auto resolve(std::int64_t id,void* owner) noexcept -> State* { auto* s=static_cast<State*>(owner); return s && s->id==id ? s : ((id&2) ? nullptr : find(id)); }
        auto clear_user_data(std::int64_t id) noexcept -> void { if (transport_ && transport_->native() && id>=0) (void)ngtcp2::ngtcp2_conn_set_stream_user_data(transport_->native(),id,nullptr); }
        auto uses_http3(State const& state) const noexcept -> bool { return !state.tcp && (!server_ || state.dispatch.route()==StreamRoute::http3); }
        auto get(StreamHandle handle) noexcept -> State* { return (handle.slot<streams_.size() && streams_[handle.slot] && streams_[handle.slot]->generation==handle.generation) ? &*streams_[handle.slot] : nullptr; }
        auto create(std::int64_t id) -> State* {
            if (!next_generation_) return nullptr;
            try {
                auto created=std::make_unique<State>(id,next_generation_,server_,memory_,receive_limit_);
                std::uint32_t slot=0;
                if constexpr (kDynamicStreams) {
                    if (!free_slots_.empty()) { slot=free_slots_.back(); free_slots_.pop_back(); }
                    else { auto const next=streams_.size()+1; if (active_slots_.size()<next) active_slots_.resize(next); free_slots_.reserve(next); streams_.emplace_back(); slot=static_cast<std::uint32_t>(next-1); }
                } else {
                    auto it=std::ranges::find_if(streams_,[](auto const& p){ return !p; });
                    if (it==streams_.end()) return nullptr;
                    slot=static_cast<std::uint32_t>(it-streams_.begin());
                }
                ++next_generation_; created->slot=slot; created->active_pos=static_cast<std::uint32_t>(active_count_);
                streams_[slot]=std::move(created); active_slots_[active_count_++]=slot; return streams_[slot].get();
            } catch (std::bad_alloc const&) { return nullptr; }
        }
        auto handle(State const& state) const noexcept -> StreamHandle { return {state.slot,state.generation}; }
        auto credit(std::int64_t id,std::size_t bytes) -> int { auto err=ngtcp2::ngtcp2_conn_extend_max_stream_offset(transport_->native(),id,bytes); if (!err) ngtcp2::ngtcp2_conn_extend_max_offset(transport_->native(),bytes); return err; }
        auto reject(State& state,std::uint64_t code=0x100) -> int { set_phase(state,StreamPhase::reset); state.reset_code=code; signal(); return ngtcp2::ngtcp2_conn_shutdown_stream(transport_->native(),0,state.id,code); }
        auto tcp_input(State& state,std::span<std::uint8_t const> bytes,bool fin) -> int {
            if (state.phase==StreamPhase::reset || state.transport_closed) return 0;
            bool header_ready=false;
            if (!state.header_done) {
                auto parsed=server_ ? std::get<TcpRequestDecoder>(state.header).feed(bytes) : std::get<TcpResponseDecoder>(state.header).feed(bytes);
                if (parsed.status!=WireStatus::incomplete && parsed.status!=WireStatus::accepted) return reject(state);
                if (auto error=credit(state.id,parsed.consumed)) return error;
                bytes=bytes.subspan(parsed.consumed);
                if (parsed.status==WireStatus::accepted) {
                    state.header_done=true;
                    set_phase(state,server_ ? StreamPhase::request :
                        (std::get<TcpResponseDecoder>(state.header).response()->status==TcpStatus::success ? StreamPhase::ready : StreamPhase::rejected));
                    header_ready=true;
                } else if (fin) return reject(state);
            }
            // A reader waits only when the queue is empty. Coalesce subsequent
            // STREAM frames until the reader drains it, but always announce FIN.
            bool const readable=!bytes.empty() && !state.input.size();
            if (!state.input.append(bytes)) return ngtcp2::err_callback_failure;
            if (fin) state.input_fin=true;
            if (header_ready || fin) signal();
            else if (readable) stream_progress();
            return 0;
        }
        template<std::size_t Count> static auto fields(std::array<http::HeaderField,Count> const& source) noexcept -> std::array<nghttp3::nghttp3_nv,Count> {
            std::array<nghttp3::nghttp3_nv,Count> out{};
            for (std::size_t i=0;i<Count;++i) { auto const& field=source[i];
                out[i]={reinterpret_cast<std::uint8_t const*>(field.name.data()),reinterpret_cast<std::uint8_t const*>(field.value.data()),field.name.size(),field.value.size(),
                    static_cast<std::uint8_t>(field.name=="hysteria-auth" ? nghttp3::nv_flag_never_index : nghttp3::nv_flag_none)};
            } return out;
        }
        auto authenticate_client() -> int {
            auto* state=create(-1); if (!state) return ngtcp2::err_callback_failure;
            auto error=ngtcp2::ngtcp2_conn_open_bidi_stream(transport_->native(),&state->id,state);
            if (error) { free_slot(state->slot); return error; }
            auth_stream_=state->id;
            return http3_.request(auth_stream_,fields(client_auth_->fields()));
        }
    public:
        Application(Tls& tls,Hooks& hooks,bool server,nghttp3::nghttp3_mem const& memory,
            std::string_view credential={},ServerAuth auth={false,true,0},std::optional<CongestionPolicy> congestion={},
            std::size_t receive_limit=Window)
            :tls_(tls),hooks_(hooks),memory_(memory),receive_limit_(receive_limit ? receive_limit : Window),
             local_auth_(auth),congestion_(congestion),server_(server) {
            if (!server) {
                auto headers=ClientAuthHeaders::create(credential,congestion_ ? congestion_->receive_bps : 0); if (!headers) throw std::invalid_argument("invalid Hy2 credential");
                client_auth_=*headers;
            }
            // Explicit congestion policy is applied after authentication.
            if (auth.receive_bps && !congestion_) throw std::invalid_argument("unsupported Hy2 congestion policy");
        }
        Application(Application const&)=delete;
        auto operator=(Application const&) -> Application& = delete;
        auto attach(Transport& transport) noexcept -> void { transport_=&transport; }
        auto take_congestion() noexcept -> std::optional<std::pair<std::uint64_t,bool>> {return std::exchange(pending_congestion_,{});}
        auto authenticated() const noexcept -> bool { return authenticated_; }
        auto handshake_complete() const noexcept -> bool { return handshake_; }
        auto peer_auth() const noexcept -> std::optional<ServerAuth> { return peer_auth_; }
        auto stopping() const noexcept -> bool { return stopping_; }
        auto time(std::uint64_t now) noexcept -> void { time_=now; }
        auto request_stop() noexcept -> void {
            stop_business();
            http3_.stop();
        }
        auto joined() noexcept -> void {
            io_joined_=true;
            for (std::size_t i=0;i<active_count_;++i) streams_[active_slots_[i]]->input.clear();
        }
        auto drain() noexcept -> void { http3_.stop(); }
        auto clean() const noexcept -> bool { return !http3_.native() && (!transport_ || !transport_->native()); }
        auto pending() noexcept -> std::optional<StreamHandle> {
            if (!pending_requests_) return {};
            for (std::size_t i=0;i<active_count_;++i) if (auto& s=*streams_[active_slots_[i]]; s.tcp && s.phase==StreamPhase::request) return handle(s);
            return {};
        }
        auto claim(StreamHandle id) noexcept -> bool {
            auto* state=get(id);if(!server_ || !state || state->phase!=StreamPhase::request || stopping_)return false;
            set_phase(*state,StreamPhase::routing);state->business_owned=true;return true;
        }
        auto pending_masquerade() noexcept -> std::optional<StreamHandle> {
            if (!pending_masquerades_) return {};
            for (std::size_t i=0;i<active_count_;++i) if (auto& s=*streams_[active_slots_[i]]; !s.tcp && s.masquerade_pending && s.phase==StreamPhase::masquerade) return handle(s);
            return {};
        }
        auto claim_masquerade(StreamHandle id) noexcept -> bool {
            auto* state=get(id);if(!server_ || !state || !state->masquerade_pending || state->phase!=StreamPhase::masquerade || stopping_)return false;
            set_masquerade_pending(*state,false);state->business_owned=true;return true;
        }
        auto http3_request_headers(StreamHandle id) const noexcept -> std::span<http::HeaderField const> {
            if (id.slot>=streams_.size() || !streams_[id.slot] || streams_[id.slot]->generation!=id.generation) return {};
            return streams_[id.slot]->headers();
        }
        auto respond_http3(StreamHandle id,std::uint16_t status,std::span<std::pair<std::string,std::string> const> extra_headers,
            std::vector<std::uint8_t> body,bool omit_body=false) -> bool {
            auto* state=get(id);
            if (!server_ || !state || state->tcp || state->phase!=StreamPhase::masquerade || state->transport_closed || stopping_ || !http3_.active()) return false;
            std::uint16_t code=(status>=200 && status<=599) ? status : std::uint16_t{502};
            bool no_body_status=(code==204 || code==304);
            auto status_str=std::to_string(code);
            auto len_str=std::to_string(no_body_status ? std::size_t{0} : body.size());
            std::vector<nghttp3::nghttp3_nv> nvs;
            nvs.reserve(2+extra_headers.size());
            auto push=[&](std::string_view k,std::string_view v) { nvs.push_back({reinterpret_cast<std::uint8_t const*>(k.data()),reinterpret_cast<std::uint8_t const*>(v.data()),k.size(),v.size(),nghttp3::nv_flag_none}); };
            push(":status",status_str);
            if (code!=204) push("content-length",len_str);
            for (auto const& [k,v] : extra_headers) if (!k.empty() && k.front()!=':' && !k.starts_with("hysteria-") && k!="content-length") push(k,v);
            bool send_body=!omit_body && !no_body_status && !body.empty();
            if (send_body) state->http3_body.emplace(Http3ResponseBody{std::move(body),0,0}); else state->http3_body.reset();
            if (http3_.response(state->id,nvs,send_body)) { state->http3_body.reset(); return false; }
            set_phase(*state,StreamPhase::closed); signal(); return true;
        }
        auto finish_masquerade(StreamHandle id) noexcept -> void {
            auto* state=get(id); if (!state) return;
            state->business_owned=false; set_masquerade_pending(*state,false);
            if (state->transport_closed) {
                auto remote=server_ && (state->id&3)==0; clear_user_data(state->id); free_slot(id.slot);
                if (remote && transport_ && transport_->active()) { ngtcp2::ngtcp2_conn_extend_max_streams_bidi(transport_->native(),1); signal(); }
                return;
            }
            if (state->phase==StreamPhase::masquerade && !stopping_ && http3_.active()) {
                std::array<http::HeaderField,2> fallback{{{":status","502"},{"content-length","0"}}};
                (void)http3_.response(state->id,fields(fallback)); set_phase(*state,StreamPhase::closed); signal();
            }
        }
        auto phase(StreamHandle id) noexcept -> std::optional<StreamPhase> { auto* state=get(id); return state ? std::optional(state->phase) : std::nullopt; }
        auto address(StreamHandle id) noexcept -> std::string_view { auto* state=get(id); return state ? state->address() : std::string_view{}; }
        auto acknowledged(StreamHandle id) noexcept -> bool { auto* state=get(id); return state && !state->output.size() && (!state->output_fin || state->fin_accepted); }
        auto fin_accepted(StreamHandle id) noexcept -> bool { auto* state=get(id); return state && state->fin_accepted; }
        auto output_stopped(StreamHandle id) noexcept -> bool { auto* state=get(id); return !state || state->output_stopped; }
        auto reset_code(StreamHandle id) noexcept -> std::optional<std::uint64_t> { auto* state=get(id); return state && state->phase==StreamPhase::reset ? std::optional(state->reset_code) : std::nullopt; }
        auto buffered_input(StreamHandle id) noexcept -> std::optional<std::size_t> { auto* state=get(id);return state?std::optional(state->input.size()):std::nullopt; }
        auto buffered_output(StreamHandle id) noexcept -> std::optional<std::size_t> { auto* state=get(id);return state?std::optional(state->output.size()):std::nullopt; }
        auto datagram_budget() const noexcept -> std::size_t {
            if (!authenticated_ || stopping_ || !(server_ ? local_auth_.udp : peer_auth_->udp)) return 0;
            auto* parameters=ngtcp2::ngtcp2_conn_get_remote_transport_params2(transport_->native());
            // Conservative minimum-path budget includes a maximal short CID,
            // packet number and AEAD tag, without relying on PMTU growth.
            return parameters && parameters->max_datagram_frame_size>3 ? static_cast<std::size_t>(std::min<std::uint64_t>(1150,parameters->max_datagram_frame_size-3)) : 0;
        }
        auto open(std::string_view address,std::span<std::uint8_t const> padding={}) -> std::expected<StreamHandle,ApplicationError> {
            if (server_ || !authenticated_ || stopping_) return std::unexpected(ApplicationError::state);
            auto encoded=encode_tcp_request(address,padding); if (!encoded) return std::unexpected(ApplicationError::header);
            auto* state=create(-1); if (!state) return std::unexpected(ApplicationError::capacity);
            auto id=handle(*state);
            if (ngtcp2::ngtcp2_conn_open_bidi_stream(transport_->native(),&state->id,state)) { free_slot(id.slot); return std::unexpected(ApplicationError::capacity); }
            state->tcp=true; state->business_owned=true; state->output.append(*encoded); tx_ready_.push(streams_,state->slot); signal(); return id;
        }
        auto respond(StreamHandle id,TcpStatus status,std::string_view message={},std::span<std::uint8_t const> padding={}) -> std::expected<void,ApplicationError> {
            auto* state=get(id); if (!server_ || !state || (state->phase!=StreamPhase::request && state->phase!=StreamPhase::routing) || stopping_) return std::unexpected(ApplicationError::state);
            auto encoded=encode_tcp_response(status,message,padding); if (!encoded || !state->output.append(*encoded)) return std::unexpected(ApplicationError::header);
            state->business_owned=true;
            set_phase(*state,status==TcpStatus::success ? StreamPhase::ready : StreamPhase::rejected);
            if (status!=TcpStatus::success) state->output_fin=true;
            tx_ready_.push(streams_,state->slot); signal(); return {};
        }
    private:
        auto writable(State const& state,bool early) const noexcept -> bool { return state.phase==StreamPhase::ready || (early && !server_ && state.tcp && state.phase==StreamPhase::opening); }
    public:
        auto send(StreamHandle id,std::span<std::uint8_t const> bytes,bool early=false) noexcept -> std::expected<std::size_t,ApplicationError> {
            auto* state=get(id); if (!state || !writable(*state,early) || state->output_fin || state->output_stopped || stopping_) return std::unexpected(ApplicationError::state);
            auto size=std::min(bytes.size(),state->output.available()); if (!state->output.append(bytes.first(size))) return std::unexpected(ApplicationError::flow_control);
            if (size) { tx_ready_.push(streams_,state->slot); stream_progress(); } return size;
        }
        auto close_output(StreamHandle id,bool early=false) noexcept -> bool {
            auto* state=get(id); if (!state || !writable(*state,early) || state->output_stopped || stopping_) return false;
            state->output_fin=true; tx_ready_.push(streams_,state->slot); signal(); return true;
        }
        auto reset(StreamHandle id,std::uint64_t code=0x100) -> bool {
            auto* state=get(id); return state && !stopping_ && !state->transport_closed && !reject(*state,code);
        }
        auto read(StreamHandle id,std::span<std::uint8_t> output) -> std::expected<StreamRead,ApplicationError> {
            auto* state=get(id); if (!state || !state->tcp || state->phase==StreamPhase::reset) return std::unexpected(ApplicationError::state);
            if (state->phase!=StreamPhase::ready && state->phase!=StreamPhase::closed) return std::unexpected(ApplicationError::state);
            auto size=state->input.pull(output);
            if (size && !state->transport_closed && credit(state->id,size)) return std::unexpected(ApplicationError::flow_control);
            if (size) stream_progress(); return StreamRead{size,state->input_fin && !state->input.size()};
        }
        auto release(StreamHandle id) noexcept -> bool {
            auto* state=get(id); if (!state || !state->transport_closed) return false;
            auto remote=server_ && (state->id&3)==0;
            clear_user_data(state->id); free_slot(id.slot);
            if (remote && transport_ && transport_->active()) { ngtcp2::ngtcp2_conn_extend_max_streams_bidi(transport_->native(),1); signal(); }
            return true;
        }
        auto abandon(StreamHandle id) noexcept -> void {
            auto* state=get(id);if(!state)return;
            if(state->transport_closed){(void)release(id);return;}
            state->abandoned=true;
            if(server_ && state->phase==StreamPhase::rejected && state->output_fin)return;
            if(state->input_fin && state->output_fin && state->fin_accepted && !state->input.size())return;
            if(!stopping_)try{(void)reject(*state);}catch(...){}
        }
        auto closing(Http3&,int) noexcept -> bool { stop_business(); return io_joined_ && (!transport_ || !transport_->native()); }
        auto connection_closed(Http3&,int) noexcept -> void { for (std::size_t i=0;i<active_count_;++i) streams_[active_slots_[i]]->clear_headers(); }
        auto connection_closed(Transport&,int) noexcept -> void {
            request_stop();
            for (std::size_t i=0;i<active_count_;++i) { auto& state=streams_[active_slots_[i]]; state->transport_closed=true; if (state->phase!=StreamPhase::reset && state->phase!=StreamPhase::rejected) set_phase(*state,state->input_fin && state->header_done ? StreamPhase::closed : StreamPhase::reset); }
            http3_.stop(); tls_.cancel(); signal();
            for(std::size_t i=active_count_;i>0;--i){auto sl=active_slots_[i-1]; if(streams_[sl]->abandoned || !streams_[sl]->business_owned) free_slot(sl);}
        }
        auto handshake_complete(Transport& transport) -> int {
            if (!tls_.complete() || &transport!=transport_ || stopping_) return ngtcp2::err_callback_failure;
            auto* parameters=ngtcp2::ngtcp2_conn_get_local_transport_params2(transport.native());
            if (!parameters || (!kDynamicStreams && parameters->initial_max_streams_bidi>Streams) ||
                parameters->initial_max_stream_data_bidi_local>receive_limit_ ||
                parameters->initial_max_stream_data_bidi_remote>receive_limit_) return ngtcp2::err_callback_failure;
            handshake_=true;
            nghttp3::nghttp3_settings settings{}; nghttp3::nghttp3_settings_default_versioned(nghttp3::settings_version,&settings);
            settings.qpack_max_dtable_capacity=settings.qpack_encoder_max_dtable_capacity=4096; settings.qpack_blocked_streams=kInitialStreams;
            if (auto error=http3_.start(server_,settings,memory_)) return error;
            if (server_) nghttp3::nghttp3_conn_set_max_client_streams_bidi(http3_.native(),kInitialStreams);
            nghttp3::nghttp3_conn_set_max_concurrent_streams(http3_.native(),kInitialStreams);
            std::array<std::int64_t,3> ids{};
            for (auto& id:ids) if (auto error=ngtcp2::ngtcp2_conn_open_uni_stream(transport.native(),&id,nullptr)) return error;
            if (auto error=http3_.bind(ids[0],ids[1],ids[2])) return error;
            signal(); return server_ ? 0 : authenticate_client();
        }
        auto handshake_confirmed(Transport&) -> int { return 0; }
        auto stream_data(Transport&,std::uint32_t flags,std::int64_t id,std::uint64_t offset,std::span<std::uint8_t const> bytes,void* owner) -> int {
            bool fin=flags&ngtcp2::stream_data_flag_fin;
            if (stopping_ || !handshake_) return ngtcp2::err_callback_failure;
            if (id&2) { auto consumed=http3_.read(id,bytes,fin,time_); return consumed ? credit(id,*consumed) : ngtcp2::err_callback_failure; }
            auto* state=resolve(id,owner);
            if (!state) { if (!(state=create(id))) return ngtcp2::err_callback_failure;
                if (auto error=ngtcp2::ngtcp2_conn_set_stream_user_data(transport_->native(),id,state)) { free_slot(state->slot); return error; } }
            if (state->phase==StreamPhase::reset || state->transport_closed) return 0;
            if (state->received!=offset) return ngtcp2::err_callback_failure;
            state->received+=bytes.size();
            if (server_ && state->dispatch.route()==StreamRoute::pending) {
                auto route=state->dispatch.feed(bytes,authenticated_,fin); bytes=bytes.subspan(route.consumed);
                if (route.route==StreamRoute::pending) return 0;
                if (route.route==StreamRoute::rejected) { state->abandoned=true;return reject(*state); }
                state->tcp=route.route==StreamRoute::tcp;
                if (state->tcp) { if (auto error=tcp_input(*state,state->dispatch.prefix(),false)) return error; }
                else { auto result=http3_.read(id,state->dispatch.prefix(),false,time_); if (!result) return ngtcp2::err_callback_failure; if (auto error=credit(id,*result)) return error; }
            }
            if (state->tcp) return tcp_input(*state,bytes,fin);
            auto consumed=http3_.read(id,bytes,fin,time_); return consumed ? credit(id,*consumed) : ngtcp2::err_callback_failure;
        }
        auto stream_acked(Transport&,std::int64_t id,std::uint64_t offset,std::uint64_t size,void* owner) -> int {
            auto* state=resolve(id,owner);
            if (state && !uses_http3(*state)) {
                if (!state->output.acknowledge(offset,size)) return ngtcp2::err_callback_failure;
                stream_progress();
                return 0;
            }
            return http3_.active() ? http3_.acknowledged(id,size) : 0;
        }
        auto stream_close(Transport&,std::uint32_t flags,std::int64_t id,std::uint64_t rx,std::uint64_t tx,void* owner) -> int {
            auto* state=resolve(id,owner); if (owner || state) clear_user_data(id);
            if (state && !uses_http3(*state)) {
                state->transport_closed=true;
                if (state->phase==StreamPhase::opening) set_phase(*state,StreamPhase::reset);
                else if (state->phase!=StreamPhase::reset && state->phase!=StreamPhase::rejected) set_phase(*state,StreamPhase::closed);
                signal();if(state->abandoned || !state->business_owned || !state->tcp)(void)release(handle(*state));return 0;
            }
            auto error=http3_.active() ? http3_.close_stream(flags,id,rx,tx) : 0;
            if (state) {
                state->http3_body.reset();
                if (state->business_owned) { state->transport_closed=true; set_phase(*state,StreamPhase::closed); return error; }
                free_slot(state->slot);
            }
            if (server_ && (id&3)==0) ngtcp2::ngtcp2_conn_extend_max_streams_bidi(transport_->native(),1);
            return error;
        }
        auto stream_reset(Transport&,std::int64_t id,std::uint64_t,std::uint64_t code,void* owner) -> int {
            if (auto* state=resolve(id,owner);state && !uses_http3(*state)) {
                if (server_ && !state->business_owned) { state->abandoned=true; return reject(*state,code); }
                set_phase(*state,StreamPhase::reset); state->reset_code=code; signal(); return 0;
            }
            return http3_.shutdown_read(id);
        }
        auto stop_sending(Transport&,std::int64_t id,std::uint64_t code,void* owner) -> int {
            if (auto* state=resolve(id,owner);state && !uses_http3(*state)) {
                // STOP_SENDING affects only our write side. Preserve buffered
                // input and FIN until the business reader consumes them.
                // ngtcp2 closes the write side after this callback returns.
                state->output_stopped=true; signal(); return 0;
            }
            http3_.shutdown_write(id); return 0;
        }
        auto stream_limit(Transport&,std::int64_t id,std::uint64_t,void* owner) -> int {
            signal(); auto* s=resolve(id,owner);
            if (s && s->tcp && !s->transport_closed && !s->output_stopped && s->phase!=StreamPhase::reset && (s->output.pending() || (s->output_fin && !s->fin_accepted))) tx_ready_.push(streams_,s->slot);
            return http3_.active() && (!s || uses_http3(*s)) ? http3_.unblock(id) : 0;
        }
        auto stream_limit(Transport&,bool,std::uint64_t) -> int { signal(); return 0; }
        auto datagram(Transport&,std::span<std::uint8_t const> bytes) -> int {
            if (!authenticated_ || stopping_ || !(server_ ? local_auth_.udp : peer_auth_->udp)) return ngtcp2::err_callback_failure;
            return hooks_.datagram(bytes);
        }
        auto stamp_connection_id(std::span<std::uint8_t> cid) noexcept -> void { if constexpr(requires{hooks_.stamp_connection_id(cid);}) hooks_.stamp_connection_id(cid); }
        auto add_connection_id(Transport&,ngtcp2::ngtcp2_cid const& id,ngtcp2::ngtcp2_stateless_reset_token const& token) -> int { if constexpr(requires{hooks_.add_connection_id(id,token);}) return hooks_.add_connection_id(id,token); else return 0; }
        auto remove_connection_id(Transport&,ngtcp2::ngtcp2_cid const& id) -> int { if constexpr(requires{hooks_.remove_connection_id(id);}) return hooks_.remove_connection_id(id); else return 0; }
        auto begin_headers(Http3&,std::int64_t id,bool trailer,void*) -> int {
            auto* state=find(id); if (!state || trailer || state->tcp) return nghttp3::err_callback_failure;
            state->begin_headers(); return 0;
        }
        auto header(Http3&,std::int64_t id,std::int32_t,nghttp3::nghttp3_rcbuf* name,nghttp3::nghttp3_rcbuf* value,std::uint8_t,bool,void*) -> int {
            auto* state=find(id); return state && state->append_header(name,value) ? 0 : nghttp3::err_callback_failure;
        }
        auto end_headers(Http3& owner,std::int64_t id,bool,bool,void*) -> int {
            auto* state=find(id); if (!state) return nghttp3::err_callback_failure;
            if (!server_) {
                if (id!=auth_stream_ || authenticated_) return nghttp3::err_callback_failure;
                auto auth=parse_server_auth(state->headers()); if (!auth) return nghttp3::err_callback_failure;
                if(congestion_)pending_congestion_=std::pair{client_congestion(*congestion_,*auth),!congestion_->disable_compensation};
                peer_auth_=*auth; authenticated_=true; signal(); return 0;
            }
            auto auth=parse_client_auth(state->headers());
            // A repeated well-formed request keeps the authenticated identity
            // and the initially selected controller.
            if (auth && authenticated_) {
                auto response=ServerAuthHeaders::create(local_auth_); if (!response) return nghttp3::err_callback_failure;
                return owner.response(id,fields(response->fields()));
            }
            auto selected=auth && congestion_ ? server_congestion(*congestion_,auth->receive_bps) : std::optional<std::uint64_t>{0};
            if (auth && !authenticated_ && selected && (congestion_ || local_auth_.automatic || !auth->receive_bps) && hooks_.authenticate(*auth)) {
                if(congestion_) {
                    local_auth_.automatic=!*selected;local_auth_.receive_bps=congestion_->receive_bps;
                }
                auto response=ServerAuthHeaders::create(local_auth_); if (!response) return nghttp3::err_callback_failure;
                auto error=owner.response(id,fields(response->fields()));
                if (!error) {
                    if(congestion_)pending_congestion_=std::pair{*selected,!congestion_->disable_compensation};
                    authenticated_=true; auth_stream_=id; signal();
                }
                return error;
            }
            if constexpr (requires { hooks_.has_masquerade(); }) {
                if (hooks_.has_masquerade()) {
                    set_phase(*state,StreamPhase::masquerade);
                    set_masquerade_pending(*state,true);
                    state->business_owned=true;
                    signal();
                    return 0;
                }
            }
            std::array<http::HeaderField,2> cover{{{":status","404"},{"content-length","0"}}}; return owner.response(id,fields(cover));
        }
        auto data(Http3&,std::int64_t id,std::span<std::uint8_t const> bytes,void*) -> int { return credit(id,bytes.size()); }
        auto deferred_consume(Http3&,std::int64_t id,std::size_t count,void*) -> int { return credit(id,count); }
        auto data_acked(Http3&,std::int64_t id,std::uint64_t size,void*) -> int {
            if (auto* state=find(id); state && state->http3_body) {
                state->http3_body->acked+=size;
                if (state->http3_body->acked>=state->http3_body->bytes.size()) state->http3_body.reset();
            }
            return 0;
        }
        auto end_stream(Http3&,std::int64_t,void*) -> int { return 0; }
        auto stream_closed(Http3&,std::uint32_t,std::int64_t,std::uint64_t,std::uint64_t,void*) -> int { return 0; }
        auto stop_sending(Http3&,std::int64_t id,std::uint64_t code,void*) -> int { return ngtcp2::ngtcp2_conn_shutdown_stream_read(transport_->native(),0,id,code); }
        auto reset_stream(Http3&,std::int64_t id,std::uint64_t code,void*) -> int { return ngtcp2::ngtcp2_conn_shutdown_stream_write(transport_->native(),0,id,code); }
        auto shutdown(Http3&,std::int64_t) -> int { return 0; }
        auto settings(Http3&,nghttp3::nghttp3_settings const&) -> int { return 0; }
        auto read_data(Http3&,std::int64_t id,std::span<nghttp3::nghttp3_vec> vectors,std::uint32_t& flags,void*) -> nghttp3::nghttp3_ssize {
            auto* state=find(id);
            if (!state || !state->http3_body) return nghttp3::err_wouldblock;
            return state->http3_body->read(vectors,flags);
        }
        auto output(std::span<std::uint8_t> output,std::uint64_t now,ngtcp2::ngtcp2_path* path=nullptr) -> std::expected<std::size_t,int> {
            time_=now; if (stopping_) return std::unexpected(ngtcp2::err_callback_failure);
            auto first=output_turn_++%3;
            for (unsigned attempt=0;attempt<3;++attempt) {
                auto kind=(first+attempt)%3;
                if (kind==0 && http3_.active()) {
                    // nghttp3 initializes exactly the prefix returned in pending->vectors.
                    std::array<nghttp3::nghttp3_vec,16> vectors;
                    auto pending=http3_.write(vectors); if (!pending) return std::unexpected(pending.error());
                    if (pending->stream!=-1) {
                        std::array<ngtcp2::ngtcp2_vec,16> data;
                        for (std::size_t i=0;i<pending->vectors;++i) data[i]={vectors[i].base,vectors[i].len};
                        auto result=transport_->write_stream(output,path,nullptr,pending->stream,std::span(data).first(pending->vectors),pending->fin,now);
                        if (!result) { if (result.error()!=ngtcp2::err_stream_data_blocked) return std::unexpected(result.error()); http3_.block(pending->stream); }
                        else { if (result->stream_bytes>=0) if (auto error=http3_.accepted(pending->stream,result->stream_bytes)) return std::unexpected(error); if (result->packet_bytes) return result->packet_bytes; }
                    }
                } else if (kind==1) {
                    if (auto const queued=tx_ready_.count; queued) {
                        bool const stream_credit=transport_->max_data_left()>0;
                        for (std::size_t count=0;count<queued && tx_ready_.count;++count) {
                            auto const idx=tx_ready_.pop(streams_); auto& state=streams_[idx];
                            if (!state || !state->tcp || state->transport_closed || state->output_stopped || state->phase==StreamPhase::reset || (!state->output.pending() && (!state->output_fin || state->fin_accepted))) continue;
                            if (state->output.pending() && !stream_credit) { tx_ready_.push(streams_,idx); continue; }
                            auto result=state->output.write_to(*transport_,output,path,state->id,state->output_fin,now);
                            if (!result) { if (result.error()==ngtcp2::err_stream_data_blocked) continue; return std::unexpected(result.error()); }
                            if (result->stream_bytes>=0 && state->output_fin && !state->output.pending()) state->fin_accepted=true;
                            if (state->output.pending() || (state->output_fin && !state->fin_accepted)) tx_ready_.push(streams_,idx);
                            if (result->packet_bytes) return result->packet_bytes;
                        }
                    }
                } else if (kind==2) {
                    if constexpr(requires{hooks_.datagram_output();hooks_.datagram_accepted();}) {
                        if (authenticated_) if (auto pending=hooks_.datagram_output()) {
                            auto budget=datagram_budget();
                            if (!budget || pending->header.size()>budget || pending->payload.size()>budget-pending->header.size()) {
                                if constexpr(requires{hooks_.datagram_rejected();})hooks_.datagram_rejected();
                                else return std::unexpected(ngtcp2::err_invalid_argument);
                                signal();continue;
                            }
                            std::array<ngtcp2::ngtcp2_vec,2> data{{{const_cast<std::uint8_t*>(pending->header.data()),pending->header.size()},{const_cast<std::uint8_t*>(pending->payload.data()),pending->payload.size()}}};
                            auto result=transport_->write_datagram(output,path,nullptr,0,data,now);
                            if (!result) return std::unexpected(result.error());
                            if (result->accepted) { hooks_.datagram_accepted();signal(); }
                            if (result->packet_bytes) return result->packet_bytes;
                        }
                    }
                }
            }
            return transport_->write_packet(output,path,nullptr,now);
        }
    };
}
