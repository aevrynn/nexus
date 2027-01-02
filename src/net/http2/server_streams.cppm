export module http2.server_streams;
import std;
import containers.flat_hash_map;
import http2.client_types;
import http2.client_state;
import http2.headers;
import http2.session_core;
import memory.budget;
import nghttp2;

export namespace http2 {
    struct IncomingView {
        std::span<Header const> headers;
        bool local_end,remote_end,closed;
        std::optional<ClientFailure> failure;
    };

    namespace detail {
        struct PendingTrailers {
            std::vector<Header> fields;
            std::size_t charge = 0;
        };

        struct StreamingServerPolicy : ClientPolicy {
            using Parent=ClientPolicy;
            using Parent::Parent;
            containers::FlatHashMap<std::int32_t, PendingTrailers> pending_trailers;
            std::deque<StreamTicket> ready_accept;
            std::deque<std::uint32_t> pending_reclaim;
            bool reclaim_scan_needed=false;
            auto cleanup() noexcept -> void {
                Parent::cleanup();
                pending_trailers.clear();
                ready_accept.clear();
                pending_reclaim.clear();
                reclaim_scan_needed=false;
            }
            auto schedule_reclaim(std::uint32_t idx) noexcept -> void {
                try { pending_reclaim.push_back(idx); }
                catch (...) { reclaim_scan_needed=true; }
            }
            template<class Core>
            auto begin(Core& core,h2::nghttp2_frame const& frame) noexcept -> int {
                if (frame.headers.cat!=h2::NGHTTP2_HCAT_REQUEST) return 0;
                auto const max_s=this->limits.max_concurrent_streams.value_or(250u);
                auto capacity=std::max<std::size_t>(65535, this->limits.stream_window);
                if (this->local_draining || (max_s>0 && this->live_slots>=max_s) || capacity>core.available()) {
                    auto rc=h2::nghttp2_submit_rst_stream(core.native(),0,frame.hd.stream_id,h2::NGHTTP2_REFUSED_STREAM);
                    return rc ? this->core_fail(CoreError::http2,rc) : h2::NGHTTP2_ERR_TEMPORAL_CALLBACK_FAILURE;
                }
                while (!this->free_slots.empty() &&
                    this->slots[this->free_slots.front()].generation==std::numeric_limits<std::uint32_t>::max())
                    this->free_slots.pop_front();
                bool const reused=!this->free_slots.empty();
                std::uint32_t selected=0;
                try {
                    this->id_to_slot.prepare_insert();
                    if (reused) {
                        selected=this->free_slots.front();
                    } else {
                        if (this->slots.size()>=std::numeric_limits<std::uint32_t>::max() ||
                            this->base_generation==std::numeric_limits<std::uint32_t>::max()) {
                            auto rc=h2::nghttp2_submit_rst_stream(core.native(),0,frame.hd.stream_id,h2::NGHTTP2_REFUSED_STREAM);
                            return rc ? this->core_fail(CoreError::http2,rc) : h2::NGHTTP2_ERR_TEMPORAL_CALLBACK_FAILURE;
                        }
                        selected=static_cast<std::uint32_t>(this->slots.size());
                        this->slots.emplace_back(Slot{.generation=this->base_generation});
                    }
                    this->slots[selected].stream.emplace(capacity,BodyView{{},false});
                    this->add_charge(this->slots[selected].stream->charge());
                } catch (...) {
                    if (!reused && selected<this->slots.size()) this->slots.pop_back();
                    return this->core_fail(CoreError::allocation);
                }
                if (reused) this->free_slots.pop_front();
                auto& slot=this->slots[selected];
                slot.stream->id=frame.hd.stream_id;
                slot.accepted=slot.responded=slot.released=false;
                this->id_to_slot.emplace(frame.hd.stream_id,selected);
                if (this->keepalive.enabled()) this->keepalive.on_stream_opened(this->active_streams == 0);
                ++this->active_streams;
                ++this->live_slots;
                ++slot.generation;
                return 0;
            }
            template<class Core>
            auto frame(Core& core,h2::nghttp2_frame const& frame) noexcept -> int {
                if (this->keepalive.enabled()) this->keepalive.on_rx(frame);
                if (frame.hd.type==h2::NGHTTP2_GOAWAY) {
                    this->local_draining=true;
                    if (frame.goaway.error_code) return this->core_fail(CoreError::http2,static_cast<int>(frame.goaway.error_code));
                    return 0;
                }
                auto idx=this->find_slot(frame.hd.stream_id);
                if (!idx) return 0;
                auto& slot=this->slots[*idx];
                auto* stream=&*slot.stream;
                if (stream->failure) return 0;
                bool end=(frame.hd.flags&h2::NGHTTP2_FLAG_END_STREAM)!=0;
                if (frame.hd.type==h2::NGHTTP2_HEADERS) {
                    if (stream->status) {
                        if (!end) return this->reject(core,*stream,ClientError::headers);
                    } else {
                        auto fields=core.headers().fields();
                        for (auto const& field:fields) if (field.name=="content-length") {
                            std::size_t length=0;
                            if (stream->response_length || !Parent::unsigned_field(field.value,length))
                                return this->reject(core,*stream,ClientError::headers);
                            stream->response_length=length;
                        }
                        try {
                            ready_accept.push_back(StreamTicket{*idx,slot.generation,stream->id});
                        } catch (...) {return this->reject(core,*stream,ClientError::allocation,h2::NGHTTP2_INTERNAL_ERROR);}
                        this->retain_headers(core.headers(),stream->headers,stream->headers_charge);
                        stream->status=200;
                    }
                }
                if (end && (frame.hd.type==h2::NGHTTP2_HEADERS || frame.hd.type==h2::NGHTTP2_DATA)) {
                    if (stream->response_length && stream->received!=*stream->response_length)
                        return this->reject(core,*stream,ClientError::headers);
                    stream->finish_input();
                }
                return 0;
            }
            auto drop_trailers(std::int32_t id) noexcept -> void {
                auto pending = pending_trailers.find(id);
                if (pending == pending_trailers.end()) return;
                this->sub_charge(pending->second.charge);
                pending_trailers.erase(pending);
            }

            template<class Core>
            auto provide(Core& core, std::int32_t id, std::uint8_t* output, std::size_t size,
                std::uint32_t* flags, h2::nghttp2_data_source* source) noexcept -> h2::nghttp2_ssize {
                auto result = Parent::provide(core, id, output, size, flags, source);
                if (result < 0 || !(*flags & h2::NGHTTP2_DATA_FLAG_EOF) || pending_trailers.empty())
                    return result;
                auto pending = pending_trailers.find(id);
                if (pending == pending_trailers.end()) return result;
                auto fields = std::move(pending->second.fields);
                drop_trailers(id);
                std::array<h2::nghttp2_nv, 100> wire;
                std::ranges::transform(fields, wire.begin(), [](auto const& field) {
                    return Core::nv(field.name, field.value);
                });
                *flags |= h2::NGHTTP2_DATA_FLAG_NO_END_STREAM;
                auto code = h2::nghttp2_submit_trailer(core.native(), id, wire.data(), fields.size());
                if (code) return this->core_fail(CoreError::http2, code);
                return result;
            }

            template<class Core>
            auto closed(Core& core,std::int32_t id,std::uint32_t code) noexcept -> int {
                auto idx=this->find_slot(id);
                drop_trailers(id);
                auto rc=Parent::closed(core,id,code);
                if (!rc && idx && *idx<this->slots.size()) {
                    auto const& slot=this->slots[*idx];
                    if (slot.stream && slot.stream->closed && (!slot.accepted || slot.released))
                        schedule_reclaim(*idx);
                }
                return rc;
            }
        };
    }

    // The owner drives one HTTP/2 connection on one executor. Submitted
    // response data is owned until nghttp2 has consumed or discarded it.
    class ServerStreams {
        using Policy=detail::StreamingServerPolicy;
        using Core=detail::SessionCore<Policy,detail::SharedAccounting>;
        Core core_;
        static auto settings(ClientLimits const& limits) noexcept -> detail::CoreLimits {
            auto max_s=limits.max_concurrent_streams.value_or(250u);
            auto advertised=max_s==0 ? std::uint32_t{0x7fffffffu} : std::min(max_s,std::uint32_t{0x7fffffffu});
            auto mult=max_s==0 ? std::size_t{32} : std::clamp<std::size_t>(max_s,1,32);
            auto cwin=limits.connection_window;
            if (!cwin) {
                auto scaled=limits.stream_window>std::size_t(std::numeric_limits<std::int32_t>::max())/mult
                    ? std::size_t(std::numeric_limits<std::int32_t>::max()) : limits.stream_window*mult;
                cwin=std::max(limits.stream_window,std::min<std::size_t>(scaled,32*1024*1024));
            }
            return {cwin,limits.stream_window,limits.header_fields,limits.header_bytes,
                advertised,limits.decoder_table,limits.encoder_table,limits.outbound_ack,limits.outbound_queue_limit};
        }
        explicit ServerStreams(ClientLimits limits,std::shared_ptr<memory::Budget> budget)
            :core_(settings(limits),detail::SharedAccounting(limits.library_bytes,std::move(budget)),limits) {}
        auto state() noexcept -> Policy& {return core_.policy();}
        auto error(ClientError kind=ClientError::state) const noexcept -> std::unexpected<ClientFailure> {
            return std::unexpected(failure().value_or(ClientFailure{kind}));
        }
        auto active_stream(StreamTicket ticket) noexcept -> detail::ClientStream* {
            auto stream=state().ticket(ticket);
            return stream && !state().slots[ticket.slot].released ? stream : nullptr;
        }
        auto stop_native(ClientFailure reason) noexcept -> void {
            core_.abort_native();
            state().local_draining=true;
            if (!state().connection_failure) state().connection_failure=reason;
            state().cleanup();
            state().active_streams=0;
        }
        auto reclaim_slot(std::uint32_t idx) noexcept -> bool {
            if (idx>=state().slots.size()) return true;
            auto& slot=state().slots[idx];
            if (!slot.stream || !slot.stream->closed || (slot.accepted && !slot.released)) return true;
            if (slot.stream->input.size() && !state().discard_input(core_,*slot.stream)) {
                if (core_.failure()) stop_native(*core_.failure());
                return false;
            }
            state().free_slot(idx);
            return true;
        }
        auto reclaim() noexcept -> void {
            while (!state().pending_reclaim.empty()) {
                auto idx=state().pending_reclaim.front();
                state().pending_reclaim.pop_front();
                if (!reclaim_slot(idx)) return;
            }
            if (std::exchange(state().reclaim_scan_needed,false)) {
                for (std::uint32_t i=0;i<state().slots.size();++i)
                    if (!reclaim_slot(i)) return;
            }
        }
    public:
        static auto create(ClientLimits limits={}) -> std::expected<std::unique_ptr<ServerStreams>,ClientFailure> {
            if (!limits.stream_window || limits.stream_window>std::size_t(std::numeric_limits<std::int32_t>::max()) ||
                (limits.connection_window && (limits.connection_window<limits.stream_window ||
                 limits.connection_window>std::size_t(std::numeric_limits<std::int32_t>::max()))) ||
                limits.header_fields==0 || limits.header_fields>100 || limits.header_bytes<32 || !limits.library_bytes ||
                !limits.shared_bytes || !limits.max_body_chunk || !limits.outbound_queue_limit)
                return std::unexpected(ClientFailure{ClientError::limit});
            std::unique_ptr<ServerStreams> owner;
            try {owner.reset(new ServerStreams(limits,std::make_shared<memory::Budget>(limits.shared_bytes)));}
            catch (...) {return std::unexpected(ClientFailure{ClientError::allocation});}
            auto start=owner->core_.start(detail::Role::server,settings(limits));
            if (!start) return std::unexpected(start.error());
            return owner;
        }
        auto failure() const noexcept -> std::optional<ClientFailure> {return core_.failure();}
        auto draining() const noexcept -> bool {return core_.policy().local_draining;}
        auto all_closed() const noexcept -> bool {return core_.policy().active_streams==0;}
        auto receive(std::span<std::uint8_t const> input) noexcept -> std::expected<std::size_t,ClientFailure> {
            auto result=core_.receive(input);
            if (!result && core_.failure()) stop_native(*core_.failure());
            else if (result) {
                reclaim();
                if (core_.failure()) return std::unexpected(*core_.failure());
            }
            return result;
        }
        auto output(std::span<std::uint8_t> out) noexcept -> std::expected<std::size_t,ClientFailure> {
            auto result=core_.output(out);
            if (!result && core_.failure()) stop_native(*core_.failure());
            else if (result) {
                reclaim();
                if (core_.failure()) return std::unexpected(*core_.failure());
            }
            return result;
        }
        auto cancel(ClientFailure reason) noexcept -> void {
            if (core_.active() || failure()) return;
            stop_native(reason);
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

        auto finish_input() noexcept -> std::expected<void,ClientFailure> {
            state().local_draining=true;
            if (!all_closed()) return error(ClientError::truncated);
            return {};
        }
        auto start_shutdown() noexcept -> std::expected<void,ClientFailure> {
            if (!core_.usable()) return error();
            state().local_draining=true;
            auto rc=detail::h2::nghttp2_submit_shutdown_notice(core_.native());
            if (rc) {
                state().core_fail(detail::CoreError::http2,rc);
                stop_native(*core_.failure());
                return std::unexpected(*core_.failure());
            }
            return {};
        }
        auto finish_shutdown() noexcept -> std::expected<void,ClientFailure> {
            if (!core_.usable()) return error();
            state().local_draining=true;
            auto last=detail::h2::nghttp2_session_get_last_proc_stream_id(core_.native());
            auto rc=detail::h2::nghttp2_submit_goaway(core_.native(),0,last,detail::h2::NGHTTP2_NO_ERROR,nullptr,0);
            if (rc) {
                state().core_fail(detail::CoreError::http2,rc);
                stop_native(*core_.failure());
                return std::unexpected(*core_.failure());
            }
            return {};
        }
        auto accept() noexcept -> std::optional<StreamTicket> {
            if (!core_.usable()) return {};
            auto& q=state().ready_accept;
            while (!q.empty()) {
                auto ticket=q.front();
                q.pop_front();
                auto* stream=state().ticket(ticket);
                if (!stream || !stream->status || stream->failure) continue;
                auto& slot=state().slots[ticket.slot];
                if (slot.accepted || slot.released) continue;
                slot.accepted=true;
                return ticket;
            }
            return {};
        }
        auto inspect(StreamTicket ticket) noexcept -> std::expected<IncomingView,ClientFailure> {
            auto stream=active_stream(ticket);
            if (!stream || !core_.usable()) return error();
            return IncomingView{stream->headers,stream->local_end,stream->remote_end,stream->closed,stream->failure};
        }
        auto respond(StreamTicket ticket,std::span<FieldView const> fields,bool end=false) noexcept -> std::expected<void,ClientFailure> {
            auto stream=active_stream(ticket);
            if (!stream || !core_.usable() || stream->closed || stream->failure || state().slots[ticket.slot].responded ||
                fields.empty() || fields.size()>state().limits.header_fields) return error();
            std::array<detail::h2::nghttp2_nv,100> wire;
            auto const limit=state().limits.header_bytes;
            std::size_t charge=0;
            for (auto field:fields) {
                if (field.name.size()>limit-charge || field.value.size()>limit-charge-field.name.size() ||
                    32>limit-charge-field.name.size()-field.value.size()) return error(ClientError::limit);
                charge+=field.name.size()+field.value.size()+32;
            }
            std::ranges::transform(fields,wire.begin(),[](auto field){return Core::nv(field.name,field.value);});
            auto provider=core_.provider(stream);
            auto rc=detail::h2::nghttp2_submit_response2(core_.native(),ticket.id,wire.data(),fields.size(),end ? nullptr : &provider);
            if (rc) {
                if (detail::h2::nghttp2_is_fatal(rc)) {
                    state().core_fail(detail::CoreError::http2,rc);
                    stop_native(*core_.failure());
                }
                return std::unexpected(ClientFailure{ClientError::http2,rc,ticket.id});
            }
            state().slots[ticket.slot].responded=true;
            stream->end_requested=end;
            return {};
        }
    private:
        auto provide_data(StreamTicket ticket, BodyView data, bool borrow) noexcept
            -> std::expected<bool, ClientFailure> {
            auto stream=active_stream(ticket);
            if (!stream || !core_.usable() || stream->closed || stream->failure || !state().slots[ticket.slot].responded ||
                stream->end_requested) return error();
            if (!stream->body.empty()) return false;
            auto allowance = std::min(core_.available(), state().limits.max_body_chunk);
            if (data.bytes.size() > allowance || data.tail.size() > allowance - data.bytes.size())
                return error(ClientError::limit);
            if (data.bytes.empty()) data.bytes = std::exchange(data.tail, {});
            if (borrow) {
                stream->body = data.bytes;
                stream->body_tail = data.tail;
            } else if (!data.bytes.empty()) {
                try {
                    stream->owned_body.assign(data.bytes.begin(), data.bytes.end());
                    stream->owned_body.insert(stream->owned_body.end(), data.tail.begin(), data.tail.end());
                } catch (...) { return error(ClientError::allocation); }
                stream->body = stream->owned_body;
            }
            state().set_stream_body_reserved(*stream, data.bytes.size() + data.tail.size());
            stream->end_requested=data.end_stream;
            if (stream->deferred) {
                auto rc=detail::h2::nghttp2_session_resume_data(core_.native(),ticket.id);
                if (rc) {
                    state().release_stream_body(*stream);
                    stream->end_requested=false;
                    state().core_fail(detail::CoreError::http2,rc);
                    stop_native(*core_.failure());
                    return std::unexpected(ClientFailure{ClientError::http2,rc,ticket.id});
                }
                stream->deferred=false;
            }
            return true;
        }
    public:
        auto provide(StreamTicket ticket, BodyView data) noexcept -> std::expected<bool, ClientFailure> {
            return provide_data(ticket, data, false);
        }

        // The caller pins the bytes through tx_consumed(), stream failure, or
        // synchronous release(ticket, true). The budget also bounds borrows.
        auto provide_borrowed(StreamTicket ticket, BodyView data) noexcept -> std::expected<bool, ClientFailure> {
            return provide_data(ticket, data, true);
        }

        // Publish final response headers after all accepted DATA. The
        // caller's views are copied before this call returns.
        auto finish_with_trailers(StreamTicket ticket, std::span<FieldView const> fields) noexcept
            -> std::expected<void, ClientFailure> {
            auto* stream = active_stream(ticket);
            if (!stream || !core_.usable() || stream->closed || stream->failure ||
                !state().slots[ticket.slot].responded || stream->end_requested) return error();
            if (fields.empty() || fields.size() > state().limits.header_fields) return error(ClientError::limit);

            auto limit = state().limits.header_bytes;
            std::size_t bytes = 0;
            for (auto [name, value] : fields) {
                if (name.empty() || name.starts_with(':') || name == "content-length")
                    return error(ClientError::headers);
                if (name.size() > limit - bytes || value.size() > limit - bytes - name.size() ||
                    32 > limit - bytes - name.size() - value.size()) return error(ClientError::limit);
                bytes += name.size() + value.size() + 32;
            }
            auto records = fields.size() * sizeof(Header);
            if (records > std::numeric_limits<std::size_t>::max() - bytes) return error(ClientError::limit);
            auto charge = bytes + records;
            if (charge > core_.available()) return error(ClientError::limit);
            try {
                detail::PendingTrailers pending{.charge = charge};
                pending.fields.reserve(fields.size());
                for (auto [name, value] : fields)
                    pending.fields.push_back({std::string(name), std::string(value)});
                state().pending_trailers.emplace(ticket.id, std::move(pending));
            } catch (...) { return error(ClientError::allocation); }
            state().add_charge(charge);
            stream->end_requested = true;
            if (stream->deferred) {
                auto code = detail::h2::nghttp2_session_resume_data(core_.native(), ticket.id);
                if (code) {
                    state().drop_trailers(ticket.id);
                    stream->end_requested = false;
                    state().core_fail(detail::CoreError::http2, code);
                    stop_native(*core_.failure());
                    return std::unexpected(ClientFailure{ClientError::http2, code, ticket.id});
                }
                stream->deferred = false;
            }
            return {};
        }

        auto tx_consumed(StreamTicket ticket) noexcept -> std::expected<bool,ClientFailure> {
            auto stream=active_stream(ticket);
            if (!stream || !core_.usable()) return error();
            if (stream->failure) return std::unexpected(*stream->failure);
            return stream->body.empty();
        }
        auto peek_segments(StreamTicket ticket) noexcept -> std::expected<InputView, ClientFailure> {
            auto* stream = active_stream(ticket);
            if (!stream || !core_.usable()) return error();
            if (stream->failure) return std::unexpected(*stream->failure);
            return stream->input.segments();
        }

        auto consume(StreamTicket ticket, std::size_t count) noexcept -> std::expected<void, ClientFailure> {
            auto* stream = active_stream(ticket);
            if (!stream || !core_.usable() || count > stream->input.size()) return error();
            if (stream->failure) return std::unexpected(*stream->failure);
            auto code = stream->closed ? detail::h2::nghttp2_session_consume_connection(core_.native(), count) :
                detail::h2::nghttp2_session_consume(core_.native(), ticket.id, count);
            if (code) {
                state().core_fail(detail::CoreError::http2, code);
                stop_native(*core_.failure());
                return std::unexpected(ClientFailure{ClientError::http2, code, ticket.id});
            }
            stream->consume_input(count);
            return {};
        }

        auto pull(StreamTicket ticket, std::span<std::uint8_t> out) noexcept
            -> std::expected<std::optional<std::size_t>, ClientFailure> {
            auto* stream = active_stream(ticket);
            if (!stream || !core_.usable()) return error();
            if (stream->failure) return std::unexpected(*stream->failure);
            auto data = stream->input.peek();
            auto count = std::min(out.size(), data.size());
            if (!count) {
                if (stream->remote_end || out.empty()) return 0;
                if (stream->closed) return std::unexpected(ClientFailure{ClientError::reset, 0, ticket.id});
                return std::nullopt;
            }
            std::ranges::copy(data.first(count), out.begin());
            auto consumed = consume(ticket, count);
            if (!consumed) return std::unexpected(consumed.error());
            return count;
        }
        // Release the application lease. If necessary, reset the stream while
        // keeping its provider alive until the nghttp2 close callback.
        auto release(StreamTicket ticket,bool reset=true) noexcept -> void {
            auto stream=active_stream(ticket);
            if (!stream || !core_.usable()) return;
            if (reset && !stream->closed) {
                if (state().reject(core_, *stream, ClientError::canceled, detail::h2::NGHTTP2_CANCEL)) {
                    stop_native(*core_.failure());
                    return;
                }
                state().release_stream_body(*stream);
                state().drop_trailers(ticket.id);
            }
            auto& slot=state().slots[ticket.slot];
            slot.accepted=false;
            slot.released=true;
            if (stream->closed) state().schedule_reclaim(ticket.slot);
            reclaim();
        }
    };
}
