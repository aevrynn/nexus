module relay:http_channel_http2_server;
import std;
import proxy.v5;
import relay.session_quota;
import http2.driver;
import http2.server_streams;
import http2.client_types;
import http2.headers;
import memory.budget;
import net.stream_relay;
import rules;
import http.channel.config;
import http.channel.client;
import http.channel.server;
import http.channel.wire;
import capy;
import corosio;
import :types;
import :session_interface;
import :http_channel_http1;
import :http_h2_stream_io;
import :http_channel_inbound_types;

namespace relay::http_channel {
    using H2Ticket = http2::StreamTicket;
    using H2Session = http2::ServerStreams;
    using H2Driver = http_stream::H2ServerDriver<Lower>;

    class H2Request {
        http_stream::H2ServerStreamIo<Lower> wire_;
        Session& owner_;
    public:
        H2Request(H2Driver& driver, Session& owner, H2Ticket ticket) noexcept : wire_(driver, ticket), owner_(owner) {}
        auto inspect() noexcept { return wire_.inspect(); }
        auto failure() noexcept -> bool { auto state = inspect(); return !state || state->failure.has_value(); }
        auto wait(Deadline until = {}) { return wire_.wait(until); }
        auto cancel() noexcept -> void { wire_.cancel(); }
        auto respond(std::span<http::channel::Header const> headers, bool stream) -> bool {
            std::array<http2::FieldView, 9> fields;
            if (headers.size() > fields.size()) return false;
            std::size_t count = 0;
            for (auto const& [name, value] : headers)
                fields[count++] = {http::channel::view(name), http::channel::view(value)};
            return wire_.respond(std::span(fields).first(count), !stream);
        }
        auto read(std::span<std::uint8_t> out, Deadline until = {})
            -> capy::task<std::expected<std::size_t, IoError>> {
            for (;;) {
                auto result = wire_.pull(out);
                if (!result) co_return std::unexpected(IoError::io);
                if (*result) {
                    if (**result) owner_.touched = Clock::now();
                    co_return **result;
                }
                if (!co_await wait(until))
                    co_return std::unexpected(until && Clock::now() >= *until ? IoError::timeout : IoError::io);
            }
        }
        auto send(std::span<std::uint8_t const> input, Deadline until = {}) -> capy::task<bool> {
            if (!co_await wire_.send_raw_chunk(input, false, until)) co_return false;
            owner_.touched = Clock::now();
            co_return true;
        }
        auto wait_sent(Deadline until = {}) { return wire_.wait_sent(until); }
        auto close_output(Deadline until = {}) { return wire_.close_output(until); }
    };

    // Borrow the physical request until all tasks join. PayloadStream binds
    // directly to the concrete carrier, never through a second read adapter.
    class Request {
        using Watch=capy::task<capy::results<>>;
        struct Ops {
            bool (*respond)(void*,std::span<http::channel::Header const>,bool);
            capy::task<bool> (*wait_sent)(void*,Deadline);
            Watch (*watch)(void*,Session&);
        };
        void* owner_;
        Ops const* ops_;
        PayloadStream io_;
        template<class Stream>
        static auto watch_stream(void* p, Session& child) -> Watch {
            auto& req=*static_cast<Stream*>(p);
            while (!child.closed && !req.failure() && co_await req.wait()) {}
            child.close();
            co_return capy::results<>{std::make_error_code(std::errc::operation_canceled)};
        }
    public:
        template<class Stream>
            requires (!std::same_as<Stream, Request>)
        explicit Request(Stream& stream) : owner_(&stream),io_(PayloadStream::from(stream)) {
            static constexpr Ops ops{
                [](void* p,std::span<http::channel::Header const> fields,bool body) {
                    return static_cast<Stream*>(p)->respond(fields,body);
                },
                [](void* p,Deadline until) {return static_cast<Stream*>(p)->wait_sent(until);},
                &watch_stream<Stream>
            };
            ops_=&ops;
        }
        auto read(std::span<std::uint8_t> bytes,Deadline deadline) {return io_.read(bytes,deadline);}
        auto close_output(Deadline deadline) {return io_.close_output(deadline);}
        auto bind(Split* split) noexcept -> PayloadStream& {io_.paired=split;return io_;}
        auto watch(Session& child) {return ops_->watch(owner_,child);}
        auto wait_sent(Deadline deadline) {return ops_->wait_sent(owner_,deadline);}
        auto respond(InboundProfile const& profile,unsigned status,bool body) -> bool {
            auto random=entropy();
            if (!random) return false;
            http::channel::Reply reply;
            auto headers = reply.fields(*profile.wire, profile.transport, status, body, false, *random);
            return !headers.empty() && ops_->respond(owner_,headers,body);
        }
    };

    auto request_metadata(InboundProfile const& profile,http2::IncomingView view) -> std::optional<http::channel::Incoming> {
        http::channel::Head head{*profile.wire};
        if (!head.start(profile.transport)) return {};
        for (auto const& field:view.headers)
            if (!head.add(field.name,field.value)) return {};
        return head.finish(profile.transport,view.remote_end);
    }

    auto accept_packet(Request& request,InboundProfile& profile,http::channel::Incoming const& meta,Clock::time_point until)
        -> capy::task<std::optional<std::pair<std::shared_ptr<Split>,bool>>> {
        // Lengthless bodies grow directly into the owned queue payload.
        // Probe EOF separately at the limit without an extra 16 KiB frame.
        auto maximum=meta.has_length ? meta.length : profile.transport.limits.post_bytes;
        if (!maximum || maximum>profile.transport.limits.post_bytes) co_return std::nullopt;
        auto charge=memory::Budget::reserve(profile.budget,maximum+128);
        if (!charge) co_return std::nullopt;
        std::vector<std::uint8_t> input;
        std::size_t offset=0;
        for (;;) {
            if (offset==maximum) {
                std::array<std::uint8_t,1> extra;
                auto ended=co_await request.read(extra,until);
                if (!ended || *ended) co_return std::nullopt;
                break;
            }
            if (input.size()==offset) {
                auto next=meta.has_length ? maximum : std::min(maximum,std::max<std::size_t>(1024,offset*2));
                input.reserve(next);
                input.resize(next);
            }
            auto available=std::span(input).subspan(offset);
            auto size=co_await request.read(available,until);
            if (!size || *size>available.size()) co_return std::nullopt;
            if (!*size) {
                if (!offset || meta.has_length) co_return std::nullopt;
                input.resize(offset);
                break;
            }
            offset+=*size;
        }
        (void)charge->shrink(input.capacity()+128);
        auto id=http::channel::id(meta);
        auto [split,created]=profile.find(id);
        if (!split) co_return std::nullopt;
        auto sides = split->sides;
        auto kind = http::channel::RequestKind::packet;
        if (!sides.attach(kind, Clock::now()) ||
            !split->input.submit_owned(meta.sequence, std::move(input), std::move(*charge))) {
            if (created) profile.retire(id, split, true);
            co_return std::nullopt;
        }
        split->sides = sides;
        split->change.set();
        co_return std::pair{std::move(split), created};
    }

    auto stream_upload(Request& request, InboundProfile const& profile, Split& split) -> capy::task<> {
        net::stream_relay::PooledRelayBuffer<16384, 16> input;
        if (!input.acquire()) {
            split.close();
            co_return;
        }
        auto const& limits = profile.transport.limits;
        auto block = std::span<std::uint8_t>(input.get(), std::min({input.size, limits.post_bytes, limits.buffer_bytes}));
        while (!split.sides.state.closed) {
            auto deadline = split.sides.paired() ? Clock::now() + std::chrono::minutes(5) : split.sides.deadline;
            auto size = co_await request.read(block, deadline);
            if (!size) break;
            auto next=[&] {
                return split.input.progress(split.sides.state,Clock::now()>=split.sides.deadline,split.upload_end,*size);
            };
            auto action=next();
            if (action==http::channel::Progress::fin) {
                split.upload_end=true;
                split.change.set();
                (void)co_await request.close_output(deadline);
                co_return;
            }
            while (action==http::channel::Progress::space) {
                split.space.clear();
                auto [error]=co_await corosio::timeout(split.space.wait(),deadline);
                if (error) break;
                action=next();
            }
            if (action!=http::channel::Progress::submit) break;
            if (!split.input.submit(split.sequence++, block.first(*size))) break;
            split.change.set();
        }
        split.close();
    }

    struct RelaySlots { bool primary = true; };

    auto serve_stream_payload(Session& parent, corosio::io_context& context, rules::RouteProgram const& policy,
            InboundProfile const& profile, Request& request, Split* split, Clock::time_point until, RelaySlots& slots)
        -> capy::task<> {
        std::optional<SessionQuota::Lease> lease;
        bool primary = slots.primary;
        if (primary) slots.primary = false;
        else if (parent.quota) {
            lease = parent.quota->try_acquire();
            if (!lease) co_return;
        }
        struct Primary { RelaySlots& slots; bool loan; ~Primary() { if (loan) slots.primary = true; } } primary_guard{slots, primary};
        Session child(context);
        child.quota = std::move(lease);
        init_multiplexed_child(child, parent, until);
        std::stop_callback stopping(parent.stop.get_token(), [&]() noexcept { child.close(); });
        auto& stream=request.bind(split);
        auto relay = [&]() -> capy::task<capy::results<>> {
            (void)co_await payload(child, context, policy, profile, stream, until);
            co_return capy::results<>{std::make_error_code(std::errc::operation_canceled)};
        };
        (void)co_await capy::when_all(request.watch(child),relay());
    }

    auto handle_request(Session& session, corosio::io_context& context, rules::RouteProgram const& policy,
        InboundProfile& profile,Request request,RelaySlots& slots,std::optional<http::channel::Incoming> meta) -> capy::task<> {
        auto until = Clock::now() + std::chrono::seconds(10);
        if (!meta) {
            if (request.respond(profile, 400, false)) (void)co_await request.wait_sent(until);
            co_return;
        }
        using Kind = http::channel::RequestKind;
        auto kind=static_cast<Kind>(meta->kind);
        auto id=http::channel::id(*meta);
        if (kind == Kind::stream) {
            if (profile.sessions.size() + profile.streaming >= profile.transport.limits.sessions) {
                if (request.respond(profile, 503, false)) (void)co_await request.wait_sent(until);
                co_return;
            }
            ++profile.streaming;
            struct Release { InboundProfile& profile; ~Release() { --profile.streaming; } } release{profile};
            if (request.respond(profile, 200, true)) co_await serve_stream_payload(session, context, policy, profile, request, nullptr, until, slots);
            co_return;
        }
        if (kind == Kind::packet) {
            auto accepted = co_await accept_packet(request, profile, *meta, until);
            std::optional<SplitOwner> orphan;
            if (accepted && accepted->second) orphan.emplace(profile, id, accepted->first, true, true);
            if (request.respond(profile, accepted ? 200 : 409, false)) (void)co_await request.wait_sent(until);
            if (orphan)
                (void)co_await corosio::timeout(accepted->first->paired.wait(), accepted->first->sides.deadline);
            co_return;
        }
        auto [split, created] = profile.find(id);
        if (!split || !split->sides.attach(kind, Clock::now())) {
            if (split && created) profile.retire(id, split, true);
            if (request.respond(profile, 409, false)) (void)co_await request.wait_sent(until);
            co_return;
        }
        if (kind == Kind::upload) {
            SplitOwner orphan{profile, id, split, created, true};
            split->change.set();
            if (request.respond(profile, 200, true)) co_await stream_upload(request, profile, *split);
            else split->close();
            if (created && !split->sides.state.download && split->upload_end)
                (void)co_await corosio::timeout(split->paired.wait(), split->sides.deadline);
            co_return;
        }
        SplitOwner owner{profile, id, split, true, false};
        split->paired.set();
        split->change.set();
        if (request.respond(profile, 200, true))
            co_await serve_stream_payload(session, context, policy, profile, request, split.get(), split->sides.deadline, slots);
    }

    template<class Stream>
    auto handle_request(Session& session,corosio::io_context& context,rules::RouteProgram const& policy,
                        InboundProfile& profile,Stream& request,RelaySlots& slots) {
        auto view=request.inspect();
        return handle_request(session,context,policy,profile,Request(request),slots,
                              view ? request_metadata(profile,*view) : std::nullopt);
    }

    inline auto run_h2_request(Session& session, corosio::io_context& context, rules::RouteProgram const& policy,
        InboundProfile& profile, H2Driver& driver, RelaySlots& slots, H2Ticket ticket) -> capy::task<> {
        H2Request request(driver, session, ticket);
        try { co_await handle_request(session, context, policy, profile, request, slots); }
        catch (...) { request.cancel(); }
    }
}
