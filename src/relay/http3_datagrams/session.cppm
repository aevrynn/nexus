module;
#include "../../../include/nexus/protocol_quic_tunnel.h"
export module relay.http3_datagrams.session;
import std;
import capy;
import nghttp3;
import ngtcp2;
import quic.h3_datagram_boundary;
import quic.h3_datagram_session;
import quic.http3_headers;
import relay.http3_datagrams.binding;
import relay.http3_datagrams.network;
import relay.http3_datagrams.streams;

export namespace relay::http3_datagrams {
    struct Forward {
        void* context = nullptr;
        bool (*open)(void*, std::int64_t, std::uint16_t, bool) = nullptr;
        void (*close)(void*, std::int64_t) noexcept = nullptr;
        int (*route)(void*, nx_quic_flow, nx_quic_target, std::uint32_t) = nullptr;
        int (*deliver)(void*, nx_quic_flow, Bytes) = nullptr;
        void (*cancel)(void*, nx_quic_flow) noexcept = nullptr;
        void (*writable)(void*, std::int64_t) noexcept = nullptr;
        void (*stopping)(void*) noexcept = nullptr;
        Device* device = nullptr;
    };
    struct Registry {
        void* context;
        bool (*add)(void*, Bytes) noexcept;
        void (*remove)(void*, Bytes) noexcept;
    };

    // An executor-local adapter for stream-based HTTP/3 datagram protocols.
    // The host owns H3/QPACK, retransmit storage and callbacks. The plugin
    // owns stream admission, wire framing and the peer's logical identity.
    template<class Tls>
    class Session {
    public:
        using Application = quic::Http3DatagramSession<Tls, Session>;
        Binding const& binding;
        Streams streams;
        Application application;
        typename Application::Transport* transport = nullptr;
        Forward forward;
        Registry registry;
        Notification notify;
        void* connection = nullptr;
        bool server, stopped = false, goaway = false;
        std::uint16_t response_status = 0;
        std::int64_t ip_stream = -1;

    private:
        nx_quic_forward_v1 callbacks_{};
        nx_quic_link_v1 links_{};
        nx_quic_port_v1 port_{};

        static auto self(void* p) noexcept -> Session& { return *static_cast<Session*>(p); }
        auto submit(this Session& s, std::int64_t id, std::span<nx_h3_field const> input, bool body) -> int {
            auto* item = s.streams.find(id);
            if (!item || item->closed || item->canceled) return NX_QUIC_ERROR;
            std::array<nghttp3::nghttp3_nv, 16> local;
            std::vector<nghttp3::nghttp3_nv> dynamic;
            if (input.size() > local.size()) dynamic.resize(input.size());
            auto* fields = dynamic.empty() ? local.data() : dynamic.data();
            for (std::size_t i = 0; i < input.size(); ++i) {
                auto const& field = input[i];
                if (!field.name || !field.name_size || (!field.value && field.value_size)) return NX_QUIC_ERROR;
                auto key = std::string_view(field.name, field.name_size);
                // User attributes and request credentials are never indexed.
                auto sensitive = key.front() != ':';
                fields[i] = {reinterpret_cast<std::uint8_t const*>(field.name),
                    reinterpret_cast<std::uint8_t const*>(field.value), field.name_size, field.value_size,
                    static_cast<std::uint8_t>(sensitive ? nghttp3::nv_flag_never_index : nghttp3::nv_flag_none)};
            }
            auto values = std::span(fields, input.size());
            auto& h3 = s.application.h3();
            auto rc = s.server ? h3.response(id, values, body) : h3.request(id, values, body, item);
            if (!rc) s.changed();
            return rc ? NX_QUIC_ERROR : NX_QUIC_OK;
        }
        auto write(this Session& s, std::int64_t id, Bytes header, Bytes payload, bool fin) -> int {
            auto* item = s.streams.find(id);
            if (!item || !item->tx || item->closed || item->canceled) return NX_QUIC_ERROR;
            auto rc = item->body.enqueue(header, payload, fin);
            if (rc) {
                if (rc == NX_QUIC_BLOCKED) item->blocked = true;
                return rc;
            }
            if (s.application.h3().resume(id)) {
                item->body.rollback(!header.empty() || !payload.empty());
                return NX_QUIC_ERROR;
            }
            s.changed();
            return NX_QUIC_OK;
        }
        auto install(this Session& s) -> void {
            callbacks_init(s);
            s.links_ = {
                .version = NX_QUIC_LINK_ABI, .size = sizeof(nx_quic_link_v1),
                .bind = [](void* p, std::int64_t id, std::uint64_t gen) noexcept -> nx_ip_host_v1 const* {
                    auto& s = self(p);
                    auto* stream = s.streams.find(id);
                    if (!gen || !stream || stream->port || s.ip_stream != -1) return nullptr;
                    if (s.server && (!s.forward.device || !s.forward.open(s.forward.context, id, 0, true)))
                        return nullptr;
                    Notification revision{p, [](void* owner) noexcept {
                        auto& s = self(owner);
                        if (auto* active = s.streams.find(s.ip_stream)) s.streams.discard(*active);
                    }};
                    try {
                        stream->port = std::make_unique<PacketPort>(s.forward.device, s.notify, revision, gen,
                            s.server ? NX_IP_SERVER : 0u);
                    } catch (...) {
                        if (s.server) s.forward.close(s.forward.context, id);
                        return nullptr;
                    }
                    s.ip_stream = id;
                    return stream->port->api();
                },
                .unbind = [](void* p, std::int64_t id, std::uint64_t gen) noexcept {
                    auto& s = self(p);
                    auto* stream = s.streams.find(id);
                    if (!stream || !stream->port || stream->port->generation() != gen) return;
                    s.ip_stream = -1;
                    stream->port.reset();
                    if (s.server) s.forward.close(s.forward.context, id);
                    s.changed();
                }
            };
            s.port_ = {
                .version = NX_QUIC_PORT_ABI, .size = sizeof(nx_quic_port_v1), .context = &s,
                .open = [](void* p, std::uint32_t flags) noexcept -> nx_quic_stream* {
                    auto& s = self(p);
                    if (s.server || s.stopped || s.goaway || flags != NX_QUIC_HTTP || !s.transport ||
                        !s.application.can_open() || !s.streams.available()) return nullptr;
                    std::int64_t id;
                    if (ngtcp2::ngtcp2_conn_open_bidi_stream(s.transport->native(), &id, nullptr)) return nullptr;
                    auto* stream = s.streams.create(id);
                    return stream ? &stream->handle : nullptr;
                },
                .headers = [](void* p, std::int64_t id, nx_h3_field const* fields,
                              std::size_t count, std::uint32_t flags) noexcept -> int {
                    if (!count || !fields) return NX_QUIC_ERROR;
                    return self(p).submit(id, {fields, count}, !(flags & NX_QUIC_END));
                },
                .write = [](void* p, std::int64_t id, nx_quic_bytes data, std::uint32_t flags,
                            std::size_t* consumed) noexcept -> int {
                    if (!consumed || (data.size && !data.data)) return NX_QUIC_ERROR;
                    auto rc = self(p).write(id, {}, bytes(data), flags & NX_QUIC_END);
                    *consumed = rc ? 0 : data.size;
                    return rc;
                },
                .reset = [](void* p, std::int64_t id, std::uint64_t error) noexcept -> int {
                    auto& s = self(p);
                    auto* stream = s.streams.find(id);
                    if (!stream) return NX_QUIC_ERROR;
                    s.streams.abort(*stream, error);
                    s.changed();
                    return NX_QUIC_OK;
                },
                .datagram_limit = [](void* p, std::int64_t id) noexcept -> std::size_t {
                    auto& s = self(p);
                    return id < 0 ? 0 : s.application.datagram_limit(id, s.ip_stream == id);
                },
                .datagram = [](void* p, std::int64_t id, nx_quic_bytes head, nx_quic_bytes data) noexcept -> int {
                    auto& s = self(p);
                    if (id < 0 || head.size > 65535 || data.size > 65535 - head.size ||
                        (head.size && !head.data) || (data.size && !data.data) ||
                        !s.application.datagram_eligible(id, head.size + data.size)) return NX_QUIC_ERROR;
                    auto rc = s.streams.queue(id, bytes(head), bytes(data));
                    if (!rc) s.changed();
                    else if (rc == NX_QUIC_BLOCKED) {
                        if (auto* item = s.streams.find(id)) item->blocked = true;
                    }
                    return rc;
                },
                .consume = [](void* p, std::int64_t id, std::size_t size) noexcept -> int {
                    return self(p).application.consume_body(id, size) ? NX_QUIC_OK : NX_QUIC_ERROR;
                },
                .forward = &s.callbacks_, .link = &s.links_,
                .write_record = [](void* p, std::int64_t id, nx_quic_bytes head, nx_quic_bytes data) noexcept -> int {
                    if ((head.size && !head.data) || (data.size && !data.data)) return NX_QUIC_ERROR;
                    return self(p).write(id, bytes(head), bytes(data), false);
                }
            };
        }
        static auto callbacks_init(Session& owner) -> void {
            owner.callbacks_ = {
                .version = NX_QUIC_FORWARD_ABI, .size = sizeof(nx_quic_forward_v1),
                .ready = [](void* p, std::int64_t id, int result) noexcept -> int {
                    auto& s = self(p);
                    auto* stream = s.streams.find(id);
                    if (!stream || stream->closed) return NX_QUIC_ERROR;
                    stream->result = result;
                    stream->event.set();
                    s.changed();
                    return NX_QUIC_OK;
                },
                .route_udp = [](void* p, nx_quic_flow flow, nx_quic_target target, std::uint32_t flags) noexcept -> int {
                    auto& s = self(p);
                    auto* stream = s.streams.find(target.stream);
                    if (!s.server || !stream || !(flags & NX_QUIC_FIXED_PEER) || !flow.generation ||
                        stream->flow.generation || !target.address ||
                        !s.forward.open(s.forward.context, target.stream, target.address->port, false)) return NX_QUIC_ERROR;
                    stream->flow = flow;
                    auto result = s.forward.route(s.forward.context, flow, target, flags);
                    if (result != NX_QUIC_OK) {
                        s.forward.close(s.forward.context, target.stream);
                        stream->flow = {};
                    }
                    return result;
                },
                .deliver = [](void* p, nx_quic_flow flow, nx_quic_target, nx_quic_bytes data) noexcept -> int {
                    auto& s = self(p);
                    if (data.size && !data.data) return NX_QUIC_ERROR;
                    if (s.server) return s.forward.deliver(s.forward.context, flow, bytes(data));
                    auto* stream = s.streams.find(flow);
                    if (!stream || stream->closed || stream->canceled) return NX_QUIC_ERROR;
                    if (stream->received.size() == 256) return NX_QUIC_BLOCKED;
                    auto packet = bytes(data);
                    stream->received.emplace_back(packet.begin(), packet.end());
                    stream->event.set();
                    return NX_QUIC_OK;
                },
                .close_udp = [](void* p, nx_quic_flow flow) noexcept {
                    auto& s = self(p);
                    if (auto* stream = s.streams.find(flow)) {
                        if (s.server) {
                            s.forward.cancel(s.forward.context, flow);
                            s.forward.close(s.forward.context, stream->handle.id);
                        }
                        stream->flow = {};
                    }
                },
                .now_ns = [](void*) noexcept -> std::uint64_t { return now_ns(); }
            };
        }

    public:
        Session(Tls& tls, Binding const& binding, nghttp3::nghttp3_mem const& memory, Registry registry,
                Notification notify, bool server, Forward forward = {})
            : binding(binding), streams(binding.settings.max_streams), application(tls, *this, server, memory),
              forward(forward), registry(registry), notify(notify), server(server) {
            install();
            connection = binding.application->create(binding.configuration(), binding.role, &port_, now_ns());
        }
        Session(Session const&) = delete;
        auto operator=(Session const&) -> Session& = delete;
        ~Session() {
            if (!connection) return;
            stopping();
            for (auto const& item : streams.all()) if (item && !item->closed) destroy(*item, 0, 0);
            binding.application->destroy(connection);
        }

        auto changed(this Session& s) noexcept -> void { s.notify(); }
        auto stopping(this Session& s) noexcept -> void {
            if (std::exchange(s.stopped, true)) return;
            if (s.connection) (void)s.binding.application->signal(s.connection, NX_QUIC_STOPPING, now_ns(), 0);
            if (s.forward.stopping) s.forward.stopping(s.forward.context);
            for (auto const& item : s.streams.all()) if (item) {
                item->event.set();
                item->writable.set();
            }
            s.changed();
        }
        auto h3_closed(this Session& s) noexcept -> void {
            s.stopping();
            for (auto const& item : s.streams.all()) if (item) item->headers.reset();
        }
        auto transport_closed(this Session& s) noexcept -> void { s.stopping(); }
        auto stream_capacity(this Session const& s) noexcept -> std::size_t { return s.streams.all().size(); }
        auto handshake_ready(this Session& s, std::uint64_t limit) -> int {
            return s.binding.application->signal(s.connection, NX_QUIC_HANDSHAKE_DONE, now_ns(), limit);
        }
        auto add_connection_id(this Session& s, ngtcp2::ngtcp2_cid const& id,
                               ngtcp2::ngtcp2_stateless_reset_token const&) noexcept -> int {
            return s.registry.add(s.registry.context, {id.data, id.datalen}) ? 0 : ngtcp2::err_callback_failure;
        }
        auto remove_connection_id(this Session& s, ngtcp2::ngtcp2_cid const& id) noexcept -> int {
            s.registry.remove(s.registry.context, {id.data, id.datalen});
            return 0;
        }
        auto stream_state(this Session& s, std::uint64_t id) noexcept -> quic::Http3StreamState {
            auto* item = s.streams.find(static_cast<std::int64_t>(id));
            if (!item || item->closed || item->canceled) return {};
            return {quic::Http3StreamKind::datagram, item->rx, item->tx};
        }
        auto datagram(this Session& s, std::uint64_t id, Bytes data) -> int {
            return s.binding.application->datagram(s.connection, id, {data.data(), data.size()}, now_ns());
        }
        auto datagram_budget(this Session const&) noexcept -> std::size_t { return 65535; }
        auto datagram_output(this Session& s) noexcept -> std::optional<View> { return s.streams.front(); }
        auto writable(this Session& s, Stream& item) noexcept -> void {
            if (!std::exchange(item.blocked, false) || item.closed || item.canceled) return;
            if (s.binding.application->stream_event(s.connection, &item.handle, NX_QUIC_STREAM_WRITABLE, 0, 0))
                s.streams.abort(item, nghttp3::h3_request_cancelled);
            if (s.forward.writable) s.forward.writable(s.forward.context, item.handle.id);
            item.writable.set();
        }
        auto datagram_accepted(this Session& s) noexcept -> void {
            if (!s.streams.pop() || s.stopped) return;
            for (auto const& item : s.streams.all()) if (item) s.writable(*item);
        }
        auto datagram_rejected(this Session& s) noexcept -> void { s.datagram_accepted(); }
        auto take_abort(this Session& s) noexcept -> std::optional<std::pair<std::int64_t, std::uint64_t>> {
            return s.streams.take_abort();
        }
        auto begin_headers(this Session& s, std::int64_t id, bool) -> int {
            if (s.stopped || (id & 3)) return nghttp3::err_callback_failure;
            auto* item = s.server ? s.streams.create(id) : s.streams.find(id);
            if (!item || item->headers) return nghttp3::err_callback_failure;
            if (item->canceled) return 0;
            item->headers = std::make_unique<quic::Http3Headers<100, 16384>>();
            return 0;
        }
        auto resolve(this Session& s, std::int64_t id, void* state) noexcept -> Stream* {
            auto* item = static_cast<Stream*>(state);
            return item && item->handle.id == id ? item : s.streams.find(id);
        }
        auto header(this Session& s, std::int64_t id, nghttp3::nghttp3_rcbuf* name,
                    nghttp3::nghttp3_rcbuf* value, bool, void* state) -> int {
            auto* item = s.resolve(id, state);
            if (!item) return nghttp3::err_callback_failure;
            if (item->canceled) return 0;
            if (!item->headers || !item->headers->append(name, value)) {
                item->headers.reset();
                s.streams.abort(*item, nghttp3::h3_request_cancelled);
            }
            return 0;
        }
        auto end_headers(this Session& s, std::int64_t id, bool fin, bool trailers, void* state) -> int {
            auto* item = s.resolve(id, state);
            if (!item) return nghttp3::err_callback_failure;
            if (item->canceled) { item->headers.reset(); return 0; }
            if (!item->headers) return nghttp3::err_callback_failure;
            auto borrowed = std::move(item->headers);
            auto input = borrowed->fields();
            std::array<nx_h3_field, 100> fields;
            for (std::size_t i = 0; i < input.size(); ++i) {
                auto const& [name, value] = input[i];
                fields[i] = {name.data(), value.data(), name.size(), value.size()};
                if (!s.server && name == ":status" && value.size() == 3) {
                    unsigned code;
                    auto [end, ec] = std::from_chars(value.data(), value.data() + value.size(), code);
                    if (ec == std::errc{} && end == value.data() + value.size() && code >= 200)
                        s.response_status = static_cast<std::uint16_t>(code);
                }
            }
            auto flags = NX_QUIC_HTTP | (fin ? NX_QUIC_END : 0) | (trailers ? NX_QUIC_TRAILERS : 0);
            return s.binding.application->headers(s.connection, &item->handle, fields.data(), input.size(), flags)
                ? nghttp3::err_callback_failure : 0;
        }
        auto data(this Session& s, std::int64_t id, Bytes data, void* state) -> int {
            auto* item = s.resolve(id, state);
            if (!item) return nghttp3::err_callback_failure;
            if (item->canceled) return 0;
            std::size_t credit = 0;
            auto error = s.binding.application->data(s.connection, &item->handle, item->offset, {data.data(), data.size()},
                                             NX_QUIC_HTTP, &credit);
            if (error || credit != data.size()) return nghttp3::err_callback_failure;
            item->offset += data.size();
            return 0;
        }
        auto end_stream(this Session& s, std::int64_t id, void* state) -> int {
            auto* item = s.resolve(id, state);
            if (!item) return 0;
            item->rx = false;
            std::size_t credit = 0;
            auto rc = s.binding.application->data(s.connection, &item->handle, item->offset, {},
                                          NX_QUIC_HTTP | NX_QUIC_END, &credit);
            item->event.set();
            return rc ? nghttp3::err_callback_failure : 0;
        }
        auto data_acked(this Session& s, std::int64_t id, std::uint64_t size, void* state) -> int {
            auto* item = s.resolve(id, state);
            if (!item) return nghttp3::err_callback_failure;
            auto blocked = item->body.full();
            if (!item->body.acknowledge(size)) return nghttp3::err_callback_failure;
            if (blocked && !item->body.full()) s.writable(*item);
            auto offset = std::exchange(item->acknowledged, item->acknowledged + size);
            item->event.set();
            s.changed();
            return s.binding.application->stream_event(s.connection, &item->handle, NX_QUIC_STREAM_ACK, offset, size)
                ? nghttp3::err_callback_failure : 0;
        }
        auto read_data(this Session& s, std::int64_t id, std::span<nghttp3::nghttp3_vec> out,
                       std::uint32_t& flags, void* state) -> nghttp3::nghttp3_ssize {
            auto* item = s.resolve(id, state);
            if (!item || item->closed || !item->tx || item->canceled) return nghttp3::err_wouldblock;
            return item->body.read(out, flags);
        }
        auto destroy(this Session& s, Stream& item, std::uint64_t rx, std::uint64_t tx) noexcept -> void {
            item.closed = true;
            s.streams.discard(item);
            auto event = s.binding.application->stream_event;
            (void)event(s.connection, &item.handle, NX_QUIC_STREAM_CLOSED, rx, tx);
            (void)event(s.connection, &item.handle, NX_QUIC_STREAM_DESTROY, 0, 0);
            item.event.set();
            item.writable.set();
            if (s.server) item.released = true;
            s.streams.reclaim(item);
        }
        auto closed(this Session& s, std::int64_t id, std::uint64_t rx, std::uint64_t tx) noexcept -> void {
            if (auto* item = s.streams.find(id)) s.destroy(*item, rx, tx);
        }
        auto receive_closed(this Session& s, std::int64_t id, std::uint64_t code) noexcept -> void {
            if (auto* item = s.streams.find(id)) {
                item->rx = false;
                (void)s.binding.application->stream_event(s.connection, &item->handle, NX_QUIC_STREAM_RESET, item->offset, code);
                item->event.set();
            }
        }
        auto send_closed(this Session& s, std::int64_t id, std::uint64_t code) noexcept -> void {
            if (auto* item = s.streams.find(id)) {
                item->tx = false;
                (void)s.binding.application->stream_event(s.connection, &item->handle, NX_QUIC_STREAM_STOP, 0, code);
                item->event.set();
                item->writable.set();
            }
        }
        auto shutdown(this Session& s, std::int64_t id) -> int {
            s.goaway = true;
            for (auto const& item : s.streams.all())
                if (item && item->handle.id >= id) s.streams.abort(*item, nghttp3::h3_request_cancelled);
            s.changed();
            return 0;
        }
    };
}
