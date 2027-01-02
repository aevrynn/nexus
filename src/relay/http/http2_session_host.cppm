module;
#include "../../../include/nexus/protocol_http2_stream.h"
export module relay.http2_session_host;
import std;
import http2.client;
import http2.headers;
import http2.server_streams;
import nghttp2;

namespace {
    using Byte = std::uint8_t;
    using Input = std::span<Byte const>;
    using Output = std::span<Byte>;
    struct Session {
        std::variant<std::unique_ptr<http2::Client>, std::unique_ptr<http2::ServerStreams>> owner;

        auto visit(this auto& self, auto action) noexcept {
            return std::visit([&](auto& implementation) { return action(*implementation); }, self.owner);
        }

        auto client() noexcept -> http2::Client* {
            auto* implementation = std::get_if<0>(&owner);
            return implementation ? implementation->get() : nullptr;
        }

        auto server() noexcept -> http2::ServerStreams* {
            auto* implementation = std::get_if<1>(&owner);
            return implementation ? implementation->get() : nullptr;
        }
    };

    auto create(int client, nx_http2_stream_plan const* plan) noexcept -> void* {
        if (!plan || !plan->stream_window || plan->stream_window > 16 * 1024 * 1024 ||
            plan->memory_bytes < 1024 * 1024 || plan->memory_bytes > 128 * 1024 * 1024 ||
            !plan->max_write || plan->max_write > 2 * 1024 * 1024) return nullptr;
        http2::ClientLimits limits{
            .stream_window = plan->stream_window,
            .header_fields = NX_HTTP2_STREAM_FIELDS,
            .library_bytes = std::min<std::size_t>(plan->memory_bytes, 8 * 1024 * 1024),
            .shared_bytes = plan->memory_bytes,
            .max_body_chunk = plan->max_write,
            .max_concurrent_streams = plan->max_streams,
        };
        try {
            if (client) {
                auto ready = http2::Client::create(limits);
                if (ready) return new Session{std::move(*ready)};
            } else {
                auto ready = http2::ServerStreams::create(limits);
                if (ready) return new Session{std::move(*ready)};
            }
        } catch (...) {}
        return nullptr;
    }

    auto session(void* context) noexcept -> Session& { return *static_cast<Session*>(context); }

    auto ticket(nx_http2_stream_ticket value) noexcept -> http2::StreamTicket {
        return {value.slot, value.generation, value.id};
    }
    auto ticket(http2::StreamTicket value) noexcept -> nx_http2_stream_ticket {
        return {value.slot, value.generation, value.id};
    }

    auto available(void const* ctx) noexcept -> int {
        auto const& state = *static_cast<Session const*>(ctx);
        return state.visit([](auto const& implementation) {
            if (implementation.failure()) return -1;
            if (implementation.draining()) return NX_FINISH;
            if constexpr (requires { implementation.available(); })
                return implementation.available() ? NX_READY : NX_WAIT;
            return NX_READY;
        });
    }

    auto receive(void* ctx, Byte const* input, std::size_t size, std::size_t* used) noexcept -> int {
        auto result = session(ctx).visit([&](auto& implementation) { return implementation.receive(Input(input, size)); });
        if (!result) return -1;
        *used = *result;
        return NX_READY;
    }

    auto output(void* ctx, Byte* out, std::size_t size, std::size_t* count) noexcept -> int {
        auto result = session(ctx).visit([&](auto& implementation) { return implementation.output(Output(out, size)); });
        if (!result) return -1;
        *count = *result;
        return NX_READY;
    }

    auto available_fields(nx_http_field const* fields, std::size_t size, std::span<http2::FieldView> out)
        noexcept -> bool {
        if (!fields || !size || size > out.size()) return false;
        for (auto i = std::size_t{0}; i < size; ++i) {
            auto const& field = fields[i];
            if (!field.name.data || !field.name.size || (!field.value.data && field.value.size)) return false;
            out[i] = {{field.name.data, field.name.size}, {field.value.data, field.value.size}};
        }
        return true;
    }

    auto open(void* ctx, nx_http_field const* fields, std::size_t size, nx_http2_stream_ticket* id) noexcept -> int {
        auto* client = session(ctx).client();
        if (!client || !id) return -1;
        if (!client->available()) return client->failure() || client->draining() ? -1 : NX_WAIT;
        std::array<http2::FieldView, NX_HTTP2_STREAM_FIELDS> scratch;
        if (!available_fields(fields, size, scratch)) return -1;
        auto opened = client->submit(std::span(scratch).first(size), {.end_stream = false});
        if (!opened) return opened.error().error == http2::ClientError::limit ? NX_WAIT : -1;
        *id = ticket(*opened);
        return NX_READY;
    }

    auto accept(void* ctx, nx_http2_stream_ticket* id) noexcept -> int {
        auto* server = session(ctx).server();
        if (!server || !id) return -1;
        auto next = server->accept();
        if (!next) return server->failure() ? -1 : NX_WAIT;
        *id = ticket(*next);
        return NX_READY;
    }

    template<class Protocol>
    auto inspect_headers(Protocol& protocol, http2::StreamTicket id) noexcept
        -> std::expected<std::span<http2::Header const>, http2::ClientFailure> {
        auto state = [&] {
            if constexpr (requires { protocol.response(id); }) return protocol.response(id);
            else return protocol.inspect(id);
        }();
        if (!state) return std::unexpected(state.error());
        if (state->failure) return std::unexpected(*state->failure);
        return state->headers;
    }

    auto headers(void* ctx, nx_http2_stream_ticket stream, nx_http_field* out, std::size_t* count) noexcept -> int {
        if (!out || !count) return -1;
        auto fields = session(ctx).visit([&](auto& implementation) { return inspect_headers(implementation, ticket(stream)); });
        if (!fields || fields->size() > *count) return -1;
        *count = fields->size();
        for (auto [index, field] : *fields | std::views::enumerate)
            out[index] = {{field.name.data(), field.name.size()}, {field.value.data(), field.value.size()}};
        return NX_READY;
    }

    template<class Protocol, class View>
    auto inspect_state(Protocol& implementation, http2::StreamTicket id, View const& state,
                       nx_http2_stream_view& result) noexcept -> int {
        if (!state || state->failure) return -1;
        auto data = implementation.peek_segments(id);
        if (!data) return -1;
        result = {.input = {{data->first.data(), data->first.size()}, {data->second.data(), data->second.size()}}};
        if constexpr (requires { state->status; }) result.status = state->status;
        if (state->local_end) result.flags |= NX_HTTP2_STREAM_SEND_END;
        if (state->remote_end) result.flags |= NX_HTTP2_STREAM_RECEIVE_END;
        if (state->closed) result.flags |= NX_HTTP2_STREAM_CLOSED;
        if (implementation.writes_flushed(id)) result.flags |= NX_HTTP2_STREAM_FLUSHED;
        return NX_READY;
    }

    auto inspect(void* ctx, nx_http2_stream_ticket stream, nx_http2_stream_view* out) noexcept -> int {
        if (!out) return -1;
        auto id = ticket(stream);
        auto& state = session(ctx);
        if (auto* client = state.client()) return inspect_state(*client, id, client->response(id), *out);
        auto& server = *state.server();
        return inspect_state(server, id, server.inspect(id), *out);
    }

    auto respond(void* ctx, nx_http2_stream_ticket stream, nx_http_field const* fields, std::size_t size, int end)
        noexcept -> int {
        auto* server = session(ctx).server();
        if (!server) return -1;
        std::array<http2::FieldView, NX_HTTP2_STREAM_FIELDS> scratch;
        if (!available_fields(fields, size, scratch)) return -1;
        return server->respond(ticket(stream), std::span(scratch).first(size), end != 0) ? NX_READY : -1;
    }

    auto send(void* ctx, nx_http2_stream_ticket stream, Byte const* bytes, std::size_t size, int end) noexcept -> int {
        auto id = ticket(stream);
        auto body = http2::BodyView{Input(bytes, size), end != 0};
        auto& state = session(ctx);
        auto sent = state.client() ? state.client()->provide(id, body) : state.server()->provide_borrowed(id, body);
        if (!sent) return sent.error().error == http2::ClientError::limit ? NX_WAIT : -1;
        return *sent ? NX_READY : NX_WAIT;
    }

    constexpr nx_http2_stream_host_v1 api{
        .version = NX_HTTP2_STREAM_HOST_ABI,
        .size = sizeof(nx_http2_stream_host_v1),
        .create = create,
        .close = [](void* ctx) { delete static_cast<Session*>(ctx); },
        .receive = receive,
        .output = output,
        .written = [](void* ctx) { session(ctx).visit([](auto& protocol) { protocol.written(); }); },
        .available = available,
        .open = open,
        .accept = accept,
        .headers = headers,
        .inspect = inspect,
        .consume = [](void* ctx, nx_http2_stream_ticket stream, std::size_t size) -> int {
            return session(ctx).visit([&](auto& protocol) { return protocol.consume(ticket(stream), size); }) ? NX_READY : -1;
        },
        .respond = respond,
        .send = send,
        .release = [](void* ctx, nx_http2_stream_ticket stream, int reset) {
            auto id = ticket(stream);
            auto& state = session(ctx);
            if (auto* client = state.client()) client->abandon(id);
            else state.server()->release(id, reset != 0, reset == 1 ? nghttp2::NGHTTP2_NO_ERROR : nghttp2::NGHTTP2_CANCEL);
        },
    };
}

export namespace relay::http2_session_host {
    auto services() noexcept -> nx_http2_stream_host_v1 const* { return &api; }
}
