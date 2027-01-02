module;
#include <nexus/protocol_http_record.h>
export module plugin.grpc;
import std;
import plugin.grpc.message;
import plugin.grpc.headers;

namespace {
    auto prefix(std::size_t bytes, std::size_t limit, std::uint8_t* out, std::size_t* written) noexcept -> int {
        if (!out || !written) return NX_HTTP_RECORD_MALFORMED;
        if (bytes > std::min(limit, nexus::grpc_wire::max_hunk_bytes)) return NX_HTTP_RECORD_TOO_LARGE;
        std::size_t size = 5;
        if (bytes) {
            out[size++] = 10;
            auto value = bytes;
            while (value >= 128) {
                out[size++] = static_cast<std::uint8_t>(value) | 128;
                value >>= 7;
            }
            out[size++] = static_cast<std::uint8_t>(value);
        }
        auto body = bytes + size - 5;
        out[0] = 0;
        for (unsigned i = 1; i < 5; ++i)
            out[i] = static_cast<std::uint8_t>(body >> (8 * (4 - i)));
        *written = size;
        return NX_HTTP_RECORD_READY;
    }

    auto inspect(std::uint8_t const* first, std::size_t first_bytes, std::uint8_t const* second,
        std::size_t second_bytes, std::size_t record_limit, std::size_t payload_limit, nx_http_record* out) noexcept -> int {
        if (!out || (!first && first_bytes) || (!second && second_bytes) ||
            second_bytes > std::numeric_limits<std::size_t>::max() - first_bytes) return NX_HTTP_RECORD_MALFORMED;
        auto record = nexus::grpc_wire::inspect_record({first, first_bytes}, {second, second_bytes},
            record_limit, payload_limit);
        switch (record.status) {
        case nexus::grpc_wire::MessageStatus::accepted:
            *out = {record.wire_bytes, record.payload_offset, record.payload_bytes};
            return NX_HTTP_RECORD_READY;
        case nexus::grpc_wire::MessageStatus::incomplete:
            return NX_HTTP_RECORD_INCOMPLETE;
        case nexus::grpc_wire::MessageStatus::compressed:
            return NX_HTTP_RECORD_UNSUPPORTED;
        case nexus::grpc_wire::MessageStatus::too_large:
            return NX_HTTP_RECORD_TOO_LARGE;
        default:
            return NX_HTTP_RECORD_MALFORMED;
        }
    }

    using namespace nexus::grpc_wire;

    auto view(nx_http_text value) noexcept -> std::string_view {
        if (!value.data) return {};
        return {value.data, value.size};
    }
    auto text(std::string_view value) noexcept -> nx_http_text { return {value.data(), value.size()}; }
    auto prepare(nx_http_text service, nx_http_text authority, int secure) noexcept -> void* {
        if ((!service.data && service.size) || (!authority.data && authority.size)) return nullptr;
        try {
            auto result = RequestProfile::create(view(service), view(authority), secure != 0);
            return result ? new RequestProfile(std::move(*result)) : nullptr;
        } catch (...) { return nullptr; }
    }
    auto release(void* profile) noexcept -> void {
        delete static_cast<RequestProfile*>(profile);
    }
    auto headers(void const* profile, unsigned kind, nx_http_text status, nx_http_field* result) noexcept
        -> std::size_t {
        if (!profile || !result) return 0;
        auto write = [result](auto fields) {
            std::ranges::transform(fields, result, [](auto field) {
                return nx_http_field{text(field.name), text(field.value)};
            });
            return fields.size();
        };
        if (kind == NX_HTTP_TUNNEL_REQUEST) return write(static_cast<RequestProfile const*>(profile)->request_fields());
        if (kind == NX_HTTP_TUNNEL_RESPONSE) return write(response_fields());
        if (kind != NX_HTTP_TUNNEL_TRAILERS || !status.data || !status.size) return 0;
        result[0] = {text("grpc-status"), status};
        return 1;
    }
    auto incoming(nx_http_field const* fields, std::size_t count, std::span<FieldView> scratch) noexcept
        -> std::span<FieldView const> {
        if (count > scratch.size() || (!fields && count)) return {};
        for (std::size_t i = 0; i < count; ++i) {
            auto const& field = fields[i];
            if (!field.name.data || (!field.value.data && field.value.size)) return {};
            scratch[i] = {view(field.name), view(field.value)};
        }
        return scratch.first(count);
    }
    auto request(void const* profile, nx_http_field const* fields, std::size_t count,
        std::int64_t* timeout) noexcept -> int {
        if (!profile || !timeout || !count || count > 100) return int(HeaderStatus::malformed);
        std::array<FieldView, 100> scratch;
        auto accepted = parse_request_headers(incoming(fields, count, scratch), *static_cast<RequestProfile const*>(profile));
        *timeout = accepted.timeout ? accepted.timeout->count() : -1;
        return int(accepted.status);
    }
    auto response(nx_http_tunnel_response* state, unsigned flags, nx_http_field const* fields,
        std::size_t count, int end) noexcept -> int {
        if (!state || !count || count > 100) return int(HeaderStatus::malformed);
        auto policy = flags & NX_HTTP_TUNNEL_LITE ? ResponsePolicy::sing_box_lite : ResponsePolicy::standard;
        ResponseHeaders parser(policy, *state);
        std::array<FieldView, 100> scratch;
        auto result = parser.receive(incoming(fields, count, scratch), end != 0);
        *state = parser.state();
        return int(result);
    }
    auto end_response(nx_http_tunnel_response* state, unsigned flags) noexcept -> int {
        if (!state) return int(HeaderStatus::malformed);
        auto policy = flags & NX_HTTP_TUNNEL_LITE ? ResponsePolicy::sing_box_lite : ResponsePolicy::standard;
        ResponseHeaders parser(policy, *state);
        auto result = parser.data_end();
        *state = parser.state();
        return int(result);
    }

    constexpr nx_http_record_v1 codec{NX_HTTP_RECORD_ABI, sizeof(nx_http_record_v1), prefix, inspect};
    constexpr nx_http_tunnel_v1 tunnel{NX_HTTP_TUNNEL_ABI, sizeof(nx_http_tunnel_v1),
        prepare, release, headers, request, response, end_response};
    constexpr nx_extension extensions[]{
        {NX_HTTP_RECORD_EXTENSION, &codec}, {NX_HTTP_TUNNEL_EXTENSION, &tunnel},
    };
    constexpr nx_protocol_v4 descriptor{
        .version = NX_PROTOCOL_ABI,
        .size = sizeof(nx_protocol_v4),
        .capabilities = NX_TRANSPORT,
        .extensions = extensions,
        .extension_count = std::size(extensions),
        .name = "grpc",
    };
}

NX_PLUGIN_ENTRY(grpc) {
    return &descriptor;
}
