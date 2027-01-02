module;
#include <nexus/protocol_http_datagram.h>
#include <nexus/protocol_keyed.h>
export module plugin.masque.http_datagram;
import std;
import plugin.masque.headers;
import plugin.masque.capsule;

export namespace plugin::masque {
    extern nx_http_datagram_v1 const http_datagrams;
}

module :private;

namespace {
    using namespace plugin::masque;

    constexpr auto text(std::string_view value) noexcept -> nx_http_text { return {value.data(), value.size()}; }
    constexpr auto view(nx_http_text value) noexcept -> std::string_view {
        return value.data ? std::string_view(value.data, value.size) : std::string_view{};
    }

    auto target(nx_host_v1 const* host, nx_http_message const* request, nx_destination* destination) noexcept -> int {
        if (!request || !destination) return -1;
        if (view(request->method) != "CONNECT" || view(request->protocol) != "connect-udp") return 0;
        auto* keys = nx_host_keys(host);
        if (!keys) return -1;
        auto parsed = udp_target(*keys, view(request->target));
        if (!parsed) return -1;
        *destination = *parsed;
        return 1;
    }

    auto request(nx_host_v1 const* host, nx_destination const* destination, nx_http_text authority,
                 nx_http_text auth, nx_http_datagram_headers* out) noexcept -> int {
        auto* keys = nx_host_keys(host);
        if (!keys || !destination || !out) return -1;
        auto path = write_udp_path(*keys, *destination, out->scratch);
        if (path.empty()) return -1;
        out->count = 6;
        out->fields[0] = {text(":method"), text("CONNECT")};
        out->fields[1] = {text(":protocol"), text("connect-udp")};
        out->fields[2] = {text(":scheme"), text("https")};
        out->fields[3] = {text(":authority"), authority};
        out->fields[4] = {text(":path"), text(path)};
        out->fields[5] = {text("capsule-protocol"), text("?1")};
        if (auth.size) out->fields[out->count++] = {text("proxy-authorization"), auth};
        return 0;
    }

    auto reply(nx_http_datagram_headers* out) noexcept -> int {
        if (!out) return -1;
        out->count = 2;
        out->fields[0] = {text(":status"), text("200")};
        out->fields[1] = {text("capsule-protocol"), text("?1")};
        return 0;
    }

    auto accept(nx_http_message const* response) noexcept -> int {
        return response && response->status == 200 ? 0 : -1;
    }

    auto decode_payload(std::uint8_t const* input, std::size_t size, std::size_t* offset) noexcept -> int {
        if (!size || !input || !offset) return -1;
        auto bytes = Bytes(input, size);
        Integer reader;
        auto context = reader.read(bytes);
        if (!context) return -1;
        if (*context) return 1;
        if (bytes.size() > max_udp_payload) return -1;
        *offset = size - bytes.size();
        return 0;
    }

    auto prefix(std::uint8_t* out, std::size_t size) noexcept -> std::size_t {
        if (!out || size > max_udp_payload) return 0;
        *out = 0;
        return 1;
    }
}

namespace plugin::masque {
    constinit nx_http_datagram_v1 const http_datagrams{
        NX_HTTP_DATAGRAM_ABI, sizeof(nx_http_datagram_v1), target, request, reply, accept, decode_payload, prefix
    };
}
