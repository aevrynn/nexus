module;
#include "../../../../include/nexus/protocol_plugin.h"
#ifndef NEXUS_PROTOCOL_MODULES
extern "C" const nx_protocol_v3* nx_builtin_trojan(void);
#endif
export module trojan;
export import net.datagram_frame;
import std;
#ifdef NEXUS_PROTOCOL_MODULES
import relay.module_loader;
#endif

export namespace trojan {
    using Address = net::ProxyAddress;
    using Family = net::ProxyAddressFamily;
    using Key = std::array<std::uint8_t, 56>;
    using Header = std::array<std::uint8_t, 320>;
    enum class Command : std::uint8_t { tcp = NX_TCP, udp = NX_UDP };
    enum class Status { incomplete, accepted, invalid };
    struct Request { Command command = Command::tcp; Address destination; };
    struct RequestResult {
        Status status = Status::incomplete;
        std::size_t consumed = 0;
        std::span<std::uint8_t const> key;
        Request request{};
    };
    inline constexpr net::DatagramFraming datagram_framing{net::AddressWire::socks, false, true};

    // Resolve and validate once in this module, outside importing transport units.
    auto codec() -> std::expected<nx_request_v1 const*, std::string> const& {
        static auto const table = []() -> std::expected<nx_request_v1 const*, std::string> {
#ifdef NEXUS_PROTOCOL_MODULES
            auto const& entry = relay::module_descriptor<"trojan">();
            if (!entry) return std::unexpected(entry.error());
            auto api = *entry;
#else
            auto api = nx_builtin_trojan();
#endif
            constexpr auto flags = NX_REQUEST_CODEC | NX_INBOUND | NX_OUTBOUND | NX_DATAGRAMS |
                                   NX_SOCKS_ADDRESS | NX_TRAILING_CRLF;
            if (!api || api->version != NX_PROTOCOL_ABI ||
                !nx_protocol_v3_has(api, offsetof(nx_protocol_v3, request), sizeof(api->request)) ||
                (api->capabilities & flags) != flags)
                return std::unexpected("invalid Trojan protocol ABI");
            auto request = api->request;
            if (!request || request->version != NX_REQUEST_ABI || request->size < sizeof(nx_request_v1) ||
                !request->name || std::string_view(request->name) != "trojan" ||
                request->key_bytes != sizeof(Key) || request->max_header != sizeof(Header) ||
                !request->derive || !request->read || !request->write)
                return std::unexpected("invalid Trojan request codec");
            return request;
        }();
        return table;
    }

    inline auto encode_request(std::span<std::uint8_t const> key, Request const& request,
                               std::span<std::uint8_t> output) -> std::size_t {
        auto const& api = codec();
        if (!api || key.size() != sizeof(Key)) return 0;
        auto const& a = request.destination;
        nx_destination d;
        d.network = static_cast<std::uint8_t>(request.command);
        d.family = a.family == Family::ipv4 ? 4 : a.family == Family::ipv6 ? 6 : 0;
        d.port = a.port;
        d.length = a.length;
        std::copy_n(a.bytes.data(), a.length, d.host);
        std::size_t used = 0;
        if ((*api)->write(key.data(), &d, output.data(), output.size(), &used) != NX_READY ||
            used < sizeof(Key) || used > sizeof(Header) || used > output.size()) return 0;
        return used;
    }

    // Returned credential view borrows the caller's contiguous read prefix.
    inline auto parse_request(std::span<std::uint8_t const> input) -> RequestResult {
        auto const& api = codec();
        if (!api) return {Status::invalid};
        nx_destination d{};
        std::uint8_t const* key = nullptr;
        std::size_t used = 0;
        int rc = (*api)->read(input.data(), input.size(), &d, &key, &used);
        if (rc == NX_READ && input.size() < sizeof(Header)) return {};
        if (rc != NX_READY || used > input.size() || used > sizeof(Header) || used < sizeof(Key) ||
            key != input.data() || (d.network != NX_TCP && d.network != NX_UDP) ||
            (d.family != 4 && d.family != 6 && d.family != 0)) return {Status::invalid};
        RequestResult result{Status::accepted, used, input.first(sizeof(Key))};
        result.request.command = static_cast<Command>(d.network);
        auto& a = result.request.destination;
        a.family = d.family == 4 ? Family::ipv4 : d.family == 6 ? Family::ipv6 : Family::domain;
        a.port = d.port;
        a.length = d.length;
        std::copy_n(d.host, d.length, a.bytes.data());
        if (!net::valid_proxy_address(a) || (!d.port && d.network == NX_TCP)) return {Status::invalid};
        return result;
    }
}
