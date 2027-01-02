module;
#include <nexus/protocol_proxy_request.h>
export module plugin.socks5.request;
import std;
import plugin.socks5.address;

namespace socks5_wire {
    namespace {
        constexpr std::size_t capacity_required = 513;
        enum class Stage : std::uint64_t { greeting, methods, auth, user, password, command, name, address, finished };

        auto reply(std::uint32_t outcome, nx_socket_address const* bound, std::uint8_t* output,
                   std::size_t capacity) noexcept -> std::size_t {
            if (!output || capacity < 3) return 0;
            nx_destination endpoint{.family = 4, .length = 4};
            if (bound) {
                if (bound->ip.family != 4 && bound->ip.family != 6) return 0;
                endpoint.family = bound->ip.family;
                endpoint.length = endpoint.family == 4 ? 4 : 16;
                endpoint.port = bound->port;
                std::copy_n(bound->ip.bytes, endpoint.length, endpoint.host);
            }
            auto size = write_address(endpoint, {output + 3, capacity - 3});
            if (!size) return 0;
            output[0] = 5;
            output[1] = static_cast<std::uint8_t>(outcome <= NX_PROXY_ADDRESS_UNSUPPORTED ? outcome : NX_PROXY_FAILURE);
            output[2] = 0;
            return size + 3;
        }

        auto step(std::uint64_t* scratch, nx_proxy_credentials const* credential, nx_destination* target,
                  std::uint8_t* wire, std::size_t capacity, std::size_t received, std::size_t* count) noexcept -> int {
            if (!scratch || !credential || !target || !wire || !count ||
                capacity < capacity_required || received > capacity) return -1;
            auto stage = static_cast<Stage>(*scratch);
            auto next = [&](Stage value, int operation, std::size_t size) {
                *scratch = std::to_underlying(value);
                *count = size;
                return operation;
            };
            auto read = [&](Stage value, std::size_t size) {
                return next(value, NX_READ_PREFIX, size);
            };
            auto auth_reply = [&](bool accepted) {
                wire[0] = 1;
                wire[1] = accepted ? 0 : 1;
                return next(accepted ? Stage::command : Stage::finished, NX_WRITE, 2);
            };
            auto fail = [&](std::uint32_t outcome) {
                return next(Stage::finished, NX_WRITE, reply(outcome, nullptr, wire, capacity));
            };
            switch (stage) {
            case Stage::greeting:
                if (!received) return read(Stage::greeting, 1);
                if (received == 1) return wire[0] == 5 ? read(Stage::greeting, 2) : -1;
                if (received != 2 || wire[0] != 5) return -1;
                if (wire[1]) return read(Stage::methods, std::size_t{2} + wire[1]);
                [[fallthrough]];
            case Stage::methods: {
                if (received < 2 || received != std::size_t{2} + wire[1]) return -1;
                std::uint8_t method = credential->context ? 2 : 0;
                auto methods = Bytes(wire + 2, received - 2);
                auto const supported = std::ranges::contains(methods, method);
                wire[0] = 5;
                wire[1] = supported ? method : 255;
                return next(!supported ? Stage::finished : method == 2 ? Stage::auth : Stage::command, NX_WRITE, 2);
            }
            case Stage::auth:
                if (!received) return read(Stage::auth, 2);
                if (received != 2 || wire[0] != 1 || !wire[1]) return auth_reply(false);
                return read(Stage::user, std::size_t{3} + wire[1]);
            case Stage::user:
                if (received < 4 || received != std::size_t{3} + wire[1] || !wire[received - 1])
                    return auth_reply(false);
                return read(Stage::password, received + wire[received - 1]);
            case Stage::password: {
                if (received < 5 || !credential->authenticate) return auth_reply(false);
                auto user_size = wire[1];
                auto password_start = std::size_t{3} + user_size;
                if (!user_size || password_start >= received || wire[password_start - 1] != received - password_start)
                    return auth_reply(false);
                auto text = reinterpret_cast<char const*>(wire);
                return auth_reply(credential->authenticate(credential->context, {text + 2, user_size},
                    {text + password_start, received - password_start}) == 1);
            }
            case Stage::command:
                if (!received) return read(Stage::command, 4);
                if (received != 4 || wire[0] != 5 || wire[2]) return fail(NX_PROXY_FAILURE);
                if (wire[1] != 1 && wire[1] != 3) return fail(NX_PROXY_COMMAND_UNSUPPORTED);
                switch (wire[3]) {
                case 1: return read(Stage::address, 10);
                case 4: return read(Stage::address, 22);
                case 3: return read(Stage::name, 5);
                default: return fail(NX_PROXY_ADDRESS_UNSUPPORTED);
                }
            case Stage::name:
                if (received != 5 || !wire[4]) return fail(NX_PROXY_FAILURE);
                return read(Stage::address, std::size_t{7} + wire[4]);
            case Stage::address:
                if (received < 4) return fail(NX_PROXY_FAILURE);
                *target = {};
                target->network = wire[1] == 3 ? NX_UDP : NX_TCP;
                if (auto size = read_address({wire + 3, received - 3}, *target); size && size == received - 3)
                    return next(Stage::finished, NX_READY, 0);
                return fail(NX_PROXY_FAILURE);
            case Stage::finished:
                return -1;
            }
            return -1;
        }
    }

    export constexpr nx_proxy_request_v2 proxy_request{
        NX_PROXY_REQUEST_ABI, sizeof(nx_proxy_request_v2), capacity_required, 22,
        [](std::uint8_t first) noexcept -> int { return first == 5; }, step, reply,
        header_capacity, datagram_header, datagram_receive
    };
}
