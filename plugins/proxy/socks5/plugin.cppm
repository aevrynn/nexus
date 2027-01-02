module;
#include <nexus/protocol_packet_stream.h>
export module plugin.socks5;
import std;

namespace {
    using Bytes = std::span<std::uint8_t const>;
    using Buffer = std::span<std::uint8_t>;
    constexpr std::size_t scratch_words = 5;
    constexpr std::size_t header_capacity = 262;
    enum class Phase : std::uint64_t {
        initial, greeting, method, password, authentication, identity, request, reply, name_size, address, done
    };

    auto text(nx_option_text value) noexcept -> std::string_view {
        return value.data ? std::string_view(value.data, value.size) : std::string_view{};
    }

    struct Credentials {
        std::size_t user_size = 0, password_size = 0;
        void (*cleanse)(std::uint8_t*, std::size_t) = nullptr;
        std::array<std::uint8_t, 255> user{}, password{};
    };
    constinit Credentials anonymous;

    auto prepare(const nx_host_v1* host, const nx_options_v1* options) noexcept -> void* {
        if (!nx_options_valid(options)) return nullptr;
        std::string_view user;
        nx_option_text password{};
        for (auto const& node : std::span(options->nodes, options->count)) {
            auto const name = text(node.name);
            if (!node.tag.data && !node.property_count && !node.child_count && node.argument_count == 1) {
                auto const& value = node.arguments[0];
                if (value.kind == NX_OPTION_STRING && !value.tag.data) {
                    if (name == "username" && user.empty()) {
                        auto const candidate = text(value.text);
                        if (!candidate.empty() && candidate.size() <= 255 &&
                            std::ranges::none_of(candidate, [](unsigned char byte) { return byte < 32 || byte == 127; })) {
                            user = candidate;
                            continue;
                        }
                    }
                    if (name == "password-file" && !password.data && !nx_options_password(options, &value, &password))
                        continue;
                }
            }
            nx_options_error_at(options, node.name);
            return nullptr;
        }
        if (!password.data && user.empty()) return &anonymous;
        if (!password.data || user.empty()) {
            nx_options_error_at(options, password.data ? nx_option_text{"username", 8} :
                                                          nx_option_text{"password-file", 13});
            return nullptr;
        }
        if (!host || host->version != NX_HOST_ABI ||
            host->size < offsetof(nx_host_v1, crypto) + sizeof(host->crypto) || !nx_crypto_v1_valid(host->crypto))
            return nullptr;
        auto* storage = static_cast<Credentials*>(std::malloc(sizeof(Credentials)));
        if (!storage) return nullptr;
        auto* result = std::construct_at(storage);
        result->user_size = user.size();
        result->password_size = password.size;
        result->cleanse = host->crypto->cleanse;
        std::ranges::copy(user, result->user.begin());
        std::copy_n(password.data, password.size, result->password.begin());
        return result;
    }

    auto release(void* state) noexcept -> void {
        auto* creds = static_cast<Credentials*>(state);
        if (!creds || creds == &anonymous) return;
        creds->cleanse(creds->password.data(), creds->password_size);
        std::free(creds);
    }

    auto write_address(nx_destination const& address, Buffer out) noexcept -> std::size_t {
        auto const domain = address.family == 0;
        std::uint8_t type;
        if (domain && address.length) type = 3;
        else if (address.family == 4 && address.length == 4) type = 1;
        else if (address.family == 6 && address.length == 16) type = 4;
        else return 0;
        auto const length = 3u + unsigned(domain) + address.length;
        if (out.size() < length) return 0;
        auto pos = out.begin();
        *pos++ = type;
        if (domain) *pos++ = address.length;
        pos = std::copy_n(address.host, address.length, pos);
        *pos++ = static_cast<std::uint8_t>(address.port >> 8);
        *pos = static_cast<std::uint8_t>(address.port);
        return length;
    }

    auto read_address(Bytes input, nx_destination& address) noexcept -> std::size_t {
        if (input.empty()) return 0;
        std::size_t start = 1, length;
        switch (input[0]) {
        case 1: address.family = 4; length = 4; break;
        case 4: address.family = 6; length = 16; break;
        case 3:
            if (input.size() < 2 || !input[1]) return 0;
            address.family = 0; length = input[1]; ++start; break;
        default: return 0;
        }
        auto const end = start + length;
        if (input.size() < end + 2) return 0;
        address.length = static_cast<std::uint8_t>(length);
        std::copy_n(input.begin() + start, length, address.host);
        address.port = static_cast<std::uint16_t>((unsigned(input[end]) << 8) | input[end + 1]);
        return end + 2;
    }

    auto step(const void* state, std::uint64_t* scratch, const nx_destination* target, std::uint8_t* buffer,
              std::size_t capacity, std::size_t received, std::size_t* count) noexcept -> int {
        if (!state || !scratch || !target || !buffer || !count || capacity < header_capacity ||
            received != scratch[1]) return -1;
        auto const udp = target->network == NX_UDP;
        if (!udp && (target->network != NX_TCP || !target->port)) return -1;
        auto const& creds = *static_cast<const Credentials*>(state);
        std::uint8_t const method = creds.user_size ? 2 : 0;
        auto next = [&](Phase phase, int op, std::size_t size) {
            scratch[0] = std::to_underlying(phase);
            scratch[1] = op == NX_READ ? size : 0;
            *count = size;
            return op;
        };
        auto out = Buffer(buffer, capacity);
        switch (static_cast<Phase>(scratch[0])) {
        case Phase::initial:
            buffer[0] = 5;
            buffer[1] = 1;
            buffer[2] = method;
            return next(Phase::greeting, NX_WRITE, 3);
        case Phase::greeting:
            return next(Phase::method, NX_READ, 2);
        case Phase::method:
            if (buffer[0] != 5 || buffer[1] != method) return -1;
            if (method == 2) {
                buffer[0] = 1;
                buffer[1] = static_cast<std::uint8_t>(creds.user_size);
                auto end = std::copy_n(creds.user.begin(), creds.user_size, out.begin() + 2);
                auto const prefix = static_cast<std::size_t>(end - out.begin());
                if (prefix + 1 + creds.password_size > capacity)
                    return next(Phase::password, NX_WRITE, prefix);
                *end++ = static_cast<std::uint8_t>(creds.password_size);
                end = std::copy_n(creds.password.begin(), creds.password_size, end);
                return next(Phase::authentication, NX_WRITE, static_cast<std::size_t>(end - out.begin()));
            }
            break;
        case Phase::password:
            buffer[0] = static_cast<std::uint8_t>(creds.password_size);
            std::copy_n(creds.password.begin(), creds.password_size, out.begin() + 1);
            return next(Phase::authentication, NX_WRITE, 1 + creds.password_size);
        case Phase::authentication:
            return next(Phase::identity, NX_READ, 2);
        case Phase::identity:
            if (buffer[0] != 1 || buffer[1] != 0) return -1;
            break;
        case Phase::request:
            return next(Phase::reply, NX_READ, 4);
        case Phase::reply:
            if (buffer[0] != 5 || buffer[1] != 0 || buffer[2] != 0) return -1;
            if (buffer[3] == 3 && !udp) return next(Phase::name_size, NX_READ, 1);
            scratch[2] = buffer[3] == 1 ? 4 : buffer[3] == 4 ? 6 : 0;
            if (!scratch[2]) return -1;
            return next(Phase::address, NX_READ, scratch[2] == 4 ? 6 : 18);
        case Phase::name_size:
            if (!buffer[0]) return -1;
            return next(Phase::address, NX_READ, std::size_t(buffer[0]) + 2);
        case Phase::address:
            if (udp) {
                auto const length = received - 2;
                auto const port = (unsigned(buffer[length]) << 8) | buffer[length + 1];
                if (!port) return -1;
                scratch[2] |= std::uint64_t(port) << 8;
                std::memcpy(scratch + 3, buffer, length);
            }
            return next(Phase::done, NX_READY, 0);
        default:
            return -1;
        }
        buffer[0] = 5;
        buffer[1] = udp ? 3 : 1;
        buffer[2] = 0;
        auto const unspecified = nx_destination{NX_UDP, 4, 4, {}, 0};
        auto const length = write_address(udp ? unspecified : *target, out.subspan(3));
        return length ? next(Phase::request, NX_WRITE, 3 + length) : -1;
    }

    auto bound(const std::uint64_t* scratch, nx_socket_address* peer) noexcept -> int {
        if (!scratch || !peer || scratch[0] != std::to_underlying(Phase::done)) return -1;
        *peer = {};
        peer->ip.family = static_cast<std::uint8_t>(scratch[2]);
        peer->port = static_cast<std::uint16_t>(scratch[2] >> 8);
        if (!peer->port || (peer->ip.family != 4 && peer->ip.family != 6)) return -1;
        std::memcpy(peer->ip.bytes, scratch + 3, peer->ip.family == 4 ? 4 : 16);
        return NX_READY;
    }

    auto header(const nx_destination* target, std::uint8_t* output, std::size_t capacity) noexcept -> std::size_t {
        if (!target || !target->port || !output || capacity < 3) return 0;
        auto const size = write_address(*target, Buffer(output + 3, capacity - 3));
        if (!size) return 0;
        std::fill_n(output, 3, std::uint8_t{});
        return 3 + size;
    }

    auto receive(const std::uint8_t* input, std::size_t size, nx_destination* source, std::size_t* offset) noexcept -> int {
        if (!input || size < 4 || input[0] || input[1] || input[2] || !source || !offset) return -1;
        *source = {};
        source->network = NX_UDP;
        auto const length = read_address(Bytes(input + 3, size - 3), *source);
        if (!length || !source->port) return -1;
        *offset = 3 + length;
        return NX_READY;
    }

    constexpr nx_setup_v2 setup{NX_SETUP_ABI, sizeof(nx_setup_v2), scratch_words, 0, prepare, step};
    constexpr nx_datagram_socket_v1 socket_datagrams{
        NX_DATAGRAM_SOCKET_ABI, sizeof(nx_datagram_socket_v1), header_capacity, bound, header, receive
    };
    constexpr std::array extensions{
        nx_extension{NX_SETUP_EXTENSION, &setup},
        nx_extension{NX_DATAGRAM_SOCKET_EXTENSION, &socket_datagrams}
    };
    constexpr nx_protocol_v4 descriptor{
        .version = NX_PROTOCOL_ABI, .size = sizeof(nx_protocol_v4),
        .capabilities = NX_OUTBOUND | NX_DATAGRAMS,
        .release = release,
        .handshake_capacity = header_capacity,
        .extensions = extensions.data(), .extension_count = extensions.size(), .name = "socks5"
    };
}

NX_PLUGIN_ENTRY(socks5) { return &descriptor; }
