// Independent loopback protocol. The reversible byte mask makes both codec
// directions observable to the Python peer. It provides no confidentiality.
module;
#include <nexus/protocol_plugin.h>
export module fixture.protocol;
import std;

import fixture.endpoint;

namespace fixture::probe {
    // The generic factory receives a normalized KDL document. Accept only
    // a single literal field for this fixture, with no extra arguments.
    auto matches_mode(Text value, bool server) noexcept -> bool {
        constexpr Text separators = " \t\r\n";
        auto trim = [&] {
            auto first = value.find_first_not_of(separators);
            value.remove_prefix(first == Text::npos ? value.size() : first);
        };
        trim();
        if (!value.starts_with("mode")) return false;
        value.remove_prefix(4);
        if (value.find_first_of(separators) != 0) return false;
        trim();
        Text token = server ? "server" : "client";
        bool quoted = value.starts_with('"');
        if (quoted) value.remove_prefix(1);
        if (!value.starts_with(token)) return false;
        value.remove_prefix(token.size());
        if (quoted) {
            if (!value.starts_with('"')) return false;
            value.remove_prefix(1);
        }
        trim();
        if (value.starts_with(';')) value.remove_prefix(1);
        trim();
        return value.empty();
    }
    template<Mode mode>
    auto configure(nx_host_v1 const* host, std::uint32_t role, char const* data, std::size_t size) noexcept -> void* {
        if (!host || host->version != NX_HOST_ABI || host->size < offsetof(nx_host_v1, record_abi) +
            sizeof(host->record_abi) || !host->monotonic_ms || !host->secure_random || (!data && size)) return nullptr;
        auto input = size ? Text{data, size} : Text{};
        bool server = role == NX_INBOUND;
        try {
            auto result = std::make_unique<Config>();
            result->mode = mode;
            result->role = role;
            result->host = host;
            if (role == NX_ENDPOINT) {
                if (input != "mesh" && input != "login") return nullptr;
                result->endpoint = std::make_unique<Endpoint>(input == "mesh");
            } else if (server || role == NX_OUTBOUND) {
                if constexpr (mode == Mode::framed || mode == Mode::block || mode == Mode::records) {
                    if (!matches_mode(input, server)) return nullptr;
                } else if (input != (server ? "server" : "client")) return nullptr;
                if constexpr (mode == Mode::records) {
                    if (host->record_abi != NX_RECORD_ABI) return nullptr;
                }
                if constexpr (mode == Mode::auth) {
                    auto* auth = host->auth;
                    if (!auth || auth->version != NX_AUTH_ABI || auth->size < sizeof(*auth) ||
                        !auth->context || !auth->verify || auth->verify(auth->context, nullptr, 0)) return nullptr;
                }
            } else return nullptr;
            return result.release();
        } catch (...) { return nullptr; }
    }

    struct Session {
        Config const& config;
        enum class Phase { start, token, address, prefix, more, ack, done, waiting };
        Phase phase = Phase::start;
        bool interrupted = false;
        std::size_t position = 0;
        Byte sequence = 0;
        explicit Session(Config const& cfg) noexcept : config(cfg) { ++cfg.sessions; }
        ~Session() {
            auto mode = config.mode;
            if (mode == Mode::wait || mode == Mode::late || mode == Mode::transport || mode == Mode::prefix) {
                if ((phase == Phase::done) == interrupted) std::abort();
            }
            --config.sessions;
        }
    };
    auto session(void* raw) noexcept -> Session& { return *static_cast<Session*>(raw); }
    auto open(void const* raw) noexcept -> void* {
        return new(std::nothrow) Session(*static_cast<Config const*>(raw));
    }
    auto close(void* raw) noexcept -> void { delete static_cast<Session*>(raw); }
    auto connected(void const* raw, std::uint32_t role, nx_destination const* destination,
                   std::uint64_t deadline) noexcept -> void* {
        auto& cfg = *static_cast<Config const*>(raw);
        if (role != cfg.role || (role == NX_OUTBOUND) != bool(destination) ||
            deadline <= cfg.host->monotonic_ms()) return nullptr;
        return open(raw);
    }
    constexpr nx_transport_v1 transport{
        NX_TRANSPORT_ABI, sizeof(nx_transport_v1), connected, close,
        [](void* state) noexcept {
            if (std::exchange(session(state).interrupted, true)) std::abort();
        }, nullptr
    };
    constexpr auto short_transport = [] {
        auto api = transport;
        api.size = offsetof(nx_transport_v1, accept_local);
        return api;
    }();

    auto handshake(void* raw, nx_destination* target, Byte* buffer, std::size_t capacity,
                   std::size_t received, std::size_t* count) noexcept -> int {
        using enum Session::Phase;
        auto& s = session(raw);
        auto mode = s.config.mode;
        if (s.interrupted || !target || !buffer || !capacity || received > capacity || !count) return -1;
        auto step = [&](Session::Phase next, int result, std::size_t n) {
            s.phase = next;
            *count = n;
            return result;
        };
        if (mode == Mode::wait || mode == Mode::late) {
            if (s.phase == start) {
                buffer[0] = 'W';
                return step(waiting, NX_WRITE, 1);
            }
            if (s.phase == waiting) return step(more, NX_WAIT, mode == Mode::wait ? 8000 : 60000);
            return -1;
        }
        if (s.config.role == NX_OUTBOUND) {
            switch (s.phase) {
            case start:
                if (received || capacity < 7) return -1;
                buffer[0] = target->network;
                if (target->network == NX_TCP) {
                    if (target->length != 4 || target->family != 4 || !target->port) return -1;
                    std::copy_n(target->host, 4, buffer + 1);
                    buffer[5] = static_cast<Byte>(target->port >> 8);
                    buffer[6] = static_cast<Byte>(target->port);
                } else if (target->network == NX_UDP) std::fill_n(buffer + 1, 6, 0);
                else return -1;
                return step(address, NX_WRITE, 7);
            case address: return step(ack, NX_READ, 1);
            case ack:
                if (received == 1 && buffer[0] == '~') return step(done, NX_READY, 0);
                return -1;
            default: return -1;
            }
        }
        switch (s.phase) {
        case start:
            if (mode == Mode::auth) return step(token, NX_READ, 4);
            return step(address, NX_READ, 7);
        case token: {
            auto* auth = s.config.host->auth;
            if (received != 4 || auth->verify(auth->context, buffer, received) != 1) return -1;
            return step(address, NX_READ, 7);
        }
        case address:
            if (received != 7) return -1;
            target->network = buffer[0];
            if (target->network == NX_TCP) {
                target->family = target->length = 4;
                std::copy_n(buffer + 1, 4, target->host);
                target->port = static_cast<std::uint16_t>((buffer[5] << 8) | buffer[6]);
            } else if (target->network != NX_UDP) return -1;
            if (mode != Mode::prefix) return step(done, NX_READY, 0);
            buffer[0] = '~';
            return step(prefix, NX_WRITE, 1);
        case prefix: return step(more, NX_READ, 1);
        case more:
            if (received < 3) return step(more, NX_READ_PREFIX, 7);
            return step(done, NX_READY, received);
        default: return -1;
        }
    }

    auto transform(void*, nx_io* io, int) noexcept -> int {
        auto n = std::min(io->available, io->capacity);
        for (std::size_t i = 0; i != n; ++i) io->output[i] = io->input[i] ^ 0xa5;
        io->consumed = io->produced = n;
        return n == io->available ? NX_READY : NX_MORE;
    }
    auto inplace(void* raw, nx_io* io, int final) noexcept -> int {
        if (io->input != io->output || io->available != io->capacity) return -1;
        return transform(raw, io, final);
    }
    constexpr nx_stream_v1 block_codec{
        NX_STREAM_ABI, sizeof(nx_stream_v1), 5, 3,
        [](void*, nx_buffer* b, int final) noexcept -> int {
            if (!nx_buffer_valid(b) || nx_buffer_headroom(b) != 5 || nx_buffer_tailroom(b) != 3 ||
                bool(final) != !b->length) return -1;
            for (auto& byte : std::span(nx_buffer_data(b), b->length)) byte ^= 0xa5;
            return NX_READY;
        }, nullptr
    };
    constexpr nx_stream_v1 direct_codec{
        NX_STREAM_ABI, sizeof(nx_stream_v1), 0, 1,
        [](void*, nx_buffer*, int) noexcept -> int { std::abort(); },
        [](void* raw, Byte const* input, std::size_t length, Byte* output, std::size_t capacity,
           std::size_t* written, int final) noexcept -> int {
            auto& pos = session(raw).position;
            if (capacity != length + 1 || bool(final) != !length) return -1;
            for (std::size_t i = 0; i != length; ++i) output[i] = input[i] ^ static_cast<Byte>(pos++);
            if (final) output[0] = static_cast<Byte>(pos);
            *written = length + final;
            return NX_READY;
        }
    };
    // Three length bytes, followed by a sequence byte even for empty records.
    constexpr nx_record_v1 records{
        NX_RECORD_ABI, sizeof(nx_record_v1), 3, 262145, 262144,
        [](void*, Byte const* header, std::size_t* wire, std::size_t* text) noexcept {
            *text = (std::size_t{header[0]} << 16) | (header[1] << 8) | header[2];
            *wire = *text + 1;
            return 0;
        },
        [](void* raw, Byte const* input, std::size_t length, Byte* out, std::size_t size) noexcept {
            if (length != size + 1 || input[0] != session(raw).sequence++) return -1;
            if (size) std::copy_n(input + 1, size, out);
            return 0;
        }
    };

    template<Mode mode>
    constexpr auto stream(char const* name) -> nx_protocol_v4 {
        constexpr bool typed = mode == Mode::framed || mode == Mode::records || mode == Mode::block;
        constexpr bool factory = mode == Mode::transport || mode == Mode::prefix ||
                                 mode == Mode::wait || mode == Mode::late;
        constexpr auto roles = mode == Mode::framed || mode == Mode::records ? NX_OUTBOUND :
            mode == Mode::auth || mode == Mode::prefix || mode == Mode::wait || mode == Mode::late ? NX_INBOUND :
            NX_INBOUND | NX_OUTBOUND;
        nx_protocol_v4 api{
            .version = NX_PROTOCOL_ABI, .size = sizeof(nx_protocol_v4),
            .capabilities = roles | (typed ? NX_KDL_OPTIONS : 0u) |
                (mode == Mode::auth ? NX_HOST_AUTH : 0u) | (mode == Mode::inplace ? NX_DECODE_IN_PLACE : 0u) |
                (roles == NX_INBOUND || mode == Mode::records ? 0u : NX_DATAGRAMS),
            .configure = configure<mode>,
            .release = [](void* raw) noexcept { delete static_cast<Config*>(raw); },
            .open = factory ? nullptr : open,
            .close = factory ? nullptr : close,
            .handshake = handshake,
            .encode = mode == Mode::prefix || typed ? nullptr : transform,
            .decode = mode == Mode::prefix || mode == Mode::records || mode == Mode::framed ? nullptr :
                mode == Mode::inplace ? inplace : transform,
            .principal = [](void*, std::size_t* n) noexcept -> char const* { *n = 6; return "tester"; },
            .result = [](void*, int ok, Byte* out, std::size_t capacity, std::size_t* n) noexcept -> int {
                if (!capacity) return -1;
                out[0] = ok ? '~' : '!';
                *n = 1;
                return NX_READY;
            },
            .endpoint = nullptr,
            .handshake_capacity = mode == Mode::prefix ? 1u : 7u,
            .handshake_limit = 7, .result_capacity = 1,
            .stream = mode == Mode::block ? &block_codec : mode == Mode::framed ? &direct_codec : nullptr,
            .datagram = nullptr, .select_protocol = nullptr, .lifecycle = nullptr, .service = nullptr,
            .records = mode == Mode::records ? &records : nullptr, .resource = nullptr,
            .transport = factory ? &transport : nullptr,
            .extensions = nullptr, .extension_count = 0,
            .name = name, .requires_modules = nullptr, .requirement_count = 0
        };
        if constexpr (mode == Mode::prefix) api.result = nullptr;
        return api;
    }
    constexpr auto short_table = [] {
        auto api = stream<Mode::transport>("short");
        api.transport = &short_transport;
        return api;
    }();
    constexpr auto basic_endpoint = [] {
        auto api = stream<Mode::stream>("basic");
        api.capabilities = NX_ENDPOINT;
        api.endpoint = &basic;
        return api;
    }();

    auto select(char const* name, std::size_t size) noexcept -> nx_protocol_v4 const* {
        static constexpr std::array entries{
            stream<Mode::transport>("transport"), stream<Mode::prefix>("prefix"),
            stream<Mode::block>("block"), stream<Mode::framed>("framed"),
            stream<Mode::records>("records"), stream<Mode::auth>("auth"),
            stream<Mode::wait>("wait"), stream<Mode::late>("late"),
            stream<Mode::inplace>("inplace"), short_table, basic_endpoint
        };
        for (auto const& item : entries)
            if (Text{name, size} == item.name) return &item;
        return nullptr;
    }

    constexpr auto descriptor = [] {
        auto api = stream<Mode::stream>("fixture");
        api.capabilities |= NX_ENDPOINT;
        api.endpoint = &mesh;
        api.datagram = &datagrams;
        api.select_protocol = select;
#ifdef BAD_ABI
        --api.version;
#endif
        return api;
    }();
}

NX_PLUGIN_ENTRY(fixture) { return &fixture::probe::descriptor; }
