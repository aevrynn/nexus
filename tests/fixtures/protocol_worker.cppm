module;
#include <nexus/protocol_plugin.h>
#include <cstdio>

export module fixture.worker;
import std;

export namespace fixture {
    using Id = std::uint64_t;
    using Byte = std::uint8_t;
    using Port = std::uint16_t;
    using Scope = nx_task_scope;
    using Text = std::string_view;

    // Fixtures use the release compiler flags. Keep checks active under NDEBUG.
    inline auto check(bool ok, std::source_location where = std::source_location::current()) noexcept -> void {
        if (ok) return;
        std::fprintf(stderr, "%s(%u) %s failed\n", where.file_name(), where.line(), where.function_name());
        std::abort();
    }

    constexpr auto loopback(Port port = 0) noexcept -> nx_socket_address {
        return {.ip = {.family = 4, .bytes = {127, 0, 0, 1}}, .port = port};
    }

    inline auto parse_port(Text input) noexcept -> std::optional<Port> {
        if (input.empty()) return {};
        Port value;
        auto end = input.data() + input.size();
        auto [p, ec] = std::from_chars(input.data(), end, value);
        if (ec != std::errc{} || p != end) return {};
        return value;
    }

    struct Worker {
        nx_runtime_v1 const& rt;
        Scope* scope = nullptr;
        Id generation = 0;
        unsigned flags = 0;
        bool stopping = false, drained = false;
        explicit Worker(nx_host_v1 const& host) noexcept : rt(*host.runtime) {}
        Worker(Worker const&) = delete;
        ~Worker() { check(!scope || drained); }

        auto snapshot(this Worker const& self) noexcept -> nx_scope_stats_v1 {
            nx_scope_stats_v1 stats{};
            check(self.rt.snapshot(self.scope, &stats));
            return stats;
        }
    };

    // One worker in each loopback instance. Make lifecycle transitions
    // observable independently of the transport-specific assertions.
    template<class State>
    struct Runtime {
        static auto configure(nx_host_v1 const* host, std::uint32_t role, char const* options,
                              std::size_t length) noexcept -> void* {
            if (!host || host->version != NX_HOST_ABI || host->size < sizeof(*host) ||
                !host->runtime || host->runtime->version != NX_RUNTIME_ABI ||
                host->runtime->size < sizeof(nx_runtime_v1) || !host->runtime->snapshot ||
                !host->runtime->resolve || !host->runtime->cancel || !host->runtime->schedule ||
                (role != NX_INBOUND && role != NX_ENDPOINT) || (!options && length)) return nullptr;
            auto state = std::make_unique<State>(*host);
            if (!state->prepare(*host, length ? Text(options, length) : Text{})) return nullptr;
            return state.release();
        }

        static auto release(void* cfg) noexcept -> void { delete static_cast<State*>(cfg); }

        static auto start(void* cfg, Scope* scope, Id generation) noexcept -> void {
            auto& s = *static_cast<State*>(cfg);
            check(!std::getenv("NX_FIXTURE_CHECK") && !s.scope && scope && generation == 1);
            s.scope = scope;
            s.generation = generation;
            s.start();
        }

        static auto changed(void* cfg, Scope* scope, Id generation) noexcept -> void {
            auto& s = *static_cast<State*>(cfg);
            check(s.scope == scope && !s.stopping && generation == s.generation + 1);
            s.generation = generation;
            s.changed();
        }

        static auto stop(void* cfg, Scope* scope) noexcept -> void {
            auto& s = *static_cast<State*>(cfg);
            check(s.scope == scope && !std::exchange(s.stopping, true));
            s.stop();
        }

        static auto drained(void* cfg, Scope* scope) noexcept -> void {
            auto& s = *static_cast<State*>(cfg);
            check(s.scope == scope && s.stopping && !s.drained);
            auto stats = s.snapshot();
            check(!stats.pending && !stats.tcp_handles && !stats.udp_handles);
            s.finish();
            s.drained = true;
        }

        inline static constexpr nx_lifecycle_v1 life{
            NX_RUNTIME_ABI, sizeof(nx_lifecycle_v1), start, changed, stop, drained
        };

        // Return a consistent snapshot to the Python peer, then end locally.
        static auto open(void const* cfg) noexcept -> void* {
            return new unsigned(static_cast<State const*>(cfg)->flags);
        }
        static auto close(void* session) noexcept -> void { delete static_cast<unsigned*>(session); }
        static auto handshake(void* session, nx_destination*, Byte* output, std::size_t capacity,
                              std::size_t received, std::size_t* n) noexcept -> int {
            auto& flags = *static_cast<unsigned*>(session);
            check(capacity == 1 && !received);
            if (flags == 256) return NX_FINISH;
            check(flags < 256);
            output[0] = static_cast<Byte>(std::exchange(flags, 256u));
            *n = 1;
            return NX_WRITE;
        }

        static constexpr auto descriptor(char const* name, std::uint32_t extra = 0) -> nx_protocol_v4 {
            return {
                .version = NX_PROTOCOL_ABI, .size = sizeof(nx_protocol_v4),
                .capabilities = NX_INBOUND | NX_LOCAL_SERVICE | extra,
                .configure = configure, .release = release, .open = open, .close = close,
                .handshake = handshake, .handshake_capacity = 1, .lifecycle = &life,
                .name = name,
            };
        }
    };
}
