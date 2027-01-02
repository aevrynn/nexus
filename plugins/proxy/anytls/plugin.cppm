module;
#include <nexus/protocol_plugin.h>
#include <nexus/protocol_multiplex.h>
#include <nexus/protocol_packet_stream.h>

export module plugin.anytls;
import std;
import plugin.anytls.config;
import plugin.anytls.session;
import plugin.sdk.uot_preface;

namespace anytls {
    auto session(void* state) noexcept -> Session& { return *static_cast<Session*>(state); }

    // Only allocation-capable operations need an exception boundary.
    // Routine protocol errors are already represented by the callback result.
    template<class Factory>
    auto create(Factory factory) noexcept -> void* {
        try {
            return factory();
        } catch (...) {
            return nullptr;
        }
    }

    template<class Operation>
    auto update(void* state, Operation operation) noexcept -> int {
        auto& connection = session(state);
        try {
            return operation(connection);
        } catch (...) {
            // Serialization or dispatch may have consumed a prefix. Never
            // reuse the connection or release its outstanding wire lease.
            return connection.fail();
        }
    }

    constexpr nx_multiplex_v1 factory{
        .version = NX_MULTIPLEX_ABI,
        .size = sizeof(nx_multiplex_v1),
        .requirements = NX_MULTIPLEX_TLS,
        .prepare = [](nx_host_v1 const* host, std::uint32_t role, nx_options_v1 const* options,
                      nx_multiplex_policy* policy) noexcept -> void* {
            return create([&] { return prepare(host, role, options, policy); });
        },
        .worker = [](void const* cfg) noexcept -> void* {
            return new (std::nothrow) Worker{*static_cast<Configuration const*>(cfg), {}};
        },
        .destroy_worker = [](void* p) noexcept { delete static_cast<Worker*>(p); },
        .create = [](void* w) noexcept -> void* {
            return create([&] { return new Session(*static_cast<Worker*>(w)); });
        },
        .destroy = [](void* p) noexcept { delete static_cast<Session*>(p); },
        .poll = [](void* p, std::uint64_t now, nx_multiplex_state* state) noexcept -> int {
            return update(p, [&](Session& s) { return s.poll(now, *state); });
        },
        .feed = [](void* p, std::uint8_t* in, std::size_t n, std::size_t* used) noexcept -> int {
            return update(p, [&](Session& s) { return s.feed({in, n}, *used); });
        },
        .commit = [](void* p) noexcept -> int { return session(p).commit(); },
        .open = [](void* p, nx_destination const* dest, std::uint64_t deadline, std::uint64_t* id,
                   std::uint64_t* ticket) noexcept -> int {
            return update(p, [&](Session& s) { return s.open(*dest, deadline, *id, *ticket); });
        },
        .accept = [](void* p, std::uint64_t* id) noexcept -> int { return session(p).accept(*id); },
        .target = [](void* p, std::uint64_t id, nx_destination* dest) noexcept -> int {
            return session(p).request(id, *dest);
        },
        .result = [](void* p, std::uint64_t id, int ok, std::uint64_t* ticket) noexcept -> int {
            return update(p, [&](Session& s) { return s.result(id, ok != 0, *ticket); });
        },
        .read = [](void* p, std::uint64_t id, std::uint8_t* out, std::size_t n, std::size_t* written) noexcept -> int {
            return session(p).read(id, {out, n}, *written);
        },
        .write = [](void* p, std::uint64_t id, std::uint8_t const* in, std::size_t n,
                    std::size_t* used, std::uint64_t* ticket) noexcept -> int {
            return update(p, [&](Session& s) { return s.write(id, {in, n}, *used, *ticket); });
        },
        .finish = [](void* p, std::uint64_t id, std::uint64_t* ticket) noexcept -> int {
            return update(p, [&](Session& s) { return s.finish(id, *ticket); });
        },
        .cancel = [](void* p, std::uint64_t id) noexcept {
            // The void callback reports FIN queue failure on the next poll.
            (void)update(p, [&](Session& s) { s.cancel(id); return NX_READY; });
        },
        .release = [](void* p, std::uint64_t id) noexcept { session(p).release(id); },
        .closed = [](void const* p, std::uint64_t id) noexcept -> int { return static_cast<Session const*>(p)->closed(id); },
        .attach = [](void* p, std::uint64_t id, nx_multiplex_reader* reader) noexcept -> int {
            return session(p).attach(id, reader);
        },
        .retry = [](void const*, nx_multiplex_attempt const* a) noexcept -> int {
            if (a->retry || !a->reused) return 0;
            if (a->operation == NX_MULTIPLEX_OPEN || !a->usable) return NX_MULTIPLEX_RETIRE;
            return !a->opened || a->failed ? NX_MULTIPLEX_RETRY : 0;
        }
    };

    constexpr nx_extension extensions[]{
        {NX_MULTIPLEX_EXTENSION, &factory}, {NX_PACKET_PREFACE_EXTENSION, &nexus::uot::preface}
    };
    constexpr nx_protocol_v4 descriptor{
        .version = NX_PROTOCOL_ABI, .size = sizeof(nx_protocol_v4),
        .capabilities = NX_INBOUND | NX_OUTBOUND | NX_DATAGRAMS | NX_HOST_AUTH,
        .release = [](void* p) noexcept { delete static_cast<Configuration*>(p); },
        .extensions = extensions, .extension_count = std::size(extensions),
        .name = "anytls"
    };
}

NX_PLUGIN_ENTRY(anytls) {
    return &anytls::descriptor;
}
