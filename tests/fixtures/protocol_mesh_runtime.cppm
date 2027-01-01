module;
#include <nexus/protocol_plugin.h>
export module fixture.mesh_runtime;
import std;
import fixture.worker;

namespace fixture {
    // Only the identity starts a runtime. Derived exits share it without
    // installing another lifecycle, and must detach before the base stops.
    struct Mesh : Worker {
        nx_host_v1 const& host;
        Mesh* parent = nullptr;
        unsigned children = 0;
        std::optional<std::uint32_t> worker;
        Id connection = 0;
        bool stopped = false;
        explicit Mesh(nx_host_v1 const& api) noexcept : Worker(api), host(api) {}
        ~Mesh() { check(stopped); }

        auto prepare(nx_host_v1 const&, Text mode) const noexcept -> bool {
            check(mode == "mesh" && rt.quic && rt.quic->version == NX_QUIC_ABI &&
                  rt.quic->size >= sizeof(nx_quic_v1));
            return true;
        }
        static auto event(void*, std::uint32_t, std::int64_t, Id, Byte const*, std::size_t, Id) noexcept -> int {
            return 0;
        }
        auto start() noexcept -> void {
            check(!connection && !parent && !stopped);
            auto address = loopback(4443);
            connection = rt.quic->create(scope, generation, &address, &address, 1000, event, this);
            check(connection && rt.quic->state(scope, connection) == NX_QUIC_HANDSHAKING);
        }
        auto changed() noexcept -> void {
            check(rt.quic->state(scope, connection) == NX_QUIC_UNKNOWN);
            auto old = std::exchange(connection, 0);
            start();
            check(old != connection);
        }
        auto stop() noexcept -> void { check(rt.quic->close(scope, connection)); }
        auto finish() noexcept -> void {
            check(rt.quic->state(scope, connection) == NX_QUIC_UNKNOWN);
        }

        static auto derive(void* cfg, char const* id, std::size_t length) noexcept -> void* {
            auto& m = *static_cast<Mesh*>(cfg);
            check(!m.stopped && !m.parent);
            if (Text{id, length} != "west") return nullptr;
            auto* exit = new Mesh(m.host);
            exit->parent = &m;
            ++m.children;
            return exit;
        }
        static auto detach(void* cfg) noexcept -> void {
            auto& m = *static_cast<Mesh*>(cfg);
            check(!m.worker && !m.children && !std::exchange(m.stopped, true));
            if (m.parent) {
                check(!m.parent->stopped && m.parent->children);
                --m.parent->children;
            }
        }
    };

    constexpr nx_endpoint_v2 endpoint{
        .version = NX_ENDPOINT_ABI, .size = sizeof(nx_endpoint_v2),
        .network = [](void*, nx_endpoint_network* out) {
            *out = {.revision = 1, .has_ipv4 = 1, .ipv4 = {10, 99, 2, 1}};
            return 1;
        },
        .failed = [](void* cfg) { return cfg ? 0 : 1; },
        .bind_worker = [](void* cfg, std::uint32_t id, Port mtu, nx_endpoint_wake wake, void* user) {
            auto& m = *static_cast<Mesh*>(cfg);
            check(!m.worker && mtu == 1420 && wake && user);
            m.worker = id;
            return 0;
        },
        .unbind_worker = [](void* cfg, std::uint32_t id) {
            auto& m = *static_cast<Mesh*>(cfg);
            check(m.worker == id);
            m.worker.reset();
        },
        .send = [](void*, std::uint32_t, Id, Byte const*, std::size_t) { return 0; },
        .receive_batch = [](void*, std::uint32_t, Id, Byte*, Port, Port*, std::size_t) { return 0; },
        .stop = Mesh::detach, .derive_exit = Mesh::derive,
    };
}

NX_PLUGIN_ENTRY(mesh_runtime) {
    using Runtime = fixture::Runtime<fixture::Mesh>;
    static constexpr nx_protocol_v4 descriptor{
        .version = NX_PROTOCOL_ABI, .size = sizeof(nx_protocol_v4),
        .capabilities = NX_ENDPOINT | NX_HOST_STREAM | NX_HOST_QUIC | NX_HOST_QUIC_SERVER,
        .configure = Runtime::configure, .release = Runtime::release,
        .endpoint = &fixture::endpoint, .lifecycle = &Runtime::life, .name = "test-mesh",
    };
    return &descriptor;
}
