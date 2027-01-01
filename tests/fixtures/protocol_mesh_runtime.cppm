module;
#include <nexus/protocol_endpoint.h>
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
        struct PortWorker {
            nx_ip_host_v1 const& host;
            Id generation;
            bool published = false;
            bool stopped = false;
        };
        std::optional<PortWorker> worker;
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
            auto* exit = new(std::nothrow) Mesh(m.host);
            if (!exit) return nullptr;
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

    constexpr nx_endpoint_control_v1 endpoint{
        .version = NX_ENDPOINT_CONTROL_ABI, .size = sizeof(nx_endpoint_control_v1),
        .network = [](void*, nx_endpoint_network* out) {
            *out = {.revision = 1, .has_ipv4 = 1, .ipv4 = {10, 99, 2, 1}};
            return 1;
        },
        .stop = Mesh::detach, .derive_exit = Mesh::derive,
    };
    constexpr nx_ip_port_v1 packets{
        .version = NX_IP_PORT_ABI, .size = sizeof(nx_ip_port_v1),
        .create = [](void* cfg, nx_ip_host_v1 const* host, Id generation) noexcept -> void* {
            auto& m = *static_cast<Mesh*>(cfg);
            check(!m.stopped && !m.worker && generation && host && host->version == NX_IP_HOST_ABI &&
                  host->size >= sizeof(*host) && host->mtu == 1420 && host->wake && host->context &&
                  host->publish && host->emit_ip && !host->io);
            m.worker.emplace(*host, generation);
            return cfg;
        },
        .stop = [](void* cfg) noexcept {
            auto& m = *static_cast<Mesh*>(cfg);
            check(m.worker && !std::exchange(m.worker->stopped, true));
        },
        .destroy = [](void* cfg) noexcept {
            auto& m = *static_cast<Mesh*>(cfg);
            check(m.worker && m.worker->stopped);
            m.worker.reset();
        },
        .send_ip = [](void*, Id, nx_ip_packet const*, std::size_t, Id) noexcept { return 0; },
        .poll = [](void* cfg, Id, Id, Id* next) noexcept {
            auto& w = *static_cast<Mesh*>(cfg)->worker;
            check(!w.stopped);
            *next = UINT64_MAX;
            if (!std::exchange(w.published, true)) {
                constexpr nx_ip_prefix address{{4, {10, 99, 2, 1}}, 32};
                nx_ip_network net{.revision = 1, .mtu = w.host.mtu, .addresses = &address, .address_count = 1};
                check(!w.host.publish(w.host.context, w.generation, &net));
            }
            return 0;
        },
    };
}

NX_PLUGIN_ENTRY(mesh_runtime) {
    using Runtime = fixture::Runtime<fixture::Mesh>;
    static constexpr nx_extension extensions[]{
        Runtime::factory_entry,
        {NX_ENDPOINT_CONTROL_EXTENSION, &fixture::endpoint},
        {NX_IP_EXTENSION, &fixture::packets},
    };
    static constexpr nx_protocol_v4 descriptor{
        .version = NX_PROTOCOL_ABI, .size = sizeof(nx_protocol_v4),
        .capabilities = NX_ENDPOINT | NX_HOST_STREAM | NX_HOST_QUIC | NX_HOST_QUIC_SERVER,
        .release = Runtime::release, .lifecycle = &Runtime::life,
        .extensions = extensions, .extension_count = std::size(extensions), .name = "test-mesh",
    };
    return &descriptor;
}
