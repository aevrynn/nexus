// A different implementation of the IP role for installed and explicit
// loading. It reflects complete IPv4 UDP packets after replacing the lease.
module;
#include <nexus/protocol_ip.h>
#include <nexus/protocol_plugin.hpp>
#include <nexus/protocol_wireguard.h>
export module fixture.protocol_loader;
import std;

namespace loader {
    using Api = nx_protocol_v4 const*;
    constexpr nx_requirement forward[]{{"openvpn", NX_ENDPOINT}};
    constexpr nx_requirement reverse[]{{"wireguard", NX_ENDPOINT}};
    constexpr nx_requirement duplicate[]{{"openvpn", NX_ENDPOINT}, {"openvpn", NX_ENDPOINT}};
    constexpr nx_requirement wrong_role[]{{"ssh", NX_ENDPOINT}};
    constexpr nx_requirement cycle[]{{"circle", NX_ENDPOINT}};
    constexpr nx_requirement additional[]{{"ssh", NX_OUTBOUND}};
    constexpr nx_requirement malformed[]{{"../bad", NX_ENDPOINT}};

    struct Configuration {
        std::atomic_uint active{};
        ~Configuration() { if (active) std::abort(); }
    };

    struct Worker {
        Configuration& owner;
        nx_ip_host_v1 const& host;
        std::uint64_t generation;
        std::uint64_t timer{};
        bool ready{}, stopped{}, completed{};
        std::vector<std::vector<std::uint8_t>> queued{};

        auto publish() -> bool {
            constexpr nx_ip_prefix address{{4, {10, 99, 8, 1}}, 32};
            nx_ip_network network{};
            network.revision = 1;
            network.mtu = 1420;
            network.addresses = &address;
            network.address_count = 1;
            auto publish = host.publish;
            auto ctx = host.context;
            if (!publish(ctx, generation + 1, &network) || publish(ctx, generation, &network) ||
                !publish(ctx, generation, &network)) return false;
            nx_ip_network withdrawn{};
            withdrawn.revision = 2;
            withdrawn.flags = NX_IP_WITHDRAWN;
            if (publish(ctx, generation, &withdrawn) || !publish(ctx, generation, &network)) return false;
            network.revision = 3;
            if (publish(ctx, generation, &network)) return false;
            auto& io = *host.io;
            auto done = [](void* user, std::uint64_t task, std::uint64_t epoch, int status,
                           std::uint64_t channel, std::size_t bytes, nx_socket_address const* peer) {
                auto& w = *static_cast<Worker*>(user);
                if (w.completed || !w.stopped || task != w.timer || epoch != w.generation ||
                    status != NX_TASK_CANCELLED || channel || bytes || peer) std::abort();
                w.completed = true;
            };
            if (io.schedule(ctx, generation + 1, 60000, done, this)) return false;
            timer = io.schedule(ctx, generation, 60000, done, this);
            return timer != 0;
        }

        auto deliver() -> int {
            for (auto& bytes : queued) {
                // Swapping both addresses and both ports preserves the
                // IPv4 header checksum and the UDP pseudoheader sum.
                for (unsigned i = 12; i < 16; ++i) std::swap(bytes[i], bytes[i + 4]);
                std::swap(bytes[20], bytes[22]);
                std::swap(bytes[21], bytes[23]);
                nx_ip_packet packet{bytes.data(), bytes.size(), 4};
                auto emit = host.emit_ip;
                if (emit(host.context, generation + 1, 3, &packet, 1) != 0 ||
                    emit(host.context, generation, 1, &packet, 1) != 0 ||
                    emit(host.context, generation, 3, &packet, 1) != 1) return -1;
            }
            queued.clear();
            return 0;
        }
    };

    auto root() -> Api;

    auto prepare(nx_key_services_v1 const* keys, nx_options_v1 const* options, std::uint32_t flags) -> void* {
        if (!nx_key_services_valid(keys) || !nx_options_valid(options) || flags ||
            keys->host->size < sizeof(nx_host_v1) || !keys->host->dependency) return nullptr;
        auto dependency = keys->host->dependency;
        auto* dep = dependency(root(), "openvpn", NX_ENDPOINT);
        if (!dep || !nx_ip_port_valid(nx_protocol_ip(dep)) || std::string_view(dep->name) != "openvpn" ||
            dependency(root(), "openvpn", NX_SERVICE) || dependency(root(), "ssh", NX_OUTBOUND)) return nullptr;
        // Only this module understands the marker. Native WireGuard
        // spelling also supplies a server for routing and bootstrap metadata.
        bool found = false;
        for (auto const& field : std::span(options->nodes, options->count)) {
            auto name = std::string_view(field.name.data, field.name.size);
            if (name == "server") continue;
            if (name != "reflect" || std::exchange(found, true) || field.argument_count != 1 ||
                field.arguments[0].kind != NX_OPTION_BOOL || !field.arguments[0].boolean) {
                nx_options_error_at(options, field.name);
                return nullptr;
            }
        }
        return found ? new Configuration{} : nullptr;
    }

    auto create(void* config, nx_ip_host_v1 const* host, std::uint64_t generation) -> void* {
        if (!host || host->version != NX_IP_HOST_ABI || host->size < sizeof(*host) ||
            !host->publish || !host->emit_ip || !host->wake || !host->io ||
            host->io->version != NX_IP_IO_ABI || host->io->size < sizeof(*host->io) ||
            !host->io->schedule || !host->io->cancel || !generation) return nullptr;
        auto& owner = *static_cast<Configuration*>(config);
        auto* worker = new Worker{owner, *host, generation};
        ++owner.active;
        return worker;
    }

    auto stop(void* worker) -> void {
        auto& w = *static_cast<Worker*>(worker);
        if (std::exchange(w.stopped, true)) std::abort();
        if (w.timer && !w.host.io->cancel(w.host.context, w.timer)) std::abort();
    }

    auto destroy(void* worker) -> void {
        auto* w = static_cast<Worker*>(worker);
        if (!w->stopped || (w->timer && !w->completed)) std::abort();
        --w->owner.active;
        delete w;
    }

    auto send(void* worker, std::uint64_t revision, nx_ip_packet const* packets,
              std::size_t count, std::uint64_t) -> int {
        auto& w = *static_cast<Worker*>(worker);
        if (w.stopped || revision != 3 || !w.ready) return -1;
        for (auto const& p : std::span(packets, count)) {
            if (p.family != 4 || p.length < 28 || p.data[0] != 0x45 || p.data[9] != 17) return -1;
            w.queued.emplace_back(p.data, p.data + p.length);
        }
        w.host.wake(w.host.context, w.generation);
        return static_cast<int>(count);
    }

    auto poll(void* worker, std::uint64_t, std::uint64_t, std::uint64_t* next) -> int {
        auto& w = *static_cast<Worker*>(worker);
        if (w.stopped || (!w.ready && !(w.ready = w.publish()))) return -1;
        *next = std::numeric_limits<std::uint64_t>::max();
        return w.deliver();
    }

    constexpr nx_ip_port_v1 ip{NX_IP_PORT_ABI, sizeof(nx_ip_port_v1), prepare, create, stop, destroy, send, poll, nullptr};
    struct Header { std::uint32_t version, size; };
    constexpr Header truncated{NX_IP_PORT_ABI, sizeof(Header)};
    constexpr Header future{NX_IP_PORT_ABI + 1, sizeof(Header)};
    constexpr nx_extension valid[]{{NX_IP_EXTENSION, &future}, {NX_IP_EXTENSION, &ip}};
    // This optional extension belongs to the consuming mesh module. The
    // root IP port remains usable without a compatible peer transport.
    constexpr Header truncated_peer{NX_WIREGUARD_PORT_ABI, sizeof(Header)};
    constexpr nx_extension installed[]{valid[0], valid[1], {NX_WIREGUARD_EXTENSION, &truncated_peer}};
    constexpr nx_extension short_ip[]{{NX_IP_EXTENSION, &truncated}};
    constexpr nx_extension bad_version[]{{NX_IP_EXTENSION, &future}};
    constexpr nx_extension duplicates[]{{NX_IP_EXTENSION, &ip}, {NX_IP_EXTENSION, &ip}};

    constexpr auto descriptor(char const* name, std::span<nx_requirement const> dependencies = {},
                              std::span<nx_extension const> tables = valid) -> nx_protocol_v4 {
        auto api = nexus::plugin::descriptor(name, NX_ENDPOINT | NX_KDL_OPTIONS);
        api.release = [](void* p) { delete static_cast<Configuration*>(p); };
        api.extensions = tables.data();
        api.extension_count = tables.size();
        api.requires_modules = dependencies.data();
        api.requirement_count = dependencies.size();
        return api;
    }

    auto select(char const* name, std::size_t length) -> Api {
        constexpr static auto bad_root = [] {
            auto api = descriptor("short-root");
            api.size = sizeof(nx_protocol_v4) - 1;
            return api;
        }();
        constexpr static nx_protocol_v4 named[]{
            descriptor("reflect", additional), descriptor("short", {}, short_ip),
            descriptor("future", {}, bad_version), descriptor("twice", {}, duplicates),
            descriptor("roles", wrong_role), descriptor("circle", cycle),
            descriptor("duplicate", duplicate), descriptor("invalid", malformed), bad_root,
        };
        auto requested = std::string_view(name, length);
        if (requested == "mismatch") return &named[0];
        for (auto const& entry : named) if (requested == entry.name) {
            if (requested == "reflect") {
                static std::atomic_flag selected;
                if (selected.test_and_set()) return nullptr;
            }
            return &entry;
        }
        return nullptr;
    }

    auto root() -> Api {
        static constexpr auto value = [] {
#ifdef FIXTURE_REVERSE
            return descriptor("openvpn", reverse);
#elif defined(FIXTURE_SHORT)
            return descriptor("wireguard", {}, short_ip);
#else
            auto api = descriptor("wireguard", forward, installed);
            api.select_protocol = select;
            return api;
#endif
        }();
        return &value;
    }
}

NX_PLUGIN_ENTRY(loader) {
    // Multiple aliases and hard links must still resolve the image once.
    static std::atomic_flag loaded;
    if (loaded.test_and_set()) return nullptr;
    return loader::root();
}
