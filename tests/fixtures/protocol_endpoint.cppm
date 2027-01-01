// Endpoint actions, per-worker packet queues, and shared identity lifetimes.
module;
#include <nexus/protocol_endpoint.h>
export module fixture.endpoint;
import std;

export namespace fixture::probe {
    using Byte = std::uint8_t;
    using Text = std::string_view;
    using Packet = std::vector<Byte>;

    struct Endpoint;
    struct Worker {
        Endpoint& owner;
        nx_ip_host_v1 const& host;
        std::uint64_t generation;
        std::uint64_t lease = 0, published = 0;
        std::deque<Packet> replies;
        bool stopped = false;

        Worker(Endpoint& endpoint, nx_ip_host_v1 const& api, std::uint64_t gen)
            : owner(endpoint), host(api), generation(gen) {}
        auto wake() const noexcept -> void {
            if (!stopped) host.wake(host.context, generation);
        }
    };

    struct Endpoint {
        std::mutex mutex;
        std::map<std::uint64_t, Worker> workers;
        std::uint64_t epoch;
        bool online, pending = false, west = false, stopped = false;
        std::atomic_uint views = 0;
        Endpoint* parent = nullptr;

        explicit Endpoint(bool ready) : epoch(ready), online(ready) {}
        auto revision() const noexcept -> std::uint64_t { return online ? epoch : 0; }
        auto changed() noexcept -> void {
            for (auto& [_, worker] : workers) {
                worker.replies.clear();
                worker.wake();
            }
        }
        ~Endpoint() {
            if (!stopped || views.load() || !workers.empty() || pending) std::abort();
            if (parent) --parent->views;
        }
    };

    enum class Mode { stream, transport, prefix, block, framed, records, auth, wait, late, inplace };
    struct Config {
        Mode mode;
        std::uint32_t role;
        nx_host_v1 const* host;
        std::unique_ptr<Endpoint> endpoint;
        mutable std::atomic_uint sessions = 0;
        ~Config() {
            if (sessions.load()) std::abort();
        }
    };

}

namespace fixture::probe {
    auto endpoint(void* raw) noexcept -> Endpoint& { return *static_cast<Config*>(raw)->endpoint; }
    auto network(void* raw, nx_endpoint_network* out) noexcept -> int {
        auto& self = endpoint(raw);
        std::lock_guard lock(self.mutex);
        if (!self.online) return 0;
        *out = {.revision = self.epoch, .has_ipv4 = 1, .has_ipv6 = 0, .ipv4 = {10, 99, 2, 1}, .ipv6 = {}};
        return 1;
    }
    auto create(void* raw, nx_ip_host_v1 const* host, std::uint64_t generation) noexcept -> void* {
        auto& self = endpoint(raw);
        try {
            std::lock_guard lock(self.mutex);
            if (self.stopped || !generation || !host || host->version != NX_IP_HOST_ABI || host->size < sizeof(*host) ||
                !host->wake || !host->publish || !host->emit_ip || !host->mtu || !host->context || host->io) return nullptr;
            auto [it, inserted] = self.workers.try_emplace(generation, self, *host, generation);
            return inserted ? &it->second : nullptr;
        } catch (...) { return nullptr; }
    }
    auto stop(void* raw) noexcept -> void {
        auto& worker = *static_cast<Worker*>(raw);
        std::lock_guard lock(worker.owner.mutex);
        if (std::exchange(worker.stopped, true)) std::abort();
        worker.replies.clear();
    }
    auto destroy(void* raw) noexcept -> void {
        auto& worker = *static_cast<Worker*>(raw);
        auto& self = worker.owner;
        std::lock_guard lock(self.mutex);
        auto key = worker.generation;
        if (!worker.stopped || self.workers.erase(key) != 1) std::abort();
    }
    auto send(void* raw, std::uint64_t revision, nx_ip_packet const* packets,
              std::size_t count, std::uint64_t) noexcept -> int {
        auto& worker = *static_cast<Worker*>(raw);
        std::lock_guard lock(worker.owner.mutex);
        if (worker.stopped || !revision || revision != worker.lease || !worker.published ||
            worker.published != worker.owner.revision()) return 0;
        int accepted = 0;
        try {
            for (auto const& p : std::span(packets, count)) {
                if (!p.data || p.family != 4 || p.length < 28 || p.length > worker.host.mtu ||
                    p.data[0] != 0x45 || p.data[9] != 17) break;
                Packet reply(p.data, p.data + p.length);
                // Exchanging source and destination leaves both checksums valid.
                std::swap_ranges(reply.begin() + 12, reply.begin() + 16, reply.begin() + 16);
                std::swap_ranges(reply.begin() + 20, reply.begin() + 22, reply.begin() + 22);
                worker.replies.push_back(reply);
                try { worker.replies.push_back(std::move(reply)); }
                catch (...) { worker.replies.pop_back(); break; }
                ++accepted;
            }
        } catch (...) {}
        if (accepted) worker.wake();
        return accepted ? accepted : -1;
    }
    auto poll(void* raw, std::uint64_t, std::uint64_t, std::uint64_t* next) noexcept -> int {
        auto& worker = *static_cast<Worker*>(raw);
        std::lock_guard lock(worker.owner.mutex);
        if (worker.stopped) std::abort();
        *next = UINT64_MAX;
        auto const& host = worker.host;
        auto revision = worker.owner.revision();
        if (worker.published != revision) {
            // Withdrawals consume a lease number without changing the login epoch.
            constexpr nx_ip_prefix address{{4, {10, 99, 2, 1}}, 32};
            nx_ip_network net{.revision = ++worker.lease};
            if (revision) {
                net.mtu = host.mtu;
                net.addresses = &address;
                net.address_count = 1;
            } else net.flags = NX_IP_WITHDRAWN;
            if (host.publish(host.context, worker.generation, &net)) return -1;
            worker.published = revision;
        }
        auto& queue = worker.replies;
        if (queue.empty()) return 0;
        std::array<nx_ip_packet, 32> batch;
        auto count = std::min(batch.size(), queue.size());
        for (std::size_t i = 0; i != count; ++i) batch[i] = {queue[i].data(), queue[i].size(), 4};
        auto n = host.emit_ip(host.context, worker.generation, worker.lease, batch.data(), count);
        if (n < 0 || static_cast<std::size_t>(n) > count) return -1;
        for (int i = 0; i < n; ++i) queue.pop_front();
        if (!queue.empty()) worker.wake();
        return 0;
    }

    auto status(void* raw, std::uint64_t revision, nx_endpoint_status* out) noexcept -> int {
        auto& self = endpoint(raw);
        std::lock_guard lock(self.mutex);
        if (revision != self.revision()) return 0;
        if (out->version != NX_STATUS_ABI || out->size < sizeof(*out)) return -1;
        out->flags = self.online ? NX_STATUS_LATENCY | NX_STATUS_PEERS : NX_STATUS_NEEDS_LOGIN;
        if (self.pending) out->flags |= NX_STATUS_PENDING;
        out->latency_ms = 17;
        out->peers = 0;
        return 1;
    }
    auto action(void* raw, std::uint32_t op, std::uint64_t revision, Text target) noexcept -> int {
        auto& self = endpoint(raw);
        std::lock_guard lock(self.mutex);
        if (self.stopped || revision != self.revision()) return NX_ACTION_STALE;
        if (self.pending && op != NX_ENDPOINT_CANCEL) return NX_ACTION_BUSY;
        if (!self.online && op != NX_ENDPOINT_LOGIN) return NX_ACTION_UNAVAILABLE;
        switch (op) {
        case NX_ENDPOINT_LOGIN:
            if (self.online) return NX_ACTION_UNAVAILABLE;
            self.online = true;
            ++self.epoch;
            break;
        case NX_ENDPOINT_LOGOUT: self.online = false; break;
        case NX_ENDPOINT_SELECT_EXIT:
            if (target != "west" && target != "east") return NX_ACTION_UNAVAILABLE;
            self.west = target == "west";
            ++self.epoch;
            break;
        case NX_ENDPOINT_PING:
            if (target != "west" && target != "east") return NX_ACTION_UNAVAILABLE;
            [[fallthrough]];
        case NX_ENDPOINT_RECONNECT: self.pending = true; return NX_ACTION_ACCEPTED;
        case NX_ENDPOINT_CANCEL:
            if (!std::exchange(self.pending, false)) return NX_ACTION_UNAVAILABLE;
            return NX_ACTION_ACCEPTED;
        case NX_ENDPOINT_CLOSE_IDLE: return NX_ACTION_ACCEPTED;
        default: return NX_ACTION_UNAVAILABLE;
        }
        self.changed();
        return NX_ACTION_ACCEPTED;
    }
    auto derive(void* raw, char const* id, std::size_t n) noexcept -> void* {
        auto& self = endpoint(raw);
        Text target{id, n};
        if (self.parent || (target != "east" && target != "west")) return nullptr;
        try {
            auto result = std::make_unique<Config>();
            result->role = NX_ENDPOINT;
            result->endpoint = std::make_unique<Endpoint>(true);
            result->endpoint->west = target == "west";
            ++self.views;
            result->endpoint->parent = &self;
            return result.release();
        } catch (...) { return nullptr; }
    }
    auto exits(void* raw, std::uint64_t revision, nx_exit_emit emit, void* user) noexcept -> int {
        auto& self = endpoint(raw);
        bool west;
        {
            std::lock_guard lock(self.mutex);
            if (revision != self.revision() || !revision) return 0;
            west = self.west;
        }
        if (emit(user, "east", 4, !west) || emit(user, "west", 4, west)) return -1;
        return 1;
    }

    export inline constexpr nx_ip_port_v1 port{
        .version = NX_IP_PORT_ABI, .size = sizeof(nx_ip_port_v1),
        .create = create, .stop = stop, .destroy = destroy, .send_ip = send, .poll = poll,
    };
    export inline constexpr nx_endpoint_control_v1 mesh{
        .version = NX_ENDPOINT_CONTROL_ABI, .size = sizeof(nx_endpoint_control_v1),
        .network = network,
        .stop = [](void* cfg) noexcept {
            auto& self = endpoint(cfg);
            std::lock_guard lock(self.mutex);
            if (std::exchange(self.stopped, true) || !self.workers.empty() || self.views.load()) std::abort();
            self.pending = false;
        },
        .status = status,
        .actions = NX_ENDPOINT_RECONNECT | NX_ENDPOINT_LOGIN | NX_ENDPOINT_LOGOUT | NX_ENDPOINT_CANCEL |
                   NX_ENDPOINT_SELECT_EXIT | NX_ENDPOINT_PING | NX_ENDPOINT_CLOSE_IDLE,
        .command = [](void* cfg, std::uint32_t op, std::uint64_t rev, char const* id, std::size_t n) noexcept {
            if (op == NX_ENDPOINT_SELECT_EXIT || op == NX_ENDPOINT_PING) {
                if (!id || !n) std::abort();
                return action(cfg, op, rev, {id, n});
            }
            if (id || n) std::abort();
            return action(cfg, op, rev, {});
        },
        .derive_exit = derive, .exits = exits,
    };
    // Deliberately leave the callbacks physically present. A consumer that
    // ignores the declared prefix would incorrectly expose status and actions.
    export inline constexpr auto basic = [] {
        auto api = mesh;
        api.size = offsetof(nx_endpoint_control_v1, status);
        return api;
    }();
}
