// Endpoint actions, per-worker packet queues, and shared identity lifetimes.
module;
#include <nexus/protocol_plugin.h>
export module fixture.endpoint;
import std;

export namespace fixture::probe {
    using Byte = std::uint8_t;
    using Text = std::string_view;
    using Packet = std::vector<Byte>;

    struct Worker {
        nx_endpoint_wake wake;
        void* context;
        std::uint16_t mtu;
        std::deque<Packet> replies;
    };

    struct Endpoint {
        std::mutex mutex;
        std::map<std::uint32_t, Worker> workers;
        std::uint64_t epoch;
        bool online, pending = false, west = false, stopped = false;
        std::atomic_uint views = 0;
        Endpoint* parent = nullptr;

        explicit Endpoint(bool ready) : epoch(ready), online(ready) {}
        auto revision() const noexcept -> std::uint64_t { return online ? epoch : 0; }
        auto changed() noexcept -> void {
            for (auto& [_, worker] : workers) {
                worker.replies.clear();
                worker.wake(worker.context);
            }
        }
        ~Endpoint() {
            if (views.load() || !workers.empty() || pending) std::abort();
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
    auto bind(void* raw, std::uint32_t id, std::uint16_t mtu, nx_endpoint_wake wake, void* user) noexcept -> int {
        auto& self = endpoint(raw);
        try {
            std::lock_guard lock(self.mutex);
            if (self.stopped || !wake || !mtu) return -1;
            return self.workers.try_emplace(id, Worker{wake, user, mtu, {}}).second ? 0 : -1;
        } catch (...) { return -1; }
    }
    auto unbind(void* raw, std::uint32_t id) noexcept -> void {
        auto& self = endpoint(raw);
        std::lock_guard lock(self.mutex);
        if (self.workers.erase(id) != 1) std::abort();
    }

    auto send(void* raw, std::uint32_t id, std::uint64_t revision, Byte const* bytes, std::size_t n) noexcept -> int {
        auto& self = endpoint(raw);
        try {
            std::lock_guard lock(self.mutex);
            if (!revision || revision != self.revision()) return 0;
            auto& worker = self.workers.at(id);
            if (!bytes || n < 28 || n > worker.mtu || bytes[0] != 0x45 || bytes[9] != 17) return -1;
            Packet reply(bytes, bytes + n);
            // Exchanging source and destination leaves both checksums valid.
            std::swap_ranges(reply.begin() + 12, reply.begin() + 16, reply.begin() + 16);
            std::swap_ranges(reply.begin() + 20, reply.begin() + 22, reply.begin() + 22);
            worker.replies.push_back(reply);
            worker.replies.push_back(std::move(reply));
            worker.wake(worker.context);
            return 1;
        } catch (...) { return -1; }
    }
    auto send_batch(void* raw, std::uint32_t id, std::uint64_t revision,
                    nx_datagram_view const* packets, std::size_t count) noexcept -> int {
        for (std::size_t i = 0; i != count; ++i) {
            auto result = send(raw, id, revision, packets[i].data, packets[i].length);
            if (result != 1) return i ? static_cast<int>(i) : result;
        }
        return static_cast<int>(count);
    }
    auto receive(void* raw, std::uint32_t id, std::uint64_t revision, Byte* data, std::uint16_t mtu,
                 std::uint16_t* lengths, std::size_t capacity) noexcept -> int {
        auto& self = endpoint(raw);
        std::lock_guard lock(self.mutex);
        if (!revision || revision != self.revision()) return 0;
        auto worker = self.workers.find(id);
        if (worker == self.workers.end() || worker->second.mtu != mtu) return -1;
        auto& queue = worker->second.replies;
        auto count = std::min(capacity, queue.size());
        for (std::size_t i = 0; i != count; ++i) {
            auto& packet = queue.front();
            lengths[i] = static_cast<std::uint16_t>(packet.size());
            std::ranges::copy(packet, data + i * mtu);
            queue.pop_front();
        }
        return static_cast<int>(count);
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

    export inline constexpr nx_datagram_v1 datagrams{NX_DATAGRAM_ABI, sizeof(nx_datagram_v1), send_batch};
    export inline constexpr nx_endpoint_v2 mesh{
        .version = NX_ENDPOINT_ABI, .size = sizeof(nx_endpoint_v2),
        .network = network, .failed = [](void*) noexcept { return 0; },
        .bind_worker = bind, .unbind_worker = unbind, .send = send, .receive_batch = receive,
        .status = status,
        .actions = NX_ENDPOINT_RECONNECT | NX_ENDPOINT_LOGIN | NX_ENDPOINT_LOGOUT | NX_ENDPOINT_CANCEL |
                   NX_ENDPOINT_SELECT_EXIT | NX_ENDPOINT_PING | NX_ENDPOINT_CLOSE_IDLE,
        .command = [](void* cfg, std::uint32_t op, std::uint64_t rev) noexcept {
            return action(cfg, op, rev, {});
        },
        .stop = [](void* cfg) noexcept {
            auto& self = endpoint(cfg);
            std::lock_guard lock(self.mutex);
            if (std::exchange(self.stopped, true) || !self.workers.empty()) std::abort();
            self.pending = false;
        },
        .derive_exit = derive, .exits = exits,
        .target_command = [](void* cfg, std::uint32_t op, std::uint64_t rev, char const* id, std::size_t n) noexcept {
            return action(cfg, op, rev, {id, n});
        }
    };
    // Deliberately leave the callbacks physically present. A consumer that
    // ignores the declared prefix would incorrectly expose status and actions.
    export inline constexpr auto basic = [] {
        auto api = mesh;
        api.size = offsetof(nx_endpoint_v2, status);
        return api;
    }();
}
