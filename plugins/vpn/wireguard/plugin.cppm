module;
#include <nexus/protocol_plugin.h>
#include <nexus/protocol_ip.h>
#include <nexus/protocol_wireguard.h>
export module plugin.wireguard;
import std;
import plugin.wireguard.address;
import plugin.wireguard.config;
import plugin.wireguard.crypto;
import plugin.wireguard.endpoint;
import plugin.wireguard.mesh;
import plugin.wireguard.multi_peer_outbound;
import plugin.wireguard.packet;
import plugin.wireguard.registry;

namespace wireguard::ip {
    constexpr auto max_ns = static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max());

    struct Worker {
        Profile const& profile;
        nx_ip_host_v1 const& host;
        std::uint64_t generation;
        std::unique_ptr<MultiPeerOutbound> peers;
        std::vector<PeerHandle> handles;
        std::vector<OutboundDatagram> pending;
        std::vector<nx_ip_datagram> output;
        std::vector<std::uint8_t> spare;
        std::size_t completed = 0;
        std::uint64_t revision = 0, last_revision = 0;
        bool stopped = false;

        Worker(Profile const& profile, nx_ip_host_v1 const& host, std::uint64_t generation,
               std::unique_ptr<MultiPeerOutbound> peers)
            : profile(profile), host(host), generation(generation), peers(std::move(peers)) {}

        [[nodiscard]] auto publish(this Worker& self, std::span<nx_socket_address const> resolved, Clock::time_point now) -> int {
            auto const& profile = self.profile;
            if (self.stopped || resolved.size() != profile.peers.size()) return -1;
            auto const first_snapshot = self.handles.empty();
            if (first_snapshot) self.handles.reserve(resolved.size());
            bool available = false;
            for (std::size_t i = 0; i < resolved.size(); ++i) {
                auto address = endpoint_address(resolved[i]);
                available |= address.family != 0;
                if (!first_snapshot) {
                    if (!self.peers->set_peer_address(self.handles[i], address, now)) return -1;
                    continue;
                }
                auto const& configured = profile.peers[i];
                OutboundPeerSpec spec{
                    .peer_public = configured.peer_public,
                    .endpoint = address,
                    .allowed_ips = configured.allowed_ips,
                    .mtu = configured.mtu,
                    .persistent_keepalive = configured.persistent_keepalive,
                    .reserved = configured.reserved,
                    .on_demand = configured.on_demand,
                    .idle_timeout = configured.idle_timeout
                };
                if (configured.psk) spec.psk.emplace(configured.psk->view());
                auto peer = self.peers->add_peer(std::move(spec), now);
                if (!peer) return -1;
                self.handles.push_back(*peer);
            }
            if (available == (self.revision != 0)) return 0;
            ++self.last_revision;
            if (!available) {
                self.revision = 0;
                self.peers->consume_rx(self.peers->received().size());
                nx_ip_network withdrawn{.revision = self.last_revision, .flags = NX_IP_WITHDRAWN};
                return self.host.publish(self.host.context, self.generation, &withdrawn);
            }
            self.revision = self.last_revision;
            nx_ip_network lease{
                .revision = self.revision,
                .mtu = profile.mtu,
                .addresses = profile.addresses.data(),
                .address_count = profile.addresses.size(),
                .include = profile.include.data(),
                .include_count = profile.include.size(),
                .exclude = profile.exclude.data(),
                .exclude_count = profile.exclude.size()
            };
            return self.host.publish(self.host.context, self.generation, &lease);
        }

        [[nodiscard]] auto deliver(this Worker& self) -> bool {
            auto const& queue = self.peers->received();
            while (!queue.empty()) {
                std::array<nx_ip_packet, 32> packets;
                auto n = std::min(packets.size(), queue.size());
                for (std::size_t i = 0; i < n; ++i) {
                    auto const& bytes = queue[i].ip_packet;
                    packets[i] = {bytes.data(), bytes.size(), static_cast<std::uint8_t>(bytes.front() >> 4)};
                }
                auto accepted = self.host.emit_ip(self.host.context, self.generation, self.revision, packets.data(), n);
                if (accepted < 0 || static_cast<std::size_t>(accepted) > n) return false;
                self.peers->consume_rx(static_cast<std::size_t>(accepted));
                if (static_cast<std::size_t>(accepted) < n) break;
            }
            return true;
        }
    };

    auto create(void* config, nx_ip_host_v1 const* host, std::uint64_t generation) -> void* {
        if (!config || !host || host->version != NX_IP_HOST_ABI || host->size < sizeof(*host) ||
            !host->publish || !host->emit_ip || !host->wake) return nullptr;
        auto const& profile = *static_cast<Profile const*>(config);
        if ((host->flags & NX_IP_DETOUR) && (profile.on_demand || profile.peers.size() != 1)) return nullptr;
        auto peers = MultiPeerOutbound::create(profile.services, SecretKey(profile.private_key.view()));
        if (!peers) return nullptr;
        return new Worker(profile, *host, generation, std::move(*peers));
    }

    auto stop(void* opaque) noexcept -> void {
        auto& w = *static_cast<Worker*>(opaque);
        if (std::exchange(w.stopped, true)) return;
        // A submitted UDP send still borrows pending[]. Release it only once
        // the transport reports completion or the owner drains and destroys.
        w.peers->close();
    }

    auto destroy(void* opaque) noexcept -> void { delete static_cast<Worker*>(opaque); }

    auto destinations(void* config, nx_destination const** output) noexcept -> std::size_t {
        auto const& targets = static_cast<Profile const*>(config)->destinations;
        *output = targets.data();
        return targets.size();
    }

    auto peers_changed(void* opaque, nx_socket_address const* peers, std::size_t count, std::uint64_t now) -> int {
        if (!peers || now > max_ns) return -1;
        return static_cast<Worker*>(opaque)->publish({peers, count}, time_point(now));
    }

    auto send_ip(void* opaque, std::uint64_t current, nx_ip_packet const* packets, std::size_t count, std::uint64_t now)
        -> int {
        auto& w = *static_cast<Worker*>(opaque);
        if (w.stopped || now > max_ns || (count && !packets)) return -1;
        if (!w.revision || current != w.revision) return 0;
        std::size_t done = 0;
        bool queued = false;
        auto at = time_point(now);
        for (auto const& item : std::span(packets, std::min(count, std::size_t{std::numeric_limits<int>::max()}))) {
            if (!item.data || !item.length || item.family != item.data[0] >> 4 || item.length > w.profile.mtu)
                break;
            auto result = w.peers->enqueue_ip({item.data, item.length}, at, std::move(w.spare));
            if (result) queued = true;
            else {
                if (result.error() == MultiPeerError::queue_full) break;
                // A system packet rejected by the route policy or peer MTU
                // has no writer to report to. Consume the device input only.
                // The transport counters advance on actual wire completion.
                if (result.error() == MultiPeerError::no_route || result.error() == MultiPeerError::protocol) {
                    if (!(w.host.flags & NX_IP_SYSTEM)) break;
                } else {
                    if (done && w.host.fail) w.host.fail(w.host.context, w.generation);
                    return done ? static_cast<int>(done) : -1;
                }
            }
            ++done;
        }
        if (queued) w.host.wake(w.host.context, w.generation);
        return static_cast<int>(done);
    }

    auto receive(void* opaque, nx_ip_datagram const* packets, std::size_t count, std::uint64_t now) -> int {
        auto& w = *static_cast<Worker*>(opaque);
        if (w.stopped || now > max_ns || (count && !packets)) return -1;
        auto at = time_point(now);
        for (auto const& item : std::span(packets, count)) {
            if (!item.data || !item.length || item.length > 4096) continue;
            auto result = w.peers->receive_udp({item.data, item.length}, endpoint_address(item.peer), at);
            if (!result) return -1;
        }
        return 0;
    }

    auto poll(void* opaque, std::uint64_t now, std::uint64_t unix_ns, std::uint64_t* next) -> int {
        auto& w = *static_cast<Worker*>(opaque);
        if (w.stopped || !next || now > max_ns || unix_ns > max_ns || w.completed != w.pending.size()) return -1;
        auto wake = w.peers->poll_tx(time_point(now), time_point<std::chrono::system_clock>(unix_ns), w.pending);
        if (!wake) return -1;
        w.output.clear();
        w.completed = 0;
        for (auto const& item : w.pending)
            w.output.push_back({socket_address(item.destination), item.bytes.data(), item.bytes.size()});
        *next = *wake == Clock::time_point::max() ? std::numeric_limits<std::uint64_t>::max() : ticks(*wake);
        return w.deliver() ? 0 : -1;
    }

    auto output(void* opaque, nx_ip_datagram const** items) noexcept -> std::size_t {
        auto const& w = *static_cast<Worker const*>(opaque);
        *items = w.output.data();
        return w.stopped ? 0 : w.output.size();
    }

    auto valid(void* opaque, std::size_t index) noexcept -> int {
        auto const& w = *static_cast<Worker const*>(opaque);
        return !w.stopped && index >= w.completed && index < w.pending.size() && w.peers->output_valid(w.pending[index]);
    }

    auto complete(void* opaque, std::size_t first, std::size_t count, int status, std::uint64_t now) noexcept -> int {
        auto& w = *static_cast<Worker*>(opaque);
        if (first != w.completed || count > w.pending.size() - first || now > max_ns) return -1;
        w.completed += count;
        if (w.stopped) return 0;
        auto at = time_point(now);
        for (auto& item : std::span(w.pending).subspan(first, count)) {
            // A concurrent authenticated receive can retire the ticket while
            // the socket owns this packet. The completion then has no effect.
            if (!w.peers->complete_send(item, status == NX_TASK_OK, at) && w.peers->output_valid(item)) return -1;
            // Only completed indices have left the socket's borrow. Keep
            // at most one data buffer across polls for the whole worker.
            if (item.kind == OutboundKind::data && item.bytes.capacity() > w.spare.capacity())
                w.spare = std::move(item.bytes);
        }
        return 0;
    }

    constexpr nx_ip_udp_v2 udp{
        NX_IP_UDP_ABI, sizeof(nx_ip_udp_v2), destinations, peers_changed, receive, output, valid, complete, 4096
    };
    constexpr nx_ip_port_v1 port{
        NX_IP_PORT_ABI, sizeof(nx_ip_port_v1), config::prepare, create, stop, destroy, send_ip, poll, &udp
    };
}

NX_PLUGIN_ENTRY(wireguard) {
    static constexpr nx_extension extensions[]{
        {NX_IP_EXTENSION, &wireguard::ip::port},
        {NX_WIREGUARD_EXTENSION, &wireguard::mesh::extension},
        {NX_WIREGUARD_BATCH_EXTENSION, &wireguard::mesh::batch_extension}
    };
    static constexpr nx_protocol_v4 descriptor{
        .version = NX_PROTOCOL_ABI,
        .size = sizeof(nx_protocol_v4),
        .capabilities = NX_ENDPOINT,
        .release = wireguard::config::release,
        .extensions = extensions,
        .extension_count = std::size(extensions),
        .name = "wireguard"
    };
    return &descriptor;
}
