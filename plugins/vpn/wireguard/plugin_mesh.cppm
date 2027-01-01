module;
#include <nexus/protocol_keyed.h>
#include <nexus/protocol_wireguard.h>
export module plugin.wireguard.mesh;
import std;
import plugin.wireguard.address;
import plugin.wireguard.blake2s;
import plugin.wireguard.crypto;
import plugin.wireguard.endpoint;
import plugin.wireguard.packet;
import plugin.wireguard.port;
import plugin.wireguard.port_types;
import plugin.wireguard.registry;
import plugin.wireguard.routing;

namespace wireguard::mesh {
    constexpr auto max_ns = static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max());

    auto handle(PeerHandle peer) noexcept -> nx_wg_handle { return {peer.slot, peer.generation}; }
    auto peer_id(nx_wg_handle peer) noexcept -> PeerHandle { return {peer.slot, peer.generation}; }
    auto prefix(nx_wg_prefix const& in) noexcept -> AllowedPrefix {
        AllowedPrefix result{.family = in.family, .bits = in.bits};
        std::ranges::copy(in.address, result.address.begin());
        return result;
    }

    struct Outer {
        nx_wg_callbacks calls;
        nx_udp_batch_v1 const* udp = nullptr;

        // The first read uses the port's existing single-packet slot.
        // Allocate consecutive slots only after receiving real traffic.
        static constexpr std::size_t burst = 8;
        struct Input {
            std::array<nx_udp_received, burst> packets;
            std::array<std::uint8_t, burst * NX_WG_PACKET_BYTES> storage;
        };
        std::unique_ptr<Input> input;
        std::size_t first = 0, end = 0;
        bool drained = false;

        auto allows(this Outer const& self, EndpointAddress const& ep) noexcept -> bool {
            auto addr = socket_address(ep);
            return self.calls.allows(self.calls.context, &addr) == 1;
        }
        auto allows_peer(this Outer const& self, PeerHandle peer, EndpointAddress const& ep) noexcept -> bool {
            auto addr = socket_address(ep);
            return self.calls.allows_peer(self.calls.context, handle(peer), &addr) == 1;
        }
        auto allows_exit(this Outer const& self, PeerHandle peer, std::uint8_t family) noexcept -> bool {
            return self.calls.allows_exit(self.calls.context, handle(peer), family) == 1;
        }
        auto allows_exit_reply(this Outer const& self, PeerHandle peer, Bytes bytes, Clock::time_point now) noexcept -> bool {
            return self.calls.allows_exit_reply(self.calls.context, handle(peer), bytes.data(), bytes.size(), ticks(now)) == 1;
        }
        auto receive_auxiliary(this Outer const& self, EndpointAddress source, Bytes bytes, Clock::time_point now) noexcept -> bool {
            auto addr = socket_address(source);
            return self.calls.receive_auxiliary(self.calls.context, &addr, bytes.data(), bytes.size(), ticks(now)) == 1;
        }
        static auto sent(int status) noexcept -> std::expected<void, std::error_code> {
            if (status == 1) return {};
            return std::unexpected(std::make_error_code(status == 0 ? std::errc::operation_would_block : std::errc::io_error));
        }
        auto send(this Outer const& self, EndpointAddress target, Bytes bytes) noexcept -> std::expected<void, std::error_code> {
            auto addr = socket_address(target);
            return sent(self.calls.send_udp(self.calls.context, &addr, bytes.data(), bytes.size()));
        }
        auto batched(this Outer const& self) noexcept -> bool { return self.udp!=nullptr; }
        auto send_batch(this Outer const& self, std::span<port_detail::PeerSlot* const> peers) noexcept -> int {
            std::array<nx_ip_datagram,NX_UDP_BATCH_MAX> packets;
            if (!self.udp || peers.size()>packets.size()) return -1;
            for (std::size_t i=0;i<peers.size();++i) {
                auto const& output=*peers[i]->sending;
                packets[i]={socket_address(output.destination),output.bytes.data(),output.bytes.size()};
            }
            return self.udp->send(self.udp->context,packets.data(),peers.size());
        }
        auto send_relay(this Outer const& self, PeerHandle peer, Bytes bytes) noexcept -> std::expected<void, std::error_code> {
            return sent(self.calls.send_relay(self.calls.context, handle(peer), bytes.data(), bytes.size()));
        }
        auto receive_ready(this Outer& self,std::span<std::uint8_t> bytes,std::size_t room,bool initial) noexcept
            -> port_detail::InputResult {
            if (initial) {
                self.first=self.end=0;
                self.drained=false;
            } else if (self.udp) {
                if (self.first==self.end) {
                    if (self.drained) return std::nullopt;
                    if (room>1 && !self.input) self.input.reset(new (std::nothrow) Input);
                    if (room>1 && self.input) {
                        auto count=std::min(room,burst);
                        int n=self.udp->receive(self.udp->context,self.input->packets.data(),
                            self.input->storage.data(),NX_WG_PACKET_BYTES,count);
                        if (!n) return std::nullopt;
                        if (n<0 || static_cast<std::size_t>(n)>count)
                            return std::unexpected(std::make_error_code(std::errc::io_error));
                        self.first=0;
                        self.end=static_cast<std::size_t>(n);
                        self.drained=self.end<count;
                    }
                }
                if (self.first<self.end) {
                    auto i=self.first++;
                    auto const& p=self.input->packets[i];
                    return port_detail::input(endpoint_address(p.peer),p.length,!p.peer.scope_id,
                        std::span(self.input->storage).subspan(i*NX_WG_PACKET_BYTES,NX_WG_PACKET_BYTES));
                }
            }
            nx_socket_address source{};
            std::size_t size{};
            auto status = self.calls.receive_udp(self.calls.context, &source, bytes.data(), bytes.size(), &size);
            if (!status) return std::nullopt;
            if (status != 1) return std::unexpected(std::make_error_code(std::errc::io_error));
            return port_detail::input(endpoint_address(source),size,!source.scope_id,bytes);
        }
    };

    using Port = UdpPort<Outer, 64, 32, NX_WG_PACKET_BYTES, 64>;
    auto port(nx_wg_port* owner) noexcept -> Port& { return *reinterpret_cast<Port*>(owner); }
    auto port(nx_wg_port const* owner) noexcept -> Port const& { return *reinterpret_cast<Port const*>(owner); }

    auto make_port(nx_host_v1 const* host, std::uint8_t const* key, nx_wg_callbacks const* calls,
                   nx_udp_batch_v1 const* udp) -> nx_wg_port* {
        auto services = nx_host_keys(host);
        if (!services || !key || !calls || !calls->allows || !calls->allows_peer || !calls->allows_exit ||
            !calls->allows_exit_reply || !calls->receive_auxiliary || !calls->send_relay ||
            !calls->send_udp || !calls->receive_udp) return nullptr;
        auto owner = Port::create(*services, SecretKey(std::span<std::uint8_t const, 32>(key, 32)),
                                  {.auto_cookie = true}, Outer{.calls=*calls,.udp=udp,.input={}});
        if (!owner) return nullptr;
        return reinterpret_cast<nx_wg_port*>(owner->release());
    }
    auto create(nx_host_v1 const* host, std::uint8_t const* key, nx_wg_callbacks const* calls) -> nx_wg_port* {
        return make_port(host,key,calls,nullptr);
    }
    auto destroy(nx_wg_port* owner) noexcept -> void { delete reinterpret_cast<Port*>(owner); }
    auto open(nx_wg_port* owner, nx_socket_address const* local, std::uint64_t now) -> int {
        if (!owner || !local || now > max_ns || (local->ip.family != 4 && local->ip.family != 6)) return 0;
        return port(owner).open(time_point(now)).has_value();
    }
    auto send_auxiliary(nx_wg_port* owner, nx_socket_address const* target, std::uint8_t const* bytes, std::size_t n) -> int {
        return owner && target && !target->scope_id && (bytes || !n) &&
            port(owner).send_auxiliary(endpoint_address(*target), {bytes, n});
    }
    auto poll(nx_wg_port* owner, std::uint64_t now, std::uint64_t unix_ns, nx_wg_progress* out) -> int {
        if (!owner || !out || now > max_ns || unix_ns > max_ns) return 0;
        auto& current = port(owner);
        auto progress = current.poll(time_point(now), time_point<std::chrono::system_clock>(unix_ns));
        if (!progress) return 0;
        *out = {ticks(progress->next_poll), progress->received, progress->processed, progress->sent,
                current.business_packets(), progress->read_paused, progress->write_blocked};
        return 1;
    }
    auto add_peer(nx_wg_port* owner, nx_wg_peer const* peer) -> nx_wg_handle {
        EndpointConfig config;
        if (!owner || !peer || !peer->allowed || !peer->count || peer->count > config.allowed_ips.max_size() ||
            (peer->endpoint && peer->endpoint->scope_id)) return {};
        std::ranges::copy(peer->public_key, config.peer_public.begin());
        config.allowed_ips.reserve(peer->count);
        for (auto const& route : std::span(peer->allowed, peer->count)) config.allowed_ips.push_back(prefix(route));
        if (peer->endpoint) config.peer = endpoint_address(*peer->endpoint);
        config.mtu = peer->mtu;
        config.relay_only = peer->relay_only != 0;
        auto added = port(owner).add_peer(std::move(config));
        return added ? handle(*added) : nx_wg_handle{};
    }
    auto erase_peer(nx_wg_port* owner, nx_wg_handle peer) noexcept -> int {
        return owner && port(owner).erase_peer(peer_id(peer)).has_value();
    }
    auto change_peer_path(nx_wg_port* owner, nx_wg_handle peer, nx_socket_address const* endpoint, int relay) noexcept -> int {
        if (!owner || (endpoint && endpoint->scope_id)) return 0;
        std::optional<EndpointAddress> address;
        if (endpoint) address = endpoint_address(*endpoint);
        return port(owner).change_peer_path(peer_id(peer), address, relay != 0).has_value();
    }
    auto assign_route(nx_wg_port* owner, nx_wg_handle peer, nx_wg_prefix const* route) noexcept -> int {
        return owner && route && port(owner).assign_route(peer_id(peer), prefix(*route)).has_value();
    }
    auto route_peer(nx_wg_port const* owner, std::uint8_t family, std::uint8_t const* data, std::size_t n) noexcept
        -> nx_wg_handle {
        if (!owner || !data) return {};
        auto found = port(owner).route_peer(family, {data, n});
        return found ? handle(*found) : nx_wg_handle{};
    }
    auto enqueue_ip(nx_wg_port* owner, nx_wg_handle const* exit, std::uint8_t const* data,
                    std::size_t n, std::uint64_t now, nx_wg_handle* selected) -> int {
        if (!owner || !data || !selected || now > max_ns) return -1;
        auto& current = port(owner);
        auto result = exit ? current.enqueue_ip_to(peer_id(*exit), {data, n}, time_point(now))
                           : current.enqueue_ip({data, n}, time_point(now));
        if (!result) {
            auto const& error = result.error();
            if (error.code == PortError::queue_full || (error.endpoint && error.endpoint->code == EndpointError::queue_full))
                return 0;
            return -1;
        }
        *selected = handle(*result);
        return 1;
    }
    auto receive_relay(nx_wg_port* owner, std::uint8_t const* sender, std::uint8_t const* data, std::size_t n,
                       std::uint64_t now) -> int {
        if (!owner || !sender || !data || now > max_ns) return 0;
        Key key;
        std::copy_n(sender, key.size(), key.begin());
        return port(owner).receive_relay(key, {data, n}, time_point(now)).has_value();
    }
    auto take_packet(nx_wg_port* owner, nx_wg_delivery* out) noexcept -> int {
        return owner && out && port(owner).consume_packet([&](auto const& packet) noexcept {
            out->peer = handle(packet.peer);
            out->policy_epoch = packet.policy_epoch;
            out->size = packet.bytes.size();
            std::ranges::copy(packet.bytes, out->bytes);
        });
    }
    auto valid_output(nx_wg_port const* owner, nx_wg_delivery const* packet) noexcept -> int {
        return owner && packet && packet->size <= NX_WG_PACKET_BYTES &&
            port(owner).valid_output(peer_id(packet->peer), packet->policy_epoch);
    }
    auto inner(std::uint8_t const* data, std::size_t n, std::uint8_t* src, std::uint8_t* dst) noexcept -> std::size_t {
        if (!data || !src || !dst) return 0;
        auto packet = parse_inner_packet({data, n});
        if (!packet) return 0;
        std::ranges::copy(packet->source, src);
        std::ranges::copy(packet->destination, dst);
        return packet->packet.size();
    }
    auto digest(std::uint8_t* out, std::uint8_t const* a, std::size_t an, std::uint8_t const* b, std::size_t bn) noexcept -> int {
        if (!out || (!a && an) || (!b && bn)) return 0;
        return blake2s::digest_parts_to(std::span<std::uint8_t, 32>(out, 32), {{a, an}, {b, bn}}).has_value();
    }
    auto hmac(std::uint8_t* out, std::uint8_t const* key, std::size_t n, std::uint8_t const* a, std::size_t an,
              std::uint8_t const* b, std::size_t bn) noexcept -> int {
        if (!out || (!key && n) || (!a && an) || (!b && bn)) return 0;
        return blake2s::hmac_to(std::span<std::uint8_t, 32>(out, 32), {key, n}, {{a, an}, {b, bn}}).has_value();
    }
    auto replace_allowed(nx_wg_port* owner,nx_wg_handle peer,nx_wg_prefix const* routes,std::size_t count) noexcept -> int {
        if (!owner || !routes || !count || count>8192) return 0;
        try {
            std::vector<AllowedPrefix> prefixes;
            prefixes.reserve(count);
            for (auto const& route:std::span(routes,count)) prefixes.push_back(prefix(route));
            return port(owner).replace_allowed(peer_id(peer),std::move(prefixes));
        } catch (...) { return 0; }
    }
    auto remove_route(nx_wg_port* owner,nx_wg_handle peer,nx_wg_prefix const* route) noexcept -> int {
        return owner && route && port(owner).remove_route(peer_id(peer),prefix(*route)).has_value();
    }

    export inline constexpr nx_wireguard_port_v1 extension{
        NX_WIREGUARD_PORT_ABI, sizeof(nx_wireguard_port_v1), create, destroy, open, send_auxiliary, poll,
        add_peer, erase_peer, change_peer_path, assign_route, route_peer, enqueue_ip, receive_relay,
        take_packet, valid_output, inner, digest, hmac, replace_allowed, remove_route
    };
    export inline constexpr nx_wireguard_batch_v1 batch_extension{
        NX_WIREGUARD_BATCH_ABI, sizeof(nx_wireguard_batch_v1),
        [](nx_host_v1 const* host,std::uint8_t const* key,nx_wg_callbacks const* calls,nx_udp_batch_v1 const* udp) {
            return nx_udp_batch_valid(udp) ? make_port(host,key,calls,udp) : nullptr;
        }
    };
}
