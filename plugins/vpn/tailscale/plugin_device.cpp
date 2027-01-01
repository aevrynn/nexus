module;
#include <nexus/protocol_mesh.h>
#include <nexus/protocol_wireguard.h>
module plugin.tailscale.device;
import std;
import plugin.tailscale.control_messages;
import plugin.tailscale.discovery;
import plugin.tailscale.map_session;
import plugin.tailscale.packet_filter;
import plugin.tailscale.peer_relay;
import plugin.tailscale.replies;
import plugin.tailscale.services;
import plugin.tailscale.wireguard_routes;

namespace tailscale {
    namespace {
        auto device(void* context) noexcept -> Device& { return *static_cast<Device*>(context); }
        auto stamp(Clock::time_point now) noexcept -> std::uint64_t {
            return std::chrono::duration_cast<std::chrono::nanoseconds>(now.time_since_epoch()).count();
        }
        auto time(std::uint64_t stamp) noexcept -> Clock::time_point {
            return Clock::time_point(std::chrono::duration_cast<Clock::duration>(std::chrono::nanoseconds(stamp)));
        }
    }

    Device::Device(Services services,nx_ip_host_v1 const& host,nx_mesh_host_v1 const& mesh,std::uint64_t generation,
                   DeviceOptions const& options,Bytes key,PathSnapshot* paths)
        : services_(services),host_(host),mesh_(mesh),generation_(generation),options_(options),path_snapshot_(paths),
          paths_(services.keys,key,options.discover_paths,options.stun_server),port_(nullptr,DropPort{services.port}),
          mandatory_(options.protected_endpoints) {
        mandatory_.push_back(local_endpoint());
        exits_.resize(options.exit_nodes.size());
        nx_wg_callbacks callbacks{
            .context=this,
            .allows=[](void* c,nx_socket_address const* ep) -> int { return device(c).outer_allowed(from_socket(*ep)); },
            .allows_peer=[](void* c,Peer p,nx_socket_address const* ep) -> int {
                return device(c).outer_peer_allowed(p,from_socket(*ep));
            },
            .allows_exit=[](void* c,Peer p,std::uint8_t family) -> int {
                auto& d=device(c);
                auto* active=d.active_peer(p);
                if (!active || !active->config.permits_exit(family) || !d.state_ || !d.network_) return 0;
                auto const& peer=active->config;
                if (peer.settings.relay_only)
                    return active->relay.has_value() ||
                        (peer.derp_path && d.relay_ready_ && !d.relay_dirty_);
                return peer.settings.peer && (!peer.managed_path ||
                    d.paths_.verified(peer.settings.peer_public)==peer.settings.peer);
            },
            .allows_exit_reply=[](void* c,Peer p,std::uint8_t const* data,std::size_t n,std::uint64_t now) -> int {
                auto& d=device(c);
                auto flow=d.tuple({data,n});
                return flow && (!d.expires_ || Wall::now()<*d.expires_) &&
                    d.replies_.match(*flow,p,time(now),false)==ReplyTable::Match::accepted;
            },
            .receive_auxiliary=[](void* c,nx_socket_address const* ep,std::uint8_t const* data,
                                  std::size_t n,std::uint64_t now) -> int {
                return device(c).receive_auxiliary(from_socket(*ep),{data,n},time(now));
            },
            .send_relay=[](void* c,Peer p,std::uint8_t const* data,std::size_t n) -> int {
                return device(c).send_relay(p,{data,n});
            },
            .send_udp=[](void* c,nx_socket_address const* ep,std::uint8_t const* data,std::size_t n) -> int {
                auto& d=device(c);
                nx_ip_datagram datagram{*ep,data,n};
                return d.mesh_.send_udp(d.host_.context,&datagram);
            },
            .receive_udp=[](void* c,nx_socket_address* ep,std::uint8_t* out,std::size_t n,std::size_t* received) -> int {
                auto& d=device(c);
                return d.mesh_.receive_udp(d.host_.context,ep,out,n,received);
            },
        };
        // The socket already belongs to this worker. Forward its borrowed
        // operations once so direct traffic needs no per-packet trampoline.
        auto* udp=nx_mesh_udp_batch(&mesh_);
        port_.reset(udp && services_.batch ?
            services_.batch->create(services_.keys.host,key.data(),&callbacks,udp) :
            services_.port.create(services_.keys.host,key.data(),&callbacks));
    }
    auto Device::open() -> bool {
        return port_ && (!options_.discover_paths || paths_.public_key()) &&
            services_.port.open(port_.get(),&mesh_.local,stamp(Clock::now()));
    }
    auto Device::active_peer(Peer handle) const noexcept -> ActivePeer const* {
        if (handle.slot>=positions_.size()) return nullptr;
        auto pos=positions_[handle.slot];
        return pos<peers_.size() && same_peer(peers_[pos].handle,handle) ? &peers_[pos] : nullptr;
    }
    auto Device::send_auxiliary(SocketAddress target,Bytes bytes) -> bool {
        auto endpoint=to_socket(target);
        return services_.port.send_auxiliary(port_.get(),&endpoint,bytes.data(),bytes.size());
    }
    auto Device::send_relay_node(Key const& peer,Bytes bytes) -> bool {
        if (!relay_ready_ || !state_ || (relay_packets_ && relay_packets_->full())) return false;
        try {
            if (!relay_packets_) relay_packets_=std::make_unique<RelayQueue>();
            auto& q=*relay_packets_;
            auto& packet=q.slots[(q.head+q.pending+q.queued)%q.slots.size()];
            packet.peer=peer;
            packet.bytes.assign(bytes.begin(),bytes.end());
            if (++q.queued==1 && !q.pending) mesh_.signal(host_.context,1);
            return true;
        } catch (std::bad_alloc const&) {
            // WireGuard invokes this callback through a noexcept transport.
            return false;
        }
    }
    auto Device::send_relay(Peer peer,Bytes bytes) -> int {
        auto* active=active_peer(peer);
        if (!active || !state_) return -1;
        auto const& node=active->config.settings.peer_public;
        if (auto const& target=active->relay) {
            std::array<std::uint8_t,2048> packet;
            if (bytes.size()<=packet.size()-peer_relay::header_size) {
                peer_relay::encode_header(packet.data(),{target->vni,peer_relay::wireguard_packet,false});
                std::ranges::copy(bytes,packet.begin()+peer_relay::header_size);
                nx_ip_datagram datagram{to_socket(target->address),packet.data(),peer_relay::header_size+bytes.size()};
                auto sent=mesh_.send_udp(host_.context,&datagram);
                if (sent>=0) return sent;
                paths_.reject_relay(node);
                peers_[positions_[peer.slot]].relay.reset();
            }
        }
        if (!active->config.derp_path) return -1;
        if (relay_packets_ && relay_packets_->full()) return 0;
        return send_relay_node(node,bytes) ? 1 : -1;
    }
    auto Device::relay_ready(bool ready) noexcept -> void {
        if (std::exchange(relay_ready_,ready)==ready) return;
        if (!ready) relay_packets_.reset();
        publish_paths();
    }
    auto Device::select_relay(std::uint16_t region) noexcept -> void {
        if (std::exchange(region_,region)==region) return;
        relay_ready(false);
        relay_dirty_=true;
    }
    auto Device::next_relay_packet() noexcept -> RelayPacket const* {
        if (!relay_packets_) return nullptr;
        auto& q=*relay_packets_;
        if (!q.pending) {
            if (!q.queued) return nullptr;
            if (q.full()) host_.wake(host_.context,generation_);
            --q.queued;
            q.pending=true;
        }
        return &q.slots[q.head];
    }
    auto Device::consume_relay_packet() noexcept -> void {
        auto& q=*relay_packets_;
        q.pending=false;
        // Reuse the first slots for short bursts instead of gradually
        // allocating every buffer on a low-rate connection.
        q.head=q.queued ? (q.head+1)%q.slots.size() : 0;
    }
    auto Device::deliver_relay(std::span<std::uint8_t const,32> peer,Bytes bytes,
                               std::uint64_t now,bool& notified) -> bool {
        if (!state_ || !relay_ready_ || (expires_ && Wall::now()>=*expires_)) return true;
        // All frames in one input are processed on the same executor.
        if (!std::exchange(notified,true)) host_.wake(host_.context,generation_);
        if (std::ranges::starts_with(bytes,discovery::magic)) {
            if (options_.discover_paths)
                paths_.receive_relay(peer,bytes,time(now),
                    [this](auto ep,auto wire) { return send_auxiliary(ep,wire); },
                    [this](auto const& ep) { return outer_allowed(ep); });
            return true;
        }
        return services_.port.receive_relay(port_.get(),peer.data(),bytes.data(),bytes.size(),now) || fail();
    }
    auto Device::tuple(Bytes wire) const noexcept -> std::optional<Flow> {
        Flow result;
        if (wire.empty() || services_.port.inner(wire.data(),wire.size(),result.source.bytes.data(),
            result.destination.bytes.data())!=wire.size()) return {};
        result.source.family=result.destination.family=wire[0]>>4;
        auto ipv4=result.source.family==4;
        if (ipv4 && ((wire[0] & 15) != 5 || (wire[6] & 0xbf) || wire[7] || !wire[8])) return {};
        if (!ipv4 && !wire[7]) return {};
        auto protocol = ipv4 ? wire[9] : wire[6];
        auto data = wire.subspan(ipv4 ? 20 : 40);
        if (protocol == 6) {
            if (data.size() < 20 || (data[12] >> 4) < 5 || (data[12] >> 4) * 4u > data.size()) return {};
        } else if (protocol == 17) {
            if (data.size() < 8 || ((std::size_t(data[4]) << 8) | data[5]) != data.size()) return {};
        } else return {};
        auto port = [&](std::size_t o) { return static_cast<std::uint16_t>((std::uint16_t(data[o]) << 8) | data[o + 1]); };
        if (!port(0) || !port(2)) return {};
        result.protocol=protocol;
        result.source_port=port(0);
        result.destination_port=port(2);
        return result;
    }

    auto Device::receive_auxiliary(SocketAddress source, Bytes bytes, Clock::time_point now) -> bool {
        if (options_.discover_paths && paths_.receive_peer_relay(source,bytes,now,
            [this](auto target,auto packet){return send_auxiliary(target,packet);},
            [this](auto const& peer,auto packet) noexcept {
                if (peer_relay_input_.size()>=RelayQueue::capacity) return;
                try { peer_relay_input_.push_back({peer,{packet.begin(),packet.end()}}); }
                catch (...) { failed_=true; }
            })) return true;
        return paths_.receive(
            source, bytes, now,
            [this](auto target, auto wire) { return send_auxiliary(target, wire); },
            [this](auto const& ep) noexcept { return outer_allowed(ep); });
    }

    auto Device::outer_peer_allowed(Peer peer, SocketAddress const& source) const noexcept -> bool {
        auto* found = active_peer(peer);
        return found && (!found->config.managed_path || paths_.verified(found->config.settings.peer_public) == source);
    }

    auto Device::outer_allowed(SocketAddress const& endpoint) const noexcept -> bool {
        constexpr auto ip_bytes = wireguard_routes::detail::ip_bytes;
        Cidr address{endpoint.family, endpoint.address, static_cast<std::uint8_t>(ip_bytes(endpoint.family) * 8u)};
        auto allowed_for = [&](wireguard_routes::RouteNetwork const& network, bool allow_def1) {
            auto contains_route = [&](Cidr const& entry) {
                if (allow_def1 && entry.prefix == 1) return false;
                return covers(entry, address);
            };
            return std::ranges::none_of(network.routes, contains_route) &&
                std::ranges::none_of(network.addresses, [&](auto const& e) { return covers(e, address); });
        };
        return !network_ || allowed_for(*network_,uses_exit_);
    }

    auto Device::local(packet_filter::Address const& address) const noexcept -> bool {
        auto const& network=network_;
        if (!network) return false;
        return std::ranges::any_of(network->addresses, [&](auto const& entry) {
            return entry.family == address.family && entry.address == address.bytes;
        });
    }

    auto Device::longest_cidr_match(std::vector<control_messages::Prefix> const& cidrs, packet_filter::Address const& address) const noexcept -> std::optional<std::uint8_t> {
        Cidr host{address.family, address.bytes, static_cast<std::uint8_t>(wireguard_routes::detail::ip_bytes(address.family) * 8u)};
        std::optional<std::uint8_t> best;
        for (auto const& p : cidrs)
            if (p.family == address.family && (p.bits == 0 || covers({p.family, p.address, p.bits}, host)))
                if (!best || p.bits > *best) best = p.bits;
        return best;
    }

    auto Device::in_advertised_route(packet_filter::Address const& address) const noexcept -> bool {
        return longest_cidr_match(options_.advertised, address).has_value();
    }

    auto Device::has_more_specific_peer_route(packet_filter::Address const& address, std::uint8_t min_bits) const noexcept -> bool {
        Cidr host{address.family, address.bytes, static_cast<std::uint8_t>(wireguard_routes::detail::ip_bytes(address.family) * 8u)};
        for (auto const& peer : peers_)
            for (auto const& r : peer.config.settings.allowed_ips)
                if (r.family == address.family && r.prefix > min_bits && covers({r.family, r.address, r.prefix}, host)) return true;
        return false;
    }

    auto Device::permits(Flow const& flow, bool explicit_exit) const noexcept -> bool {
        if (!state_ || !network_ || (expires_ && Wall::now() >= *expires_)) return false;
        if (!local(flow.source) && !in_advertised_route(flow.source)) return false;
        if ((explicit_exit || uses_exit_) && !bypass_.empty()) {
            if (auto bypass_bits = longest_cidr_match(bypass_, flow.destination);
                bypass_bits && !in_advertised_route(flow.destination) && !has_more_specific_peer_route(flow.destination, *bypass_bits)) return false;
        }
        return true;
    }

    auto Device::send(Bytes wire,std::size_t exit,std::uint64_t revision,Clock::time_point now) -> SendResult {
        if (!network_ || revision!=revision_) return SendResult::blocked;
        auto flow=tuple(wire);
        if (!flow || !permits(*flow,exit!=0)) return SendResult::dropped;
        auto* view=exit && exit<=exits_.size() ? &exits_[exit-1] : nullptr;
        if (exit && (!view || !view->generation)) return SendResult::dropped;
        Peer selected;
        auto result=services_.port.enqueue_ip(port_.get(),view,wire.data(),wire.size(),stamp(now),&selected);
        if (result<=0) return result ? SendResult::dropped : SendResult::blocked;
        replies_.remember(*flow,selected,now);
        return SendResult::accepted;
    }
    auto Device::valid_output(nx_wg_delivery const& packet,Clock::time_point now) const noexcept -> bool {
        if (!services_.port.valid_output(port_.get(),&packet) || !state_ || !network_ ||
            (expires_ && Wall::now()>=*expires_)) return false;
        auto flow=tuple({packet.bytes,packet.size});
        if (!flow || (!local(flow->destination) && !in_advertised_route(flow->destination))) return false;
        auto reply=replies_.match(*flow,packet.peer,now,true);
        if (reply!=ReplyTable::Match::missing) return reply==ReplyTable::Match::accepted;
        if (!exits_.empty()) {
            auto const& src=flow->source;
            auto normal=services_.port.route_peer(port_.get(),src.family,src.bytes.data(),src.family==4 ? 4 : 16);
            if (!same_peer(normal,packet.peer)) return false;
        }
        return state_->matches(flow->source,flow->destination,flow->protocol,flow->destination_port);
    }
    auto Device::emit(Clock::time_point now,bool& repoll) -> bool {
        std::array<nx_ip_packet,8> packets;
        std::array<std::size_t,8> slots;
        for (unsigned round=0;round<4;++round) {
            if (first_==end_) {
                first_=end_=0;
                if (!services_.port.take_packet(port_.get(),&head_)) return true;
                ++end_;
                if (!tail_) tail_=std::make_unique_for_overwrite<nx_wg_delivery[]>(packets.size()-1);
                while (end_<packets.size() && services_.port.take_packet(port_.get(),&pending(end_))) ++end_;
            }
            std::size_t count=0;
            for (auto i=first_;i<end_;++i) {
                auto const& packet=pending(i);
                if (!valid_output(packet,now)) continue;
                slots[count]=i;
                packets[count++]={packet.bytes,packet.size,static_cast<std::uint8_t>(packet.bytes[0]>>4)};
            }
            if (count) {
                auto sent=host_.emit_ip(host_.context,generation_,revision_,packets.data(),count);
                if (sent<0 || std::size_t(sent)>count) return false;
                if (std::size_t(sent)<count) {
                    first_=slots[sent];
                    return true;
                }
            }
            first_=end_;
            if (end_<packets.size()) return true;
        }
        repoll=true;
        return true;
    }
    auto Device::poll(std::uint64_t now,std::uint64_t unix_ns,std::uint64_t& next) -> bool {
        if (failed_ || !port_) return false;
        next=now+std::uint64_t(peers_.empty() ? 250 : 50)*1'000'000;
        if (!state_) return true;
        if (expires_ && Wall::now()>=*expires_ && !install_map(*state_,false)) return false;
        if (relay_dirty_ && !update_paths()) return false;
        nx_wg_progress step{};
        if (!services_.port.poll(port_.get(),now,unix_ns,&step) || failed_) return fail();
        if (!peer_relay_input_.empty()) {
            for (auto const& packet:peer_relay_input_)
                if (!services_.port.receive_relay(port_.get(),packet.peer.data(),packet.bytes.data(),packet.bytes.size(),now))
                    return fail();
            peer_relay_input_.clear();
        }
        bool repoll=!step.write_blocked && ((step.sent && step.business_packets) ||
            ((step.received || step.processed) && step.next_poll<=now));
        if (step.next_poll>now) next=std::min(next,step.next_poll);
        auto local=local_endpoint();
        auto addresses=discovery::valid_endpoint(local) ? std::span(&local,1) : std::span<SocketAddress>{};
        auto relay_space=relay_ready_ ? RelayQueue::capacity-(relay_packets_ ? relay_packets_->queued : 0) : 0;
        paths_.poll(time(now),
            [this](auto target,auto wire){return send_auxiliary(target,wire);},
            [this](auto const& peer,auto wire){return send_relay_node(peer,wire);},addresses,relay_space,region_);
        bool dirty=paths_.changed() | paths_.relay_changed();
        if (host_.flags&NX_IP_SYSTEM) {
            auto revision=mesh_.underlay_revision(host_.context);
            if (std::exchange(underlay_version_,revision)!=revision) dirty=true;
        }
        if (dirty && !update_paths()) return false;
        if (!emit(time(now),repoll)) return fail();
        bool paused=step.read_paused || first_!=end_;
        if (std::exchange(paused_,paused)!=paused) mesh_.pause_udp(host_.context,paused);
        if (first_!=end_ || (step.read_paused && !repoll))
            next=std::min<std::uint64_t>(next,now+1'000'000);
        else if (repoll) next=now;
        return true;
    }
}
