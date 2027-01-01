module;
#include <nexus/protocol_mesh.h>
#include <nexus/protocol_wireguard.h>
module plugin.netbird.worker;
import std;
import plugin.netbird.config;
import plugin.netbird.ice;
import plugin.netbird.protocol;
import plugin.netbird.relay;
import plugin.netbird.relay_quic;
import plugin.netbird.routes;
import plugin.netbird.signal;
import plugin.netbird.turn;
import plugin.sdk.stun;

namespace netbird {
    auto Worker::relay_at(std::size_t index) const noexcept -> relay::Client const* {
        if (index==relay_slot) return relay_ ? &*relay_ : nullptr;
        if (index>=foreign_slot && index<channel_count) {
            auto const& client=foreign_relays_[index-foreign_slot].client;
            if (client) return &*client;
        }
        return nullptr;
    }
    auto Worker::relay_ready(Peer const& peer) const noexcept -> bool {
        auto* client=relay_at(peer.relay_slot_index);
        return client && client->ready() && client->online(peer.relay_id);
    }
    auto Worker::write_udp(nx_socket_address const& target,Bytes bytes) noexcept -> int {
        nx_ip_datagram packet{target,bytes.data(),bytes.size()};
        return host_.send_udp(ip_.context,&packet);
    }
    auto Worker::write_ice(ice::Path const& target,Bytes wire,std::uint64_t now) -> int {
        if (!allowed_outer(target.address)) return -1;
        if (!target.via_turn) {
            if ((ip_.flags&NX_IP_SYSTEM) && host_.reachable &&
                host_.reachable(ip_.context,&target.address.ip)!=1) {
                if (stage_underlay_.size()<64 &&
                    std::ranges::none_of(stage_underlay_,[&](auto const& address){return ice::equal(address,target.address);}))
                    stage_underlay_.push_back(target.address);
                return 0;
            }
            return write_udp(target.address,wire);
        }
        if (!turn_) return -1;
        return turn_->send(target.address,wire,now,[this](auto const& server,Bytes data){return write_udp(server,data);});
    }
    auto Worker::receive_ice(ice::Path const& source,Bytes wire,std::uint64_t now) -> bool {
        auto packet=ice::parse(wire);
        if (!packet) return false;
        for (auto& peer:peers_)
            if (peer.ice && peer.ice->receive(source,wire,*packet,now,
                [this,now](auto const& target,Bytes data){return write_ice(target,data,now);})) break;
        return true;
    }
    auto Worker::receive_auxiliary(nx_socket_address const& source,Bytes wire,std::uint64_t now) -> bool {
        if (relay_quic_ && relay_quic_->accept(source,wire)) return true;
        if (turn_ && turn_->receive(source,wire,now,[&](auto const& peer,Bytes data) {
            if (!allowed_outer(peer) || receive_ice({peer,true},data,now)) return;
            auto endpoint=std::ranges::find(peers_,std::optional(ice::Path{peer,true}),&Peer::path);
            if (endpoint!=peers_.end() && turn_input_.size()<32)
                turn_input_.push_back({endpoint->key,Buffer(data.begin(),data.end())});
        })) return true;
        auto header=ice::stun::parse_message(wire);
        if (!header) return false;
        if (stun_peer_ && ice::equal(source,*stun_peer_) && now<stun_until_ && header->transaction==stun_id_) {
            auto result=ice::stun::parse_response(wire,stun_id_);
            if (result) {
                auto address=ice::socket(result->mapped);
                if (ice::usable(address) && (!mapped_ || !ice::equal(*mapped_,address))) {
                    mapped_=address;
                    for (auto& peer:peers_) peer.offer_at=0;
                }
                stun_until_=0;
            }
            return true;
        }
        (void)receive_ice({source,false},wire,now);
        return true;
    }
    auto Worker::write_relay(nx_wg_handle handle,Bytes bytes) -> int {
        auto* peer=get(handle);
        if (!peer) return -1;
        if (peer->path && peer->path->via_turn &&
            (!relay_ready(*peer) || bytes.size()<=relay::quic_datagram_limit-relay::header)) {
            auto result=write_ice(*peer->path,bytes,turn_now_);
            if (result>0 || !relay_ready(*peer)) return result;
        }
        if (!relay_ready(*peer)) return -1;
        auto index=peer->relay_slot_index;
        auto quic=index==relay_slot && relay_quic_.has_value();
        if (quic && bytes.size()>relay::quic_datagram_limit-relay::header) {
            relay_fallback_=true;
            return 0;
        }
        auto& client=index==relay_slot ? *relay_ : *foreign_relays_[index-foreign_slot].client;
        auto result=client.enqueue(peer->relay_id,bytes);
        if (result>0 && !quic) notify(static_cast<Slot>(index));
        return result;
    }
    auto Worker::read_relay(std::size_t index,relay::PeerId const& id,Bytes wire,std::uint64_t now) -> bool {
        auto it=std::ranges::find(peers_,id,&Peer::relay_id);
        if (it==peers_.end() || !port_ || !authorized() || it->relay_slot_index!=index) return true;
        if (!config_.wireguard.receive_relay(port_.get(),it->key.data(),wire.data(),wire.size(),now)) return false;
        wake();
        return true;
    }
    auto Worker::source_allowed(nx_wg_handle handle,Flow const& flow,std::uint64_t now) const noexcept -> bool {
        if (replies_ && replies_->allows(flow,handle,now)) return true;
        return network_ && local(flow.ip(false)) && permits(network_->peer_rules,flow,true);
    }
    auto Worker::make_port(std::uint64_t now) -> bool {
        nx_wg_callbacks calls{
            .context=this,
            .allows=[](void* c,nx_socket_address const* address) noexcept -> int {
                return owner(c).allowed_outer(*address);
            },
            .allows_peer=[](void* c,nx_wg_handle handle,nx_socket_address const* address) noexcept -> int {
                auto* peer=owner(c).get(handle);
                return peer && peer->path==ice::Path{*address,false};
            },
            .allows_exit=[](void* c,nx_wg_handle handle,std::uint8_t family) noexcept -> int {
                auto& self=owner(c);
                auto* peer=self.get(handle);
                return peer && (peer->path || self.relay_ready(*peer)) &&
                    std::ranges::any_of(peer->routes.allowed,[&](auto const& prefix) {
                        return prefix.family==family && prefix.bits==0;
                    });
            },
            .allows_exit_reply=[](void* c,nx_wg_handle handle, std::uint8_t const* data,std::size_t size,std::uint64_t now)
                noexcept -> int {
                auto& self=owner(c);
                auto flow=packet_flow(self.config_.wireguard,{data,size});
                return flow && self.replies_ && self.replies_->allows(*flow,handle,now);
            },
            .receive_auxiliary=[](void* c,nx_socket_address const* source,std::uint8_t const* wire,std::size_t size,
                                  std::uint64_t now) noexcept -> int {
                try { return owner(c).receive_auxiliary(*source,{wire,size},now); }
                catch (...) { owner(c).failed_=true; return 1; }
            },
            .send_relay=[](void* c,nx_wg_handle handle,std::uint8_t const* data,std::size_t size) noexcept -> int {
                try { return owner(c).write_relay(handle,{data,size}); }
                catch (...) { owner(c).failed_=true; return -1; }
            },
            .send_udp=[](void* c,nx_socket_address const* target,std::uint8_t const* data,std::size_t size) noexcept -> int {
                return owner(c).write_udp(*target,{data,size});
            },
            .receive_udp=[](void* c,nx_socket_address* source,std::uint8_t* data,std::size_t size,std::size_t* length)
                noexcept -> int {
                auto& self=owner(c);
                return self.host_.receive_udp(self.ip_.context,source,data,size,length);
            },
        };
        auto* udp=nx_mesh_udp_batch(&host_);
        auto* root=config_.keys.host;
        if (udp && config_.batch) port_.reset(config_.batch->create(root,config_.node_secret.data(),&calls,udp));
        else port_.reset(config_.wireguard.create(root,config_.node_secret.data(),&calls));
        return port_ && config_.wireguard.open(port_.get(),&host_.local,now);
    }
    auto Worker::teardown() noexcept -> void {
        for (auto& peer:peers_) peer.handle={};
        peers_.clear();
        turn_input_.clear();
        input_.reset();
        if (replies_) replies_->clear();
        port_.reset();
    }
    auto Worker::send(std::size_t exit,std::uint64_t revision,std::span<nx_ip_packet const> packets,std::uint64_t now) -> int {
        if (closed_ || failed_ || !revision_ || revision_!=revision || !authorized()) return 0;
        std::size_t count=0;
        auto* view=exit && exit<=exits_.size() ? &exits_[exit-1] : nullptr;
        if (exit && (!view || !view->generation)) return static_cast<int>(packets.size());
        for (auto const& packet:packets) {
            if (!packet.data || !packet.length) return -1;
            auto flow=packet_flow(config_.wireguard,{packet.data,packet.length});
            if (flow && local(flow->ip(true))) {
                auto target=view ? *view : config_.wireguard.route_peer(port_.get(),flow->family,flow->destination.data(),
                                                                       flow->family==4 ? 4 : 16);
                if (auto* peer=get(target); peer && (relay_ready(*peer) || peer->path)) {
                    nx_wg_handle selected{};
                    int result=config_.wireguard.enqueue_ip(port_.get(),view,packet.data,packet.length,now,&selected);
                    if (!result) break;
                    if (result>0) {
                        if (!replies_) replies_=std::make_unique<Replies>();
                        replies_->remember(*flow,selected,now);
                        wake();
                    }
                }
            }
            ++count;
        }
        return static_cast<int>(count);
    }
    auto Worker::poll(std::uint64_t now,std::uint64_t wall,std::uint64_t& next) -> int {
        if (closed_ || failed_) return -1;
        next=never;
        if (revision_ && !authorized()) {
            login_required();
            retire(management_slot,now);
            notify(management_slot);
            return 0;
        }
        if (expires_) {
            auto remaining=std::chrono::duration_cast<std::chrono::nanoseconds>(
                *expires_-std::chrono::system_clock::now()).count();
            next=now+static_cast<std::uint64_t>(std::max<std::int64_t>(remaining,0));
        }
        advertise(now);
        if (!port_) return 0;
        if (!apply_dns_routes(now)) return -1;
        next=std::min(next,dns_expiry_);
        turn_now_=now;
        if (turn_) {
            turn_->tick(now,[this](auto const& server,Bytes data){return write_udp(server,data);});
            if (turn_->changed()) for (auto& peer:peers_) peer.offer_at=0;
            next=std::min(next,turn_->deadline(now));
        }
        if (stun_peer_ && now>=stun_at_ && allowed_outer(*stun_peer_)) {
            stun_at_=now+15*second;
            if (config_.keys.host->secure_random(stun_id_.data(),stun_id_.size())==0) {
                auto request=ice::stun::encode_request(stun_id_,"nexus");
                if (write_udp(*stun_peer_,request)>0) stun_until_=now+2*second;
            }
        }
        if (stun_peer_) next=std::min(next,stun_at_);
        bool paths_changed=false;
        if (!stage_underlay_.empty()) {
            (void)protect(stage_underlay_);
            stage_underlay_.clear();
        }
        for (auto& peer:peers_) if (peer.ice) {
            peer.ice->tick(now,turn_ && turn_->address().has_value(),
                [this,now](auto const& target,Bytes data){return write_ice(target,data,now);});
            next=std::min(next,peer.ice->deadline());
            if (!peer.handle.generation) continue;
            auto path=peer.ice->selected();
            if (path && !allowed_outer(path->address)) path.reset();
            if (path && !path->via_turn) {
                auto const& address=path->address;
                if ((ip_.flags&NX_IP_SYSTEM) && peer.path!=path && protect(std::span(&address,1))) path.reset();
                else if (host_.reachable && host_.reachable(ip_.context,&address.ip)!=1) path.reset();
            }
            if (path==peer.path) continue;
            auto* direct=path && !path->via_turn ? &path->address : nullptr;
            if (!config_.wireguard.change_peer_path(port_.get(),peer.handle,direct,!direct))
                return -1;
            peer.path=path;
            paths_changed=true;
        }
        if (paths_changed) update_paths();
        if (signal_ && signal_->registered())
            for (auto const& peer:peers_)
                if (peer.handle.generation) next=std::min(next,peer.offer_at);
        nx_wg_progress progress{};
        if (!config_.wireguard.poll(port_.get(),now,wall,&progress) || failed_) return -1;
        if (!stage_underlay_.empty()) next=std::min<std::uint64_t>(next,now+1'000'000);
        for (auto const& packet:turn_input_)
            if (!config_.wireguard.receive_relay(port_.get(),packet.sender.data(),packet.wire.data(),packet.wire.size(),now))
                return -1;
        turn_input_.clear();
        next=std::min(next,progress.next_poll);
        if (relay_quic_ && relay_) {
            std::uint32_t delay=UINT32_MAX;
            auto send=[&](auto const& target,Bytes wire){return write_udp(target,wire);};
            auto receive=[&](auto const& id,Bytes wire){return read_relay(relay_slot,id,wire,now);};
            bool ready=relay_->ready(),paths=false;
            auto changed=[&](bool value){paths|=value;wake();};
            if (relay_fallback_ || !relay_quic_->poll(*relay_,now,delay,send,receive,changed))
                fallback_relay(now);
            else {
                if (!ready && relay_->ready()) {
                    assign_relays();
                    for (auto& peer:peers_) peer.offer_at=0;
                } else if (paths) update_paths();
                if (delay!=UINT32_MAX) next=std::min<std::uint64_t>(next,now+delay*1'000'000ull);
            }
        }
        for (unsigned i=0;i<64;++i) {
            if (!input_) {
                input_.emplace();
                if (!config_.wireguard.take_packet(port_.get(),&*input_)) { input_.reset(); break; }
            }
            auto& data=*input_;
            if (config_.wireguard.valid_output(port_.get(),&data) && data.size<=sizeof(data.bytes)) {
                auto flow=packet_flow(config_.wireguard,{data.bytes,data.size});
                if (flow && source_allowed(data.peer,*flow,now)) {
                    nx_ip_packet packet{data.bytes,data.size,flow->family};
                    auto emitted=ip_.emit_ip(ip_.context,generation_,revision_,&packet,1);
                    if (emitted<0) return -1;
                    if (!emitted) { next=std::min<std::uint64_t>(next,now+1'000'000); break; }
                }
            }
            input_.reset();
        }
        bool paused=progress.read_paused || input_.has_value();
        if (std::exchange(paused_,paused)!=paused) host_.pause_udp(ip_.context,paused);
        return 0;
    }
}
