module;
#include <nexus/protocol_mesh.h>
#include <nexus/protocol_wireguard.h>
module plugin.netbird.worker;
import std;
import plugin.netbird.config;
import plugin.netbird.ice;
import plugin.netbird.login;
import plugin.netbird.management;
import plugin.netbird.network_map;
import plugin.netbird.protocol;
import plugin.netbird.relay;
import plugin.netbird.relay_quic;
import plugin.netbird.signal;
import plugin.netbird.turn;
import plugin.sdk.bytes;

namespace netbird {
    auto Worker::install_servers(Servers update) -> bool {
        std::optional<Address> signal;
        if (update.signal && update.signal->protocol==HostProtocol::https)
            signal=update.signal->uri.starts_with("https://")
                ? service_address(config_.keys,update.signal->uri,"https://")
                : parse_address(config_.keys,update.signal->uri,443);
        if (update.signal && !signal) return false;
        bool signal_changed=!servers_ || signal_address_!=signal || servers_->token!=update.token;
        bool relay_changed=!servers_ || servers_->relays!=update.relays || servers_->token!=update.token ||
            servers_->token_payload!=update.token_payload || servers_->token_signature!=update.token_signature;
        auto stun_changed=!servers_ || servers_->stun!=update.stun;
        auto turn_changed=!servers_ || servers_->turn!=update.turn;
        if (turn_changed) turn_.reset();
        servers_.emplace(std::move(update));
        if (turn_ && turn_index_) turn_->credentials(servers_->turn[*turn_index_]);
        signal_address_=std::move(signal);
        if (signal_changed) {
            signal_.reset();
            if (channels_[signal_slot].active) channels_[signal_slot].active=false;
            channels_[signal_slot].retry=0;
            notify(signal_slot);
        }
        if (relay_changed) {
            relay_.reset();
            relay_quic_.reset();
            relay_resolving_=relay_ws_only_=relay_fallback_=false;
            for (auto& peer:peers_) peer.offer_at=0;
            for (std::size_t i=foreign_slot;i<channel_count;++i) forget_foreign(i);
            relay_address_.reset();
            relay_index_=0;
            if (channels_[relay_slot].active) channels_[relay_slot].active=false;
            channels_[relay_slot].retry=0;
            notify(relay_slot);
            assign_relays();
        }
        if (stun_changed && !(ip_.flags&NX_IP_DETOUR)) {
            stun_address_.reset();
            stun_peer_.reset();
            mapped_.reset();
            for (auto const& server:servers_->stun) {
                auto uri=std::string_view(server.uri);
                if (server.protocol!=HostProtocol::udp || !uri.starts_with("stun:")) continue;
                uri.remove_prefix(5);
                if (uri.starts_with("//")) uri.remove_prefix(2);
                stun_address_=parse_address(config_.keys,uri,3478);
                if (stun_address_) break;
            }
            channels_[stun_slot].active=false;
            channels_[stun_slot].retry=0;
            stun_at_=0;
            notify(stun_slot);
        }
        if (turn_changed && !(ip_.flags&NX_IP_DETOUR)) {
            turn_address_.reset();
            turn_index_.reset();
            for (std::size_t i=0;i<servers_->turn.size();++i) {
                if (auto server=turn::endpoint(config_.keys,servers_->turn[i])) {
                    turn_address_=std::move(server);
                    turn_index_=i;
                    break;
                }
            }
            channels_[turn_slot].active=false;
            channels_[turn_slot].retry=0;
            notify(turn_slot);
        }
        return true;
    }
    auto Worker::accept_update(Bytes bytes,bool login,std::uint64_t now) -> bool {
        auto next=parse_update(bytes,config_.keys,login);
        if (!next) return false;
        if (next->expire_set) expires_=next->expiry;
        if (expires_ && std::chrono::system_clock::now()>=*expires_) {
            login_required();
            return false;
        }
        if (next->servers && !install_servers(std::move(*next->servers))) return false;
        if (login) {
            login_local_=std::move(next->local);
            set_login_url({});
            login_.reset();
        }
        if (next->network && next->network->local.addresses.empty()) {
            if (next->local) next->network->local=std::move(*next->local);
            else if (network_) next->network->local=network_->local;
            else if (login_local_) next->network->local=*login_local_;
        }
        return !next->network || install(std::move(*next->network),now);
    }
    auto Worker::login_required() -> void {
        std::lock_guard lock(config_.status_lock);
        config_.needs_login=true;
    }
    auto Worker::set_login_url(std::string_view url) -> void {
        {
            std::lock_guard lock(config_.status_lock);
            if (config_.login_url==url) return;
            config_.login_url=url;
        }
        if (host_.login) host_.login(ip_.context,text(url));
        host_.metadata_changed(ip_.context);
    }
    auto Worker::start_login(Bytes payload,std::uint64_t now) -> bool {
        auto provider=login::provider(config_.keys,payload);
        if (!provider) return false;
        login_.emplace(config_.keys,host_,std::move(*provider),now);
        notify(login_slot);
        return true;
    }
    auto Worker::retire(Slot slot,std::uint64_t now) noexcept -> void {
        auto& channel=channels_[slot];
        channel.active=false;
        channel.retry=now+second;
        if (slot==management_slot) {
            management_.reset();
            login_.reset();
            channels_[login_slot].active=false;
            notify(login_slot);
            try { set_login_url({}); } catch (...) {}
            withdraw();
            login_local_.reset();
            expires_.reset();
            signal_.reset();
            relay_.reset();
            relay_quic_.reset();
            relay_resolving_=relay_ws_only_=relay_fallback_=false;
            signal_address_.reset();
            relay_address_.reset();
            turn_.reset();
            turn_address_.reset();
            turn_index_.reset();
            for (std::size_t i=foreign_slot;i<channel_count;++i) forget_foreign(i);
            servers_.reset();
            stun_address_.reset();
            stun_peer_.reset();
            mapped_.reset();
            channels_[signal_slot].active=false;
            channels_[relay_slot].active=false;
            channels_[stun_slot].active=false;
            channels_[turn_slot].active=false;
            notify(signal_slot);
            notify(relay_slot);
            notify(stun_slot);
            notify(turn_slot);
        } else if (slot==signal_slot) {
            signal_.reset();
            for (auto& peer:peers_) peer.offer_at=0;
        } else if (slot==relay_slot) {
            relay_.reset();
            relay_quic_.reset();
            relay_resolving_=false;
            relay_ws_only_=false;
            relay_fallback_=false;
            relay_address_.reset();
            ++relay_index_;
            for (auto& peer:peers_) peer.offer_at=0;
            update_paths();
        } else if (slot>=foreign_slot) {
            foreign_relays_[slot-foreign_slot].client.reset();
            update_paths();
        }
    }
    auto Worker::fallback_relay(std::uint64_t now) -> void {
        relay_quic_.reset();
        relay_.reset();
        relay_resolving_=false;
        relay_fallback_=false;
        relay_ws_only_=true;
        channels_[relay_slot].active=false;
        channels_[relay_slot].retry=now;
        for (auto& peer:peers_) peer.offer_at=0;
        update_paths();
        notify(relay_slot);
    }
    auto Worker::stop() noexcept -> void {
        if (std::exchange(closed_,true)) return;
        if (turn_) {
            try { turn_->close([this](auto const& server,Bytes data){return write_udp(server,data);}); }
            catch (...) {}
        }
        login_.reset();
        try { set_login_url({}); } catch (...) {}
        withdraw();
        for (std::size_t slot=0;slot<channels_.size();++slot) host_.signal(ip_.context,slot);
    }
    auto Worker::channel(std::size_t index,std::uint64_t now,nx_mesh_channel& plan) -> int {
        if (index>=channels_.size() || closed_ || failed_) return -1;
        auto& channel=channels_[index];
        plan.deadline_ns=channel.retry>now ? channel.retry : never;
        if (channel.active || now<channel.retry) return 0;
        if (index==stun_slot) {
            if (!stun_address_ || stun_peer_) return 0;
            channel.active=true;
            plan={.generation=++channel.id,.deadline_ns=now+2*second,.flags=NX_MESH_RESOLVE,
                  .host=text(stun_address_->host),.port=stun_address_->port};
            return 1;
        }
        if (index==turn_slot) {
            if (!turn_address_ || turn_ || !network_) return 0;
            channel.active=true;
            plan={.generation=++channel.id,.deadline_ns=now+5*second,.flags=NX_MESH_RESOLVE,
                  .host=text(turn_address_->host),.port=turn_address_->port};
            return 1;
        }
        if (index==login_slot) {
            if (!login_) return 0;
            if (login_->failed(now)) {
                set_login_url({});
                notify(management_slot);
                return 0;
            }
            if (!login_->ready(now)) {
                if (login_->token().empty()) plan.deadline_ns=login_->deadline();
                return 0;
            }
            auto const& target=login_->url().endpoint;
            channel.active=true;
            plan={.generation=++channel.id,.deadline_ns=now+10*second,.flags=NX_MESH_TLS,.profile=SIZE_MAX,
                  .host=text(target.host),.server_name=text(target.host),.port=target.port,
                  .output_capacity=16384,.dial_role=dial_roles[management_slot]};
            return 1;
        }
        Address const* selected=nullptr;
        if (index==management_slot) selected=&config_.management;
        else if (index==signal_slot && signal_address_) selected=&*signal_address_;
        else if (index==relay_slot && network_ && servers_ && !servers_->relays.empty()) {
            auto count=servers_->relays.size();
            for (std::size_t i=0;i<count;++i) {
                auto address=service_address(config_.keys,servers_->relays[relay_index_++%count],"rels://");
                if (address) { relay_address_=std::move(address); --relay_index_; break; }
            }
            if (relay_address_) selected=&*relay_address_;
        } else if (index>=foreign_slot) {
            auto const& other=foreign_relays_[index-foreign_slot];
            if (other.address) selected=&*other.address;
        }
        if (!selected) return 0;
        channel.active=true;
        ++channel.id;
        if (index==relay_slot && host_.quic && !relay_ws_only_) {
            relay_resolving_=true;
            plan={.generation=channel.id,.deadline_ns=now+5*second,.flags=NX_MESH_RESOLVE,
                  .host=text(selected->host),.port=selected->port};
            return 1;
        }
        auto uses_relay=index==relay_slot || index>=foreign_slot;
        plan={
            .generation=channel.id,.deadline_ns=now+10*second,
            .flags=NX_MESH_TLS | (uses_relay ? NX_MESH_WEBSOCKET : NX_MESH_TLS_H2),
            .profile=index==management_slot ? 0u : std::numeric_limits<std::size_t>::max(),
            .host=text(selected->host),.server_name=text(selected->host),.port=selected->port,
            .output_capacity=uses_relay ? relay::message_limit : 16384,
            .authority=text(selected->authority),.path=uses_relay ? text(relay::path) : nx_option_text{},
            .dial_role=dial_roles[uses_relay ? relay_slot : index],
        };
        return 1;
    }
    auto Worker::event(nx_mesh_event& event) -> int {
        if (closed_ || failed_ || event.slot>=channels_.size()) return NX_MESH_CLOSE;
        turn_now_=event.now_ns;
        auto slot=static_cast<Slot>(event.slot);
        auto& channel=channels_[slot];
        if (channel.id!=event.generation) return NX_MESH_CLOSE;
        if (event.kind==NX_MESH_RELEASED) {
            if (slot==login_slot) {
                channel.active=false;
                if (login_) {
                    (void)login_->event(event);
                    if (login_->failed(event.now_ns)) set_login_url({});
                    else set_login_url(login_->verification());
                    notify(management_slot);
                }
                return NX_MESH_IDLE;
            }
            if (slot==relay_slot && relay_resolving_) {
                relay_resolving_=false;
                if (!relay_quic_) fallback_relay(event.now_ns);
                return NX_MESH_IDLE;
            }
            if (channel.active) retire(slot,event.now_ns);
            return NX_MESH_IDLE;
        }
        if (!channel.active) return NX_MESH_CLOSE;
        if (slot==login_slot) return login_ ? login_->event(event) : NX_MESH_CLOSE;
        if (slot==stun_slot) {
            if (event.kind==NX_MESH_CONNECTED && ice::usable(event.peer) && allowed_outer(event.peer)) {
                stun_peer_=event.peer;
                stun_at_=0;
            }
            return NX_MESH_IDLE;
        }
        if (slot==turn_slot) {
            if (event.kind==NX_MESH_CONNECTED && turn_index_ && servers_ &&
                ice::usable(event.peer) && allowed_outer(event.peer)) {
                turn_.emplace(config_.keys,event.peer,servers_->turn[*turn_index_]);
                wake();
            }
            return NX_MESH_IDLE;
        }
        if (event.kind==NX_MESH_CONNECTED) {
            if (slot==management_slot) {
                management_.emplace(*host_.http,config_.keys,config_.management.authority,
                    management::Metadata{config_.hostname,config_.platform,protocol_version},config_.node_secret,
                    config_.node_public,config_.setup_key,config_.auth->public_key());
            } else if (slot==signal_slot && signal_address_ && servers_) {
                signal_.emplace(*host_.http,config_.keys,*config_.auth,*signal_address_,config_.node_secret,
                                config_.node_public,servers_->token,event.now_ns);
            } else if (slot==relay_slot && relay_address_ && servers_) {
                auto id=relay::peer_id(config_.keys,config_.node_public);
                if (!id) return NX_MESH_CLOSE;
                relay_.emplace(*id,*servers_,*config_.auth,relay_address_->host,event.now_ns);
                if (!relay_->valid()) return NX_MESH_CLOSE;
                if (relay_resolving_) {
                    if (!ice::usable(event.peer) || !allowed_outer(event.peer)) return NX_MESH_CLOSE;
                    relay_quic_.emplace(*host_.quic,ip_.context,event.peer,*relay_address_,dial_roles[relay_slot]);
                    if (!relay_quic_->valid()) { relay_quic_.reset(); return NX_MESH_CLOSE; }
                    wake();
                    return NX_MESH_IDLE;
                }
            } else if (slot>=foreign_slot && servers_) {
                auto& other=foreign_relays_[slot-foreign_slot];
                auto id=relay::peer_id(config_.keys,config_.node_public);
                if (!other.address || !id) return NX_MESH_CLOSE;
                other.client.emplace(*id,*servers_,*config_.auth,other.address->host,event.now_ns);
                if (!other.client->valid()) return NX_MESH_CLOSE;
                assign_relays();
            }
        }
        if (slot==management_slot && management_)
            return management_->step(event,[&](Bytes bytes){return accept_update(bytes,true,event.now_ns);},
                [&](Bytes bytes){return accept_update(bytes,false,event.now_ns);},
                [&]{login_required();},[&](Bytes bytes){return start_login(bytes,event.now_ns);},
                [&]() -> std::optional<std::string_view> {
                    if (!login_ || login_->failed(event.now_ns)) return std::nullopt;
                    return login_->token();
                },[&]{notify(slot);});
        if (slot==signal_slot && signal_)
            return signal_->event(event,[&](Key const& key){return find(key)!=nullptr;},
                [&](Key const& key,signal::Message const& message){return signal_message(key,message,event.now_ns);},
                [&]{wake();},[&]{notify(slot);});
        auto* client=slot==relay_slot && relay_ ? &*relay_ : nullptr;
        if (slot>=foreign_slot) {
            auto& other=foreign_relays_[slot-foreign_slot].client;
            if (other) client=&*other;
        }
        if (client) {
            bool ready=client->ready(),paths=false;
            auto result=client->event(event,[&](auto const& id,Bytes wire){return read_relay(slot,id,wire,event.now_ns);},
                [&](bool changed){paths|=changed;wake();},[&]{notify(slot);});
            if (!ready && slot==relay_slot && client->ready()) {
                assign_relays();
                for (auto& peer:peers_) peer.offer_at=0;
            } else if (paths) update_paths();
            return result;
        }
        return NX_MESH_CLOSE;
    }
}
