module;
#include <nexus/protocol_mesh.h>
#include <nexus/protocol_wireguard.h>
module plugin.netbird.worker;
import std;
import plugin.netbird.config;
import plugin.netbird.ice;
import plugin.netbird.network_map;
import plugin.netbird.protocol;
import plugin.netbird.relay;
import plugin.netbird.signal;
import plugin.netbird.turn;

namespace netbird {
    auto Worker::update_paths() noexcept -> void {
        nx_mesh_path_counts counts{.generation=revision_ ? generation_ : 0};
        if (revision_) for (auto const& peer:peers_) {
            if (peer.path && !peer.path->via_turn) ++counts.direct;
            else if (peer.path || relay_ready(peer)) ++counts.infrastructure_relay;
            else ++counts.unavailable;
        }
        std::lock_guard lock(config_.status_lock);
        config_.paths=counts;
    }
    auto Worker::forget_foreign(std::size_t index) noexcept -> void {
        auto& relay=foreign_relays_[index-foreign_slot];
        relay.address.reset();
        relay.client.reset();
        auto& channel=channels_[index];
        channel.active=false;
        channel.retry=0;
        notify(static_cast<Slot>(index));
    }
    auto Worker::assign_relays() -> void {
        std::array<std::vector<relay::PeerId>,1+foreign_relay_limit> subscriptions;
        std::optional<Address> home;
        if (relay_ && relay_->ready()) home=service_address(config_.keys,relay_->instance(),"rels://");
        auto configured=[&](Address const& address) {
            return servers_ && std::ranges::any_of(servers_->relays,[&](std::string const& url){
                return service_address(config_.keys,url,"rels://")==address;
            });
        };
        auto wanted=[&](Peer const& peer) {
            return peer.handle.generation && home && peer.relay_instance;
        };
        for (std::size_t i=0;i<foreign_relays_.size();++i) {
            auto const& other=foreign_relays_[i];
            if (other.address && (!configured(*other.address) || std::ranges::none_of(peers_,[&](Peer const& peer){
                return wanted(peer) && !peer.controller && peer.relay_instance!=home &&
                    peer.relay_instance==other.address;
            }))) forget_foreign(foreign_slot+i);
        }
        for (auto& peer:peers_) {
            peer.relay_slot_index=channel_count;
            if (!wanted(peer)) continue;
            if (peer.controller || peer.relay_instance==home) {
                peer.relay_slot_index=relay_slot;
                subscriptions.front().push_back(peer.relay_id);
                continue;
            }
            if (!configured(*peer.relay_instance)) continue;
            auto other=std::ranges::find(foreign_relays_,peer.relay_instance,&ForeignRelay::address);
            if (other==foreign_relays_.end()) {
                other=std::ranges::find(foreign_relays_,std::optional<Address>{},&ForeignRelay::address);
                if (other==foreign_relays_.end()) continue;
                other->address=peer.relay_instance;
            }
            auto index=static_cast<std::size_t>(other-foreign_relays_.begin());
            peer.relay_slot_index=foreign_slot+index;
            subscriptions[index+1].push_back(peer.relay_id);
        }
        if (relay_) relay_->replace_subscriptions(std::move(subscriptions.front()));
        notify(relay_slot);
        for (std::size_t i=0;i<foreign_relays_.size();++i) {
            auto& other=foreign_relays_[i];
            if (!other.address) continue;
            if (other.client) other.client->replace_subscriptions(std::move(subscriptions[i+1]));
            notify(static_cast<Slot>(foreign_slot+i));
        }
        update_paths();
    }
    auto Worker::ice_peer(Peer& peer) -> ice::Peer* {
        if (ip_.flags&NX_IP_DETOUR) return nullptr;
        if (!peer.ice)
            peer.ice=std::make_unique<ice::Peer>(config_.keys,peer.controller);
        return peer.ice->local_user().empty() ? nullptr : peer.ice.get();
    }
    auto Worker::send_offer(Peer& peer,signal::Kind kind) -> bool {
        if (!signal_) return false;
        auto* checks=ice_peer(peer);
        signal::Message message{.kind=kind,.payload=checks ? checks->credentials() : ":",
                                .wireguard_port=host_.local.port};
        if (checks) message.session.assign(checks->session().begin(),checks->session().end());
        if (relay_ && relay_->ready()) message.relay=relay_->instance();
        if (!signal_->enqueue(peer.key,message)) return false;
        if (checks) {
            auto candidate=ice::advertise(config_.keys,host_.local,ice::CandidateType::host);
            if (candidate) (void)signal_->enqueue(peer.key,signal::Message{
                .kind=signal::Kind::candidate,.payload=std::move(*candidate)});
            if (mapped_) {
                candidate=ice::advertise(config_.keys,*mapped_,ice::CandidateType::reflexive);
                if (candidate) (void)signal_->enqueue(peer.key,signal::Message{
                    .kind=signal::Kind::candidate,.payload=std::move(*candidate)});
            }
            if (auto address=turn_ ? turn_->address() : std::nullopt) {
                candidate=ice::advertise(config_.keys,*address,ice::CandidateType::relay);
                if (candidate) (void)signal_->enqueue(peer.key,signal::Message{
                    .kind=signal::Kind::candidate,.payload=std::move(*candidate)});
            }
        }
        notify(signal_slot);
        return true;
    }
    auto Worker::signal_message(Key const& from,signal::Message const& message,std::uint64_t now) -> bool {
        auto* peer=find(from);
        if (!peer) return true;
        if (message.kind==signal::Kind::candidate) {
            auto candidate=ice::parse_candidate(config_.keys,message.payload);
            if (candidate && allowed_outer(candidate->address))
                if (auto* checks=ice_peer(*peer)) checks->add(*candidate);
            return true;
        }
        if (message.kind!=signal::Kind::offer && message.kind!=signal::Kind::answer) return true;
        if (auto* checks=ice_peer(*peer); checks && !checks->remote(message.payload,message.session)) return true;
        auto server=service_address(config_.keys,message.relay,"rels://");
        if (peer->relay_instance!=server) {
            peer->relay_instance=std::move(server);
            assign_relays();
            wake();
        }
        if (message.kind!=signal::Kind::offer || !signal_) return true;
        if (!send_offer(*peer,signal::Kind::answer)) return false;
        peer->offer_at=now+10*second;
        return true;
    }
    auto Worker::advertise(std::uint64_t now) -> void {
        if (!signal_ || !signal_->registered()) return;
        for (auto& peer:peers_) {
            if (now<peer.offer_at || !peer.handle.generation) continue;
            if (!send_offer(peer,signal::Kind::offer)) break;
            peer.offer_at=now+((relay_ready(peer) || peer.path) ? 120 : 5)*second;
        }
    }
}
