module plugin.tailscale.discovery;
import std;
import plugin.tailscale.disco_wire;
import plugin.tailscale.map_session;
import plugin.tailscale.services;
import plugin.tailscale.wireguard_routes;
import plugin.sdk.box;

namespace tailscale::discovery {
    auto Paths::reset_relay(Peer& peer) noexcept -> void {
        if (!peer.relay) return;
        relay_changed_|=peer.relay->ready;
        peer.relay.reset();
        --relay_count_;
    }

    auto Paths::set_stun(Address server) noexcept -> void {
        if (server==stun_server_) return;
        stun_server_=server;
        queries_.clear();
        next_stun_={};
    }

    auto Paths::reset_relays() noexcept -> void {
        for (auto& peer:peers_) {
            reset_relay(peer);
            peer.allocation.reset();
            peer.next_allocation={};
        }
    }

    auto Paths::clear() noexcept -> void {
        peers_.clear(); changed_ = false;
        relay_count_=0; relay_changed_=false;
        relay_servers_.clear(); next_allocation_={};
        queries_.clear(); mapped_.reset(); next_stun_ = mapping_expiry_ = {};
    }

    auto Paths::install(map_session::State const& state) -> void {
        if (!identity_) return;
        std::vector<Peer> next;
        relay_servers_.clear();
        next.reserve(std::min(peers_.size(), state.peers().size()));
        auto now = Wall::now();
        auto const* self=state.self();
        for (auto const& remote : state.peers()) {
            if (!remote.discovery || !wireguard_routes::usable(remote, now) ||
                std::ranges::count(state.peers(), remote.discovery, [](auto const& x) noexcept -> auto const& { return x.discovery; }) != 1) continue;
            Key node;
            std::ranges::copy(remote.key.view(), node.begin());
            inplace_vector<Address, max_candidates> addresses;
            for (auto const& endpoint : remote.endpoints)
                addresses.push_back(normalize_endpoint({endpoint.family, endpoint.address, endpoint.port}));
            auto same = std::ranges::find_if(peers_, [&](auto const& previous) {
                return previous.node == node && previous.key == *remote.discovery && previous.control_candidates == addresses;
            });
            if (same != peers_.end()) next.push_back(std::move(*same));
            else {
                auto secret = box::SharedKey::derive(keys_, identity_->view(), *remote.discovery);
                if (!secret) continue;
                next.push_back(Peer{node, *remote.discovery, std::move(*secret), addresses, addresses});
            }
            if (self && remote.home_derp>0 && state.allows_relay_target(remote,*self))
                relay_servers_.push_back({node,static_cast<std::uint16_t>(remote.home_derp)});
        }
        peers_ = std::move(next);
        relay_count_=std::ranges::count_if(peers_,[](auto const& peer){return bool(peer.relay);});
        for (auto& peer:peers_) {
            if (peer.allocation && !std::ranges::contains(relay_servers_,peer.allocation->server,&RelayServer::node))
                peer.allocation.reset();
            if (peer.relay && peer.relay->allocator &&
                !std::ranges::contains(relay_servers_,*peer.relay->allocator,&RelayServer::node))
                reset_relay(peer);
        }
        changed_ = false;
    }

    auto Paths::reject_relay(Key const& node) noexcept -> void {
        auto peer=std::ranges::find(peers_,node,&Peer::node);
        if (peer!=peers_.end()) reset_relay(*peer);
    }
}
