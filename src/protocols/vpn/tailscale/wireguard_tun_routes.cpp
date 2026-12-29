module tailscale.wireguard_tun;
import std;
import containers.inplace_vector;
import net.udp_socket;
import packet.tun_network_plan;
import packet.endpoint_tun;
import tailscale.control;
import tailscale.control_messages;
import tailscale.discovery;
import tailscale.magic_dns;
import tailscale.map_session;
import tailscale.netlink_worker;
import tailscale.snapshot;
import tailscale.wireguard_routes;
import wireguard.endpoint;
import wireguard.port;
import wireguard.port_types;
import wireguard.routing;

namespace tailscale::wireguard_tun {
    using Wall = std::chrono::system_clock;

    auto Device::same(wireguard_routes::Peer const& a, wireguard_routes::Peer const& b) noexcept -> bool {
        return a.id == b.id && a.settings.peer_public == b.settings.peer_public &&
            a.managed_path == b.managed_path && a.settings.allowed_ips == b.settings.allowed_ips &&
            a.is_exit_node == b.is_exit_node && a.exit_ipv4 == b.exit_ipv4 && a.exit_ipv6 == b.exit_ipv6 &&
            (a.managed_path || (a.settings.peer == b.settings.peer && a.settings.relay_only == b.settings.relay_only));
    }

    auto Device::attach_locked(wireguard_routes::Plan const& plan, bool paths_only) -> bool {
        auto const& network = plan.network;
        if (interface_owned_.empty()) {
            std::array<unsigned, 2> counts{};
            for (auto const& item : network.addresses) if (++counts[item.family == 6] > 1) return false;
            if (userspace_network_ != network) ++userspace_revision_;
            userspace_network_ = network; return true;
        }
        if (netlink_.failed()) return false;
        auto next_cfg = wireguard_routes::to_endpoint_tun_config(interface_owned_, plan);
        if (!netlink_.pending() && applied_tun_cfg_ && *applied_tun_cfg_ == next_cfg && tun_ready_ &&
            (paths_only || !netlink_.needs_reconfigure_when_unchanged())) {
            desired_tun_cfg_ = std::move(next_cfg); return true;
        }
        tun_ready_ = false; ++applied_tun_version_; pending_tun_tx_.clear(); pending_tun_rx_.clear();
        desired_tun_cfg_ = next_cfg; desired_network_ = network;
        return netlink_.request_apply(std::move(next_cfg));
    }

    auto Device::install_locked(map_session::State const& state, bool paths_only) -> bool {
        if (!port_ || failed_ || closed_) return false;
        if (netlink_.failed()) return fail_locked();
        relay_dirty_ = false;
        if (!paths_only) paths_.install(state);
        auto lookup_verified = [this](control::NodePublic const& node) -> std::optional<net::UdpEndpoint> {
            discovery::Key key; std::ranges::copy(node.view(), key.begin()); return paths_.verified(key);
        };
        std::optional<wireguard_routes::DiscoveryLookup> verified;
        if (options_.discover_paths) verified.emplace(lookup_verified);
        auto underlay_ok = [this](net::UdpEndpoint const& ep) noexcept -> bool {
            return interface_owned_.empty() || netlink_.cached_underlay_reachable(ep.family, ep.address).value_or(true);
        };
        std::optional<wireguard_routes::EndpointReachable> reach_cb;
        if (!interface_owned_.empty()) reach_cb.emplace(underlay_ok);
        wireguard_routes::Policy policy{
            .accept_routes = options_.accept_routes, .exit_node = options_.exit_node,
            .exit_node_name = exit_node_name_owned_, .exit_node_allow_lan_access = options_.exit_node_allow_lan_access,
            .force_relay_only = options_.force_relay_only, .advertise_routes = advertise_routes_owned_,
        };
        if (interface_owned_.empty()) policy.exit_nodes = options_.exit_nodes;
        auto next = wireguard_routes::plan(state, policy, options_.mtu, protected_endpoints_owned_,
                                           Wall::now(), options_.relay_region, verified, optional_protected_endpoints_owned_, reach_cb);
        if (!next) return fail_locked();
        state_ = nullptr;
        exits_.clear();
        ++relay_revision_;
        pending_tun_tx_.clear(); pending_tun_rx_.clear();
        if (!paths_only) replies_.clear();
        if (!paths_only && userspace_network_) ++userspace_revision_;
        relay_packets_.clear();
        for (auto current = peers_.begin(); current != peers_.end();) {
            auto updated = std::ranges::find_if(next->peers, [&](auto const& peer) { return same(current->config, peer); });
            if (updated != next->peers.end()) {
                current->config.not_after = updated->not_after;
                auto& settings = current->config.settings; auto const& next_settings = updated->settings;
                if (settings.peer != next_settings.peer || settings.relay_only != next_settings.relay_only) {
                    if (!port_->change_peer_path(current->handle, next_settings.peer, next_settings.relay_only)) return fail_locked();
                    settings.peer = next_settings.peer; settings.relay_only = next_settings.relay_only;
                }
                ++current; continue;
            }
            if (!port_->erase_peer(current->handle)) return fail_locked();
            if (paths_only) replies_.forget(current->handle);
            current = peers_.erase(current);
        }
        for (auto& peer : next->peers) {
            if (std::ranges::any_of(peers_, [&](auto const& current) { return same(current.config, peer); })) continue;
            auto added = port_->add_peer(peer.settings);
            if (!added) return fail_locked();
            peers_.push_back({*added, std::move(peer)});
            for (auto const& route : peers_.back().config.settings.allowed_ips) {
                if (!route.bits && !peers_.back().config.is_exit_node) continue;
                if (!port_->assign_route(*added, route)) return fail_locked();
            }
        }
        for (std::size_t i = 0; i < peers_.size(); ++i)
            peer_positions_[peers_[i].handle.slot] = static_cast<std::uint8_t>(i);
        for (std::size_t i = 0; i < next->exit_peers.size(); ++i) {
            auto id = next->exit_peers[i];
            if (!id) continue;
            auto active = std::ranges::find_if(peers_, [&](auto const& peer) { return peer.config.id == id; });
            if (active != peers_.end()) exits_.emplace(options_.exit_nodes[i], active->handle);
        }
        uses_exit_node_ = next->exit_node_peer_id.has_value();
        lan_bypass_routes_ = next->lan_bypass_routes;
        if (!attach_locked(*next, paths_only)) return fail_locked();
        expires_ = next->expires;
        state_ = &state;
        if (magic_dns_) state.sync_magic_dns(*magic_dns_);
        return true;
    }

    auto Device::revoke_locked() noexcept -> void {
        state_ = nullptr; replies_.clear(); paths_.clear(); ++relay_revision_; relay_dirty_ = false;
        uses_exit_node_ = false; applied_uses_exit_node_ = false; lan_bypass_routes_.clear(); expires_.reset();
        tun_ready_ = false; pending_tun_tx_.clear(); pending_tun_rx_.clear();
        desired_tun_cfg_.reset(); applied_tun_cfg_.reset(); desired_network_.reset(); applied_network_.reset();
        netlink_sync_ver_ = 0; last_underlay_ver_ = 0; ++applied_tun_version_;
        if (port_) for (auto const& peer : peers_) if (!port_->erase_peer(peer.handle)) failed_ = true;
        peers_.clear(); exits_.clear(); relay_packets_.clear(); userspace_network_.reset();
        if (magic_dns_) magic_dns_->clear();
        netlink_.request_revoke();
    }

    auto Device::exit_node_relay_region_locked(map_session::State const* next_state) const noexcept -> std::uint16_t {
        auto const* st = next_state ? next_state : state_;
        if (!st || (exit_node_name_owned_.empty() && !options_.exit_node)) return 0;
        wireguard_routes::Policy pol{.exit_node = options_.exit_node, .exit_node_name = exit_node_name_owned_};
        auto now = Wall::now();
        for (auto const& p : st->peers()) {
            if (!wireguard_routes::usable(p, now) || !p.offers_exit_node() ||
                !wireguard_routes::detail::matches_exit_node(p, pol) || p.home_derp <= 0 || p.home_derp > 65535) continue;
            bool has_direct = false;
            if (!options_.force_relay_only) {
                if (options_.discover_paths) {
                    if (next_state) has_direct = paths_.would_keep_verified(p, next_state->peers(), now);
                    else { discovery::Key k; std::ranges::copy(p.key.view(), k.begin()); has_direct = paths_.verified(k).has_value(); }
                } else {
                    has_direct = std::ranges::any_of(p.endpoints, [&](auto const& ep) {
                        return interface_owned_.empty() || netlink_.cached_underlay_reachable(ep.family, ep.address).value_or(true);
                    });
                }
            }
            return has_direct ? 0 : static_cast<std::uint16_t>(p.home_derp);
        }
        return 0;
    }

    auto Device::install(map_session::State const& state, std::uint64_t installed_revision) -> bool {
        std::lock_guard lock(mutex_);
        if (state_ == &state && userspace_network_ && !relay_dirty_ && !closed_ && !failed_ &&
            state.dns_only_since(installed_revision) && (!expires_ || Wall::now() < *expires_)) {
            if (magic_dns_) state.sync_magic_dns(*magic_dns_);
            return true;
        }
        return install_locked(state, false);
    }
    auto Device::revoke() noexcept -> void { std::lock_guard lock(mutex_); revoke_locked(); }

    auto Device::add_protected_endpoint(net::UdpEndpoint ep, bool optional, bool flush) -> bool {
        std::size_t w = ep.family == 4 ? 4u : ep.family == 6 ? 16u : 0u;
        if (!w || std::ranges::all_of(std::span(ep.address).first(w), [](auto b) { return b == 0; })) return true;
        bool need_flush = false;
        {
            std::lock_guard lock(mutex_);
            if (closed_) return false;
            ep.port = 0;
            auto same_ep = [&](auto const& x) { return x.family == ep.family && x.address == ep.address; };
            bool const known = std::ranges::any_of(protected_endpoints_owned_, same_ep) ||
                (optional && std::ranges::any_of(optional_protected_endpoints_owned_, same_ep));
            if (known) need_flush = !interface_owned_.empty() && (state_ != nullptr || netlink_.pending());
            else {
                if (optional) optional_protected_endpoints_owned_.push_back(ep);
                else { std::erase_if(optional_protected_endpoints_owned_, same_ep); protected_endpoints_owned_.push_back(ep); }
                if (state_) { if (!install_locked(*state_, true)) return false; need_flush = !interface_owned_.empty(); }
                else need_flush = !interface_owned_.empty() && netlink_.pending();
            }
        }
        if (!need_flush || !flush) return true;
        if (!netlink_.flush_sync()) return false;
        std::lock_guard lock(mutex_);
        return sync_netlink_locked() && !failed_ && (!state_ || tun_ready_);
    }

    auto Device::exit_node_relay_region(map_session::State const* s) const noexcept -> std::uint16_t { std::lock_guard lock(mutex_); return exit_node_relay_region_locked(s); }
}
