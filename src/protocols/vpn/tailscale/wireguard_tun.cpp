module tailscale.wireguard_tun;
import std;
import containers.inplace_vector;
import crypto;
import net.udp_socket;
import packet.tun_network_plan;
import packet.endpoint_tun;
import tailscale.map_session;
import tailscale.control_messages;
import tailscale.control;
import tailscale.box;
import tailscale.magic_dns;
import tailscale.netlink_worker;
import tailscale.snapshot;
import tailscale.stun_queries;
import tailscale.packet_filter;
import tailscale.wireguard_routes;
import tailscale.discovery;
import wireguard;
import wireguard.endpoint;
import wireguard.port;
import wireguard.port_types;
import wireguard.routing;

namespace tailscale::wireguard_tun {
    using Wall = std::chrono::system_clock;
    namespace discovery = tailscale::discovery;

    auto Device::Outer::allows(net::UdpEndpoint const& ep) const noexcept -> bool { return owner->outer_allowed(ep); }
    auto Device::Outer::allows_peer(wireguard::routing::PeerHandle p, net::UdpEndpoint const& ep) const noexcept -> bool { return owner->outer_peer_allowed(p, ep); }
    auto Device::Outer::receive_auxiliary(net::UdpEndpoint const& src, Bytes b, Clock::time_point now) const -> bool { return owner->receive_auxiliary(src, b, now); }
    auto Device::Outer::send_relay(wireguard::routing::PeerHandle p, Bytes b) const -> std::expected<void, std::error_code> { return owner->send_relay(p, b); }

    auto Device::tuple(Bytes wire) noexcept -> std::optional<Flow> {
        auto ip = wireguard::parse_inner_packet(wire);
        if (!ip || ip->packet.size() != wire.size()) return {};
        auto ipv4 = ip->family == 4;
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
        return Flow{{ip->source, ip->family}, {ip->destination, ip->family}, protocol, port(0), port(2)};
    }

    auto Device::receive_auxiliary(net::UdpEndpoint source, Bytes bytes, Clock::time_point now) -> bool {
        return paths_.receive(
            source, bytes, now,
            [this](auto target, auto wire) { return port_->send_auxiliary(target, wire); },
            [this](auto const& ep) noexcept { return outer_allowed(ep); });
    }

    auto Device::outer_peer_allowed(wireguard::routing::PeerHandle peer, net::UdpEndpoint const& source) const noexcept -> bool {
        auto found = std::ranges::find(peers_, peer, &ActivePeer::handle);
        return found != peers_.end() && (!found->config.managed_path || paths_.verified(found->config.settings.peer_public) == source);
    }

    auto Device::outer_allowed(net::UdpEndpoint const& endpoint) const noexcept -> bool {
        constexpr auto ip_bytes = wireguard_routes::detail::ip_bytes;
        packet::TunCidr address{endpoint.family, endpoint.address, static_cast<std::uint8_t>(ip_bytes(endpoint.family) * 8u)};
        auto allowed_for = [&](wireguard_routes::RouteNetwork const& network, bool allow_def1) {
            auto contains_route = [&](packet::TunCidr const& entry) {
                if (allow_def1 && entry.prefix == 1) return false;
                return packet::tun_cidr_covers(entry, address);
            };
            return std::ranges::none_of(network.routes, contains_route) &&
                std::ranges::none_of(network.addresses, [&](auto const& e) { return packet::tun_cidr_covers(e, address); });
        };
        return (!userspace_network_ || allowed_for(*userspace_network_, uses_exit_node_)) &&
            (!applied_network_ || allowed_for(*applied_network_, applied_uses_exit_node_)) &&
            (!desired_network_ || allowed_for(*desired_network_, uses_exit_node_));
    }

    auto Device::send_relay_node_locked(wireguard::Key const& peer, Bytes bytes) -> bool {
        if (closed_ || !relay_ready_ || !state_ || relay_packets_.size() >= 64) return false;
        relay_packets_.push_back({peer, {bytes.begin(), bytes.end()}, relay_revision_});
        if (relay_wake_fn_) relay_wake_fn_(relay_wake_ctx_);
        return true;
    }

    auto Device::send_relay(wireguard::routing::PeerHandle peer, Bytes bytes) -> std::expected<void, std::error_code> {
        if (!relay_ready_) return std::unexpected(std::make_error_code(std::errc::host_unreachable));
        if (relay_packets_.size() >= 64) return std::unexpected(std::make_error_code(std::errc::no_buffer_space));
        auto found = std::ranges::find(peers_, peer, &ActivePeer::handle);
        if (closed_ || !state_ || found == peers_.end()) return std::unexpected(std::make_error_code(std::errc::permission_denied));
        relay_packets_.push_back({found->config.settings.peer_public, {bytes.begin(), bytes.end()}, relay_revision_});
        if (relay_wake_fn_) relay_wake_fn_(relay_wake_ctx_);
        return {};
    }

    auto Device::same(wireguard_routes::Peer const& a, wireguard_routes::Peer const& b) noexcept -> bool {
        return a.id == b.id && a.settings.peer_public == b.settings.peer_public &&
            a.managed_path == b.managed_path && a.settings.allowed_ips == b.settings.allowed_ips &&
            a.is_exit_node == b.is_exit_node &&
            (a.managed_path || (a.settings.peer == b.settings.peer && a.settings.relay_only == b.settings.relay_only));
    }

    auto Device::local(packet_filter::Address const& address) const noexcept -> bool {
        auto const* network = applied_network_ ? &*applied_network_ : userspace_network_ ? &*userspace_network_ : nullptr;
        if (!network) return false;
        return std::ranges::any_of(network->addresses, [&](auto const& entry) {
            return entry.family == address.family && entry.address == address.bytes;
        });
    }

    auto Device::longest_cidr_match(std::vector<control_messages::Prefix> const& cidrs, packet_filter::Address const& address) const noexcept -> std::optional<std::uint8_t> {
        packet::TunCidr host{address.family, address.bytes, static_cast<std::uint8_t>(wireguard_routes::detail::ip_bytes(address.family) * 8u)};
        std::optional<std::uint8_t> best;
        for (auto const& p : cidrs)
            if (p.family == address.family && (p.bits == 0 || packet::tun_cidr_covers({p.family, p.address, p.bits}, host)))
                if (!best || p.bits > *best) best = p.bits;
        return best;
    }

    auto Device::in_advertised_route(packet_filter::Address const& address) const noexcept -> bool {
        return longest_cidr_match(advertise_routes_owned_, address).has_value();
    }

    auto Device::has_more_specific_peer_route(packet_filter::Address const& address, std::uint8_t min_bits) const noexcept -> bool {
        packet::TunCidr host{address.family, address.bytes, static_cast<std::uint8_t>(wireguard_routes::detail::ip_bytes(address.family) * 8u)};
        for (auto const& peer : peers_)
            for (auto const& r : peer.config.settings.allowed_ips)
                if (r.family == address.family && r.bits > min_bits && packet::tun_cidr_covers({r.family, r.address, r.bits}, host)) return true;
        return false;
    }

    auto Device::permits(Flow const& flow, bool inbound, Clock::time_point now) const noexcept -> bool {
        if (!state_ || (!applied_network_ && !userspace_network_) || (expires_ && Wall::now() >= *expires_)) return false;
        if (!inbound) {
            if (!local(flow.source) && !in_advertised_route(flow.source)) return false;
            if (uses_exit_node_ && !lan_bypass_routes_.empty()) {
                if (auto bypass_bits = longest_cidr_match(lan_bypass_routes_, flow.destination);
                    bypass_bits && !in_advertised_route(flow.destination) && !has_more_specific_peer_route(flow.destination, *bypass_bits)) return false;
            }
            return true;
        }
        if (!local(flow.destination) && !in_advertised_route(flow.destination)) return false;
        for (auto& entry : replies_) if (entry.expires > now && entry.flow == flow) { entry.expires = now + std::chrono::seconds(flow.protocol == 6 ? 300 : 30); return true; }
        return state_->matches(flow.source, flow.destination, flow.protocol, flow.destination_port);
    }

    auto Device::remember(Flow const& flow, Clock::time_point now) noexcept -> void {
        auto reply = flow.reverse(); auto existing = std::ranges::find(replies_, reply, &Reply::flow);
        if (existing == replies_.end()) { existing = replies_.begin() + reply_cursor_; reply_cursor_ = (reply_cursor_ + 1) % replies_.size(); }
        *existing = {reply, now + std::chrono::seconds(flow.protocol == 6 ? 300 : 30)};
    }

    auto Device::tun_send(Bytes wire) -> std::expected<void, wireguard::PortFailure> {
        auto flow = tuple(wire); auto now = Clock::now();
        if (!flow || !permits(*flow, false, now)) return {};
        auto result = port_->enqueue_ip(wire, now);
        if (!result && result.error().code == wireguard::PortError::queue_full) return std::unexpected(result.error());
        if (result) remember(*flow, now);
        return {};
    }

    auto Device::tun_receive_packet() noexcept -> std::expected<std::optional<Port::Packet>, wireguard::PortFailure> {
        for (unsigned attempt = 0; attempt < 16; ++attempt) {
            auto packet = port_->take_packet();
            if (!packet || tun_valid_output(*packet)) return packet;
        }
        return std::nullopt;
    }

    auto Device::tun_valid_output(Port::Packet const& packet) const noexcept -> bool {
        if (!port_->valid_output(packet)) return false;
        auto flow = tuple(Bytes(packet.bytes).first(packet.size));
        return flow && permits(*flow, true, Clock::now());
    }

    auto Device::fail_locked() noexcept -> bool { revoke_locked(); failed_ = true; return false; }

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

    auto Device::sync_netlink_locked() -> bool {
        if (interface_owned_.empty()) return true;
        auto status = netlink_.sync(netlink_sync_ver_);
        if (status.failed) return fail_locked();
        netlink_sync_ver_ = status.version;
        if (!state_ || !status.ready) return true;
        tun_ready_ = true;
        if (status.changed && status.config) { applied_tun_cfg_ = std::move(status.config); ++applied_tun_version_; }
        else if (!applied_tun_cfg_ && desired_tun_cfg_) { applied_tun_cfg_ = desired_tun_cfg_; ++applied_tun_version_; }
        applied_network_ = desired_network_;
        applied_uses_exit_node_ = uses_exit_node_;
        if (status.changed) netlink_.resume_waiter();
        return true;
    }

    auto Device::pump_tun_locked() -> bool {
        if (!tun_ready_) return true;
        auto is_again = [](std::error_code ec) noexcept {
            return ec == std::errc::operation_would_block || ec == std::errc::resource_unavailable_try_again ||
                   ec == std::errc::no_buffer_space || ec == std::errc::not_enough_memory || ec == std::errc::interrupted;
        };
        if (!pending_tun_tx_.empty()) {
            auto s = tun_send(pending_tun_tx_);
            if (!s && s.error().code == wireguard::PortError::queue_full) return true;
            pending_tun_tx_.clear();
        }
        for (unsigned i = 0; i < 32; ++i) {
            auto rd = netlink_.read_packet(tun_scratch_);
            if (!rd) return is_again(rd.error());
            if (!*rd) break;
            auto pkt = Bytes(tun_scratch_.data(), **rd);
            auto s = tun_send(pkt);
            if (!s && s.error().code == wireguard::PortError::queue_full) { pending_tun_tx_.assign(pkt.begin(), pkt.end()); break; }
        }
        if (!pending_tun_rx_.empty()) {
            auto wr = netlink_.write_packet(pending_tun_rx_);
            if (!wr) return is_again(wr.error());
            pending_tun_rx_.clear();
        }
        for (unsigned i = 0; i < 32; ++i) {
            auto pkt = tun_receive_packet();
            if (!pkt || !*pkt) break;
            auto bytes = Bytes((*pkt)->bytes).first((*pkt)->size);
            auto wr = netlink_.write_packet(bytes);
            if (!wr) {
                if (is_again(wr.error())) { pending_tun_rx_.assign(bytes.begin(), bytes.end()); break; }
                return false;
            }
        }
        if (pending_tun_tx_.empty()) netlink_.resume_waiter();
        return true;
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
        auto next = wireguard_routes::plan(state, policy, options_.mtu, protected_endpoints_owned_,
                                           Wall::now(), options_.relay_region, verified, optional_protected_endpoints_owned_, reach_cb);
        if (!next) return fail_locked();
        state_ = nullptr;
        ++relay_revision_;
        pending_tun_tx_.clear(); pending_tun_rx_.clear();
        if (!paths_only) { replies_ = {}; reply_cursor_ = 0; }
        if (!paths_only && userspace_network_) ++userspace_revision_;
        relay_packets_.clear();
        for (auto current = peers_.begin(); current != peers_.end();) {
            auto updated = std::ranges::find_if(next->peers, [&](auto const& peer) { return same(current->config, peer); });
            if (updated != next->peers.end()) {
                auto& settings = current->config.settings; auto const& next_settings = updated->settings;
                if (settings.peer != next_settings.peer || settings.relay_only != next_settings.relay_only) {
                    if (!port_->change_peer_path(current->handle, next_settings.peer, next_settings.relay_only)) return fail_locked();
                    settings.peer = next_settings.peer; settings.relay_only = next_settings.relay_only;
                }
                ++current; continue;
            }
            if (!port_->erase_peer(current->handle)) return fail_locked();
            current = peers_.erase(current);
        }
        for (auto& peer : next->peers) {
            if (std::ranges::any_of(peers_, [&](auto const& current) { return same(current.config, peer); })) continue;
            auto added = port_->add_peer(peer.settings);
            if (!added) return fail_locked();
            peers_.push_back({*added, std::move(peer)});
            for (auto const& route : peers_.back().config.settings.allowed_ips)
                if (!port_->assign_route(*added, route)) return fail_locked();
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
        state_ = nullptr; paths_.clear(); ++relay_revision_; relay_dirty_ = false;
        uses_exit_node_ = false; applied_uses_exit_node_ = false; lan_bypass_routes_.clear(); expires_.reset();
        tun_ready_ = false; pending_tun_tx_.clear(); pending_tun_rx_.clear();
        desired_tun_cfg_.reset(); applied_tun_cfg_.reset(); desired_network_.reset(); applied_network_.reset();
        netlink_sync_ver_ = 0; last_underlay_ver_ = 0; ++applied_tun_version_;
        if (port_) for (auto const& peer : peers_) if (!port_->erase_peer(peer.handle)) failed_ = true;
        peers_.clear(); relay_packets_.clear(); userspace_network_.reset();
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

    Device::Device(std::span<const std::uint8_t> node_private, Options options)
        : options_(options), interface_owned_(options.interface),
          protected_endpoints_owned_(options.protected_endpoints.begin(), options.protected_endpoints.end()),
          exit_node_name_owned_(options.exit_node_name), advertise_routes_owned_(options.advertise_routes.begin(), options.advertise_routes.end()),
          magic_dns_(options.magic_dns ? options.magic_dns : std::make_shared<magic_dns::Resolver>()),
          paths_(node_private, options.discover_paths, options.stun_server),
          port_(Port::create(node_private, wireguard::PortOptions{.auto_cookie = true}, Outer{this})),
          netlink_(interface_owned_) {
        options_.interface = interface_owned_;
        options_.exit_node_name = exit_node_name_owned_;
        options_.protected_endpoints = {};
        options_.advertise_routes = {};
    }

    Device::~Device() {
        { std::lock_guard lock(mutex_); closed_ = true; revoke_locked(); }
        netlink_.shutdown_and_join();
    }

    auto Device::open() -> bool { std::lock_guard lock(mutex_); return port_ && (!options_.discover_paths || paths_.public_key()) && port_->open(options_.local_endpoint, Clock::now()).has_value(); }
    auto Device::local_endpoint() const -> std::optional<net::UdpEndpoint> { std::lock_guard lock(mutex_); if (!port_) return {}; auto e = port_->local_endpoint(); return e ? std::optional(*e) : std::nullopt; }
    auto Device::healthy() const noexcept -> bool { std::lock_guard lock(mutex_); return !failed_ && !netlink_.failed(); }
    auto Device::mapping() const noexcept -> std::optional<net::UdpEndpoint> { std::lock_guard lock(mutex_); return paths_.mapped_endpoint(); }
    auto Device::discovery_key() const noexcept -> std::optional<control_messages::DiscoKey> { std::lock_guard lock(mutex_); return paths_.public_key(); }
    auto Device::lan_bypass_routes() const -> std::vector<control_messages::Prefix> { std::lock_guard lock(mutex_); return lan_bypass_routes_; }
    auto Device::magic_dns() const noexcept -> std::shared_ptr<magic_dns::Resolver> { return magic_dns_; }
    auto Device::install(map_session::State const& state) -> bool { std::lock_guard lock(mutex_); return install_locked(state, false); }
    auto Device::revoke() noexcept -> void { std::lock_guard lock(mutex_); revoke_locked(); }
    auto Device::relay_ready(bool r) noexcept -> void { std::lock_guard lock(mutex_); if (!r) { ++relay_revision_; relay_packets_.clear(); } relay_ready_ = r; }
    auto Device::select_relay(std::uint16_t region) noexcept -> void { std::lock_guard lock(mutex_); if (std::exchange(options_.relay_region, region) != region) { ++relay_revision_; relay_packets_.clear(); relay_ready_ = false; relay_dirty_ = true; } }
    auto Device::set_relay_wake(void (*fn)(void*) noexcept, void* ctx) noexcept -> void { std::lock_guard lock(mutex_); relay_wake_fn_ = fn; relay_wake_ctx_ = ctx; }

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
    auto Device::applied_tun_excludes() const -> std::optional<std::vector<packet::TunCidr>> { return netlink_.applied_excludes(); }

    auto Device::flush_tun_sync(std::chrono::milliseconds timeout) noexcept -> bool {
        if (interface_owned_.empty()) return true;
        if (!netlink_.flush_sync(timeout)) return false;
        std::lock_guard lock(mutex_); return sync_netlink_locked() && !failed_ && (!state_ || tun_ready_);
    }

    auto Device::tun_sync_pending() const noexcept -> bool { return !interface_owned_.empty() && netlink_.pending(); }
    auto Device::sync_tun_state() noexcept -> bool {
        std::lock_guard lock(mutex_);
        return sync_netlink_locked() && !failed_ && (!state_ || interface_owned_.empty() || tun_ready_);
    }
    auto Device::applied_tun_config() const -> std::optional<packet::EndpointTunConfig> { std::lock_guard lock(mutex_); return applied_tun_cfg_; }
    auto Device::applied_tun_snapshot() const -> std::pair<std::uint64_t, std::optional<packet::EndpointTunConfig>> { std::lock_guard lock(mutex_); return {applied_tun_version_, tun_ready_ ? applied_tun_cfg_ : std::nullopt}; }
    auto Device::drained() const noexcept -> bool { return netlink_.drained(); }
    auto Device::shutdown_tun() noexcept -> bool { { std::lock_guard lock(mutex_); closed_ = true; revoke_locked(); } netlink_.shutdown_and_join(); return netlink_.drained(); }
    auto Device::set_tun_wake(void (*fn)(void*) noexcept, void* ctx) noexcept -> void { netlink_.set_notify_cb(fn, ctx); }
    auto Device::watch_fds_with_gen() const noexcept -> std::pair<std::array<int, 2>, std::uint64_t> { std::lock_guard lock(mutex_); auto [fd, gen] = netlink_.native_fd_with_gen(); return {{port_ ? port_->native_handle() : -1, fd}, gen}; }
    auto Device::device_name() const -> std::string { return netlink_.device_name(); }
    auto Device::has_active_peers() const noexcept -> bool { std::lock_guard lock(mutex_); return !peers_.empty(); }
    auto Device::next_relay_packet() -> std::optional<RelayPacket> { std::lock_guard lock(mutex_); if (!state_ || !relay_ready_ || relay_packets_.empty()) return {}; auto p = std::move(relay_packets_.front()); relay_packets_.pop_front(); return p; }
    auto Device::valid_relay_packet(RelayPacket const& p) const noexcept -> bool { std::lock_guard lock(mutex_); return state_ && relay_ready_ && p.revision == relay_revision_; }

    auto Device::userspace_network() const noexcept -> std::optional<UserspaceNetwork> {
        std::lock_guard lock(mutex_);
        if (!state_ || !userspace_network_ || (expires_ && Wall::now() >= *expires_)) return {};
        UserspaceNetwork r{.revision = userspace_revision_};
        for (auto const& item : userspace_network_->addresses) {
            if (item.family == 4) { r.ipv4.emplace(); std::copy_n(item.address.begin(), 4, r.ipv4->begin()); } else r.ipv6 = item.address;
        }
        return r;
    }

    auto Device::send_ip(Bytes b) -> bool { std::lock_guard lock(mutex_); if (!userspace_network_) return false; auto f = tuple(b); auto n = Clock::now(); if (!f || !permits(*f, false, n) || !port_->enqueue_ip(b, n)) return false; remember(*f, n); return true; }
    auto Device::receive_ip() -> std::optional<std::vector<std::uint8_t>> { std::lock_guard lock(mutex_); if (!userspace_network_) return {}; auto p = tun_receive_packet(); if (!p || !*p) return {}; auto v = Bytes((*p)->bytes).first((*p)->size); return std::vector<std::uint8_t>(v.begin(), v.end()); }
    auto Device::deliver_relay(wireguard::Key const& peer, Bytes bytes) -> bool {
        std::lock_guard lock(mutex_);
        if (closed_ || !state_ || !relay_ready_ || (expires_ && Wall::now() >= *expires_)) return true;
        if (bytes.size() >= discovery::magic.size() &&
            std::ranges::equal(bytes.first(discovery::magic.size()), discovery::magic)) {
            if (port_ && options_.discover_paths) {
                paths_.receive_relay(
                    peer, bytes, Clock::now(),
                    [this](auto target, auto wire) { return port_->send_auxiliary(target, wire); },
                    [this](auto const& ep) noexcept { return outer_allowed(ep); });
            }
            return true;
        }
        return port_->receive_relay(peer, bytes, Clock::now()) || fail_locked();
    }

    auto Device::poll() -> bool {
        std::lock_guard lock(mutex_);
        if (failed_ || !port_) return false;
        if (closed_) return true;
        if (!sync_netlink_locked()) return false;
        if (!state_) return true;
        if (expires_ && Wall::now() >= *expires_) { auto state = state_; if (!install_locked(*state)) return false; }
        if (relay_dirty_) { auto state = state_; if (!install_locked(*state, true)) return false; }
        auto now = Clock::now();
        if (!port_->poll(now, Wall::now())) return fail_locked();
        containers::inplace_vector<net::UdpEndpoint, 2> local_eps;
        if (auto bound = port_->local_endpoint(); bound && discovery::valid_endpoint(*bound)) local_eps.push_back(*bound);
        if (auto mapped = paths_.mapped_endpoint(); mapped && discovery::valid_endpoint(*mapped) &&
            std::ranges::find(local_eps, *mapped) == local_eps.end()) local_eps.push_back(*mapped);
        paths_.poll(now,
            [this](auto target, auto wire) { return port_->send_auxiliary(target, wire); },
            [this](auto const& peer_key, auto wire) { return send_relay_node_locked(peer_key, wire); },
            local_eps);
        bool routes_dirty = paths_.changed();
        if (!interface_owned_.empty()) { if (auto uv = netlink_.underlay_version(); uv != last_underlay_ver_) { last_underlay_ver_ = uv; routes_dirty = true; } }
        if (routes_dirty) { auto state = state_; if (!install_locked(*state, true)) return false; }
        return pump_tun_locked() || fail_locked();
    }
}
