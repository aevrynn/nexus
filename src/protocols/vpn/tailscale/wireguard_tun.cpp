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
    auto Device::Outer::allows_exit(Peer peer, std::uint8_t family) const noexcept -> bool {
        auto const* active = owner->active_peer(peer);
        if (!active || !active->config.permits_exit(family) || !owner->state_ || !owner->userspace_network_) return false;
        auto const& config = active->config;
        if (config.settings.relay_only) return owner->relay_ready_ && !owner->relay_dirty_;
        return config.settings.peer && (!config.managed_path ||
            owner->paths_.verified(config.settings.peer_public) == config.settings.peer);
    }
    auto Device::Outer::allows_exit_reply(Peer peer, Bytes wire, Clock::time_point now) const noexcept -> bool {
        auto flow = tuple(wire);
        return flow && (!owner->expires_ || Wall::now() < *owner->expires_) &&
            owner->replies_.match(*flow, peer, now, false) == detail::ReplyTable::Match::accepted;
    }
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
        auto* found = active_peer(peer);
        return found && (!found->config.managed_path || paths_.verified(found->config.settings.peer_public) == source);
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
        if (relay_packets_.size() >= 64) return std::unexpected(std::make_error_code(std::errc::operation_would_block));
        auto* found = active_peer(peer);
        if (closed_ || !state_ || !found) return std::unexpected(std::make_error_code(std::errc::permission_denied));
        relay_packets_.push_back({found->config.settings.peer_public, {bytes.begin(), bytes.end()}, relay_revision_});
        if (relay_wake_fn_) relay_wake_fn_(relay_wake_ctx_);
        return {};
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

    auto Device::permits(Flow const& flow, bool explicit_exit) const noexcept -> bool {
        if (!state_ || (!applied_network_ && !userspace_network_) || (expires_ && Wall::now() >= *expires_)) return false;
        if (!local(flow.source) && !in_advertised_route(flow.source)) return false;
        if ((explicit_exit || uses_exit_node_) && !lan_bypass_routes_.empty()) {
            if (auto bypass_bits = longest_cidr_match(lan_bypass_routes_, flow.destination);
                bypass_bits && !in_advertised_route(flow.destination) && !has_more_specific_peer_route(flow.destination, *bypass_bits)) return false;
        }
        return true;
    }

    auto Device::tun_send(Bytes wire, std::optional<Peer> exit) -> SendResult {
        auto flow = tuple(wire); auto now = Clock::now();
        if (!flow || !permits(*flow, exit.has_value())) return SendResult::dropped;
        auto result = exit ? port_->enqueue_ip_to(*exit, wire, now) : port_->enqueue_ip(wire, now);
        if (!result) {
            auto const& failure = result.error();
            if (failure.code == wireguard::PortError::queue_full ||
                (failure.endpoint && failure.endpoint->code == wireguard::EndpointError::queue_full))
                return SendResult::blocked;
            return SendResult::dropped;
        }
        replies_.remember(*flow, *result, now);
        return SendResult::accepted;
    }

    auto Device::tun_receive_packet() noexcept -> std::expected<std::optional<Port::Packet>, wireguard::PortFailure> {
        // The device lock excludes producers. Consume this finite batch so a
        // rejected prefix cannot hide a valid packet behind a coalesced wake.
        while (auto packet = port_->take_packet())
            if (tun_valid_output(*packet)) return packet;
        return std::nullopt;
    }

    auto Device::tun_valid_output(Port::Packet const& packet) const noexcept -> bool {
        if (!port_->valid_output(packet) || !state_ || (!applied_network_ && !userspace_network_) ||
            (expires_ && Wall::now() >= *expires_)) return false;
        auto flow = tuple(packet.packet());
        if (!flow || (!local(flow->destination) && !in_advertised_route(flow->destination))) return false;
        using Match = detail::ReplyTable::Match;
        auto reply = replies_.match(*flow, packet.peer, Clock::now(), true);
        if (reply != Match::missing) return reply == Match::accepted;
        // Queued packets can outlive their reply entries. Only the normal
        // source route may initiate a new ACL-authorized inbound flow.
        if (!exits_.empty()) {
            auto const& src = flow->source;
            if (port_->route_peer(src.family, std::span(src.bytes).first(src.family == 4 ? 4 : 16)) != packet.peer)
                return false;
        }
        return state_->matches(flow->source, flow->destination, flow->protocol, flow->destination_port);
    }

    auto Device::fail_locked() noexcept -> bool { revoke_locked(); failed_ = true; return false; }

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

    auto Device::pump_tun_locked(PacketProgress& progress) -> bool {
        if (!tun_ready_) return true;
        auto is_again = [](std::error_code ec) noexcept {
            return ec == std::errc::operation_would_block || ec == std::errc::resource_unavailable_try_again ||
                   ec == std::errc::no_buffer_space || ec == std::errc::not_enough_memory || ec == std::errc::interrupted;
        };
        if (!progress.blocked && !pending_tun_tx_.empty()) {
            auto result = tun_send(pending_tun_tx_);
            if (result != SendResult::blocked) pending_tun_tx_.clear();
            if (result == SendResult::accepted) progress.repoll = true;
        }
        for (unsigned i = 0; !progress.blocked && pending_tun_tx_.empty() && i < 32; ++i) {
            auto rd = netlink_.read_packet(tun_scratch_);
            if (!rd) { if (is_again(rd.error())) break; return false; }
            if (!*rd) break;
            auto pkt = Bytes(tun_scratch_.data(), **rd);
            auto result = tun_send(pkt);
            if (result == SendResult::blocked) { pending_tun_tx_.assign(pkt.begin(), pkt.end()); break; }
            if (result == SendResult::accepted) progress.repoll = true;
        }
        if (pending_tun_tx_.empty() && !progress.blocked) netlink_.resume_waiter();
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
        return true;
    }

    Device::Device(std::span<const std::uint8_t> node_private, Options options)
        : options_(std::move(options)), interface_owned_(options_.interface),
          protected_endpoints_owned_(options_.protected_endpoints.begin(), options_.protected_endpoints.end()),
          exit_node_name_owned_(options_.exit_node_name), advertise_routes_owned_(options_.advertise_routes.begin(), options_.advertise_routes.end()),
          magic_dns_(options_.magic_dns ? options_.magic_dns : std::make_shared<magic_dns::Resolver>()),
          paths_(node_private, options_.discover_paths, options_.stun_server),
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
    auto Device::relay_ready(bool r) noexcept -> void { std::lock_guard lock(mutex_); if (!r) { ++relay_revision_; relay_packets_.clear(); } relay_ready_ = r; }
    auto Device::select_relay(std::uint16_t region) noexcept -> void { std::lock_guard lock(mutex_); if (std::exchange(options_.relay_region, region) != region) { ++relay_revision_; relay_packets_.clear(); relay_ready_ = false; relay_dirty_ = true; } }
    auto Device::set_relay_wake(void (*fn)(void*) noexcept, void* ctx) noexcept -> void { std::lock_guard lock(mutex_); relay_wake_fn_ = fn; relay_wake_ctx_ = ctx; }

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
    auto Device::set_tun_wake(void (*fn)(void*) noexcept, void* ctx) noexcept -> void {
        netlink_.set_notify_cb(fn, ctx);
        std::lock_guard lock(mutex_);
        packet_wake_fn_ = fn;
        packet_wake_ctx_ = ctx;
    }
    auto Device::watch_fds_with_gen(bool blocked) const noexcept -> std::pair<std::array<int, 2>, std::uint64_t> {
        std::lock_guard lock(mutex_);
        auto [fd, gen] = netlink_.native_fd_with_gen();
        // A readable TUN cannot help a full outbound queue. Re-arm after the
        // pending packet is consumed, leaving UDP and relay wakes independent.
        if (!tun_ready_ || blocked || !pending_tun_tx_.empty()) fd = -1;
        return {{port_ && pending_tun_rx_.empty() ? port_->native_handle() : -1, fd}, gen};
    }
    auto Device::device_name() const -> std::string { return netlink_.device_name(); }
    auto Device::has_active_peers() const noexcept -> bool { std::lock_guard lock(mutex_); return !peers_.empty(); }
    auto Device::next_relay_packet() -> std::optional<RelayPacket> {
        std::lock_guard lock(mutex_);
        if (!state_ || !relay_ready_ || relay_packets_.empty()) return {};
        bool const was_full = relay_packets_.size() == 64;
        auto p = std::move(relay_packets_.front());
        relay_packets_.pop_front();
        if (was_full && packet_wake_fn_) packet_wake_fn_(packet_wake_ctx_);
        return p;
    }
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

    auto Device::submit_ip(Bytes b) -> SendResult {
        return submit_ip(b, {});
    }
    auto Device::submit_ip(Bytes b, std::string_view exit, std::optional<std::uint64_t> revision) -> SendResult {
        std::lock_guard lock(mutex_);
        if (!userspace_network_ || (revision && *revision != userspace_revision_)) return SendResult::dropped;
        if (exit.empty()) return tun_send(b);
        auto found = exits_.find(exit);
        if (found == exits_.end()) return SendResult::dropped;
        return tun_send(b, found->second);
    }
    auto Device::receive_ip() -> std::optional<std::vector<std::uint8_t>> { std::lock_guard lock(mutex_); if (!userspace_network_) return {}; auto p = tun_receive_packet(); if (!p || !*p) return {}; auto v = Bytes((*p)->bytes).first((*p)->size); return std::vector<std::uint8_t>(v.begin(), v.end()); }
    auto Device::deliver_relay(wireguard::Key const& peer, Bytes bytes) -> bool {
        std::lock_guard lock(mutex_);
        if (closed_ || !state_ || !relay_ready_ || (expires_ && Wall::now() >= *expires_)) return true;
        if (!std::exchange(relay_input_pending_, true) && packet_wake_fn_) packet_wake_fn_(packet_wake_ctx_);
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

    auto Device::poll(PacketProgress& progress) -> bool {
        std::lock_guard lock(mutex_);
        progress = {};
        relay_input_pending_ = false;
        if (failed_ || !port_) return false;
        if (closed_) return true;
        if (!sync_netlink_locked()) return false;
        if (!state_) return true;
        if (expires_ && Wall::now() >= *expires_) { auto state = state_; if (!install_locked(*state)) return false; }
        if (relay_dirty_) { auto state = state_; if (!install_locked(*state, true)) return false; }
        auto now = Clock::now();
        auto step = port_->poll(now, Wall::now());
        if (!step) return fail_locked();
        progress.blocked = step->write_blocked || step->send_error.has_value();
        // A port emits at most one datagram per peer in a turn. A pending
        // queue alone does not imply progress while waiting on the peer.
        progress.repoll = !progress.blocked && ((step->sent && port_->business_packets()) ||
            ((step->received || step->processed) && step->next_poll <= now));
        containers::inplace_vector<net::UdpEndpoint, 2> local_eps;
        if (auto bound = port_->local_endpoint(); bound && discovery::valid_endpoint(*bound)) local_eps.push_back(*bound);
        paths_.poll(now,
            [this](auto target, auto wire) { return port_->send_auxiliary(target, wire); },
            [this](auto const& peer_key, auto wire) { return send_relay_node_locked(peer_key, wire); },
            local_eps);
        bool routes_dirty = paths_.changed();
        if (!interface_owned_.empty()) { if (auto uv = netlink_.underlay_version(); uv != last_underlay_ver_) { last_underlay_ver_ = uv; routes_dirty = true; } }
        if (routes_dirty) { auto state = state_; if (!install_locked(*state, true)) return false; }
        return pump_tun_locked(progress) || fail_locked();
    }
}
