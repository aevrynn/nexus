export module cli.tun_device_runtime;
import std;
import config;
import packet;
import packet.tun_pump;
import packet.tun_device;
import packet.tun_network_plan;
import platform.ip_address;
import platform.tun_bridge;
import packet.fd;
import packet.tun_network_types;
import packet.tun_network;
import packet.tun_default_policy;
import cli.tun_redirect_config;
import cli.tun_network_owner;
export import cli.tun_device_runtime_common;
import platform.uring_buf_ring;

export namespace cli::tun_enabled {
    [[nodiscard]] inline auto build_tun_route_plan(config::TunInbound const& cfg)
        -> std::expected<packet::TunRoutePlan, std::string> {
        auto in = detail::parse_tun_route_input(cfg);
        if (!in) return std::unexpected(in.error());
        return packet::plan_cross_platform_tun_routes(*in);
    }

    namespace detail {
        inline auto parse_cidr_addr(std::string_view text, bool ipv6, bool allow_zero = false) -> std::optional<packet::TunAddress> {
            auto slash = text.find('/');
            if (slash == std::string_view::npos) return std::nullopt;
            unsigned pfx = 0, max_pfx = ipv6 ? 128u : 32u, min_pfx = allow_zero ? 0u : 1u;
            auto ps = text.substr(slash + 1);
            auto [end, ec] = std::from_chars(ps.data(), ps.data() + ps.size(), pfx);
            auto parsed = platform::parse_ip_address(text.substr(0, slash));
            if (ec != std::errc{} || end != ps.data() + ps.size() || pfx < min_pfx || pfx > max_pfx ||
                !parsed || (parsed->size == 16) != ipv6) return std::nullopt;
            packet::TunAddress out{.family = static_cast<std::uint8_t>(ipv6 ? 6 : 4), .prefix = static_cast<std::uint8_t>(pfx)};
            std::copy_n(parsed->bytes.begin(), parsed->size, out.bytes.begin());
            return out;
        }

        inline auto mask_network(packet::TunAddress addr) noexcept -> packet::TunAddress {
            std::size_t n = addr.family == 6 ? 16 : 4, keep = addr.prefix / 8, rem = addr.prefix % 8;
            if (keep < n && rem) addr.bytes[keep] &= static_cast<std::uint8_t>(255u << (8 - rem));
            for (std::size_t i = keep + (rem != 0); i < n; ++i) addr.bytes[i] = 0;
            return addr;
        }

        struct TunAddrHash {
            auto operator()(packet::TunAddress const& a) const noexcept -> std::size_t {
                std::size_t h = (std::size_t(a.family) << 8) ^ a.prefix;
                for (auto b : a.bytes) h = h * 1315423911u ^ b;
                return h;
            }
        };

        inline auto collect_linux_route_cidrs(config::TunInbound const& cfg, bool reject_dup_excludes,
            std::vector<packet::TunAddress>& excludes, std::vector<packet::TunAddress>& includes)
            -> std::expected<void, std::string> {
            excludes.clear(); includes.clear();
            std::unordered_set<packet::TunAddress, TunAddrHash> seen_inc, seen_exc;
            for (auto const& text : cfg.route_includes) {
                auto pfx = parse_cidr_addr(text, text.contains(':'), true);
                if (!pfx || !(pfx->family == 4 ? cfg.inet4_address : cfg.inet6_address)) continue;
                auto norm = mask_network(*pfx);
                if (!seen_inc.insert(norm).second) continue;
                if (includes.size() >= packet::max_tun_excludes) return std::unexpected("TUN route-include limit exceeded");
                includes.push_back(norm);
            }
            for (auto const& text : cfg.route_excludes) {
                auto pfx = parse_cidr_addr(text, text.contains(':'));
                if (!pfx || !(pfx->family == 4 ? cfg.inet4_address : cfg.inet6_address))
                    return std::unexpected("invalid TUN route-exclude");
                auto norm = mask_network(*pfx);
                if (!seen_exc.insert(norm).second) {
                    if (reject_dup_excludes) return std::unexpected("duplicate TUN route-exclude");
                    continue;
                }
                if (excludes.size() >= packet::max_tun_excludes) return std::unexpected("TUN route-exclude limit exceeded");
                excludes.push_back(norm);
            }
            if (cfg.route_exclude_private) {
                constexpr std::array priv{
                    packet::TunAddress{4,{10},8}, packet::TunAddress{4,{172,16},12}, packet::TunAddress{4,{192,168},16},
                    packet::TunAddress{4,{100,64},10}, packet::TunAddress{4,{169,254},16},
                    packet::TunAddress{6,{0xfc},7}, packet::TunAddress{6,{0xfe,0x80},10}
                };
                for (auto const& p : priv) {
                    if (!(p.family == 4 ? cfg.inet4_address : cfg.inet6_address) || !seen_exc.insert(p).second) continue;
                    if (excludes.size() >= packet::max_tun_excludes) return std::unexpected("TUN route-exclude limit exceeded");
                    excludes.push_back(p);
                }
            }
            return {};
        }
        inline auto to_packet_redirect(TunRedirectConfig const& src) noexcept -> packet::TunRedirectOptions {
            packet::TunRedirectOptions dst{};
            dst.port = src.port; dst.tproxy_port = src.tproxy_port;
            dst.tcp_dns = src.tcp_dns; dst.udp_dns = src.udp_dns; dst.exclude_mptcp = src.exclude_mptcp;
            dst.protected_count = src.protected_count;
            for (std::size_t i = 0; i < src.protected_count && i < dst.protected_destinations.size(); ++i)
                dst.protected_destinations[i] = {src.protected_destinations[i].family, src.protected_destinations[i].bytes, src.protected_destinations[i].prefix};
            dst.input_mark = src.input_mark; dst.output_mark = src.output_mark;
            dst.reset_mark = src.reset_mark; dst.tproxy_mark = src.tproxy_mark;
            dst.include_uid_count = src.include_uid_count; dst.exclude_uid_count = src.exclude_uid_count;
            for (std::size_t i = 0; i < src.include_uid_count && i < dst.include_uids.size(); ++i)
                dst.include_uids[i] = {src.include_uids[i].min, src.include_uids[i].max};
            for (std::size_t i = 0; i < src.exclude_uid_count && i < dst.exclude_uids.size(); ++i)
                dst.exclude_uids[i] = {src.exclude_uids[i].min, src.exclude_uids[i].max};
            dst.include_if_count = src.include_if_count; dst.exclude_if_count = src.exclude_if_count;
            dst.include_interfaces = src.include_interfaces; dst.exclude_interfaces = src.exclude_interfaces;
            dst.include_mac_count = src.include_mac_count; dst.exclude_mac_count = src.exclude_mac_count;
            dst.include_macs = src.include_macs; dst.exclude_macs = src.exclude_macs;
            return dst;
        }

        inline auto populate_non_strict_routes(config::TunInbound const& cfg, packet::TunNetworkOptions& opts) -> std::expected<void, std::string> {
            opts.route_count = 0;
            auto push = [&](packet::TunAddress const& r) -> std::expected<void, std::string> {
                if (std::ranges::contains(std::span(opts.routes).first(opts.route_count), r)) return {};
                if (opts.route_count >= opts.routes.size()) return std::unexpected("non-strict TUN route limit exceeded");
                opts.routes[opts.route_count++] = r; return {};
            };
            auto push_split = [&](std::uint8_t fam) -> std::expected<void, std::string> {
                if (auto ok = push({fam, {0}, 1}); !ok) return ok;
                return push({fam, {128}, 1});
            };
            for (std::size_t i = 0; i < opts.address_count; ++i)
                if (auto const& a = opts.addresses[i]; (a.family == 4 && a.prefix < 32) || (a.family == 6 && a.prefix < 128))
                    if (auto ok = push(mask_network(a)); !ok) return ok;
            bool has4 = false, has6 = false;
            for (auto const& text : cfg.route_includes) {
                auto pfx = parse_cidr_addr(text, text.contains(':'), true);
                if (!pfx || !(pfx->family == 4 ? cfg.inet4_address : cfg.inet6_address)) continue;
                (pfx->family == 4 ? has4 : has6) = true;
                if (auto ok = pfx->prefix == 0 ? push_split(pfx->family) : push(mask_network(*pfx)); !ok) return ok;
            }
            if (cfg.auto_route && cfg.inet4_address && !has4) if (auto ok = push_split(4); !ok) return ok;
            if (cfg.auto_route && cfg.inet6_address && !has6) if (auto ok = push_split(6); !ok) return ok;
            return {};
        }
    }

    struct TunDeviceRuntime {
        std::optional<packet::PlatformTun> platform_tun;
        std::shared_ptr<platform::ExternalTunBridge> bridge;
        std::optional<packet::TunDevicePump<platform::ExternalTunBridge>> bridge_pump;
        std::optional<packet::FdPump> fd_pump;
        std::optional<packet::TunNetworkLease<>> lease;
        std::optional<packet::TunDefaultPolicy<>> default_policy;
        std::optional<StrictTunOwner> network_owner;
        std::optional<StrictTunRequest> pending_strict_request;
#if defined(NEXUS_ENABLE_IO_URING)
        std::optional<platform::UringMultishotLoop> uring_rx;
        std::array<platform::MultishotEvent, 32> uring_pending{};
        std::size_t uring_head = 0, uring_tail = 0;
        packet::MemoryLink* uring_link = nullptr;
        std::uint16_t uring_mtu = 1500;
        auto disable_uring_rx() noexcept -> void {
            if (uring_rx) {
                for (std::size_t i = uring_head; i < uring_tail; ++i)
                    if (uring_pending[i].has_buffer) { (void)uring_rx->recycle(uring_pending[i].buffer_id); uring_pending[i].has_buffer = false; }
                if (platform_tun) (void)uring_rx->cancel_fd(platform_tun->native_handle());
                uring_rx.reset();
            }
            uring_head = uring_tail = 0; uring_link = nullptr;
        }
#endif
        std::string active_name;

        [[nodiscard]] auto device_name() const noexcept -> std::string_view { return active_name; }
        [[nodiscard]] auto native_fd() const noexcept -> int { return platform_tun ? platform_tun->native_handle() : -1; }
        [[nodiscard]] auto read_wait_handle() const noexcept -> void* { return nullptr; }
        [[nodiscard]] auto uring_fd() const noexcept -> int {
#if defined(NEXUS_ENABLE_IO_URING)
            return uring_rx ? uring_rx->ring_fd() : -1;
#else
            return -1;
#endif
        }
        [[nodiscard]] auto has_uring_rx() const noexcept -> bool { return uring_fd() >= 0; }
        [[nodiscard]] auto has_policy_health() const noexcept -> bool { return default_policy.has_value() || network_owner.has_value(); }
        [[nodiscard]] auto start_bridge(std::shared_ptr<platform::ExternalTunBridge> b,
            packet::MemoryLink& link, std::uint16_t mtu) -> std::expected<std::string, std::string> {
            if (!b) return std::unexpected("TUN bridge handle is null");
            auto p = packet::TunDevicePump<platform::ExternalTunBridge>::create(*b, link, mtu);
            if (!p) return std::unexpected("failed initializing TUN bridge pump");
            bridge = std::move(b); bridge_pump.emplace(std::move(*p));
            return active_name = std::string(bridge->device_name());
        }

        [[nodiscard]] auto prepare_linux_request(config::TunInbound const& cfg, TunRedirectConfig const& redirect,
            std::optional<std::uint16_t> redirect_port) -> std::expected<StrictTunRequest, std::string> {
            StrictTunRequest request;
            if (cfg.strict_route) {
                request.redirect = detail::to_packet_redirect(redirect);
                request.redirect.port = redirect_port.value_or(0);
                request.redirect.exclude_mptcp = redirect_port ? cfg.exclude_mptcp : false;
            }
            if (cfg.host_dns_resolved) {
#ifndef NEXUS_TUN_HOST_DNS
                return std::unexpected("TUN host-dns backend is not enabled in this build");
#else
                if (cfg.host_dns_server.empty() || cfg.host_dns_server.size() >= request.dns_stub.size())
                    return std::unexpected("TUN host-dns requires a supervised strict-route and a DNS stub");
                std::ranges::copy(cfg.host_dns_server, request.dns_stub.begin());
#endif
            }
            auto& nopts = request.network;
            nopts.mtu = cfg.mtu;
            auto add_fam = [&](std::optional<std::string> const& cidr, bool ipv6) -> std::expected<void, std::string> {
                if (!cidr) return {};
                auto addr = detail::parse_cidr_addr(*cidr, ipv6);
                if (!addr) return std::unexpected(ipv6 ? "invalid inet6-address" : "invalid inet4-address");
                nopts.addresses[nopts.address_count++] = *addr;
                return {};
            };
            if (auto ok = add_fam(cfg.inet4_address, false); !ok) return std::unexpected(std::move(ok.error()));
            if (auto ok = add_fam(cfg.inet6_address, true); !ok) return std::unexpected(std::move(ok.error()));
            if (cfg.strict_route) {
                if (cfg.interface_name.size() >= request.name.size()) return std::unexpected("invalid TUN interface-name");
                std::ranges::copy(cfg.interface_name, request.name.begin());
                if (cfg.socket_mark) request.policy.mark = *cfg.socket_mark;
                request.policy.include_mark = cfg.include_routing_mark;
                request.policy.exclude_mark = cfg.exclude_routing_mark;
                request.policy.dynamic_route_table = !cfg.route_address_sets.empty() || !cfg.route_exclude_address_sets.empty();
                request.policy.block_disabled_family = true;
                if (auto ok = detail::collect_linux_route_cidrs(cfg, false, request.excludes, request.includes); !ok)
                    return std::unexpected(std::move(ok.error()));
            } else if (auto ok = detail::populate_non_strict_routes(cfg, nopts); !ok) {
                return std::unexpected(std::move(ok.error()));
            }
            request.multi_queue = cfg.multi_queue; request.vnet_hdr = false;
            return request;
        }

        [[nodiscard]] auto start_linux_device(config::TunInbound const& cfg, packet::MemoryLink& link,
            bool supervise_strict_network, StrictTunRequest const& request,
            std::optional<packet::PlatformTun> supplied) -> std::expected<std::string, std::string> {
            using Clock = std::chrono::steady_clock;
            if (supplied) platform_tun.emplace(std::move(*supplied));
            else if (cfg.strict_route && supervise_strict_network) {
                network_owner.emplace();
                auto started = network_owner->start(request);
                if (!started) return std::unexpected(std::move(started.error()));
                platform_tun.emplace(std::move(*started));
            } else {
                auto t = packet::LinuxTun::create(cfg.interface_name, {.vnet_hdr = false, .multi_queue = cfg.multi_queue});
                if (!t) return std::unexpected("failed creating TUN device " + cfg.interface_name);
                platform_tun.emplace(std::move(*t));
            }
            if (request.network.address_count && !network_owner) {
                auto tok = platform_tun->claim_network();
                if (!tok) return std::unexpected("failed claiming TUN network");
                if (auto st = packet::TunNetworkLease<>::emplace_into(lease, std::move(*tok), request.network); !st)
                    return std::unexpected(std::format("failed configuring TUN netlink (code={} stage={} sys={})",
                        static_cast<int>(st.error().code), static_cast<int>(st.error().stage), st.error().system.message()));
                if (auto st = lease->start(Clock::now() + std::chrono::seconds(5)); !st) {
                    auto err = std::format("failed starting TUN interface (code={} stage={} sys={})",
                        static_cast<int>(st.error().code), static_cast<int>(st.error().stage), st.error().system.message());
                    lease.reset(); return std::unexpected(std::move(err));
                }
            }
            bool use_vnet = platform_tun->vnet_hdr();
            auto p = packet::FdPump::create(platform_tun->native_handle(), link, cfg.mtu, use_vnet);
            if (!p) return std::unexpected("failed initializing TUN packet pump");
            fd_pump.emplace(std::move(*p));
#if defined(NEXUS_ENABLE_IO_URING)
            if (!use_vnet && (!std::getenv("NEXUS_IO_BACKEND") || std::string_view(std::getenv("NEXUS_IO_BACKEND")) != "epoll")) {
                auto bsz = std::max<std::uint32_t>(cfg.mtu + 64u, 4096u);
                if (auto r = platform::UringMultishotLoop::create({.ring_entries = 32, .buffer_size = bsz, .buffer_group_id = 1, .sq_entries = 64}))
                    if (r->arm_read_multishot(platform_tun->native_handle(), 1) && r->submit()) {
                        uring_rx.emplace(std::move(*r)); uring_link = &link; uring_mtu = cfg.mtu;
                    }
            }
#endif
            active_name = std::string(platform_tun->name());
            if (cfg.strict_route && !network_owner) pending_strict_request = request;
            return active_name;
        }

        template<class Server>
        [[nodiscard]] auto start_platform_device(Server& routing, Server& parent, config::TunInbound const& cfg,
            TunRedirectConfig const& redirect, packet::MemoryLink& link, bool supervise_strict_network,
            std::optional<packet::PlatformTun> supplied) -> std::expected<std::string, std::string> {
            if (supplied && (supplied->native_handle() < 0 || cfg.inet4_address || cfg.inet6_address ||
                cfg.auto_route || cfg.strict_route || (!cfg.interface_name.empty() && cfg.interface_name != supplied->name())))
                return std::unexpected("external TUN requires a prepared device and matching interface name");
            routing.inherit_routing(parent, 0, 1, cfg.socket_mark);
            std::optional<std::uint16_t> redirect_port;
            if (cfg.auto_redirect) {
                if (!supervise_strict_network || !cfg.strict_route)
                    return std::unexpected("TUN auto-redirect requires a supervised strict-route");
                auto port = routing.start_tun_redirect(cfg.inet4_address.has_value(), cfg.inet6_address.has_value(), cfg.dns_hijack_tcp);
                if (!port) return std::unexpected("TUN auto-redirect listener: " + port.error().message());
                redirect_port = *port;
            } else {
                if (auto ok = routing.prepare_routing(1, false); !ok) return std::unexpected(ok.error().message());
                if (auto ok = routing.activate_context(); !ok) return std::unexpected(ok.error().message());
            }
            if (cfg.host_dns_resolved && (!supervise_strict_network || !cfg.strict_route))
                return std::unexpected("TUN host-dns requires a supervised strict-route and a DNS stub");
            auto req = prepare_linux_request(cfg, redirect, redirect_port);
            if (!req) return std::unexpected(std::move(req.error()));
            return start_linux_device(cfg, link, supervise_strict_network, *req, std::move(supplied));
        }

        [[nodiscard]] auto activate_strict_policy() -> std::expected<void, std::string> {
            if (!pending_strict_request) return {};
            auto req = std::move(*pending_strict_request); pending_strict_request.reset();
            if (!lease) return std::unexpected("TUN strict-route requires an address");
            using Clock = std::chrono::steady_clock;
            default_policy.emplace();
            auto dl = Clock::now() + std::chrono::seconds(3);
            auto ok = default_policy->start(*lease, req.policy, dl, dl + std::chrono::seconds(2), req.excludes, req.redirect, req.includes);
            if (!ok) return std::unexpected(std::format("TUN strict-route installation failed (code={})", static_cast<int>(ok.error().code)));
            return {};
        }

        [[nodiscard]] auto update_route_sets(config::TunInbound const& next_cfg) -> std::expected<void, std::string> {
            using Clock = std::chrono::steady_clock;
            if (network_owner || default_policy) {
                std::vector<packet::TunAddress> excludes, includes;
                if (auto ok = detail::collect_linux_route_cidrs(next_cfg, false, excludes, includes); !ok) return ok;
                if (network_owner) return network_owner->update_routes(excludes, includes);
                auto upd = default_policy->update_routes(excludes, includes, Clock::now() + std::chrono::seconds(3));
                if (!upd) return std::unexpected(std::format("TUN policy update failed (code={})", static_cast<int>(upd.error().code)));
                return {};
            }
            if (lease) {
                auto opts = lease->network_options();
                if (auto ok = detail::populate_non_strict_routes(next_cfg, opts); !ok) return ok;
                auto rep = lease->replace(opts, Clock::now() + std::chrono::seconds(3), Clock::now() + std::chrono::seconds(5));
                if (!rep) return std::unexpected(std::format("TUN route replace failed (code={})", static_cast<int>(rep.error().code)));
            }
            return {};
        }

        template<class Validator> [[nodiscard]] auto step(Validator validator, void* ctx) -> PumpStepSummary {
            if (bridge_pump) return detail::summarize_step(bridge_pump->step(validator, ctx));
#if defined(NEXUS_ENABLE_IO_URING)
            bool prev_rx = false, prev_tx = false;
            if (uring_rx && fd_pump && uring_link) {
                auto tx = detail::summarize_step(fd_pump->step_output(validator, ctx));
                if (tx.fatal_error) return tx;
                prev_tx = tx.output_delivered;
                std::string fatal_detail;
                auto recycle_ev = [&](platform::MultishotEvent& ev) noexcept { if (ev.has_buffer) { (void)uring_rx->recycle(ev.buffer_id); ev.has_buffer = false; } };
                auto rearm_or_disable = [&]() noexcept { if (uring_rx && (!uring_rx->arm_read_multishot(platform_tun->native_handle(), 1) || !uring_rx->submit())) disable_uring_rx(); };
                auto handle_ev = [&](platform::MultishotEvent& ev) -> int {
                    if (ev.result == 0) { recycle_ev(ev); fatal_detail = "TUN device closed"; disable_uring_rx(); return -2; }
                    if (ev.result < 0) {
                        recycle_ev(ev);
                        auto ec = std::error_code(-ev.result, std::generic_category());
                        if (ec == std::errc::invalid_argument || ec == std::errc::operation_not_supported) { disable_uring_rx(); return 0; }
                        if (ec == std::errc::no_buffer_space) { rearm_or_disable(); return 0; }
                        if (detail::is_fatal_io_error(ec)) { fatal_detail = "TUN device I/O error: " + ec.message(); disable_uring_rx(); return -2; }
                        if (ev.needs_rearm) rearm_or_disable(); return 0;
                    }
                    if (!ev.has_buffer) { if (ev.needs_rearm) rearm_or_disable(); return 0; }
                    if (static_cast<std::size_t>(ev.result) > uring_mtu) { recycle_ev(ev); if (ev.needs_rearm) rearm_or_disable(); return 0; }
                    auto ok = uring_link->send(packet::Side::first, uring_rx->buffer_view(ev.buffer_id, static_cast<std::size_t>(ev.result)));
                    if (!ok && ok.error() == packet::DeviceError::queue_full) return -1;
                    recycle_ev(ev); if (ok) prev_rx = true; if (ev.needs_rearm) rearm_or_disable();
                    return ok ? 1 : 0;
                };
                auto drain_pending = [&]() -> int {
                    while (uring_rx && uring_head < uring_tail) {
                        int rc = handle_ev(uring_pending[uring_head]);
                        if (rc < 0) return rc;
                        if (uring_rx) ++uring_head;
                    }
                    if (uring_head == uring_tail) uring_head = uring_tail = 0;
                    return 0;
                };
                int drc = drain_pending();
                if (drc == -2) return {prev_rx, prev_tx, true, std::move(fatal_detail)};
                if (drc == -1) return {prev_rx, prev_tx, false, {}};
                if (uring_rx) {
                    auto n = uring_rx->poll_events(uring_pending, 0, 0);
                    if (!n) disable_uring_rx();
                    else { uring_head = 0; uring_tail = *n; if (drain_pending() == -2) return {prev_rx, prev_tx, true, std::move(fatal_detail)}; }
                }
                if (uring_rx) return {prev_rx, prev_tx, false, {}};
            }
#endif
            if (fd_pump) {
                auto out = detail::summarize_step(fd_pump->step(validator, ctx));
#if defined(NEXUS_ENABLE_IO_URING)
                out.input_delivered = out.input_delivered || prev_rx;
                out.output_delivered = out.output_delivered || prev_tx;
#endif
                return out;
            }
            return {};
        }

        [[nodiscard]] auto check_policy_health() -> bool {
            if (default_policy && !default_policy->check()) return false;
            if (network_owner && !network_owner->healthy()) return false;
            return true;
        }

        auto release(std::string& error_out, bool& had_error) noexcept -> void {
            bridge_pump.reset(); bridge.reset();
            using Clock = std::chrono::steady_clock;
#if defined(NEXUS_ENABLE_IO_URING)
            disable_uring_rx();
#endif
            fd_pump.reset();
            if (default_policy) {
                (void)default_policy->stop(Clock::now() + std::chrono::seconds(3));
                if (!default_policy->drained()) { error_out = "TUN strict-route cleanup could not be verified"; had_error = true; }
                default_policy.reset();
            }
            if (lease) { (void)lease->stop(Clock::now() + std::chrono::seconds(3)); lease.reset(); }
            if (platform_tun) { platform_tun->close(); platform_tun.reset(); }
            if (network_owner) { if (!network_owner->stop() && !had_error) { error_out = "TUN strict-route cleanup could not be verified"; had_error = true; } network_owner.reset(); }
        }
    };
}
