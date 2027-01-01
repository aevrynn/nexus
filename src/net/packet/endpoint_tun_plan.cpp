// Portable route-plan builder, validation, and factory dispatch for EndpointSystemTunDevice.
module packet.endpoint_tun;
import std;
import containers.flat_hash_set;
import platform.ip_address;

namespace packet {
    namespace {
        std::atomic<endpoint_tun_detail::PortOverrideFn> g_test_port_factory{nullptr};

        auto parse_endpoint_address_cidr(std::string_view text) -> std::optional<TunCidr> {
            if (text.contains('/')) return parse_tun_cidr(text, false);
            auto ip = platform::parse_ip_address(text);
            if (!ip) return std::nullopt;
            TunCidr out{.family = static_cast<std::uint8_t>(ip->size == 4 ? 4 : 6), .address = ip->bytes,
                        .prefix = static_cast<std::uint8_t>(ip->size == 4 ? 32 : 128)};
            if (out.family == 4) std::fill(out.address.begin() + 4, out.address.end(), 0);
            return out;
        }
    }

    auto valid_endpoint_tun_name(std::string_view name) noexcept -> bool {
        if (name.empty()) return true;
        if (name.size() > 15 || name == "." || name == "..") return false;
        return std::ranges::all_of(name, [](unsigned char c) noexcept {
            return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                   (c >= '0' && c <= '9') || c == '_' || c == '-' || c == '.';
        });
    }

    auto build_endpoint_tun_route_plan(EndpointTunConfig const& cfg)
        -> std::expected<TunRoutePlan, std::string> {
        if (!valid_endpoint_tun_name(cfg.interface_name))
            return std::unexpected("invalid endpoint TUN interface-name");
        if (cfg.mtu < 68 || cfg.mtu > 65535)
            return std::unexpected("endpoint TUN MTU must be between 68 and 65535");
        if (cfg.addresses.empty())
            return std::unexpected("endpoint TUN configuration requires at least one local address");

        TunRoutePlan plan{.mtu = cfg.mtu};
        bool has_v4 = false, has_v6 = false;
        for (auto const& raw : cfg.addresses) {
            auto parsed = parse_endpoint_address_cidr(raw);
            if (!parsed) return std::unexpected("invalid endpoint TUN address: " + raw);
            if (!std::ranges::contains(plan.addresses, *parsed)) plan.addresses.push_back(*parsed);
            if (parsed->family == 4) has_v4 = true;
            else has_v6 = true;
        }
        if (has_v6 && cfg.mtu < 1280)
            return std::unexpected("IPv6 TUN requires MTU >= 1280");

        auto family_enabled = [&](std::uint8_t fam) noexcept {
            return (fam == 4 && has_v4) || (fam == 6 && has_v6);
        };
        containers::FlatHashSet<TunCidr, TunCidrHash> seen_exc, seen_rt;
        seen_exc.reserve(cfg.exclude_routes.size() + cfg.optional_exclude_routes.size() +
                         cfg.lan_bypass_routes.size() + (cfg.exclude_private ? 7 : 0));
        auto push_exc = [&](TunCidr const& c) {
            if (seen_exc.insert(c).second) plan.excludes.push_back(c);
        };
        for (auto const& raw : cfg.exclude_routes) {
            auto parsed = parse_endpoint_address_cidr(raw);
            if (!parsed) return std::unexpected("invalid endpoint exclude route CIDR: " + raw);
            if (family_enabled(parsed->family)) push_exc(mask_tun_cidr(*parsed));
        }
        if (cfg.exclude_private) {
            constexpr std::array private_cidrs{
                TunCidr{4, {10}, 8}, TunCidr{4, {172, 16}, 12},
                TunCidr{4, {192, 168}, 16}, TunCidr{4, {100, 64}, 10},
                TunCidr{4, {169, 254}, 16}, TunCidr{6, {0xfc}, 7},
                TunCidr{6, {0xfe, 0x80}, 10}
            };
            for (auto const& exc : private_cidrs)
                if (family_enabled(exc.family)) push_exc(exc);
        }

        auto push_opt = [&](std::string_view raw, std::string_view err_prefix) -> std::expected<void, std::string> {
            auto parsed = parse_endpoint_address_cidr(raw);
            if (!parsed) return std::unexpected(std::string(err_prefix) + std::string(raw));
            auto masked = mask_tun_cidr(*parsed);
            if (family_enabled(masked.family) && seen_exc.insert(masked).second)
                plan.optional_excludes.push_back(masked);
            return {};
        };
        for (auto const& raw : cfg.optional_exclude_routes)
            if (auto r = push_opt(raw, "invalid endpoint optional exclude route CIDR: "); !r) return std::unexpected(r.error());
        for (auto const& raw : cfg.lan_bypass_routes)
            if (auto r = push_opt(raw, "invalid endpoint LAN bypass route CIDR: "); !r) return std::unexpected(r.error());

        if (cfg.include_routes.empty() && !cfg.auto_route) return plan;
        // Hard exclusions cover narrower routes. Optional ones only suppress
        // an exact inclusion. Auto capture emits /1s and excludes cannot be
        // /0, so an optional bypass covering one of those is an exact match.
        TunPrefixIndex const hard_exc_index(plan.excludes);
        auto emit_include = [&](TunCidr const& candidate) {
            if (!hard_exc_index.covers(candidate) && !seen_exc.contains(candidate) && seen_rt.insert(candidate).second)
                plan.routes.push_back(candidate);
        };
        for (auto const& raw : cfg.include_routes) {
            auto parsed = parse_tun_cidr(raw, true);
            if (!parsed) return std::unexpected("invalid endpoint include route CIDR: " + raw);
            if (!family_enabled(parsed->family)) continue;
            if (parsed->prefix == 0) {
                emit_include(TunCidr{parsed->family, {0}, 1});
                emit_include(TunCidr{parsed->family, {0x80}, 1});
            } else {
                emit_include(mask_tun_cidr(*parsed));
            }
        }
        if (cfg.auto_route) {
            if (has_v4) {
                emit_include(TunCidr{4, {0}, 1});
                emit_include(TunCidr{4, {0x80}, 1});
            }
            if (has_v6) {
                emit_include(TunCidr{6, {0}, 1});
                emit_include(TunCidr{6, {0x80}, 1});
            }
        }
        return plan;
    }

    auto EndpointSystemTunDevice::open(EndpointTunConfig cfg, bool* cleanup_drained_out, TunRoutePlan* applied_plan)
        -> std::expected<EndpointTunPort, std::string> {
        if (cleanup_drained_out) *cleanup_drained_out = true;
        auto* factory = g_test_port_factory.load(std::memory_order_acquire);
        if (factory && !applied_plan) return factory(cfg);
        auto plan = build_endpoint_tun_route_plan(cfg);
        if (!plan) return std::unexpected(plan.error());
        if (factory) {
            auto port = factory(cfg);
            if (port) *applied_plan = std::move(*plan);
            return port;
        }
        // Allocate the owner and transfer configuration before installing any
        // routes. Once the backend commits, only non-throwing moves remain.
        auto port = std::unique_ptr<EndpointSystemTunDevice>(new EndpointSystemTunDevice(std::move(cfg)));
        auto backend = endpoint_tun_detail::open_platform_backend(port->config_, *plan, cleanup_drained_out);
        if (!backend) return std::unexpected(backend.error());
        port->backend_ = std::move(*backend);
        if (applied_plan) *applied_plan = std::move(*plan);
        return EndpointTunPort(std::move(port));
    }

    auto EndpointSystemTunDevice::reconfigure(EndpointTunConfig cfg, TunRoutePlan* applied_plan)
        -> std::expected<void, std::string> {
        if (!backend_ || !backend_->healthy()) return std::unexpected("endpoint TUN device is closed or unhealthy");
        bool const refresh = !config_valid_ || backend_->needs_reconfigure_when_unchanged() || cfg != config_;
        if (!refresh && !applied_plan) return {};
        auto plan = build_endpoint_tun_route_plan(cfg);
        if (!plan) return std::unexpected(plan.error());
        if (refresh) {
            if (auto ok = backend_->reconfigure(cfg, *plan); !ok) {
                config_valid_ = false;
                return std::unexpected(ok.error());
            }
            config_ = std::move(cfg);
            config_valid_ = true;
        }
        if (applied_plan) *applied_plan = std::move(*plan);
        return {};
    }

    namespace endpoint_tun_detail {
        ScopedTestPortFactory::ScopedTestPortFactory(PortOverrideFn fn) noexcept
            : prev_(g_test_port_factory.exchange(fn, std::memory_order_acq_rel)) {}
        ScopedTestPortFactory::~ScopedTestPortFactory() {
            g_test_port_factory.store(prev_, std::memory_order_release);
        }
    }
}
