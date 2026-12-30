module;
#include "../../include/nexus/protocol_plugin.h"
#ifndef NEXUS_PROTOCOL_MODULES
extern "C" const nx_protocol_v3* nx_builtin_snell(void);
#endif
module relay;
import std;
import config;
#ifdef NEXUS_PROTOCOL_MODULES
import relay.module_loader;
#endif

namespace relay {
    namespace {
        auto snell_descriptor() -> std::expected<nx_protocol_v3 const*, std::string> const& {
            static auto const api = []() -> std::expected<nx_protocol_v3 const*, std::string> {
#ifdef NEXUS_PROTOCOL_MODULES
                auto const& entry = module_descriptor<"snell">();
                if (!entry) return std::unexpected(entry.error());
                auto p = *entry;
#else
                auto p = nx_builtin_snell();
#endif
                constexpr auto required = NX_FILTER_CODEC | NX_OUTBOUND | NX_INBOUND;
                if (!p || p->version != NX_PROTOCOL_ABI ||
                    !nx_protocol_v3_has(p, offsetof(nx_protocol_v3, filter), sizeof(p->filter)) ||
                    (p->capabilities & required) != required || !nx_snell_planner(p->filter) || !nx_snell_wire(p->filter) ||
                    std::string_view(p->filter->name) != "snell")
                    return std::unexpected("invalid Snell transport ABI");
                return p;
            }();
            return api;
        }

        bool valid_text(std::string const& value) { return !value.contains('\0'); }
        bool valid_paths(auto const& cfg) {
            return valid_text(cfg.psk_file) && (!cfg.user_file || valid_text(*cfg.user_file));
        }

        auto options(auto const& cfg, std::uint32_t direction) -> nx_snell_options {
            nx_snell_options o{};
            o.version = NX_SNELL_PLAN_ABI;
            o.size = sizeof(o);
            o.direction = direction;
            o.wire_version = cfg.version;
            o.framing = cfg.version == 6 ? NX_SNELL_SHAPED + std::to_underlying(cfg.mode) : NX_SNELL_LEGACY;
            o.obfs = std::to_underlying(cfg.obfs_mode);
            o.psk_file = cfg.psk_file.c_str();
            o.user_file = cfg.user_file ? cfg.user_file->c_str() : nullptr;
            return o;
        }

        auto prepare(nx_snell_options const& o) -> std::expected<nx_snell_plan, std::string> {
            auto const& api = snell_descriptor();
            if (!api) return std::unexpected(api.error());
            // Zero denotes a valid legacy mode or unlimited cache. Detect unwritten fields.
            nx_snell_plan plan{NX_SNELL_PLAN_ABI, sizeof(plan), UINT32_MAX, UINT32_MAX, UINT32_MAX, UINT32_MAX, {0, 0}};
            if (auto error = (*api)->filter->prepare_snell(&o, &plan)) return std::unexpected(error);
            if (!nx_snell_plan_valid(&o, &plan) ||
                (o.direction == NX_OUTBOUND && (o.wire_version == 5 || plan.replay_capacity)) ||
                (o.direction == NX_INBOUND && (o.wire_version == 4 || (!o.has_capacity && !plan.replay_capacity))))
                return std::unexpected("invalid Snell transport plan");
            return plan;
        }
    }

#ifndef NEXUS_PROTOCOL_MODULES
    extern "C" const nx_resource_v1 nx_snell_resource;
#endif
    auto create_snell_replay_registry() -> std::shared_ptr<SnellReplayRegistry> {
#ifdef NEXUS_PROTOCOL_MODULES
        auto const& api = snell_descriptor();
        if (!api) return {};
        auto* factory = nx_protocol_resource(*api, NX_RESOURCE_LISTENERS);
        if (!factory) return {};
#else
        auto* factory = &nx_snell_resource;
#endif
        auto* registry = static_cast<SnellReplayRegistry*>(factory->create());
        if (!registry) return {};
        return std::shared_ptr<SnellReplayRegistry>(registry, factory->destroy);
    }

    auto nx_snell_bind(nx_snell_options const&, nx_snell_plan const&, TcpSocketOptions const&)
        -> std::expected<TunnelFactory, std::string>;
    auto nx_snell_bind_inbound(nx_snell_options const&, nx_snell_plan const&, void*)
        -> std::expected<InboundFactory, std::string>;

    auto make_snell_factory(config::SnellOutbound const& cfg) -> std::expected<TunnelFactory, std::string> {
        if (!valid_paths(cfg) || !valid_text(cfg.host) || !valid_text(cfg.obfs_host) ||
            !valid_text(cfg.obfs_uri) || !cfg.tcp_options.valid()) return std::unexpected("invalid Snell dial options");
        auto o = options(cfg, NX_OUTBOUND);
        o.host = cfg.host.c_str();
        o.port = cfg.port;
        o.obfs_host = cfg.obfs_host.c_str();
        o.obfs_uri = cfg.obfs_uri.c_str();
        o.timeout_ms = cfg.connect_timeout_ms;
        o.reuse = cfg.reuse;
        o.fast_open = cfg.tcp_fast_open.value_or(false);
        o.has_bootstrap = cfg.bootstrap_index.has_value();
        o.bootstrap = cfg.bootstrap_index.value_or(0);
        auto plan = prepare(o);
        if (!plan) return std::unexpected(plan.error());
#ifdef NEXUS_PROTOCOL_MODULES
        static auto const fn = module_entry<decltype(nx_snell_bind), "snell">("nx_snell_bind");
        if (!fn) return std::unexpected(fn.error());
        return (*fn)(o, *plan, cfg.tcp_options);
#else
        return nx_snell_bind(o, *plan, cfg.tcp_options);
#endif
    }

    auto make_snell_inbound_factory(config::SnellInbound const& cfg, SnellReplayRegistry* registry)
        -> std::expected<InboundFactory, std::string> {
        if (!registry) return std::unexpected("Snell replay registry is required");
        if (!valid_paths(cfg)) return std::unexpected("invalid Snell credential path");
        auto o = options(cfg, NX_INBOUND);
        std::vector<nx_snell_user> users;
        users.reserve(cfg.users.size());
        for (auto const& u : cfg.users) {
            if (!valid_text(u.name) || !valid_text(u.user_file)) return std::unexpected("invalid Snell user");
            users.push_back({u.name.c_str(), u.user_file.c_str()});
        }
        o.users = users.data();
        o.user_count = users.size();
        o.replay_seconds = cfg.replay_window_seconds;
        o.has_capacity = cfg.replay_cache_capacity.has_value();
        o.capacity = cfg.replay_cache_capacity.value_or(0);
        auto plan = prepare(o);
        if (!plan) return std::unexpected(plan.error());
#ifdef NEXUS_PROTOCOL_MODULES
        static auto const fn = module_entry<decltype(nx_snell_bind_inbound), "snell">("nx_snell_bind_inbound");
        if (!fn) return std::unexpected(fn.error());
        return (*fn)(o, *plan, registry);
#else
        return nx_snell_bind_inbound(o, *plan, registry);
#endif
    }
}
