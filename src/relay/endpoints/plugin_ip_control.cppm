// Local control of a configured userspace IP identity. The packet path,
// worker lifetime and network leases belong to the ordinary IP driver.
module;
#include "../../../include/nexus/protocol_endpoint.h"
module relay:plugin_ip_control;
import std;
import config;
import relay.plugin;
import :types;
import :server_interface;
import :plugin_ip;
import :plugin_ip_network;

namespace relay::endpoints::ip_detail {
    constexpr auto endpoint_actions = std::array{
        std::pair{"reconnect", NX_ENDPOINT_RECONNECT}, std::pair{"login", NX_ENDPOINT_LOGIN},
        std::pair{"logout", NX_ENDPOINT_LOGOUT}, std::pair{"cancel", NX_ENDPOINT_CANCEL},
        std::pair{"select-exit", NX_ENDPOINT_SELECT_EXIT}, std::pair{"ping", NX_ENDPOINT_PING},
        std::pair{"close-idle", NX_ENDPOINT_CLOSE_IDLE}};

    // A disconnected snapshot resets the visible revision to zero. Remember
    // the previous revision to prevent a stale selection after another login.
    auto identity_network(IpIdentity& owner) -> std::optional<MeshNetwork> {
        std::lock_guard lock(owner.mutex);
        if (owner.failure.stop_requested()) return {};
        nx_endpoint_network n{};
        auto rc = owner.api.network(owner.profile->configuration, &n);
        if (!rc) {
            owner.online = false;
            return {};
        }
        auto const& last = owner.last;
        if (rc != 1 || !n.revision || n.revision < last.revision ||
            n.has_ipv4 > 1 || n.has_ipv6 > 1 || (!n.has_ipv4 && !n.has_ipv6) ||
            (n.has_ipv4 && !usable_address(n.ipv4)) || (n.has_ipv6 && !usable_address(n.ipv6))) {
            owner.failure.request_stop();
            return {};
        }
        MeshNetwork next{.revision = n.revision};
        if (n.has_ipv4) next.ipv4 = std::to_array(n.ipv4);
        if (n.has_ipv6) next.ipv6 = std::to_array(n.ipv6);
        if (n.revision == last.revision && (!owner.online || next.ipv4 != last.ipv4 || next.ipv6 != last.ipv6)) {
            owner.failure.request_stop();
            return {};
        }
        owner.online = true;
        owner.last = next;
        return next;
    }

    auto prepare_identity(config::PluginEndpoint const& ep, std::string const& name,
                          plugin::EndpointProfiles* profiles, plugin::Descriptor descriptor = nullptr)
        -> std::expected<IpPortHandle, std::string> {
        if (ep.l3.system || ep.explicit_dial || ep.dns_lease)
            return std::unexpected("system, dial and DNS lease options require an independent IP port");
        if (ep.l3.mtu < 1280 || ep.l3.mtu > 1500)
            return std::unexpected("plugin endpoint MTU must be 1280..1500");

        plugin::Handle parent;
        if (!ep.exit_parent.empty()) {
            if (!profiles) return std::unexpected("missing plugin identity");
            auto it = profiles->find(ep.exit_parent);
            if (it == profiles->end()) return std::unexpected("missing plugin identity");
            parent = it->second;
            descriptor = parent->api;
        }
        auto* control = nx_protocol_endpoint_control(descriptor);
        auto* port = nx_protocol_ip(descriptor);
        if (!control || !port) return std::unexpected("missing plugin endpoint capabilities");

        plugin::Handle profile;
        if (parent) {
            if (!NX_ENDPOINT_CONTROL_HAS(control, derive_exit) || !control->derive_exit)
                return std::unexpected("plugin does not support exit views");
            auto view = std::make_shared<plugin::Profile>(descriptor, nullptr, parent->handshake_capacity, parent->result_capacity);
            auto* cfg = control->derive_exit(parent->configuration, ep.exit_node.data(), ep.exit_node.size());
            if (!cfg || cfg == parent->configuration) return std::unexpected("plugin rejected exit view");
            view->configuration = cfg;
            view->stop_endpoint = parent->stop_endpoint;
            view->parent = std::move(parent);
            profile = std::move(view);
        } else {
            auto loaded = plugin::load_endpoint(descriptor, ep.spec);
            if (!loaded) return std::unexpected(std::move(loaded.error()));
            profile = std::move(*loaded);
        }
        auto identity = std::make_shared<IpIdentity>(std::move(profile), *control, name);
        (void)identity_network(*identity);
        if (identity->failure.stop_requested())
            return std::unexpected("plugin endpoint failed or returned an invalid network");
        if (profiles && ep.exit_parent.empty()) profiles->emplace(name, identity->profile);
        return std::make_shared<IpPort>(IpPort{
            IpBinding{.mtu = ep.l3.mtu}, 0, 0, *port, {}, {nullptr, descriptor->release}, {}, {}, std::move(identity)});
    }

    auto emit_exit(void* context, char const* id, std::size_t size, int selected) noexcept -> int {
        auto& row = *static_cast<EndpointSnapshot*>(context);
        try {
            if (id && size && size <= 253 && config::valid_exit_node({id, size}) &&
                (selected == 0 || (selected == 1 && row.selected_exit.empty()))) {
                row.exits.emplace_back(id, size);
                if (selected) row.selected_exit = row.exits.back();
                return 0;
            }
        } catch (...) {}
        row.reporting_error = true;
        return -1;
    }

    auto identity_snapshot(IpIdentity& owner) -> EndpointSnapshot {
        EndpointSnapshot result;
        result.network = identity_network(owner);
        if (owner.failure.stop_requested()) {
            result.network.reset();
            result.failed = true;
            return result;
        }
        auto* api = &owner.api;
        auto* cfg = owner.profile->configuration;
        auto revision = result.network ? result.network->revision : 0;
        if (NX_ENDPOINT_CONTROL_HAS(api, status) && api->status) {
            nx_endpoint_status data{NX_STATUS_ABI, sizeof(nx_endpoint_status), 0, 0, 0};
            auto rc = api->status(cfg, revision, &data);
            if (rc == 1 && data.version == NX_STATUS_ABI && data.size == sizeof(data)) {
                if (data.flags & NX_STATUS_LATENCY) result.latency_ms = data.latency_ms;
                if (data.flags & NX_STATUS_PEERS) result.peers = data.peers;
                result.pending = (data.flags & NX_STATUS_PENDING) != 0;
                result.needs_login = (data.flags & NX_STATUS_NEEDS_LOGIN) != 0;
            } else result.reporting_error = rc != 0;
        }
        if (NX_ENDPOINT_CONTROL_HAS(api, exits) && api->exits) {
            int rc = api->exits(cfg, revision, emit_exit, &result);
            if (rc != 1 || result.reporting_error) {
                result.reporting_error |= rc != 0;
                result.exits.clear();
                result.selected_exit.clear();
            }
        }
        return result;
    }

    auto identity_monitor(std::shared_ptr<IpIdentity> const& identity) -> EndpointMonitor {
        EndpointMonitor monitor{identity->name, [identity] { return identity_snapshot(*identity); }};
        auto* api = &identity->api;
        if (!NX_ENDPOINT_CONTROL_HAS(api, actions) || !api->actions) return monitor;
        for (auto [label, bit] : endpoint_actions)
            if (api->actions & bit) monitor.actions.emplace_back(label);
        monitor.command = [identity](std::string_view action, std::uint64_t revision, std::string_view target)
            -> std::expected<void, std::string> {
            auto const& control = identity->api;
            for (auto [label, bit] : endpoint_actions) {
                if (!(bit & control.actions) || action != label) continue;
                auto network = identity_network(*identity);
                if (identity->failure.stop_requested()) return std::unexpected("endpoint-failed");
                if (revision != (network ? network->revision : 0)) return std::unexpected("stale-network");
                bool targeted = bit & (NX_ENDPOINT_SELECT_EXIT | NX_ENDPOINT_PING);
                if (targeted ? !config::valid_exit_node(target) : !target.empty())
                    return std::unexpected("invalid-target");
                auto rc = control.command(identity->profile->configuration, bit, revision,
                                          targeted ? target.data() : nullptr, target.size());
                switch (rc) {
                case NX_ACTION_ACCEPTED: return {};
                case NX_ACTION_BUSY: return std::unexpected("endpoint-busy");
                case NX_ACTION_STALE: return std::unexpected("stale-network");
                case NX_ACTION_UNAVAILABLE: return std::unexpected("action-unavailable");
                default: return std::unexpected("endpoint-action-failed");
                }
            }
            return std::unexpected("action-unavailable");
        };
        return monitor;
    }
}
