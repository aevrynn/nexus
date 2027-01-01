// Prepare an immutable endpoint once. Registration and TUN activation only
// attach an executor and a packet sink to a prepared port.
module;
#include "../../../include/nexus/protocol_endpoint.h"
module relay;
import std;
import config;
import corosio;
import proxy.v4;
import platform.socket_options;
import relay.module_loader;
import relay.plugin;
import relay.plugin_keys;
import relay.plugin_options;
import relay.endpoints.vpn_dns_registry;
#ifdef MCPP_FEATURE_TLS_DIAL
import crypto;
import tls.profiles;
#endif
#ifdef MCPP_FEATURE_IP_TLS_MEMORY
import relay.endpoints.ip_tls_memory;
#endif
import :plugin_ip;
import :plugin_ip_control;
import :plugin_ip_driver;
import :plugin_ip_channel;
import :plugin_ip_io;
import :plugin_ip_network;
import :l3_tunnel;
import :raw_l3_runner;

namespace relay::endpoints::ip_detail {
    using Prepared = std::expected<IpPortHandle, std::string>;

    struct Profile {
        IpPortHandle config;
        WorkerEpoch hosts_epoch{};
        std::mutex mutex;
        std::map<io::io_context*, std::shared_ptr<Host>> hosts;
        std::map<io::io_context*, OutboundContext> environments;
        std::vector<std::pair<io::io_context*, std::shared_ptr<Host>>> retired;
        std::set<io::io_context*> stopped_contexts;

        explicit Profile(IpPortHandle port) : config(std::move(port)) {}

        auto snapshot() -> EndpointSnapshot {
            EndpointSnapshot result;
            if (!config->peers.empty()) result.peers = static_cast<std::uint32_t>(config->peers.size());
            std::lock_guard lock(mutex);
            for (auto const& [_, host] : hosts) {
                auto network = host->snapshot.load(std::memory_order_acquire);
                if (network && (!result.network || network->revision > result.network->revision))
                    result.network = *network;
            }
            return result;
        }

        auto tunnel(Session& session, io::io_context& ctx, bool local, TcpSocketOptions const& options,
                    TunnelFactory const* via) -> pro::proxy<TunnelFacade> {
            if (config->identity && config->identity->failure.stop_requested()) return {};
            auto h = l3_detail::get_or_create_l3_host<Host>(*this, ctx, [&] {
                auto host = std::make_shared<Host>(ctx, config, options, via, WorkerEpoch::next_id());
                if (auto it = environments.find(&ctx); it != environments.end())
                    host->environment.emplace(it->second);
                return host;
            });
            if (!h) return {};
            return pro::make_proxy<TunnelFacade, l3_detail::L3Tunnel>(
                session, std::move(h), config->binding.timeout_ms, local);
        }
    };

    auto prepare(nx_protocol_v4 const* api, nx_ip_port_v1 const* port, config::PluginSpec const& spec,
                 IpBinding binding, bool system, bool system_options) -> Prepared {
        if (!nx_ip_port_valid(port) || !api->release || !(api->capabilities & NX_ENDPOINT))
            return std::unexpected("invalid IP port ABI");
        if (!binding.options.valid() || !binding.timeout_ms || binding.timeout_ms > 3600000)
            return std::unexpected("invalid IP port socket options or timeout");
        if (!spec.structured_options && !spec.options.empty()) return std::unexpected("IP port requires structured options");
        plugin::Options options;
        if (auto assigned = options.assign(spec); !assigned) return std::unexpected(std::move(assigned.error()));

        std::uint32_t flags = (binding.detour ? NX_IP_DETOUR : 0u) | (system ? NX_IP_SYSTEM : 0u);
        if (binding.memory_tls) flags |= NX_IP_HAS_MEMORY_TLS;
        std::optional<std::array<std::uint8_t, 32>> certificate;
#ifdef MCPP_FEATURE_TLS_DIAL
        if (binding.tls_profile) {
            flags |= NX_IP_HAS_TLS;
            if (auto const& identity = binding.tls_profile->client_credential()) {
                auto digest = crypto::digest(crypto::Hash::sha256, identity->certificate());
                if (!digest || digest->size() != 32) return std::unexpected("client certificate digest unavailable");
                std::ranges::copy(*digest, certificate.emplace().begin());
                flags |= NX_IP_HAS_CLIENT_CERT;
            }
        }
#endif
        // A system interface may also be exposed as a userspace outbound.
        // Its profile still accepts system route hints on both attachments.
        auto* cfg = port->prepare(plugin::key_services(), options.get(), flags | (system_options ? NX_IP_SYSTEM : 0u));
        if (!cfg) {
            auto field = options.error();
            return std::unexpected(field.empty() ? "IP port rejected configuration" : "invalid IP port option " + field);
        }
        std::unique_ptr<void, decltype(api->release)> object(cfg, api->release);
        std::span<nx_destination const> peers;
        if (auto udp = port->udp) {
            nx_destination const* items = nullptr;
            auto count = udp->destinations(cfg, &items);
            if (!count || !valid_array(items, count) || (binding.detour && count != 1))
                return std::unexpected("invalid UDP destination list or detour");
            peers = {items, count};
            for (auto const& d : peers)
                if (d.network != NX_UDP || !destination(d, binding.bootstrap))
                    return std::unexpected("invalid UDP destination");
        }
        auto generation = system ? kSystemVpnDnsGeneration : current_vpn_dns_config_generation();
        return std::make_shared<IpPort>(IpPort{
            std::move(binding), generation, flags, *port, std::move(object), peers, certificate, {}});
    }

#ifdef MCPP_FEATURE_TLS_DIAL
    auto bind_tls(IpBinding& binding, plugin::TlsSettings const& settings, std::optional<std::string> const& cert,
                  std::optional<std::string> const& key) -> std::expected<void, std::string> {
        if (bool(cert) != bool(key)) return std::unexpected("client-cert-file and client-key-file must be supplied together");
        auto profile = plugin::load_tls(settings);
        if (!profile) return std::unexpected(std::move(profile.error()));
        if (cert) {
            auto credential = tls::load_client_credential(*cert, *key);
            if (!credential) return std::unexpected(std::move(credential.error()));
            profile->set_client_credential(tls::make_shared_client_credential(std::move(*credential)));
        }
        binding.tls_profile = std::make_shared<tls::ShapedClientProfile>(std::move(*profile));
#ifdef MCPP_FEATURE_IP_TLS_MEMORY
        binding.memory_tls = make_memory_tls(binding.tls_profile);
#endif
        return {};
    }
#endif

    // The descriptor source, name and native spelling have no effect on
    // protocol selection after binding. The module consumes its own KDL.
    template<class Endpoint>
    auto bind_ip_endpoint(Endpoint const& ep, std::string const& name, VpnDnsKind kind, bool system,
                          plugin::EndpointProfiles* identities = nullptr) -> Prepared {
        constexpr bool external = std::same_as<Endpoint, config::PluginEndpoint>;
        if constexpr (external) {
            if (!ep.exit_parent.empty()) return prepare_identity(ep, name, identities);
        }
        auto const& spec = [&]() -> config::PluginSpec const& {
            if constexpr (external) return ep.spec;
            else return ep.application;
        }();
        auto descriptor = plugin_descriptor(spec.library, spec.protocol, NX_ENDPOINT);
        if (!descriptor) return std::unexpected(std::move(descriptor.error()));
        auto* api = *descriptor;
        auto* port = nx_protocol_ip(api);
        if constexpr (external) {
            if (nx_protocol_endpoint_control(api)) return prepare_identity(ep, name, identities, api);
            if (!ep.exit_node.empty()) return std::unexpected("IP port has no exit view");
        }
        auto detour = ep.detour_index;
        if (spec.host) {
            if (spec.host->quic || spec.host->server || !spec.host->password_file.empty() || !spec.host->key_files.empty())
                return std::unexpected("unsupported IP port host capabilities");
            if (!spec.host->outbound.empty()) {
                if (detour || !spec.host->index) return std::unexpected("invalid IP port host-stream");
                detour = spec.host->index;
            }
        }
        if (detour && (*detour == 1 || ep.tcp_options.configured()))
            return std::unexpected("invalid IP port detour or physical socket settings");
        IpBinding binding{.options = ep.tcp_options, .bootstrap = ep.bootstrap_index,
            .timeout_ms = ep.connect_timeout_ms, .detour = detour.value_or(0) >= 2,
            .dns_tag = name, .dns_kind = kind};
        if constexpr (external) {
            binding.monitor = true;
            if (ep.explicit_mtu) binding.mtu = ep.l3.mtu;
            if (spec.host && spec.host->tls) {
#ifdef MCPP_FEATURE_TLS_DIAL
                auto r = bind_tls(binding, plugin::TlsSettings{*spec.host->tls}, ep.client_cert_file, ep.client_key_file);
                if (!r) return std::unexpected("host-tls: " + r.error());
#else
                return std::unexpected("host-tls unavailable for IP ports in this build");
#endif
            }
        } else if constexpr (std::same_as<Endpoint, config::TlsIpEndpoint>) {
#ifdef MCPP_FEATURE_TLS_DIAL
            plugin::TlsSettings settings(ep);
            if (settings.server_name.empty()) settings.server_name = ep.host;
            if (auto r = bind_tls(binding, settings, ep.client_cert_file, ep.client_key_file); !r)
                return std::unexpected("tls: " + r.error());
#else
            return std::unexpected("TLS unavailable for IP ports in this build");
#endif
        } else binding.mtu = ep.l3.mtu;
        return prepare(api, port, spec, std::move(binding), system, ep.l3.system);
    }
}

namespace relay {
    auto prepare_ip_port(config::NamedEndpoint const& ep, bool system, plugin::EndpointProfiles* identities)
        -> std::expected<IpPortHandle, std::string> {
        using endpoints::VpnDnsKind;
        using endpoints::ip_detail::bind_ip_endpoint;
        if (system && !ep.is_system()) return std::unexpected("expected a system IP endpoint");
        switch (ep.kind()) {
        case config::EndpointKind::plugin:
            return bind_ip_endpoint(std::get<config::PluginEndpoint>(ep.config), ep.name, VpnDnsKind::plugin, system, identities);
#ifdef NEXUS_ENABLE_WIREGUARD
        case config::EndpointKind::datagram_ip:
            return bind_ip_endpoint(std::get<config::WireGuardEndpoint>(ep.config), ep.name, VpnDnsKind::plugin, system);
#endif
#if defined(NEXUS_ENABLE_OPENVPN) || defined(NEXUS_ENABLE_OPENCONNECT)
        case config::EndpointKind::tls_ip: {
            auto const& client = std::get<config::TlsIpEndpoint>(ep.config);
            auto source = client.dns_kind();
#ifdef NEXUS_ENABLE_OPENVPN
            if (source == config::DnsServerKind::openvpn)
                return bind_ip_endpoint(client, ep.name, VpnDnsKind::openvpn, system);
#endif
#ifdef NEXUS_ENABLE_OPENCONNECT
            if (source == config::DnsServerKind::openconnect)
                return bind_ip_endpoint(client, ep.name, VpnDnsKind::openconnect, system);
#endif
            return std::unexpected("TLS IP endpoint unavailable in this build");
        }
#endif
        default: return std::unexpected("IP endpoint unavailable in this build");
        }
    }
}

namespace relay::endpoints {
    auto make_ip_factory(IpPortHandle config, EndpointMonitor& monitor) -> std::expected<TunnelFactory, std::string> {
        auto profile = std::make_shared<ip_detail::Profile>(std::move(config));
        auto const& binding = profile->config->binding;
        TunnelFactory result{
            [profile](Session& s, io::io_context& ctx, bool local, TcpSocketOptions const* direct)
                -> pro::proxy<TunnelFacade> {
                return profile->tunnel(s, ctx, local, direct ? *direct : profile->config->binding.options, nullptr);
            },
            binding.timeout_ms,
            [profile](Session& s, io::io_context& ctx, TunnelFactory const& via, bool local) {
                return profile->tunnel(s, ctx, local, {}, &via);
            },
            std::nullopt, binding.options.configured()};
        result.pinned_egress = PinnedEgress::from(binding.options.binding);
        l3_detail::attach_l3_factory_lifecycle(result, profile);
        if (auto const& identity = profile->config->identity) {
            monitor = ip_detail::identity_monitor(identity);
            result.plugin_profile = identity->profile->parent ? identity->profile->parent : identity->profile;
            result.self_detour = true;
            return result;
        }
        result.start_context = [profile](OutboundContext const& environment, TunnelFactory const*, bool) {
            std::lock_guard lock(profile->mutex);
            return profile->environments.try_emplace(&environment.context, environment).second;
        };
        if (binding.monitor)
            monitor = EndpointMonitor{binding.dns_tag, [profile] { return profile->snapshot(); }};
        return result;
    }

    auto make_ip_raw(IpPortHandle config, RawL3Callbacks callbacks) -> std::expected<RawL3Session, std::string> {
        if (!config || !config->system()) return std::unexpected("invalid system IP port");
        return RawL3Session(std::make_unique<raw_l3_detail::RawL3Runner>(std::move(config), std::move(callbacks)));
    }
}
