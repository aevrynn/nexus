module;
#include "../../../include/nexus/protocol_control.h"
#include "../../../include/nexus/protocol_services.h"
export module cli.validate_config;
import std;
import cli.protocol_requirements;
#ifdef MCPP_FEATURE_CONTROL_HTTP_SERVICE
import control_api.plugin_routes;
#endif
#ifdef MCPP_FEATURE_SERVICE_LISTENER
import cli.svc_listener_state;
#endif
import cli.route_files;
import cli.mesh_outbound;
import config;
import relay;
import relay.plugin;
#if defined(MCPP_FEATURE_QUIC_APPLICATION_CLI) || defined(MCPP_FEATURE_TUIC_CLIENT) || defined(MCPP_FEATURE_HY2_CLIENT) || defined(NEXUS_QUIC_APPLICATION_OUTBOUND)
import relay.quic_application_profile;
#endif
#ifdef MCPP_FEATURE_IP_LISTENER
import relay.endpoints.ip_listener;
#endif
#if defined(MCPP_FEATURE_MASQUE_CLI) || defined(MCPP_FEATURE_MASQUE_OUTBOUND)
import relay.http3_datagrams.binding;
#endif

namespace cli {
    auto prepare_quic_applications(config::Config const& cfg) -> std::expected<void, std::string> {
        for (auto const& in : cfg.inbounds) if (in.quic_app) {
#ifdef MCPP_FEATURE_QUIC_APPLICATION_CLI
            auto prepared = relay::quic_app::Binding::load(*in.quic_app);
            if (!prepared) return std::unexpected(in.name + " QUIC inbound: " + prepared.error());
#else
            return std::unexpected(in.name + " QUIC application listener unavailable");
#endif
        }
        for (auto const& out : cfg.quic_app_outbounds) {
#if defined(MCPP_FEATURE_TUIC_CLIENT) || defined(MCPP_FEATURE_HY2_CLIENT) || defined(NEXUS_QUIC_APPLICATION_OUTBOUND)
            auto prepared = relay::quic_app::Binding::load(out.config);
            if (!prepared) return std::unexpected(out.name + " QUIC outbound: " + prepared.error());
#else
            return std::unexpected(out.name + " QUIC application outbound unavailable");
#endif
        }
        return {};
    }

    auto prepare_http3_applications(config::Config const& cfg) -> std::expected<void, std::string> {
#if defined(MCPP_FEATURE_MASQUE_CLI) || defined(MCPP_FEATURE_MASQUE_OUTBOUND)
        namespace h3 = relay::http3_datagrams;
#endif
        for (auto const& in : cfg.inbounds) if (in.http3_datagrams) {
#ifdef MCPP_FEATURE_MASQUE_CLI
            auto prepared = h3::Binding::load(*in.http3_datagrams);
            if (!prepared) return std::unexpected(in.name + " HTTP/3 inbound: " + prepared.error());
#else
            return std::unexpected(in.name + " HTTP/3 datagram listener unavailable");
#endif
        }
        for (auto const& out : cfg.http3_datagram_outbounds) {
#ifdef MCPP_FEATURE_MASQUE_OUTBOUND
            auto prepared = h3::Binding::load(out.config.application, h3::Role::outbound);
            if (!prepared) return std::unexpected(out.name + " HTTP/3 outbound: " + prepared.error());
#else
            return std::unexpected(out.name + " HTTP/3 datagram outbound unavailable");
#endif
        }
        for (auto const& ep : cfg.endpoints) {
            if (std::holds_alternative<config::Http3ClientEndpoint>(ep.config)) {
#ifdef MCPP_FEATURE_MASQUE_IP_ENDPOINT
                auto const& client = std::get<config::Http3ClientEndpoint>(ep.config);
                auto prepared = h3::Binding::load(client.application, h3::Role::client);
                if (!prepared) return std::unexpected(ep.name + " HTTP/3 client: " + prepared.error());
#else
                return std::unexpected(ep.name + " HTTP/3 client endpoint unavailable");
#endif
            }
            if (std::holds_alternative<config::Http3ServerEndpoint>(ep.config)) {
#ifdef MCPP_FEATURE_MASQUE_IP_SERVER
                auto const& server = std::get<config::Http3ServerEndpoint>(ep.config);
                auto prepared = h3::Binding::load(server.application, h3::Role::server);
                if (!prepared) return std::unexpected(ep.name + " HTTP/3 server: " + prepared.error());
#else
                return std::unexpected(ep.name + " HTTP/3 server endpoint unavailable");
#endif
            }
        }
        return {};
    }
}

export namespace cli {
    [[nodiscard]] auto validate_native_config(std::string_view input, std::string_view path,
                                               std::string* control_socket = nullptr, bool load_local_plugins = false)
        -> std::expected<void, std::string> {
        auto cfg = config::parse_kdl(input);
        if (!cfg) return std::unexpected(cfg.error());
#ifndef NEXUS_ENABLE_NTP
        if (cfg->ntp) return std::unexpected("NTP is not available in this build");
#endif
        route_config::RuleFileInput rule_input(path,true);
        if (cfg->dns) {
            if (auto loaded=route_config::load_dns_rules(*cfg->dns, rule_input, cfg->state); !loaded) return std::unexpected(loaded.error());
        }
        auto files=route_config::load_route_files(*cfg,rule_input);
        if (!files) return std::unexpected(files.error());
        auto routes=route_config::project_routes(*cfg,std::move(files->ordered));
        for (auto const& in : cfg->inbounds) {
            if (in.type==config::Inbound::http3_datagrams) continue;
            if (auto snap=cli::compile_route_snapshot(*cfg,routes,in.name); !snap) return std::unexpected(snap.error());
        }
        if (load_local_plugins) {
            if (auto ok = require_protocols(*cfg); !ok) return ok;
            if (auto ok = prepare_quic_applications(*cfg); !ok) return ok;
            if (auto ok = prepare_http3_applications(*cfg); !ok) return ok;
            for (auto const& service : cfg->services.plugins) {
                if (!service.control_http.empty()) {
#ifdef MCPP_FEATURE_CONTROL_HTTP_SERVICE
                    if (auto check = control_api::PluginRoutes::validate(service); !check)
                        return std::unexpected(service.name + ": " + check.error());
                    continue;
#else
                    return std::unexpected(service.name + ": control-http-service is unavailable in this build");
#endif
                }
                auto loaded = relay::plugin::load_service(service.spec);
                if (!loaded) return std::unexpected(service.name + ": " + loaded.error());
                auto const& profile = **loaded;
#ifndef MCPP_FEATURE_SERVICE_CONTROL
                if (nx_protocol_control(profile.api))
                    return std::unexpected(service.name + ": service control unavailable in this build");
#endif
                if (auto listener = nx_service_listener(profile.api->service)) {
#ifdef MCPP_FEATURE_SERVICE_LISTENER
                    auto binding = service_listener::Binding::prepare(*listener, profile.configuration);
                    if (!binding) return std::unexpected(service.name + ": " + binding.error());
#else
                    return std::unexpected(service.name + ": service listeners unavailable in this build");
#endif
                }
            }
            relay::plugin::EndpointProfiles profiles;
            // All candidates share the same key-conflict and replay scope,
            // just as when staging a live listener generation.
            relay::plugin::ListenerResources resources;
            std::vector<relay::plugin::Handle> listeners;
            for (auto const& ep : cfg->endpoints) {
                if (ep.is_ip_port()) {
                    auto port = relay::prepare_ip_port(ep, ep.is_system(), &profiles);
                    if (!port) return std::unexpected(ep.name + ": " + port.error());
                    continue;
                }
                if (ep.kind() == config::EndpointKind::ip_listener) {
#ifdef MCPP_FEATURE_IP_LISTENER
                    auto ok = relay::endpoints::validate_ip_listener(std::get<config::IpListenerEndpoint>(ep.config));
                    if (!ok) return std::unexpected(ep.name + ": " + ok.error());
                    continue;
#else
                    return std::unexpected(ep.name + " IP listener unavailable");
#endif
                }
                if (auto mesh = std::get_if<config::MeshEndpoint>(&ep.config); mesh && mesh->exit_parent.empty()) {
                    if (auto ok = mesh_outbound::validate_endpoint(*mesh, ep.name); !ok)
                        return std::unexpected(ep.name + ": " + ok.error());
                }
            }
            for (auto const& in : cfg->inbounds) {
                if (in.type == config::Inbound::socks5 || in.type == config::Inbound::mixed) {
                    if (auto request = relay::plugin::load_proxy_request("module:socks5"); !request)
                        return std::unexpected(in.name + ": " + request.error());
                }
                if (in.http && in.http->plugin) {
                    if (auto ok = relay::validate_http_stream(*in.http); !ok)
                        return std::unexpected(in.name + " HTTP inbound: " + ok.error());
                    continue;
                }
                if (in.admission) {
                    if (!in.plugin) return std::unexpected(in.name + " missing stream plugin");
                    auto loaded = relay::validate_admission(*in.admission, *in.plugin, cfg->workers, resources);
                    if (!loaded) return std::unexpected(in.name + " inbound: " + loaded.error());
                    if (*loaded) listeners.push_back(std::move(*loaded));
                    continue;
                }
                if (!in.plugin) continue;
                if (in.keyed) {
                    if (auto ok = relay::validate_keyed_listener(*in.plugin, *in.keyed); !ok)
                        return std::unexpected(in.name + " inbound: " + ok.error());
                    continue;
                }
                auto loaded = relay::plugin::load(*in.plugin, true, false, false, nullptr, &resources);
                if (!loaded) return std::unexpected(in.name + ": " + loaded.error());
                listeners.push_back(std::move(*loaded));
            }
            relay::plugin::ConfigurationBatch batch;
            for (auto const& out : cfg->tcp_proxy_outbounds) {
                if (!out.config.plugin) continue;
                if (auto ok = relay::validate_tcp_proxy(out.config, cfg->dns.has_value(), batch); !ok)
                    return std::unexpected(out.name + ": " + ok.error());
            }
        }
        if (control_socket) *control_socket = std::move(cfg->control_socket);
        return {};
    }
}
