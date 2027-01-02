module;
#include "../../../include/nexus/protocol_ip_listener.h"
#include "../../../include/nexus/protocol_tls_memory.h"
module relay.endpoints.ip_listener;
import std;
import platform.wall_clock;
import config.endpoint_types;
import platform.ip_address;
import corosio;
import relay.module_loader;
import relay.plugin_keys;
import relay.plugin_options;
import relay.endpoints.ip_tls_memory;
import tls.profiles;
import tls.mtls;
import tls.certificate_trust;

namespace relay::endpoints {
    namespace {
        auto listen_address(config::IpListenerEndpoint const& cfg) -> std::expected<corosio::endpoint, std::string> {
            auto bytes = cfg.listen_address;
            bool v6 = cfg.listen_ipv6;
            if (std::ranges::all_of(bytes, [](auto b) { return !b; }) && !cfg.listen_host.empty()) {
                auto parsed = platform::parse_ip_address(cfg.listen_host);
                if (!parsed) return std::unexpected("invalid IP listener address");
                bytes = parsed->bytes;
                v6 = parsed->size == 16;
            }
            if (v6) return corosio::endpoint(corosio::ipv6_address(bytes), cfg.listen_port);
            corosio::ipv4_address::bytes_type addr{};
            std::copy_n(bytes.begin(), 4, addr.begin());
            return corosio::endpoint(corosio::ipv4_address(addr), cfg.listen_port);
        }

        auto listener_tls(config::IpListenerEndpoint const& cfg)
            -> std::expected<std::shared_ptr<nx_tls_memory_v1 const>, std::string> {
            if (cfg.certificate_file.empty() && cfg.private_key_file.empty()) return {};
            auto credential = tls::load_server_credential(cfg.certificate_file, cfg.private_key_file);
            if (!credential) return std::unexpected(credential.error());
            tls::ServerClientAuthConfig auth;
            if (cfg.verify_client_certificate != config::ClientCertVerify::none) {
                if (cfg.client_ca_file.empty()) return std::unexpected("client-ca-file required for client verification");
                auto ca = tls::load_shared_trust_bundle(cfg.client_ca_file);
                if (!ca) return std::unexpected("unable to load client-ca-file");
                auth.mode = cfg.verify_client_certificate == config::ClientCertVerify::require
                    ? tls::ClientCertMode::require : tls::ClientCertMode::optional;
                auth.client_ca_anchors = std::move(*ca);
                auth.advertise_ca_names = true;
                if (!auth.valid()) return std::unexpected("invalid TLS client authentication options");
            }
            return make_memory_tls(std::move(*credential), std::move(auth));
        }
    }

    static auto bind_listener(config::IpListenerEndpoint const& cfg, std::shared_ptr<platform::WallClock> const& clock = {})
        -> std::expected<IpListenerBinding, std::string> {
        auto const& spec = cfg.application;
        auto module = plugin_descriptor(spec.library, spec.protocol, NX_ENDPOINT);
        if (!module) return std::unexpected(module.error());
        auto* api = *module;
        auto* port = nx_protocol_ip(api);
        auto* listener = nx_protocol_ip_listener(api);
        if (!nx_ip_port_valid(port) || !nx_ip_listener_valid(listener) || !api->release)
            return std::unexpected("invalid IP listener role");
        auto local = listen_address(cfg);
        if (!local) return std::unexpected(local.error());

        auto transport = listener_tls(cfg);
        if (!transport) return std::unexpected(std::move(transport.error()));
        plugin::Options options;
        if (auto ok = options.assign(spec); !ok) return std::unexpected(ok.error());
        auto flags = NX_IP_SERVER | (*transport ? NX_IP_HAS_MEMORY_TLS : 0u) | (cfg.l3.system ? NX_IP_SYSTEM : 0u) |
                     (cfg.stream ? NX_IP_LISTENER_STREAM : 0u);
        auto key_clock = clock ? std::make_unique<plugin::KeyClock>(clock) : nullptr;
        auto* keys = key_clock ? key_clock->table() : plugin::key_services();
        auto* state = port->prepare(keys, options.get(), flags);
        if (!state) {
            auto field = options.error();
            return std::unexpected(field.empty() ? "IP listener configuration failed" : "invalid IP listener option " + field);
        }
        return IpListenerBinding{*local, cfg.stream, flags, cfg.l3.mtu, *port, *listener,
            std::move(key_clock), std::unique_ptr<void, void(*)(void*)>(state, api->release), std::move(*transport)};
    }

    auto validate_ip_listener(config::IpListenerEndpoint const& cfg) -> std::expected<void, std::string> {
        auto binding = bind_listener(cfg);
        if (!binding) return std::unexpected(binding.error());
        return {};
    }

    auto make_ip_listener(config::IpListenerEndpoint const& cfg, corosio::io_context& context,
                             IpListenerCallbacks callbacks, std::shared_ptr<platform::WallClock> const& clock)
        -> std::expected<IpListener, std::string> {
        auto binding = bind_listener(cfg, clock);
        if (!binding) return std::unexpected(binding.error());
        return IpListener{std::make_shared<IpListenerHost>(context, std::move(*binding), std::move(callbacks))};
    }
}
