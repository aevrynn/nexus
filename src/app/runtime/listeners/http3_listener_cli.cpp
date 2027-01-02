module cli.quic_application;
import std;
import relay;
import config;
import relay.http3_datagrams.listener;
import relay.quic_listener_workers;
import cli.http3_listener_ip;
import cli.http3_listener_profile;
import tls.ech_server;
import tls.server_credential;
import cli.cert_reloader;
import cli.quic_listener_tls;
import logging.cli;
import dns.local_config;
import capy;
import corosio;
namespace cli::quic_application {
    namespace h3 = relay::http3_datagrams;
    namespace {
        auto listener_config(h3::Binding binding, std::size_t budget, std::uint32_t dns_ms) -> h3::ListenerConfig {
            return {std::move(binding), budget, std::chrono::milliseconds(dns_ms),
                    relay::TrafficProtocol::http3_udp, relay::TrafficProtocol::http3_ip};
        }
    }

    auto Runtime::configure_http3(Listener& listener, config::Http3ListenerPlan const& value,
        CertReloaderHub* cert_reloaders, logging::Runtime const* logs) -> std::expected<void, std::string> {
        auto credentials = prepare_quic_listener_tls(value.certificate_file, value.private_key_file,
            value.certificate_provider, value.ech_key_file, value.cert_hot_reload, cert_reloaders, logs);
        if (!credentials) return std::unexpected(std::move(credentials.error()));
        auto binding = h3::Binding::load(value);
        if (!binding) return std::unexpected(std::move(binding.error()));
        auto profile = std::make_unique<Http3Profile>(std::move(credentials->credential), std::move(credentials->current),
            std::move(credentials->ech), listener_config(std::move(*binding), value.native_bytes, value.dns_timeout_ms));
        if (!value.interface_name.empty()) {
            auto port = make_ip_server_port(value.interface_name);
            if(!port)return std::unexpected(port.error());
            profile->ip=std::move(*port);
        }
        listener.address = value.listen_address;
        listener.http3 = std::move(profile);
        return {};
    }

    auto Runtime::configure_endpoint(std::string_view,config::Http3ServerEndpoint const& ep,
        cli::CertReloaderHub* cert_reloaders,
        logging::Runtime const* logs,std::shared_ptr<Http3UserspacePortHooks> hooks)
        -> std::expected<std::size_t,std::string> {
        auto credentials = prepare_quic_listener_tls(ep.certificate_file, ep.private_key_file,
            ep.certificate_provider, ep.ech_key_file, ep.cert_hot_reload, cert_reloaders, logs);
        if (!credentials) return std::unexpected(std::move(credentials.error()));
        auto binding = h3::Binding::load(ep.application, h3::Role::server);
        if (!binding) return std::unexpected(std::move(binding.error()));
        auto profile = std::make_unique<Http3Profile>(std::move(credentials->credential), std::move(credentials->current),
            std::move(credentials->ech), listener_config(std::move(*binding), ep.native_bytes, 5000));
        auto port=make_endpoint_ip_server_port(ep.l3, std::move(hooks));
        if(!port)return std::unexpected(port.error());
        profile->ip=std::move(*port);
        profile->address=ep.listen_address;
        profile->ipv6=ep.listen_ipv6;
        profile->listen_port=ep.listen_port;
        auto idx=http3_endpoints_.size();
        http3_endpoints_.push_back(std::move(profile));
        return idx;
    }
    auto Runtime::start_http3(Http3Profile& profile, relay::Server& accounting, corosio::endpoint local, unsigned count)
        -> std::expected<std::uint16_t, std::string> {
        if (count != 1) return std::unexpected("HTTP/3 tunnel requires exactly one worker");
        auto bound = profile.workers.start(accounting, local, count,
            [&](unsigned index, unsigned count) -> std::unique_ptr<relay::QuicWorker> {
                return std::make_unique<Http3Worker>(profile.workers, accounting, index, count, profile.config,
                    profile.credential ? &*profile.credential : nullptr, profile.atomic_credential,
                    profile.ip ? &profile.ip : nullptr, profile.ech_keys);
            });
        if (bound) profile.bound_port = *bound;
        return bound;
    }

    auto Runtime::start_endpoints(std::shared_ptr<relay::Server> accounting,unsigned count) -> std::expected<std::vector<std::uint16_t>,std::string> {
        std::vector<std::uint16_t> ports;
        if(http3_endpoints_.empty()) return ports;
        if(!accounting) {
            auto created=relay::Server::create_routing_only();
            if(!created)return std::unexpected("cannot create HTTP/3 server endpoint accounting context");
            accounting=std::shared_ptr<relay::Server>(std::move(*created));
        }
        ports.reserve(http3_endpoints_.size());
        for(auto& profile:http3_endpoints_) {
            auto created=relay::Server::create_routing_only();
            if(!created) { stop(); return std::unexpected("cannot create HTTP/3 server endpoint routing context"); }
            (*created)->inherit_routing(*accounting,0,1,std::nullopt,true);
            profile->accounting_owner=accounting;
            profile->endpoint_server=std::move(*created);
            auto bound = start_http3(*profile, *profile->endpoint_server,
                local_endpoint(profile->address, profile->listen_port, profile->ipv6), count);
            if(!bound) { stop(); return std::unexpected(bound.error()); }
            ports.push_back(*bound);
        }
        return ports;
    }
    auto Runtime::stop_http3(Http3Profile& profile) noexcept -> void {
        profile.workers.stop();
        if (profile.endpoint_server) {
            profile.endpoint_server->stop();
            profile.endpoint_server.reset();
        }
        profile.accounting_owner.reset();
    }
}
