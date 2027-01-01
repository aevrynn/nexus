module cli.masque_enabled;
import std;
import relay;
import config;
import relay.http3_datagrams.listener;
import relay.quic_listener_workers;
import cli.masque_ip_server;
import tls.ech_server;
import tls.server_credential;
import cli.cert_reloader;
import cli.quic_listener_tls;
import logging.cli;
import dns.local_config;
import capy;
import corosio;
namespace cli::masque_enabled {
    namespace h3 = relay::http3_datagrams;
    namespace {
        auto listener_config(h3::Binding binding, std::size_t budget, std::uint32_t dns_ms) -> h3::ListenerConfig {
            return {std::move(binding), budget, std::chrono::milliseconds(dns_ms),
                    relay::TrafficProtocol::masque_udp, relay::TrafficProtocol::masque_ip};
        }
    }

    Runtime::Worker::~Worker() {
        if(ip_port && *ip_port) (*ip_port)->set_wake(nullptr,nullptr);
        close_wake();listener.set_wake(nullptr);
    }
    auto Runtime::configure(std::size_t index,config::InboundConfig const& entry,
        cli::CertReloaderHub* cert_reloaders,logging::Runtime const* logs) -> std::expected<void,std::string> {
        if(!entry.masque)return {};
        if (index >= profiles_.size() || profiles_[index]) return std::unexpected("invalid HTTP/3 profile slot");
        auto const& value = *entry.masque;
        auto credentials = prepare_quic_listener_tls(value.certificate_file, value.private_key_file,
            value.certificate_provider, value.ech_key_file, value.cert_hot_reload, cert_reloaders, logs);
        if (!credentials) return std::unexpected(std::move(credentials.error()));
        auto binding = h3::Binding::load(value);
        if (!binding) return std::unexpected(std::move(binding.error()));
        auto profile = std::make_unique<Profile>(std::move(credentials->credential), std::move(credentials->current),
            std::move(credentials->ech), listener_config(std::move(*binding), value.native_bytes, value.dns_timeout_ms));
        if (!value.interface_name.empty()) {
            auto port = make_ip_server_port(value.interface_name);
            if(!port)return std::unexpected(port.error());
            profile->ip=std::move(*port);
        }
        profile->address=value.listen_address;profile->ipv6=entry.listen_ipv6;profiles_[index]=std::move(profile);return {};
    }

    auto Runtime::configure_endpoint(std::string_view name,config::Http3ServerEndpoint const& ep,
        cli::CertReloaderHub* cert_reloaders,
        logging::Runtime const* logs,std::shared_ptr<MasqueUserspacePortHooks> hooks)
        -> std::expected<std::size_t,std::string> {
        auto credentials = prepare_quic_listener_tls(ep.certificate_file, ep.private_key_file,
            ep.certificate_provider, ep.ech_key_file, ep.cert_hot_reload, cert_reloaders, logs);
        if (!credentials) return std::unexpected(std::move(credentials.error()));
        auto binding = h3::Binding::load(ep.application, h3::Role::server);
        if (!binding) return std::unexpected(std::move(binding.error()));
        auto profile = std::make_unique<Profile>(std::move(credentials->credential), std::move(credentials->current),
            std::move(credentials->ech), listener_config(std::move(*binding), ep.native_bytes, 5000));
        auto port=make_endpoint_ip_server_port(ep,std::move(hooks));
        if(!port)return std::unexpected(port.error());
        profile->ip=std::move(*port);
        profile->address=ep.listen_address;
        profile->ipv6=ep.listen_ipv6;
        profile->listen_port=ep.listen_port;
        profile->endpoint_name.assign(name);
        auto idx=endpoint_profiles_.size();
        endpoint_profiles_.push_back(std::move(profile));
        return idx;
    }
    auto Runtime::start_profile(Profile& profile, relay::Server& accounting, std::uint16_t port, unsigned count)
        -> std::expected<std::uint16_t, std::string> {
        if (count != 1) return std::unexpected("HTTP/3 tunnel requires exactly one worker");
        corosio::endpoint local;
        if (profile.ipv6) {
            local = {corosio::ipv6_address(profile.address), port};
        } else {
            corosio::ipv4_address::bytes_type bytes{};
            std::copy_n(profile.address.begin(), bytes.size(), bytes.begin());
            local = {corosio::ipv4_address(bytes), port};
        }
        auto bound = profile.workers.start(accounting, local, count,
            [&](unsigned index, unsigned count) -> std::unique_ptr<relay::QuicWorker> {
                return std::make_unique<Worker>(profile.workers, accounting, index, count, profile.config,
                    profile.credential ? &*profile.credential : nullptr, profile.atomic_credential,
                    profile.ip ? &profile.ip : nullptr, profile.ech_keys);
            });
        if (bound) profile.bound_port = *bound;
        return bound;
    }

    auto Runtime::start(std::size_t index,relay::Server& accounting,std::uint16_t port,unsigned count) -> std::expected<std::uint16_t,std::string> {
        if(index>=profiles_.size() || !profiles_[index])return std::unexpected("invalid MASQUE worker start");
        return start_profile(*profiles_[index],accounting,port,count);
    }

    auto Runtime::start_endpoints(std::shared_ptr<relay::Server> accounting,unsigned count) -> std::expected<std::vector<std::uint16_t>,std::string> {
        std::vector<std::uint16_t> ports;
        if(endpoint_profiles_.empty()) return ports;
        if(!accounting) {
            auto created=relay::Server::create_routing_only();
            if(!created)return std::unexpected("cannot create HTTP/3 server endpoint accounting context");
            accounting=std::shared_ptr<relay::Server>(std::move(*created));
        }
        ports.reserve(endpoint_profiles_.size());
        for(auto& profile:endpoint_profiles_) {
            auto created=relay::Server::create_routing_only();
            if(!created) { stop(); return std::unexpected("cannot create HTTP/3 server endpoint routing context"); }
            (*created)->inherit_routing(*accounting,0,1,std::nullopt,true);
            profile->accounting_owner=accounting;
            profile->endpoint_server=std::move(*created);
            auto bound=start_profile(*profile,*profile->endpoint_server,profile->listen_port,count);
            if(!bound) { stop(); return std::unexpected(bound.error()); }
            ports.push_back(*bound);
        }
        return ports;
    }
    auto Runtime::queue_outbound_probe(std::size_t index, std::shared_ptr<relay::OutboundProbe> probe) -> bool {
        return index < profiles_.size() && profiles_[index] && profiles_[index]->workers.queue_outbound_probe(probe);
    }
    auto Runtime::stop_profile(Profile& profile) noexcept -> void {
        profile.workers.stop();
        if (profile.endpoint_server) {
            profile.endpoint_server->stop();
            profile.endpoint_server.reset();
        }
        profile.accounting_owner.reset();
    }
}
