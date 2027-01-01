module cli.masque_enabled;
import std;
import relay;
import config;
import relay.http3_datagrams.listener;
import cli.masque_ip_server;
import tls.ech_server;
import tls.server_credential;
import tls.profiles;
import cli.cert_reloader;
import cli.proxy_services;
import logging.cli;
import dns.local_config;
import capy;
import corosio;
namespace cli::masque_enabled {
    namespace h3 = relay::http3_datagrams;
    namespace {
        struct Credentials {
            std::optional<tls::ServerCredential> certificate;
            std::shared_ptr<tls::AtomicServerCredential> atomic;
            std::shared_ptr<tls::EchServerKeys const> ech;
        };

        template<class Config>
        auto load_credentials(Config const& cfg, std::shared_ptr<void> const& acme,
                              cli::CertReloaderHub* reloaders, logging::Runtime const* logs)
            -> std::expected<Credentials, std::string> {
            Credentials result;
            if (!cfg.certificate_provider.empty()) {
                auto key = cli::resolve_certificate_provider(cfg.certificate_provider, acme);
                if (!key) return std::unexpected("HTTP/3 TLS certificate provider is unavailable");
                result.atomic = std::static_pointer_cast<tls::AtomicServerCredential>(std::move(key));
            } else if (cfg.cert_hot_reload) {
                if (!reloaders) return std::unexpected("HTTP/3 certificate reload unavailable");
                auto watched = reloaders->watch(cfg.certificate_file, cfg.private_key_file, logs);
                if (!watched) return std::unexpected(std::move(watched.error()));
                result.atomic = std::static_pointer_cast<tls::AtomicServerCredential>(*watched);
            } else {
                auto credential = tls::load_server_credential(cfg.certificate_file, cfg.private_key_file);
                if (!credential) return std::unexpected(std::move(credential.error()));
                result.certificate.emplace(std::move(*credential));
            }
            if (!cfg.ech_key_file.empty()) {
                auto ech = tls::load_ech_server_keys_file(cfg.ech_key_file);
                if (!ech) return std::unexpected(std::move(ech.error()));
                result.ech = std::move(*ech);
            }
            return result;
        }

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
        std::shared_ptr<void> const& acme_credential,cli::CertReloaderHub* cert_reloaders,logging::Runtime const* logs) -> std::expected<void,std::string> {
        if(!entry.masque)return {};
        if (index >= profiles_.size() || profiles_[index]) return std::unexpected("invalid HTTP/3 profile slot");
        auto const& value = *entry.masque;
        auto credentials = load_credentials(value, acme_credential, cert_reloaders, logs);
        if (!credentials) return std::unexpected(std::move(credentials.error()));
        auto binding = h3::Binding::load(value);
        if (!binding) return std::unexpected(std::move(binding.error()));
        auto profile = std::make_unique<Profile>(std::move(credentials->certificate), std::move(credentials->atomic),
            std::move(credentials->ech), listener_config(std::move(*binding), value.native_bytes, value.dns_timeout_ms));
        if (!value.interface_name.empty()) {
            auto port = make_ip_server_port(value.interface_name);
            if(!port)return std::unexpected(port.error());
            profile->ip=std::move(*port);
        }
        profile->address=value.listen_address;profile->ipv6=entry.listen_ipv6;profiles_[index]=std::move(profile);return {};
    }

    auto Runtime::configure_endpoint(std::string_view name,config::Http3ServerEndpoint const& ep,
        std::shared_ptr<void> const& acme_credential,cli::CertReloaderHub* cert_reloaders,
        logging::Runtime const* logs,std::shared_ptr<MasqueUserspacePortHooks> hooks)
        -> std::expected<std::size_t,std::string> {
        auto credentials = load_credentials(ep, acme_credential, cert_reloaders, logs);
        if (!credentials) return std::unexpected(std::move(credentials.error()));
        auto binding = h3::Binding::load(ep.application, h3::Role::server);
        if (!binding) return std::unexpected(std::move(binding.error()));
        auto profile = std::make_unique<Profile>(std::move(credentials->certificate), std::move(credentials->atomic),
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
    auto Runtime::loop(Profile& profile,Worker& worker) noexcept -> void {
        worker.run_loop();
        worker.listener.set_wake(nullptr);
        if (!worker.listener.clean() || worker.listener.failed()) profile.failed.store(true, std::memory_order_release);
        worker.routing.stop();
    }
    auto Runtime::start_profile(Profile& profile,relay::Server& accounting,std::uint16_t port,unsigned count)
        -> std::expected<std::uint16_t,std::string> {
        if(count!=1)return std::unexpected("MASQUE requires exactly one worker until connection ID steering is implemented");
        if(!profile.workers.empty())return std::unexpected("invalid MASQUE worker start");
        auto prepared_routing=accounting.prepare_routing(count,true);
        if(!prepared_routing)return std::unexpected(prepared_routing.error().message());
        std::uint16_t bound=port;profile.stopped=false;profile.failed=false;
        try {
            for(unsigned i=0;i<count;++i) {
                auto worker=std::make_unique<Worker>(profile.stopped,profile.failed,accounting,i,count,profile.config,profile.credential ? &*profile.credential : nullptr,profile.atomic_credential,profile.ip ? &profile.ip : nullptr,profile.ech_keys);
                auto activated=worker->routing.activate_context();
                if(!activated) {worker.reset();stop_profile(profile);return std::unexpected(activated.error().message());}
                corosio::endpoint local;
                if(profile.ipv6)local={corosio::ipv6_address(profile.address),bound};
                else {corosio::ipv4_address::bytes_type bytes{};std::ranges::copy(std::span(profile.address).first<4>(),bytes.begin());local={corosio::ipv4_address(bytes),bound};}
                auto prepared=worker->listener.prepare(local,count>1);
                if(!prepared) {
                    auto error=prepared.error().message();
                    auto& context=worker->routing.executor_context();
                    if(worker->ip_port && *worker->ip_port) (*worker->ip_port)->set_wake(nullptr,nullptr);
                    worker->close_wake();worker->listener.set_wake(nullptr);
                    worker->listener.stop();context.restart();
                    while(!worker->listener.drained())(void)context.run_for(std::chrono::milliseconds(10));
                    worker->routing.stop();worker.reset();stop_profile(profile);return std::unexpected(error);
                }
                bound=prepared->port();profile.workers.push_back(std::move(worker));
            }
            for(auto& worker:profile.workers)worker->listener.start();
            for(auto& worker:profile.workers)profile.threads.emplace_back([&profile,ptr=worker.get()] {loop(profile,*ptr);});
        }catch(std::exception const& e) {auto error=std::string(e.what());stop_profile(profile);return std::unexpected(error);}
        catch(...) {stop_profile(profile);return std::unexpected("MASQUE worker startup failed");}
        profile.bound_port=bound;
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
            if(!created)return std::unexpected("cannot create MASQUE server endpoint accounting context");
            accounting=std::shared_ptr<relay::Server>(std::move(*created));
        }
        ports.reserve(endpoint_profiles_.size());
        for(auto& profile:endpoint_profiles_) {
            auto created=relay::Server::create_routing_only();
            if(!created) { stop(); return std::unexpected("cannot create MASQUE server endpoint routing context"); }
            (*created)->inherit_routing(*accounting,0,1,std::nullopt,true);
            profile->accounting_owner=accounting;
            profile->endpoint_server=std::move(*created);
            auto bound=start_profile(*profile,*profile->endpoint_server,profile->listen_port,count);
            if(!bound) { stop(); return std::unexpected(bound.error()); }
            ports.push_back(*bound);
        }
        return ports;
    }
    auto Runtime::queue_outbound_probe(std::size_t index,std::shared_ptr<relay::OutboundProbe> probe) -> bool {
        if(index>=profiles_.size() || !profiles_[index]) return false;
        auto& profile=*profiles_[index];
        std::lock_guard lock(profile.probe_mu);
        if(profile.workers.empty() || profile.stopped.load(std::memory_order_acquire) ||
           profile.failed.load(std::memory_order_acquire)) return false;
        for(auto& wp:profile.workers) {
            if(wp->try_queue_probe(probe)) return true;
        }
        return false;
    }
    auto Runtime::stop_profile(Profile& profile) noexcept -> void {
        profile.stopped.store(true,std::memory_order_release);
        {
            std::lock_guard lock(profile.probe_mu);
            for(auto& worker:profile.workers)worker->post_wake();
        }
        for(auto& thread:profile.threads)if(thread.joinable())thread.join();
        for(std::size_t i=profile.threads.size();i<profile.workers.size();++i)loop(profile,*profile.workers[i]);
        {
            std::lock_guard lock(profile.probe_mu);
            profile.threads.clear();profile.workers.clear();
        }
        if(profile.endpoint_server) {
            profile.endpoint_server->stop();
            profile.endpoint_server.reset();
        }
        profile.accounting_owner.reset();
    }
}
