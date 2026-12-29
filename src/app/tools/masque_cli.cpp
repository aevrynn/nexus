module cli.masque_enabled;
import std;
#ifdef NEXUS_PROTOCOL_MODULES
import cli.quic_dispatch;
#endif
import relay;
import crypto;
import masque.bearer;
import masque.ip_server;
import cli.masque_ip_server;
import rulefile;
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
    auto Runtime::Worker::post_wake() noexcept -> void { (void)wake->notify(); }
    auto Runtime::Worker::try_queue_probe(std::shared_ptr<relay::OutboundProbe> const& probe) -> bool {
        return wake->with_lock_and_notify([&] {
            if(exited.load(std::memory_order_acquire) || !routing.queue_outbound_probe(probe)) return false;
            probe_pending.store(true,std::memory_order_release);
            return true;
        });
    }
    auto Runtime::Worker::close_wake() noexcept -> void { wake->close(); }
    Runtime::Worker::~Worker() {
        if(ip_port && *ip_port) (*ip_port)->set_wake(nullptr,nullptr);
        close_wake();listener.set_wake(nullptr);
    }
    auto Runtime::configure(std::size_t index,config::InboundConfig const& entry,
        std::shared_ptr<void> const& acme_credential,cli::CertReloaderHub* cert_reloaders,logging::Runtime const* logs) -> std::expected<void,std::string> {
        if(!entry.masque)return {};
        if(index>=profiles_.size() || profiles_[index])return std::unexpected("invalid MASQUE profile slot");
        auto const& value=*entry.masque;
        std::optional<tls::ServerCredential> credential;
        std::shared_ptr<tls::AtomicServerCredential> atomic_credential;
        std::shared_ptr<tls::EchServerKeys const> ech_keys;
        if(!value.certificate_provider.empty()) {
            auto resolved=cli::resolve_certificate_provider(value.certificate_provider,acme_credential);
            if(!resolved)
                return std::unexpected("MASQUE TLS certificate-provider '"+value.certificate_provider+"' is unavailable");
            atomic_credential=std::static_pointer_cast<tls::AtomicServerCredential>(std::move(resolved));
        } else if(value.cert_hot_reload) {
            if(!cert_reloaders)return std::unexpected("MASQUE TLS cert-hot-reload runtime unavailable");
            auto watched=cert_reloaders->watch(value.certificate_file,value.private_key_file,logs);
            if(!watched)return std::unexpected("MASQUE TLS cert-hot-reload: "+watched.error());
            atomic_credential=std::static_pointer_cast<tls::AtomicServerCredential>(*watched);
        } else {
            auto loaded=tls::load_server_credential(value.certificate_file,value.private_key_file);
            if(!loaded)return std::unexpected(loaded.error());
            credential.emplace(std::move(*loaded));
        }
        if(!value.ech_key_file.empty()) {
            auto ech=tls::load_ech_server_keys_file(value.ech_key_file);
            if(!ech)return std::unexpected("MASQUE TLS ech-key-file: "+ech.error());
            ech_keys=std::move(*ech);
        }
        auto password=rulefile::read_password_file(value.bearer_file);if(!password)return std::unexpected(password.error());
        struct Wipe {std::string& value;~Wipe(){crypto::cleanse({reinterpret_cast<std::uint8_t*>(value.data()),value.size()});}} wipe{*password};
        auto secret=masque::BearerCredential::create({reinterpret_cast<std::uint8_t const*>(password->data()),password->size()});
        if(!secret)return std::unexpected("invalid MASQUE bearer credential");
        std::vector<masque::DestinationRule> rules;rules.reserve(value.destinations.size());
        for(auto const& source:value.destinations) {
            masque::DestinationRule rule;rule.network.family=source.family;rule.network.address=source.network;rule.prefix=source.prefix;
            rule.first_port=source.first_port;rule.last_port=source.last_port;rules.push_back(rule);
        }
        masque::HostConfig config(value.authority,std::move(*secret),std::move(rules));
        config.dns_timeout=std::chrono::milliseconds(value.dns_timeout_ms);config.native_bytes=value.native_bytes;
        if(!config.valid(value.ip.has_value()))return std::unexpected("invalid MASQUE policy");
        auto profile=std::make_unique<Profile>(std::move(credential),std::move(atomic_credential),std::move(ech_keys),std::move(config));
        if(value.ip) {
            auto port=make_ip_server_port(*value.ip,value);
            if(!port)return std::unexpected(port.error());
            profile->ip=std::move(*port);
        }
        profile->address=value.listen_address;profile->ipv6=entry.listen_ipv6;profiles_[index]=std::move(profile);return {};
    }

    auto Runtime::configure_endpoint(std::string_view name,config::MasqueServerEndpoint const& ep,
        std::shared_ptr<void> const& acme_credential,cli::CertReloaderHub* cert_reloaders,
        logging::Runtime const* logs,std::shared_ptr<MasqueUserspacePortHooks> hooks)
        -> std::expected<std::size_t,std::string> {
        if(!ep.versions.empty() && !std::ranges::contains(ep.versions,std::uint8_t{3}))
            return std::unexpected("MASQUE server endpoint requires version 3 (HTTP/3 QUIC)");
        std::optional<tls::ServerCredential> credential;
        std::shared_ptr<tls::AtomicServerCredential> atomic_credential;
        std::shared_ptr<tls::EchServerKeys const> ech_keys;
        if(!ep.certificate_provider.empty()) {
            auto resolved=cli::resolve_certificate_provider(ep.certificate_provider,acme_credential);
            if(!resolved)
                return std::unexpected("MASQUE server TLS certificate-provider '"+ep.certificate_provider+"' is unavailable");
            atomic_credential=std::static_pointer_cast<tls::AtomicServerCredential>(std::move(resolved));
        } else if(ep.cert_hot_reload) {
            if(!cert_reloaders)return std::unexpected("MASQUE server TLS cert-hot-reload runtime unavailable");
            auto watched=cert_reloaders->watch(ep.certificate_file,ep.private_key_file,logs);
            if(!watched)return std::unexpected("MASQUE server TLS cert-hot-reload: "+watched.error());
            atomic_credential=std::static_pointer_cast<tls::AtomicServerCredential>(*watched);
        } else {
            auto loaded=tls::load_server_credential(ep.certificate_file,ep.private_key_file);
            if(!loaded)return std::unexpected(loaded.error());
            credential.emplace(std::move(*loaded));
        }
        if(!ep.ech_key_file.empty()) {
            auto ech=tls::load_ech_server_keys_file(ep.ech_key_file);
            if(!ech)return std::unexpected("MASQUE server TLS ech-key-file: "+ech.error());
            ech_keys=std::move(*ech);
        }
        if(ep.bearer_file.empty()) {
            if(!ep.basic_username.empty())
                return std::unexpected("MASQUE server endpoint HTTP/3 CONNECT-IP requires bearer-file authentication");
            return std::unexpected("MASQUE server endpoint requires authentication bearer-file");
        }
        auto password=rulefile::read_password_file(ep.bearer_file);
        if(!password)return std::unexpected(password.error());
        struct Wipe {std::string& value;~Wipe(){crypto::cleanse({reinterpret_cast<std::uint8_t*>(value.data()),value.size()});}} wipe{*password};
        auto secret=masque::BearerCredential::create({reinterpret_cast<std::uint8_t const*>(password->data()),password->size()});
        if(!secret)return std::unexpected("invalid MASQUE server bearer credential");
        std::string authority=ep.authority.empty() ? (ep.listen_host.empty() ? std::string("localhost") : ep.listen_host) : ep.authority;
        masque::HostConfig config(std::move(authority),std::move(*secret),{});
        config.native_bytes=ep.native_bytes;
        if(!config.valid(true))return std::unexpected("invalid MASQUE server endpoint policy");
        auto port=make_endpoint_ip_server_port(ep,std::move(hooks));
        if(!port)return std::unexpected(port.error());
        auto profile=std::make_unique<Profile>(std::move(credential),std::move(atomic_credential),std::move(ech_keys),std::move(config));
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
        auto& context=worker.routing.executor_context();
        bool maint_launched=false,maint_done=false;
        auto maintain=[&]() -> capy::task<> {
            using Clock=std::chrono::steady_clock;
            auto next_housekeeping=Clock::now();
            while(!profile.stopped.load(std::memory_order_acquire) && !profile.failed.load(std::memory_order_acquire)) {
                worker.wake->event().clear();
                if(profile.stopped.load(std::memory_order_acquire) || profile.failed.load(std::memory_order_acquire)) break;
                if(worker.probe_pending.exchange(false,std::memory_order_acq_rel)) {
                    worker.accounting.transfer_pending_probes(worker.routing);
                    worker.routing.start_pending_probe();
                }
                auto const now=Clock::now();
                bool const has_sessions=worker.listener.sessions()>0;
                if(has_sessions && next_housekeeping>now+std::chrono::milliseconds(50))
                    next_housekeeping=now+std::chrono::milliseconds(50);
                if(profile.ip && has_sessions) worker.listener.poll_ip();
                if(now>=next_housekeeping) {
                    worker.accounting.transfer_pending_probes(worker.routing);
                    worker.routing.start_pending_probe();
                    if(!worker.listener.process_traffic_closes()) {
                        profile.failed.store(true,std::memory_order_release);
                        break;
                    }
                    worker.routing.maintain_dns_transports();
                    next_housekeeping=now+(has_sessions ? std::chrono::milliseconds(50) : std::chrono::milliseconds(2000));
                }
                if(worker.listener.failed()) {
                    profile.failed.store(true,std::memory_order_release);
                    break;
                }
                if(worker.wake->event().is_set() || worker.probe_pending.load(std::memory_order_acquire)) continue;
                auto const next_tick = next_housekeeping;
                (void)co_await corosio::timeout(worker.wake->event().wait(),next_tick);
            }
            if(worker.ip_port && *worker.ip_port) (*worker.ip_port)->set_wake(nullptr,nullptr);
            worker.close_wake();
            if(profile.ip && !worker.listener.failed() && worker.listener.sessions()>0) {
                worker.listener.withdraw_ip();
                auto const deadline=Clock::now()+std::chrono::milliseconds(250);
                while(Clock::now()<deadline && worker.listener.sessions()>0 && !worker.listener.failed()) {
                    worker.wake->event().clear();
                    worker.listener.poll_ip();
                    auto const now=Clock::now();
                    if(now>=deadline || worker.listener.sessions()==0 || worker.listener.failed()) break;
                    (void)co_await corosio::timeout(worker.wake->event().wait(),deadline);
                }
            }
            worker.listener.stop();
            while(!worker.listener.drained()) {
                worker.wake->event().clear();
                worker.listener.maintain();
                if(worker.listener.drained()) break;
                (void)co_await corosio::timeout(worker.wake->event().wait(),Clock::now()+std::chrono::milliseconds(10));
            }
        };
        try {
            context.restart();
            capy::run_async(context.get_executor(),
                [&maint_done,&context]() noexcept {maint_done=true;context.stop();},
                [&profile,&maint_done,&context,&worker](std::exception_ptr) noexcept {
                    profile.failed.store(true,std::memory_order_release);
                    worker.listener.stop();maint_done=true;context.stop();
                })(maintain());
            maint_launched=true;
            if(!maint_done) (void)context.run();
        } catch(...) {
            profile.failed.store(true,std::memory_order_release);
            worker.wake->event().set();
        }
        worker.close_wake();
        worker.listener.set_wake(nullptr);
        if(!worker.listener.drained() || (maint_launched && !maint_done)) {
            worker.listener.stop();
            worker.wake->event().set();
            try {
                while(!worker.listener.drained() || (maint_launched && !maint_done)) {
                    context.restart();
                    (void)context.run_for(std::chrono::milliseconds(10));
                    worker.listener.maintain();
                }
            } catch(...) {std::terminate();}
        }
        if(!worker.listener.clean() || worker.listener.failed()) profile.failed.store(true,std::memory_order_release);
        try {worker.routing.stop();} catch(...) {std::terminate();}
        worker.exited.store(true,std::memory_order_release);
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
                auto worker=std::make_unique<Worker>(accounting,i,count,profile.config,profile.credential ? &*profile.credential : nullptr,profile.atomic_credential,profile.ip ? &profile.ip : nullptr,profile.ech_keys);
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

#ifdef NEXUS_PROTOCOL_MODULES
namespace cli {
    struct MasqueListener final : quic_dispatch::Adapter<masque_enabled::Runtime, quic_dispatch::Server> {
        explicit MasqueListener(std::size_t count) : Adapter(count, false) {}
        auto configure_endpoint(std::string_view name, config::MasqueServerEndpoint const& ep,
            std::shared_ptr<void> const& credential, CertReloaderHub* hub, logging::Runtime const* logs)
            -> quic_dispatch::EndpointIndex override {
            return runtime.configure_endpoint(name, ep, credential, hub, logs);
        }
        auto start_endpoints(std::shared_ptr<relay::Server> server, unsigned workers) -> quic_dispatch::Ports override {
            return runtime.start_endpoints(std::move(server), workers);
        }
        auto endpoint_count() const noexcept -> std::size_t override { return runtime.endpoint_count(); }
        auto endpoint_bound_port(std::size_t i) const noexcept -> std::uint16_t override { return runtime.endpoint_bound_port(i); }
        auto endpoint_device_name(std::size_t i) const -> std::string override { return runtime.endpoint_device_name(i); }
        auto endpoint_healthy(std::size_t i) const noexcept -> bool override { return runtime.endpoint_healthy(i); }
    };

    auto nx_masque_inbound(std::size_t count) -> std::unique_ptr<quic_dispatch::Server> {
        return std::make_unique<MasqueListener>(count);
    }
}
#endif
