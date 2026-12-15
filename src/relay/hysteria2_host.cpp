module relay.hysteria2_host;
import std;
import capy;
import corosio;
import tls.ech_server;
import tls.server_credential;
import platform.socket_options;
import platform.worker_affinity;
import ngtcp2;
namespace relay {
auto Hysteria2Host::Worker::inherit(Server& routing,Server& parent,std::size_t index,std::size_t count,std::span<hysteria2::Password const> passwords,std::span<std::string const> names,config::Hysteria2Masquerade const& masquerade) -> Hysteria2Business {
    routing.inherit_routing(parent,index,count);return Hysteria2Business{routing,passwords,names,masquerade};
}
Hysteria2Host::Worker::Worker(Server& parent,std::size_t index,std::size_t count,std::span<hysteria2::Password const> passwords,std::span<std::string const> names,tls::ServerCredential const* credential,std::shared_ptr<tls::AtomicServerCredential> atomic_credential,hysteria2::TransportOptions options,config::Hysteria2Masquerade const& masquerade,std::shared_ptr<tls::EchServerKeys const> ech_keys)
    :hooks(inherit(routing,parent,index,count,passwords,names,masquerade)),listener(routing.executor_context(),hooks,credential,std::move(atomic_credential),options,std::move(ech_keys)) {
    hooks.udp_enabled=options.udp;hooks.listener=&listener;wake->attach(routing.executor_context());listener.set_wake(&wake->event());
    routing.set_traffic_close_wake(this,[](void* ctx) noexcept { static_cast<Worker*>(ctx)->post_wake(); });
}
auto Hysteria2Host::Worker::post_wake() noexcept -> void { (void)wake->notify(); }
auto Hysteria2Host::Worker::close_wake() noexcept -> void { wake->close(); }
Hysteria2Host::Worker::~Worker() {routing.set_traffic_close_wake(nullptr,nullptr);close_wake();listener.set_wake(nullptr);listener.stop();routing.stop();listener.maintain();}
auto Hysteria2Host::record(Hysteria2RuntimeFailure value) noexcept -> void {
    std::lock_guard lock(failure_mutex_);if(!failure_)failure_=std::move(value);failed_.store(true,std::memory_order_release);
}
auto Hysteria2Host::failure() const -> std::optional<Hysteria2RuntimeFailure> {std::lock_guard lock(failure_mutex_);return failure_;}
auto Hysteria2Host::loop(Worker& worker) noexcept -> void {
    auto capture=[&] {
        if(auto const& failure=worker.listener.failure();failure){Hysteria2RuntimeFailure out{Hysteria2RuntimeFailure::Kind::driver};
            std::visit([&](auto const& outer){using T=std::decay_t<decltype(outer)>;
                if constexpr(std::same_as<T,net::DatagramFailure>)out.driver=outer;
                else std::visit([&](auto const& inner){using V=std::decay_t<decltype(inner)>;if constexpr(std::same_as<V,quic::DatagramPortError>)out.port=inner;else out.retry=inner;},outer);
            },*failure);record(std::move(out));return;}
        if(auto const& failure=worker.listener.runtime_failure();failure){record({Hysteria2RuntimeFailure::Kind::callback,{},{},{},{},failure->exception});return;}
        if(auto const& failure=worker.listener.initialization_failure();failure){Hysteria2RuntimeFailure out{Hysteria2RuntimeFailure::Kind::initialization};out.native=failure->native;
            if(out.native==ngtcp2::err_nomem || out.native==ngtcp2::err_callback_failure)record(std::move(out));return;}
        if(auto failure=worker.listener.shutdown_failure()){Hysteria2RuntimeFailure out{Hysteria2RuntimeFailure::Kind::close};out.native=*failure;record(std::move(out));return;}
        if(worker.hooks.udp_failure()){Hysteria2RuntimeFailure out{Hysteria2RuntimeFailure::Kind::udp};out.native=worker.hooks.udp_error;out.system=worker.hooks.udp_system;out.exception=worker.hooks.udp_exception;record(std::move(out));}
    };
    auto& context=worker.routing.executor_context();
    bool maint_done=false;
    auto maintain=[&]() -> capy::task<> {
        using Clock=std::chrono::steady_clock;
        auto next_housekeeping=Clock::now();
        bool reclaim_pending=false;
        auto last_business=next_housekeeping;
        while(!stop_.load(std::memory_order_acquire)) {
            worker.wake->event().clear();
            if(stop_.load(std::memory_order_acquire)) break;
            if(worker.probe_pending.exchange(false,std::memory_order_acq_rel)) worker.routing.start_pending_probe();
            worker.routing.process_traffic_closes();
            auto const now=Clock::now();
            bool const has_business=worker.listener.business()>0;
            bool const active=worker.listener.size()>0 || has_business;
            if(has_business) { reclaim_pending=true; last_business=now; }
            if(active && next_housekeeping>now+std::chrono::milliseconds(50))
                next_housekeeping=now+std::chrono::milliseconds(50);
            if(now>=next_housekeeping) {
                worker.routing.start_pending_probe();
                worker.routing.maintain_dns_transports();
                worker.routing.process_traffic_closes();
                worker.hooks.maintain_udp();
                if(!has_business && reclaim_pending && now-last_business>=std::chrono::milliseconds(500)) {
                    reclaim_pending=false;
                    platform::reclaim_allocator_memory(true);
                }
                next_housekeeping=now+((active || reclaim_pending) ? std::chrono::milliseconds(50) : std::chrono::milliseconds(2000));
            }
            worker.listener.maintain();
            capture();
            if(!healthy()) break;
            if(worker.wake->event().is_set() || worker.probe_pending.load(std::memory_order_acquire)) continue;
            (void)co_await corosio::timeout(worker.wake->event().wait(),next_housekeeping);
        }
        worker.listener.begin_shutdown();
        auto const deadline=Clock::now()+std::chrono::milliseconds(250);
        while(!worker.listener.shutdown_drained() && !worker.listener.failure()) {
            auto const now=Clock::now();
            if(now>=deadline) break;
            worker.wake->event().clear();
            worker.hooks.maintain_udp();
            worker.listener.maintain();
            if(worker.listener.shutdown_drained() || worker.listener.failure()) break;
            (void)co_await corosio::timeout(worker.wake->event().wait(),std::min(deadline,now+std::chrono::milliseconds(10)));
        }
        worker.hooks.maintain_udp();
        worker.listener.maintain();
        capture();
        if(!worker.listener.shutdown_drained() || worker.listener.shutdown_unsent()) record({Hysteria2RuntimeFailure::Kind::timeout});
        worker.listener.stop();
        while(!worker.listener.drained()) {
            worker.wake->event().clear();
            worker.hooks.maintain_udp();
            worker.listener.maintain();
            if(worker.listener.drained()) break;
            (void)co_await corosio::timeout(worker.wake->event().wait(),Clock::now()+std::chrono::milliseconds(10));
        }
        worker.hooks.maintain_udp();
        worker.listener.maintain();
    };
    try {
        context.restart();
        capy::run_async(context.get_executor(),
            [&maint_done,&context]() noexcept {maint_done=true;context.stop();},
            [this,&maint_done,&context,&worker](std::exception_ptr ex) noexcept {
                Hysteria2RuntimeFailure failure{Hysteria2RuntimeFailure::Kind::unexpected};failure.exception=std::move(ex);
                record(std::move(failure));worker.listener.stop();maint_done=true;context.stop();
            })(maintain());
        if(!maint_done) (void)context.run();
    } catch(...) {
        Hysteria2RuntimeFailure failure{Hysteria2RuntimeFailure::Kind::unexpected};failure.exception=std::current_exception();
        record(std::move(failure));
    }
    worker.close_wake();
    worker.listener.set_wake(nullptr);
    if(!worker.listener.drained()) {
        worker.listener.stop();
        try {
            context.restart();
            while(!worker.listener.drained()) {(void)context.run_for(std::chrono::milliseconds(10));worker.hooks.maintain_udp();worker.listener.maintain();}
        } catch(...) {
            Hysteria2RuntimeFailure failure{Hysteria2RuntimeFailure::Kind::unexpected};failure.exception=std::current_exception();
            record(std::move(failure));
        }
    }
    if(!worker.listener.clean()) record({Hysteria2RuntimeFailure::Kind::unexpected});
    worker.routing.stop();
    worker.listener.maintain();
}

Hysteria2Host::Hysteria2Host(Server& parent,tls::ServerCredential const& credential,std::span<hysteria2::Password const> passwords,std::span<std::string const> names,hysteria2::TransportOptions options,config::Hysteria2Masquerade masquerade,std::shared_ptr<tls::EchServerKeys const> ech_keys)
    :parent_(parent),credential_(&credential),ech_keys_(std::move(ech_keys)),passwords_(passwords),names_(names),options_(options),masquerade_(std::move(masquerade)) {}
Hysteria2Host::Hysteria2Host(Server& parent,std::shared_ptr<tls::AtomicServerCredential> atomic_credential,std::span<hysteria2::Password const> passwords,std::span<std::string const> names,hysteria2::TransportOptions options,config::Hysteria2Masquerade masquerade,std::shared_ptr<tls::EchServerKeys const> ech_keys)
    :parent_(parent),atomic_credential_(std::move(atomic_credential)),ech_keys_(std::move(ech_keys)),passwords_(passwords),names_(names),options_(options),masquerade_(std::move(masquerade)) {}
Hysteria2Host::~Hysteria2Host() {stop();}
auto Hysteria2Host::start(std::uint16_t port,bool ipv6,unsigned count) -> std::expected<std::uint16_t,Hysteria2HostFailure> {
    auto local=ipv6 ? corosio::endpoint(corosio::ipv6_address::loopback(),port) :
        corosio::endpoint(corosio::ipv4_address::loopback(),port);
    return start(local,count);
}
auto Hysteria2Host::start(corosio::endpoint local,unsigned count) -> std::expected<std::uint16_t,Hysteria2HostFailure> {
    if(!workers_.empty() || !count || count>256 || passwords_.empty() || passwords_.size()!=names_.size())
        return std::unexpected(Hysteria2HostFailure{std::make_error_code(std::errc::invalid_argument)});
    if(!platform::supports_reuse_port() && count>1) count=1;
    auto prepared=parent_.prepare_routing(count,true);if(!prepared)return std::unexpected(Hysteria2HostFailure{prepared.error()});
    stop_=false;failed_=false;{std::lock_guard lock(failure_mutex_);failure_.reset();}std::uint16_t bound=local.port();
    try {
        for(unsigned i=0;i<count;++i) {
            auto worker=std::make_unique<Worker>(parent_,i,count,passwords_,names_,credential_,atomic_credential_,options_,masquerade_,ech_keys_);
            auto activated=worker->routing.activate_context();
            if(!activated) { worker.reset(); stop(); return std::unexpected(Hysteria2HostFailure{activated.error()}); }
            auto endpoint=corosio::endpoint(local,bound);
            auto result=worker->listener.prepare(endpoint,count>1,i,count);
            if(!result) {
                auto error=std::visit([](auto const& value)->Hysteria2HostFailure{return value;},result.error());
                worker.reset();stop();return std::unexpected(error);
            }
            bound=result->port();workers_.push_back(std::move(worker));
        }
        for(auto& worker:workers_)worker->listener.start();
        for(std::size_t i=0;i<workers_.size();++i)
            threads_.emplace_back([this,ptr=workers_[i].get(),i,n=workers_.size()]{platform::apply_worker_affinity(i,n);loop(*ptr);});
    } catch(...) {auto error=std::current_exception();stop();return std::unexpected(Hysteria2HostFailure{error});}
    return bound;
}
auto Hysteria2Host::queue_outbound_probe(std::shared_ptr<OutboundProbe> probe) -> bool {
    std::lock_guard lock(probe_mu_);
    if(stop_.load(std::memory_order_acquire) || workers_.empty()) return false;
    auto& worker=*workers_.front();
    if(!worker.routing.queue_outbound_probe(std::move(probe))) return false;
    worker.probe_pending.store(true,std::memory_order_release);
    worker.post_wake();
    return true;
}
auto Hysteria2Host::stop() noexcept -> void {
    stop_.store(true,std::memory_order_release);
    for(auto& worker:workers_)worker->post_wake();
    for(auto& thread:threads_)if(thread.joinable())thread.join();
    for(std::size_t i=threads_.size();i<workers_.size();++i)loop(*workers_[i]);
    threads_.clear();
    { std::lock_guard lock(probe_mu_); workers_.clear(); }
    parent_.stop();
}
}
