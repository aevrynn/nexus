export module cli.http3_listener_profile;
import std;
import relay;
import relay.http3_datagrams.listener;
import relay.quic_listener_workers;
import tls.ech_server;
import tls.server_credential;
import dns.local_config;
import capy;
import corosio;

export namespace cli::quic_application {
    // A listener worker owns its io_context; immutable credentials and target
    // policy outlive every worker and are erased only after all joins.
    struct Http3Worker : relay::QuicWorker {
        relay::Server& accounting;
        relay::QuicListenerWorkers& workers;
        relay::http3_datagrams::Device* ip_port = nullptr;
        relay::http3_datagrams::Listener listener;
        static auto on_ip_wake(void* p) noexcept -> void { (void)static_cast<capy::BoundWake<corosio::io_context>*>(p)->notify(); }
        static auto inherit_context(relay::Server& routing,relay::Server& parent,std::size_t index,std::size_t count)
            -> corosio::io_context& {
            routing.inherit_routing(parent,index,count,std::nullopt,true);
            return routing.executor_context();
        }
        Http3Worker(relay::QuicListenerWorkers& owner, relay::Server& parent,
            std::size_t index,std::size_t count,relay::http3_datagrams::ListenerConfig const& config,
            tls::ServerCredential const* credential,std::shared_ptr<tls::AtomicServerCredential> atomic_credential,
            relay::http3_datagrams::Device* ip,std::shared_ptr<tls::EchServerKeys const> ech_keys)
            :accounting(parent),workers(owner),ip_port(ip),
             listener(inherit_context(routing,parent,index,count),config,credential,std::move(atomic_credential),
                 dns::system_local_snapshots(),ip,parent,std::move(ech_keys)) {
            attach_wake();
            listener.set_wake(&wake->event());
            if(ip_port && *ip_port) (*ip_port)->set_wake(&Http3Worker::on_ip_wake, wake.get());
        }
        auto stopping(this Http3Worker const& self) noexcept -> bool {
            return self.workers.stopping() || !self.workers.healthy();
        }
        auto dispatch(this Http3Worker& self) -> Activity {
            auto active = self.listener.sessions() > 0;
            if (active && self.ip_port) self.listener.poll_ip();
            return {active, active};
        }
        auto expire(this Http3Worker& self, Clock::time_point) -> void {
            self.accounting.transfer_pending_probes(self.routing);
            self.routing.start_pending_probe();
            self.listener.process_traffic_closes();
        }
        auto update(this Http3Worker& self) -> Progress {
            self.listener.maintain();
            if (!self.listener.failed()) return Progress::idle;
            self.workers.record("HTTP/3 tunnel listener failed");
            return Progress::stop;
        }
        auto begin_shutdown(this Http3Worker& self) noexcept -> bool {
            if (!self.ip_port || !*self.ip_port) return false;
            (*self.ip_port)->set_wake(nullptr, nullptr);
            if (self.listener.failed() || !self.listener.sessions()) return false;
            self.listener.withdraw_ip();
            return true;
        }
        auto quiescent(this Http3Worker const& self) noexcept -> bool {
            return !self.listener.sessions() || self.listener.failed();
        }
        auto end_shutdown() noexcept -> void {}
        auto begin_stop(this Http3Worker& self) noexcept -> void { self.listener.stop(); }
        auto drained(this Http3Worker const& self) noexcept -> bool { return self.listener.drained(); }
        auto drain(this Http3Worker& self) noexcept -> void { self.listener.maintain(); }
        auto failure(this Http3Worker& self, std::exception_ptr) noexcept -> void {
            self.workers.record("HTTP/3 tunnel listener failed");
        }
        auto prepare(corosio::endpoint local, unsigned, unsigned)
            -> std::expected<std::uint16_t, std::string> override {
            auto bound = listener.prepare(local, false);
            if (!bound) return std::unexpected(bound.error().message());
            return bound->port();
        }
        auto start() -> void override { listener.start(); }
        auto run_loop() noexcept -> void override {
            run_worker(*this);
            listener.set_wake(nullptr);
            if (!listener.clean() || listener.failed()) workers.record("HTTP/3 tunnel listener failed");
            routing.stop();
        }
        ~Http3Worker() override {
            if (ip_port && *ip_port) (*ip_port)->set_wake(nullptr, nullptr);
            close_wake();
            listener.set_wake(nullptr);
        }
    };
    struct Http3Profile {
        std::optional<tls::ServerCredential> credential;
        std::shared_ptr<tls::AtomicServerCredential> atomic_credential;
        std::shared_ptr<tls::EchServerKeys const> ech_keys;
        relay::http3_datagrams::ListenerConfig config;
        relay::http3_datagrams::Device ip;
        std::array<std::uint8_t,16> address{};bool ipv6=false;
        std::uint16_t listen_port=0, bound_port=0;
        std::shared_ptr<relay::Server> accounting_owner;
        std::unique_ptr<relay::Server> endpoint_server;
        relay::QuicListenerWorkers workers;
        Http3Profile(std::optional<tls::ServerCredential> key,std::shared_ptr<tls::AtomicServerCredential> atomic_key,
            std::shared_ptr<tls::EchServerKeys const> ech,relay::http3_datagrams::ListenerConfig value)
            :credential(std::move(key)),atomic_credential(std::move(atomic_key)),ech_keys(std::move(ech)),config(std::move(value)) {}
    };
}
