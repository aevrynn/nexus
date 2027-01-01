export module cli.masque_enabled;
import std;
import config;
import relay;
import relay.http3_datagrams.listener;
import relay.quic_listener_workers;
import tls.ech_server;
import tls.server_credential;
import cli.cert_reloader;
import cli.masque_ip_server;
import logging.cli;
import dns.local_config;
import capy;
import corosio;

export namespace cli::masque_enabled {
    // A listener worker owns its io_context; immutable credentials and target
    // policy outlive every worker and are erased only after all joins.
    class Runtime {
        struct Worker : relay::QuicWorker {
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
            Worker(relay::QuicListenerWorkers& owner, relay::Server& parent,
                std::size_t index,std::size_t count,relay::http3_datagrams::ListenerConfig const& config,
                tls::ServerCredential const* credential,std::shared_ptr<tls::AtomicServerCredential> atomic_credential,
                relay::http3_datagrams::Device* ip,std::shared_ptr<tls::EchServerKeys const> ech_keys)
                :accounting(parent),workers(owner),ip_port(ip),
                 listener(inherit_context(routing,parent,index,count),config,credential,std::move(atomic_credential),
                     dns::system_local_snapshots(),ip,parent,std::move(ech_keys)) {
                attach_wake();
                listener.set_wake(&wake->event());
                if(ip_port && *ip_port) (*ip_port)->set_wake(&Worker::on_ip_wake, wake.get());
            }
            auto stopping(this Worker const& self) noexcept -> bool {
                return self.workers.stopping() || !self.workers.healthy();
            }
            auto dispatch(this Worker& self) -> Activity {
                auto active = self.listener.sessions() > 0;
                if (active && self.ip_port) self.listener.poll_ip();
                return {active, active};
            }
            auto expire(this Worker& self, Clock::time_point) -> void {
                self.accounting.transfer_pending_probes(self.routing);
                self.routing.start_pending_probe();
                self.listener.process_traffic_closes();
            }
            auto update(this Worker& self) -> Progress {
                self.listener.maintain();
                if (!self.listener.failed()) return Progress::idle;
                self.workers.record("HTTP/3 tunnel listener failed");
                return Progress::stop;
            }
            auto begin_shutdown(this Worker& self) noexcept -> bool {
                if (!self.ip_port || !*self.ip_port) return false;
                (*self.ip_port)->set_wake(nullptr, nullptr);
                if (self.listener.failed() || !self.listener.sessions()) return false;
                self.listener.withdraw_ip();
                return true;
            }
            auto quiescent(this Worker const& self) noexcept -> bool {
                return !self.listener.sessions() || self.listener.failed();
            }
            auto end_shutdown() noexcept -> void {}
            auto begin_stop(this Worker& self) noexcept -> void { self.listener.stop(); }
            auto drained(this Worker const& self) noexcept -> bool { return self.listener.drained(); }
            auto drain(this Worker& self) noexcept -> void { self.listener.maintain(); }
            auto failure(this Worker& self, std::exception_ptr) noexcept -> void {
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
            ~Worker() override;
        };
        struct Profile {
            std::optional<tls::ServerCredential> credential;
            std::shared_ptr<tls::AtomicServerCredential> atomic_credential;
            std::shared_ptr<tls::EchServerKeys const> ech_keys;
            relay::http3_datagrams::ListenerConfig config;
            relay::http3_datagrams::Device ip;
            std::array<std::uint8_t,16> address{};bool ipv6=false;
            std::uint16_t listen_port=0, bound_port=0;
            std::string endpoint_name;
            std::shared_ptr<relay::Server> accounting_owner;
            std::unique_ptr<relay::Server> endpoint_server;
            relay::QuicListenerWorkers workers;
            Profile(std::optional<tls::ServerCredential> key,std::shared_ptr<tls::AtomicServerCredential> atomic_key,
                std::shared_ptr<tls::EchServerKeys const> ech,relay::http3_datagrams::ListenerConfig value)
                :credential(std::move(key)),atomic_credential(std::move(atomic_key)),ech_keys(std::move(ech)),config(std::move(value)) {}
        };
        std::vector<std::unique_ptr<Profile>> profiles_;
        std::vector<std::unique_ptr<Profile>> endpoint_profiles_;
        static auto start_profile(Profile&,relay::Server&,std::uint16_t,unsigned) -> std::expected<std::uint16_t,std::string>;
        static auto stop_profile(Profile&) noexcept -> void;
    public:
        explicit Runtime(bool) noexcept {}
        Runtime(Runtime const&)=delete;auto operator=(Runtime const&) -> Runtime& = delete;
        ~Runtime(){stop();}
        auto resize(std::size_t count) -> void {profiles_.resize(count);}
        auto configure(std::size_t,config::InboundConfig const&,
            cli::CertReloaderHub* cert_reloaders=nullptr,logging::Runtime const* logs=nullptr) -> std::expected<void,std::string>;
        auto configure_endpoint(std::string_view name,config::Http3ServerEndpoint const& ep,
            cli::CertReloaderHub* cert_reloaders=nullptr,
            logging::Runtime const* logs=nullptr,std::shared_ptr<MasqueUserspacePortHooks> hooks={})
            -> std::expected<std::size_t,std::string>;
        auto start(std::size_t,relay::Server&,std::uint16_t,unsigned) -> std::expected<std::uint16_t,std::string>;
        auto start_endpoints(std::shared_ptr<relay::Server>,unsigned) -> std::expected<std::vector<std::uint16_t>,std::string>;
        [[nodiscard]] auto has_endpoints() const noexcept -> bool {return !endpoint_profiles_.empty();}
        [[nodiscard]] auto endpoint_count() const noexcept -> std::size_t {return endpoint_profiles_.size();}
        [[nodiscard]] auto endpoint_bound_port(std::size_t idx) const noexcept -> std::uint16_t {
            return idx<endpoint_profiles_.size() && endpoint_profiles_[idx] ? endpoint_profiles_[idx]->bound_port : 0;
        }
        [[nodiscard]] auto endpoint_device_name(std::size_t idx) const -> std::string {
            return (idx<endpoint_profiles_.size() && endpoint_profiles_[idx] && endpoint_profiles_[idx]->ip)
                ? endpoint_profiles_[idx]->ip->device_name() : std::string{};
        }
        [[nodiscard]] auto endpoint_healthy(std::size_t idx) const noexcept -> bool {
            return idx<endpoint_profiles_.size() && endpoint_profiles_[idx] &&
                endpoint_profiles_[idx]->workers.healthy() && !endpoint_profiles_[idx]->workers.stopping() &&
                endpoint_profiles_[idx]->bound_port != 0;
        }
        [[nodiscard]] auto queue_outbound_probe(std::size_t,std::shared_ptr<relay::OutboundProbe>) -> bool;
        auto healthy() const noexcept -> bool {
            auto ok=[](auto const& p){return !p || p->workers.healthy();};
            return std::ranges::all_of(profiles_,ok) && std::ranges::all_of(endpoint_profiles_,ok);
        }
        auto failure() const -> std::optional<std::string> {return healthy() ? std::nullopt : std::optional<std::string>{"HTTP/3 tunnel listener worker failed"};}
        auto stop() noexcept -> void {
            for(auto& p:endpoint_profiles_)if(p)stop_profile(*p);
            for(auto& p:profiles_)if(p)stop_profile(*p);
        }
    };
}
