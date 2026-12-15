export module relay.hysteria2_host;
import std;
import config;
import relay;
import relay.hysteria2_business;
import hysteria2.credential;
import hysteria2.listener;
import hysteria2.transport_options;
import tls.ech_server;
import tls.server_credential;
import quic.retry_admission;
import quic.datagram_port;
import net.datagram_driver;
import capy;
import corosio;

export namespace relay {
    // A configured Hysteria2 listener owns one typed QUIC owner per executor.
    // Credentials and routing are borrowed until every worker has joined.
    using Hysteria2HostFailure=std::variant<std::error_code,quic::RetryFailure,std::exception_ptr>;
    struct Hysteria2RuntimeFailure {
        enum class Kind {driver,initialization,callback,close,timeout,udp,unexpected} kind;
        std::optional<net::DatagramFailure> driver;
        std::optional<quic::DatagramPortError> port;
        std::optional<quic::RetryFailure> retry;
        std::error_code system;
        std::exception_ptr exception;
        int native=0;
    };
    class Hysteria2Host {
        struct Worker {
            Server routing{RoutingOnly{}};
            Hysteria2Business hooks;
            Hysteria2Business::Listener listener;
            std::shared_ptr<capy::BoundWake<corosio::io_context>> wake=std::make_shared<capy::BoundWake<corosio::io_context>>();
            std::atomic_bool probe_pending{false};
            static auto inherit(Server&,Server&,std::size_t,std::size_t,std::span<hysteria2::Password const>,std::span<std::string const>,config::Hysteria2Masquerade const&) -> Hysteria2Business;
            Worker(Server&,std::size_t,std::size_t,std::span<hysteria2::Password const>,std::span<std::string const>,tls::ServerCredential const*,std::shared_ptr<tls::AtomicServerCredential>,hysteria2::TransportOptions,config::Hysteria2Masquerade const&,std::shared_ptr<tls::EchServerKeys const>);
            auto post_wake() noexcept -> void;
            auto close_wake() noexcept -> void;
            ~Worker();
        };
        Server& parent_;tls::ServerCredential const* credential_=nullptr;
        std::shared_ptr<tls::AtomicServerCredential> atomic_credential_{};
        std::shared_ptr<tls::EchServerKeys const> ech_keys_{};
        std::span<hysteria2::Password const> passwords_;
        std::span<std::string const> names_;hysteria2::TransportOptions options_;
        config::Hysteria2Masquerade masquerade_;
        std::vector<std::unique_ptr<Worker>> workers_;std::vector<std::thread> threads_;
        mutable std::mutex probe_mu_;
        std::atomic_bool stop_{false},failed_{false};
        mutable std::mutex failure_mutex_;std::optional<Hysteria2RuntimeFailure> failure_;
        auto record(Hysteria2RuntimeFailure) noexcept -> void;
        auto loop(Worker&) noexcept -> void;
    public:
        Hysteria2Host(Server&,tls::ServerCredential const&,std::span<hysteria2::Password const>,std::span<std::string const>,hysteria2::TransportOptions options={},config::Hysteria2Masquerade masquerade={},std::shared_ptr<tls::EchServerKeys const> ech_keys={});
        Hysteria2Host(Server&,std::shared_ptr<tls::AtomicServerCredential>,std::span<hysteria2::Password const>,std::span<std::string const>,hysteria2::TransportOptions options={},config::Hysteria2Masquerade masquerade={},std::shared_ptr<tls::EchServerKeys const> ech_keys={});
        Hysteria2Host(Hysteria2Host const&)=delete;auto operator=(Hysteria2Host const&) -> Hysteria2Host& = delete;
        ~Hysteria2Host();
        auto start(std::uint16_t,bool,unsigned) -> std::expected<std::uint16_t,Hysteria2HostFailure>;
        auto start(corosio::endpoint,unsigned) -> std::expected<std::uint16_t,Hysteria2HostFailure>;
        [[nodiscard]] auto queue_outbound_probe(std::shared_ptr<OutboundProbe> probe) -> bool;
        auto healthy() const noexcept -> bool {return !failed_.load(std::memory_order_acquire);}
        auto failure() const -> std::optional<Hysteria2RuntimeFailure>;
        auto stop() noexcept -> void;
    };
}
