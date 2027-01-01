export module relay.quic_application_host;
import std;
import relay;
import relay.quic_listener_workers;
export import relay.quic_application_listener;
import capy;
import corosio;

export namespace relay::quic_app {
    class Host {
        struct Worker : QuicWorker {
            Host& host;
            Listener listener;
            Worker(Host&, std::size_t index, std::size_t count);
            ~Worker() override;
            auto prepare(corosio::endpoint local, unsigned index, unsigned count)
                -> std::expected<std::uint16_t, std::string> override {
                return listener.prepare(local, index, count);
            }
            auto start() -> void override { listener.start(); }
            auto run_loop() noexcept -> void override {
                run_worker(*this);
                routing.stop();
                listener.drain();
            }
            auto stopping() const noexcept -> bool { return host.workers_.stopping() || !host.healthy(); }
            auto dispatch() -> Activity {
                listener.dispatch();
                return {listener.sessions(), listener.tasks()};
            }
            auto expire(Clock::time_point now) noexcept -> void { listener.maintain(now); }
            auto update() noexcept -> Progress {
                if (!listener.failed()) return Progress::idle;
                host.workers_.record("QUIC datagram driver failed");
                return Progress::stop;
            }
            auto begin_shutdown() noexcept -> bool { listener.begin_shutdown(); return true; }
            auto quiescent() const noexcept -> bool { return listener.quiescent(); }
            auto end_shutdown() noexcept -> void {
                if (!listener.quiescent() || listener.close_failed()) host.workers_.record("QUIC close packet could not be delivered");
            }
            auto begin_stop() noexcept -> void { listener.stop(); }
            auto drained() const noexcept -> bool { return listener.drained(); }
            auto drain() noexcept -> void { listener.drain(); }
            auto failure(std::exception_ptr) noexcept -> void { host.workers_.record("QUIC worker failed"); }
        };

        Server& parent_;
        ServerProfile& profile_;
        QuicListenerWorkers workers_;

    public:
        Host(Server& parent, ServerProfile& profile) : parent_(parent), profile_(profile) {}
        Host(Host const&) = delete;
        auto operator=(Host const&) -> Host& = delete;
        ~Host();
        [[nodiscard]] auto start(corosio::endpoint, unsigned) -> std::expected<std::uint16_t, std::string>;
        [[nodiscard]] auto queue_outbound_probe(std::shared_ptr<OutboundProbe> probe) -> bool;
        [[nodiscard]] auto healthy() const noexcept -> bool { return workers_.healthy(); }
        [[nodiscard]] auto failure() const -> std::optional<std::string>;
        auto stop() noexcept -> void;
    };
}
