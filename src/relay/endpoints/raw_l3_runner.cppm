// Shared executor/detour/reconnect runner for raw L3 system TUN endpoints.
export module relay:raw_l3_runner;
import std;
import capy;
import corosio;
import platform.socket_options;
import :route_interface;
import :server_interface;
import :session_interface;
import :tunnel_facade;
import :types;
import :raw_l3_host;
import relay.session_quota;

export namespace relay::raw_l3_detail {
    namespace io = ::corosio;
    using Clock = std::chrono::steady_clock;

    template<class Profile, class Host, class DialOpts = platform::SocketBinding>
    class RawL3Runner {
        std::shared_ptr<Profile> profile_;
        endpoints::RawL3Callbacks callbacks_;
        DialOpts default_dial_opts_;
        std::uint32_t connect_timeout_ms_ = 10000;

        std::shared_ptr<Server> endpoint_server_;
        std::unique_ptr<Server> routing_;
        io::io_context* ctx_ = nullptr;
        std::jthread worker_;
        std::optional<std::size_t> detour_index_;

        mutable std::mutex mu_;
        std::shared_ptr<Host> active_host_;
        using TxBatch = std::vector<std::vector<std::uint8_t>>;
        TxBatch tx_q_;
        std::shared_ptr<capy::BoundWake<io::io_context>> tx_wake_ =
            std::make_shared<capy::BoundWake<io::io_context>>();
        std::stop_source stop_src_;
        std::atomic_bool stopped_{false};
        std::atomic_bool drained_{true};
        std::atomic_bool failed_{false};
        std::optional<std::string> err_;

        static auto reconnect_delay_task(std::chrono::milliseconds backoff) -> capy::task<> {
            (void)co_await io::delay(backoff);
        }

        auto post_executor_stop() noexcept -> void {
            (void)tx_wake_->post_work([this]() noexcept {
                std::shared_ptr<Host> h;
                {
                    std::lock_guard lk(mu_);
                    h = active_host_;
                }
                if (h) h->stop();
                tx_wake_->event().set();
            });
        }

        auto tx_loop(Host* host) -> capy::task<capy::results<>> {
            TxBatch batch;
            while (!stopped_.load(std::memory_order_acquire) && !host->stopped) {
                tx_wake_->event().clear();
                {
                    std::lock_guard lk(mu_);
                    batch.swap(tx_q_);
                }
                if (batch.empty()) {
                    auto [ec] = co_await tx_wake_->event().wait();
                    if (ec) break;
                    continue;
                }
                for (auto const& pkt : batch) (void)Host::send_ip(host, pkt);
                batch.clear();
            }
            co_return capy::results<>{};
        }

        auto run_on_context() -> void {
            bool all_hosts_drained = true;
            struct DrainGuard {
                RawL3Runner& self;
                bool& all_drained;
                ~DrainGuard() {
                    self.tx_wake_->close();
                    if (self.profile_ && self.ctx_) {
                        std::lock_guard plk(self.profile_->mutex);
                        self.profile_->stopped_contexts.insert(self.ctx_);
                        if (all_drained) {
                            self.profile_->hosts.erase(self.ctx_);
                            std::erase_if(self.profile_->retired, [&](auto const& e) { return e.first == self.ctx_; });
                        }
                        self.profile_->hosts_epoch.bump();
                    }
                    self.drained_.store(all_drained, std::memory_order_release);
                }
            } drain_guard{*this, all_hosts_drained};
            tx_wake_->attach(*ctx_);

            auto backoff = std::chrono::milliseconds(250);
            while (!stopped_.load(std::memory_order_acquire) && !stop_src_.stop_requested()) {
                TunnelFactory const* lower = nullptr;
                std::unique_ptr<Session> sess = std::make_unique<Session>(*ctx_);
                std::optional<SessionQuota::Lease> lease;
                Server* srv = routing_ ? routing_.get() : endpoint_server_.get();
                if (srv) {
                    lease = srv->acquire_session();
                    if (lease) srv->attach_session(*sess, std::move(*lease));
                }
                auto dial_opts = default_dial_opts_;
                if (detour_index_) {
                    if (*detour_index_ == 0 && sess->direct_tcp_options) {
                        if constexpr (std::same_as<DialOpts, platform::TcpSocketOptions>) dial_opts = *sess->direct_tcp_options;
                        else dial_opts = sess->direct_tcp_options->binding;
                    } else if (*detour_index_ == 1) {
                        failed_.store(true, std::memory_order_release);
                        { std::lock_guard lk(mu_); err_ = "detour points to block"; }
                        if (callbacks_.on_health) callbacks_.on_health(false, "detour points to block");
                        break;
                    } else if (*detour_index_ >= 2) {
                        std::size_t const phys = *detour_index_ - 2;
                        if (!srv || !lease || !sess->tunnel_factories || phys >= sess->tunnel_factories->size()) {
                            if (callbacks_.on_health) callbacks_.on_health(false, "detour unavailable");
                            bool waited = false;
                            auto delay_done = [&]() noexcept { waited = true; ctx_->stop(); };
                            capy::run_async(ctx_->get_executor(), stop_src_.get_token(), delay_done,
                                [&](std::exception_ptr) noexcept { delay_done(); })(reconnect_delay_task(backoff));
                            while (!waited) { ctx_->restart(); ctx_->run(); }
                            backoff = std::min(backoff * 2, std::chrono::milliseconds(2000));
                            continue;
                        }
                        lower = &(*sess->tunnel_factories)[phys];
                    }
                }
                auto host = profile_->get_host(*ctx_, dial_opts, lower);
                if (!host) {
                    failed_.store(true, std::memory_order_release);
                    { std::lock_guard lk(mu_); err_ = "cannot allocate protocol host"; }
                    if (callbacks_.on_health) callbacks_.on_health(false, "allocation failed");
                    break;
                }
                host->raw_l3 = callbacks_;
                { std::lock_guard lk(mu_); active_host_ = host; tx_q_.clear(); }

                bool done = false;
                auto attempt_task = [&]() -> capy::task<> {
                    DnsSlot dns{};
                    auto dl = Clock::now() + std::chrono::milliseconds(connect_timeout_ms_);
                    if (co_await host->ensure_started(*sess, dns, dl)) {
                        if (callbacks_.on_health) callbacks_.on_health(true, "connected");
                        backoff = std::chrono::milliseconds(250);
                        auto monitor = [&]() -> capy::task<capy::results<>> {
                            while (!stopped_.load(std::memory_order_acquire) && !host->stopped && host->loop_active) {
                                auto [ec] = co_await io::delay(std::chrono::milliseconds(250));
                                if (ec) break;
                            }
                            host->stop();
                            tx_wake_->event().set();
                            co_return capy::results<>{};
                        };
                        (void)co_await capy::when_all(tx_loop(host.get()), monitor());
                    }
                    host->stop();
                };
                capy::run_async(ctx_->get_executor(), stop_src_.get_token(),
                    [&]() noexcept { done = true; ctx_->stop(); },
                    [&](std::exception_ptr) noexcept { done = true; ctx_->stop(); })(attempt_task());
                while (!done) { ctx_->restart(); ctx_->run(); }
                if (host->loop_active || host->connecting) {
                    host->stop();
                    auto drain_dl = Clock::now() + std::chrono::seconds(5);
                    auto drain_task = [&]() -> capy::task<> {
                        while ((host->loop_active || host->connecting) && Clock::now() < drain_dl) {
                            auto [ec] = co_await io::delay(std::chrono::milliseconds(20));
                            if (ec) break;
                        }
                    };
                    bool drained_host = false;
                    capy::run_async(ctx_->get_executor(),
                        [&]() noexcept { drained_host = true; ctx_->stop(); },
                        [&](std::exception_ptr) noexcept { drained_host = true; ctx_->stop(); })(drain_task());
                    while (!drained_host) { ctx_->restart(); ctx_->run(); }
                }
                { std::lock_guard lk(mu_); active_host_.reset(); }
                if (host->loop_active || host->connecting) {
                    all_hosts_drained = false;
                    failed_.store(true, std::memory_order_release);
                    { std::lock_guard lk(mu_); err_ = "protocol host failed to drain"; }
                    if (callbacks_.on_health) callbacks_.on_health(false, "host drain timeout");
                    break;
                }
                if (stopped_.load(std::memory_order_acquire) || stop_src_.stop_requested()) break;
                if (callbacks_.on_health) callbacks_.on_health(false, "reconnecting");
                bool waited = false;
                auto delay_done = [&]() noexcept { waited = true; ctx_->stop(); };
                capy::run_async(ctx_->get_executor(), stop_src_.get_token(), delay_done,
                    [&](std::exception_ptr) noexcept { delay_done(); })(reconnect_delay_task(backoff));
                while (!waited) { ctx_->restart(); ctx_->run(); }
                backoff = std::min(backoff * 2, std::chrono::milliseconds(2000));
            }
        }

    public:
        RawL3Runner(std::shared_ptr<Profile> profile, endpoints::RawL3Callbacks callbacks,
                    DialOpts dial_opts, std::uint32_t timeout_ms)
            : profile_(std::move(profile)), callbacks_(std::move(callbacks)),
              default_dial_opts_(std::move(dial_opts)), connect_timeout_ms_(timeout_ms) {}

        ~RawL3Runner() { stop(); }

        auto start(std::shared_ptr<Server> endpoint_server, std::optional<std::size_t> detour_idx)
            -> std::expected<void, std::string> {
            endpoint_server_ = std::move(endpoint_server);
            detour_index_ = detour_idx;
            if (!endpoint_server_ && detour_idx && *detour_idx >= 2)
                return std::unexpected("detoured system TUN requires endpoint routing server");
            auto created = Server::create_routing_only();
            if (!created) return std::unexpected("cannot create system TUN routing context");
            if (endpoint_server_) (*created)->inherit_routing(*endpoint_server_, 0, 1, std::nullopt, true);
            if (auto p = (*created)->prepare_routing(1); !p)
                return std::unexpected("system TUN routing prepare failed: " + p.error().message());
            if (auto a = (*created)->activate_context(); !a)
                return std::unexpected("system TUN routing activate failed: " + a.error().message());
            routing_ = std::move(*created);
            ctx_ = &routing_->executor_context();
            stopped_.store(false, std::memory_order_release);
            drained_.store(false, std::memory_order_release);
            worker_ = std::jthread([this](std::stop_token) { run_on_context(); });
            return {};
        }

        auto send_ip(std::span<std::uint8_t const> pkt) -> bool {
            if (stopped_.load(std::memory_order_acquire) || pkt.empty()) return false;
            bool first;
            {
                std::lock_guard lk(mu_);
                if (!active_host_ || stopped_.load(std::memory_order_acquire) || tx_q_.size() >= 512) return false;
                first = tx_q_.empty();
                tx_q_.emplace_back(pkt.begin(), pkt.end());
            }
            // The consumer clears the event before swapping the complete FIFO.
            if (first) (void)tx_wake_->notify();
            return true;
        }

        auto stop() noexcept -> void {
            if (stopped_.exchange(true, std::memory_order_acq_rel)) {
                if (worker_.joinable()) worker_.join();
                return;
            }
            stop_src_.request_stop();
            post_executor_stop();
            if (worker_.joinable()) worker_.join();
            if (routing_) {
                if (!drained_.load(std::memory_order_acquire)) std::abort();
                routing_->stop();
                routing_.reset();
            }
            ctx_ = nullptr;
        }

        [[nodiscard]] auto drained() const noexcept -> bool { return drained_.load(std::memory_order_acquire); }
        [[nodiscard]] auto healthy() const noexcept -> bool { return !failed_.load(std::memory_order_acquire); }
        [[nodiscard]] auto failure() const -> std::optional<std::string> {
            std::lock_guard lk(mu_);
            return err_;
        }
    };
}
