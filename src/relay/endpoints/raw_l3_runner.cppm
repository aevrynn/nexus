// The device owns its routing executor. One live port per attempt, one
// wakeup on the transition from an empty packet queue to a nonempty queue.
module relay:raw_l3_runner;
import std;
import capy;
import corosio;
import platform.socket_options;
import platform.network_state;
import relay.l3_mux;
import relay.session_quota;
import :types;
import :route_interface;
import :server_interface;
import :session_interface;
import :tunnel_facade;
import :relay_pool;
import :internal_decls;
import :raw_l3_host;
import :plugin_ip;
import :plugin_ip_io;
import :plugin_ip_driver;

namespace relay::raw_l3_detail {
    class RawL3Runner {
        using Host = endpoints::ip_detail::Host;
        using Admission = endpoints::RawAdmission;
        static constexpr std::size_t backlog = 512;
        IpPortHandle config_;
        endpoints::RawL3Callbacks callbacks_;
        std::shared_ptr<Server> endpoint_server_;
        std::unique_ptr<Server> routing_;
        std::jthread worker_;
        std::optional<std::size_t> detour_;

        struct Packet {
            std::uint64_t revision;
            std::vector<std::uint8_t> bytes;
        };
        // Two reusable queues. The TUN reader must relinquish its borrowed
        // buffer before returning to the platform. Keep the allocated packet
        // capacity for the next burst instead of allocating per submission.
        struct Batch {
            std::vector<Packet> slots;
            std::size_t count = 0;
            auto clear() noexcept -> void {
                // Retain one ordinary burst, never the maximum backlog of
                // full-size datagrams after a transient congestion event.
                while (slots.size() > L3Mux::send_batch_limit) slots.pop_back();
                for (auto& slot : slots)
                    if (slot.bytes.capacity() > 4096) std::vector<std::uint8_t>{}.swap(slot.bytes);
                count = 0;
            }
            auto push(std::uint64_t revision, L3Mux::PacketView packet) -> void {
                if (count == slots.size()) slots.emplace_back();
                auto& slot = slots[count];
                slot.revision = revision;
                slot.bytes.assign(packet.begin(), packet.end());
                ++count;
            }
        };

        mutable std::mutex mu_;
        std::shared_ptr<Host> active_;
        std::atomic<std::uint64_t> reconnect_epoch_{0};
        Batch queue_;
        std::shared_ptr<capy::BoundWake<io::io_context>> wake_ =
            std::make_shared<capy::BoundWake<io::io_context>>();
        std::stop_source stop_;
        std::atomic_bool stopped_{true}, drained_{true}, failed_{false};
        std::optional<std::string> error_;

        auto fail(std::string_view message) noexcept -> void {
            failed_.store(true, std::memory_order_release);
            try {
                { std::lock_guard guard(mu_); error_.emplace(message); }
                if (callbacks_.on_health) callbacks_.on_health(false, message);
            } catch (...) {}
        }

        auto transmit(Host& host, Batch& batch) -> capy::task<> {
            auto& event = wake_->event();
            std::size_t burst = 0;
            while (!host.stopped && !host.failure && !stop_.stop_requested()) {
                event.clear();
                {
                    std::lock_guard guard(mu_);
                    if (reconnect_epoch_.load(std::memory_order_relaxed) == host.generation) break;
                    std::swap(batch, queue_);
                }
                if (!batch.count) {
                    burst = 0;
                    auto [ec] = co_await event.wait();
                    if (ec) break;
                    continue;
                }
                if (batch.count == backlog && callbacks_.on_writable) callbacks_.on_writable();
                auto first = std::size_t{};
                unsigned refusals = 0;
                while (first < batch.count && !host.stopped && !host.failure && !stop_.stop_requested()) {
                    if (reconnect_epoch_.load(std::memory_order_relaxed) == host.generation) co_return;
                    std::array<L3Mux::PacketView, L3Mux::send_batch_limit> views;
                    if (!host.revision || batch.slots[first].revision != host.revision) { ++first; continue; }
                    std::size_t count = 0;
                    while (count < views.size() && first + count < batch.count) {
                        auto const& packet = batch.slots[first + count];
                        if (packet.revision != host.revision || packet.bytes.size() > host.mux.endpoint().mtu ||
                            (packet.bytes.front() >> 4 != 4 && packet.bytes.front() >> 4 != 6)) break;
                        views[count++] = packet.bytes;
                    }
                    if (!count) { ++first; continue; }
                    auto accepted = Host::send_batch(&host, std::span(views).first(count));
                    first += accepted;
                    burst += accepted;
                    if (burst >= 128) {
                        burst = 0;
                        co_await capy::yield_to_executor();
                    }
                    if (accepted) refusals = 0;
                    if (accepted < count) {
                        // Ownership changes only for a complete prefix. A
                        // paused reader resumes as soon as queue space opens.
                        auto delay = std::chrono::milliseconds(1u << refusals);
                        refusals = std::min(refusals + 1, 5u);
                        auto [ec] = co_await io::delay(delay);
                        if (ec) co_return;
                    }
                }
                batch.clear();
            }
        }

        auto attempt(Batch& batch) -> capy::task<bool> {
            auto& context = routing_->executor_context();
            auto quota = routing_->acquire_session();
            if (!quota) co_return false;
            Session session(context);
            routing_->attach_session(session, std::move(*quota));
            auto options = config_->binding.options;
            TunnelFactory const* lower = nullptr;
            if (detour_) {
                if (*detour_ == 0) {
                    if (session.direct_tcp_options) options = *session.direct_tcp_options;
                } else {
                    auto index = *detour_ - 2;
                    if (!session.tunnel_factories || index >= session.tunnel_factories->size()) co_return false;
                    lower = &(*session.tunnel_factories)[index];
                }
            }
            auto host = std::make_shared<Host>(context, config_, std::move(options), lower, WorkerEpoch::next_id());
            host->raw_l3 = callbacks_;
            host->raw_wake = &wake_->event();
            {
                std::lock_guard guard(mu_);
                queue_.clear();
                active_ = host;
            }
            bool connected = false;
            try {
                auto until = Clock::now() + std::chrono::milliseconds(config_->binding.timeout_ms);
                DnsSlot dns{};
                connected = co_await host->ensure_started(session, dns, until);
                if (connected) co_await transmit(*host, batch);
            } catch (...) {}
            host->stop();
            // Keep the closing worker visible to a concurrent network
            // retirement, which also cancels graceful final datagrams.
            if (host->loop_active) co_await capy::run(std::stop_token{})(host->join());
            {
                std::lock_guard guard(mu_);
                active_.reset();
                queue_.clear();
            }
            batch.clear();
            co_return connected;
        }

        auto run() -> capy::task<> {
            Batch batch;
            auto backoff = std::chrono::milliseconds(250);
            while (!stop_.stop_requested()) {
                if (co_await attempt(batch)) backoff = std::chrono::milliseconds(250);
                if (stop_.stop_requested()) break;
                if (callbacks_.on_health) callbacks_.on_health(false, "reconnecting");
                auto [ec] = co_await io::delay(backoff);
                if (ec) break;
                backoff = std::min(backoff * 2, std::chrono::milliseconds(2000));
            }
        }

        auto run_on_context() noexcept -> void {
            auto& context = routing_->executor_context();
            wake_->attach(context);
            bool done = false;
            auto finish = [&]() noexcept { done = true; context.stop(); };
            try {
                capy::run_async(context.get_executor(), stop_.get_token(), finish,
                    [&](std::exception_ptr) noexcept { fail("IP worker failed"); finish(); })(run());
                while (!done) { context.restart(); context.run(); }
            } catch (...) { fail("IP worker executor failed"); }
            wake_->close();
            drained_.store(done, std::memory_order_release);
        }

    public:
        RawL3Runner(IpPortHandle config, endpoints::RawL3Callbacks callbacks)
            : config_(std::move(config)), callbacks_(std::move(callbacks)) {}
        ~RawL3Runner() { stop(); }

        auto start(std::shared_ptr<Server> parent, std::optional<std::size_t> detour)
            -> std::expected<void, std::string> {
            if (routing_ || worker_.joinable()) return std::unexpected("system TUN is already running");
            if (detour && *detour == 1) return std::unexpected("system TUN detour points to block");
            if (!parent && detour && *detour >= 2)
                return std::unexpected("detoured system TUN requires endpoint routing server");
            auto created = Server::create_routing_only();
            if (!created) return std::unexpected("cannot create system TUN routing context");
            if (parent) (*created)->inherit_routing(*parent, 0, 1, std::nullopt, true);
            if (auto p = (*created)->prepare_routing(1); !p)
                return std::unexpected("system TUN routing prepare failed: " + p.error().message());
            if (auto a = (*created)->activate_context(); !a)
                return std::unexpected("system TUN routing activate failed: " + a.error().message());
            stop_ = std::stop_source{};
            endpoint_server_ = std::move(parent);
            routing_ = std::move(*created);
            detour_ = detour;
            stopped_.store(false, std::memory_order_release);
            drained_.store(false, std::memory_order_release);
            failed_.store(false, std::memory_order_release);
            { std::lock_guard guard(mu_); error_.reset(); }
            try { worker_ = std::jthread([this] { run_on_context(); }); }
            catch (...) {
                drained_.store(true, std::memory_order_release);
                stop();
                return std::unexpected("cannot start system TUN worker");
            }
            return {};
        }

        auto send_ip(L3Mux::PacketView packet) -> Admission {
            if (stopped_.load(std::memory_order_acquire) || packet.empty() || packet.size() > 65535)
                return Admission::unavailable;
            bool first, full;
            {
                std::lock_guard guard(mu_);
                if (!active_ || stopped_.load(std::memory_order_relaxed) || queue_.count >= backlog)
                    return Admission::unavailable;
                auto revision = active_->raw_revision.load(std::memory_order_acquire);
                if (!revision) return Admission::unavailable;
                first = !queue_.count;
                queue_.push(revision, packet);
                full = queue_.count == backlog;
            }
            if (first) (void)wake_->notify();
            return full ? Admission::accepted_full : Admission::accepted;
        }

        auto reconnect() noexcept -> void {
            {
                std::lock_guard guard(mu_);
                if (!active_ || stopped_.load(std::memory_order_relaxed)) return;
                reconnect_epoch_.store(active_->generation, std::memory_order_relaxed);
            }
            (void)wake_->notify();
        }

        auto network_change(std::shared_ptr<platform::network::Snapshot const> previous,
                            std::shared_ptr<platform::network::Snapshot const> current) noexcept -> void {
            if (!current || stopped_.load(std::memory_order_acquire)) return;
            (void)wake_->post_work([this, previous = std::move(previous), current = std::move(current)]() noexcept {
                if (stopped_.load(std::memory_order_acquire)) return;
                std::shared_ptr<Host> host;
                { std::lock_guard guard(mu_); host = active_; }
                if (host) {
                    auto const& options = host->lower ? routing_->direct_socket_options() : host->options;
                    auto factories = host->network_factories;
                    if (network_affects_outbound(host->lower, factories, options.binding, previous.get(), current.get()))
                        host->stop(true);
                }
                routing_->request_network_change(previous, current);
                try { (void)routing_->prepare_poll(); } catch (...) { fail("IP routing reset failed"); }
            });
        }

        auto stop() noexcept -> void {
            if (stopped_.exchange(true, std::memory_order_acq_rel)) return;
            stop_.request_stop();
            (void)wake_->notify();
            if (worker_.joinable()) worker_.join();
            if (routing_) {
                routing_->stop();
                routing_.reset();
            }
            endpoint_server_.reset();
        }
        [[nodiscard]] auto drained() const noexcept -> bool { return drained_.load(std::memory_order_acquire); }
        [[nodiscard]] auto healthy() const noexcept -> bool { return !failed_.load(std::memory_order_acquire); }
        [[nodiscard]] auto failure() const -> std::optional<std::string> {
            std::lock_guard guard(mu_);
            return error_;
        }
    };
}
