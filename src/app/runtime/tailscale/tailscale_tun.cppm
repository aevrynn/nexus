// OS TUN owner with serialized reconfiguration and route restoration.
export module cli.tailscale_tun;
import std;
import packet.endpoint_tun;
import cli.tailscale_pkt_wait;

export namespace cli::tailscale_endpoint {


    class NetlinkWorker {
        enum class Op { none, apply, revoke };
        std::string interface_;
        mutable std::mutex start_mu_, mutex_, io_mutex_, wait_mu_;
        std::condition_variable cv_, wait_cv_, revoked_;
        std::thread worker_;
        std::jthread wait_thread_;
        packet::EndpointTunPort port_;
        std::uint64_t desired_gen_ = 0, completed_gen_ = 0, applied_version_ = 0, fd_gen_ = 0;
        Op desired_op_ = Op::none;
        packet::EndpointTunConfig desired_config_{};
        std::optional<packet::EndpointTunConfig> applied_config_;
        void (*notify_cb_)(void*) noexcept = nullptr;
        void* notify_ctx_ = nullptr;
        std::size_t notify_active_ = 0;
        std::condition_variable notify_done_cv_;
        bool need_revoke_ = false, busy_ = false, failed_ = false, shutdown_ = false, drain_failed_ = false;
        bool waiter_armed_ = true, wait_stop_ = false, probe_pending_ = false;
        struct UnderlayKey {
            std::uint8_t family = 0;
            std::array<std::uint8_t, 16> address{};
            auto operator==(UnderlayKey const&) const noexcept -> bool = default;
        };
        struct UnderlayEntry { UnderlayKey key; std::optional<bool> reachable; std::chrono::steady_clock::time_point probed_at; };
        mutable std::mutex probe_mu_;
        std::vector<UnderlayEntry> underlay_cache_;
        std::vector<UnderlayKey> probe_queue_;
        std::atomic<std::uint64_t> underlay_ver_{0};

        auto wake_notify_locked(std::unique_lock<std::mutex>& lock) noexcept -> void {
            auto* cb = notify_cb_;
            auto* ctx = notify_ctx_;
            if (!cb) return;
            ++notify_active_;
            lock.unlock();
            cb(ctx);
            lock.lock();
            if (--notify_active_ == 0) notify_done_cv_.notify_all();
        }
        auto stop_waiter(packet::EndpointTunPort* wake_port = nullptr) noexcept -> void {
            if (wait_thread_.joinable()) {
                {
                    std::lock_guard wlk(wait_mu_);
                    wait_stop_ = true;
                }
                wait_cv_.notify_one();
                wait_thread_.request_stop();
                if (wake_port && *wake_port) (*wake_port)->wake();
                wait_thread_.join();
            }
            wait_thread_ = {};
        }
        auto start_waiter_if_needed(packet::EndpointTunPort* p) noexcept -> void {
            if (!p || !*p || (uses_native_tun_fd() && (*p)->native_fd() >= 0) || wait_thread_.joinable()) return;
            {
                std::lock_guard wlk(wait_mu_);
                waiter_armed_ = true;
                wait_stop_ = false;
            }
            try {
                wait_thread_ = std::jthread([this, p](std::stop_token st) noexcept {
                    while (!st.stop_requested()) {
                        {
                            std::unique_lock wlk(wait_mu_);
                            wait_cv_.wait(wlk, [&] { return wait_stop_ || st.stop_requested() || waiter_armed_; });
                            if (wait_stop_ || st.stop_requested()) break;
                        }
                        auto r = (*p)->wait_readable(packet::tun_wait_forever);
                        if (r == packet::EndpointTunWaitResult::readable) {
                            {
                                std::lock_guard wlk(wait_mu_);
                                waiter_armed_ = false;
                            }
                            std::unique_lock lk(mutex_);
                            wake_notify_locked(lk);
                        } else if (r == packet::EndpointTunWaitResult::error) {
                            break;
                        }
                    }
                });
            } catch (...) {}
        }
        auto stop_port() noexcept -> void {
            packet::EndpointTunPort* raw = nullptr;
            { std::lock_guard io_lk(io_mutex_); raw = port_ ? &port_ : nullptr; }
            stop_waiter(raw);
            packet::EndpointTunPort doomed;
            { std::lock_guard io_lk(io_mutex_); doomed = std::move(port_); ++fd_gen_; }
            if (doomed) {
                doomed->close();
                if (!doomed->drained()) { std::lock_guard lock(mutex_); drain_failed_ = true; failed_ = true; }
            }
        }
        auto apply_port(packet::EndpointTunConfig const& cfg) -> bool {
            packet::EndpointTunPort* raw = nullptr;
            { std::lock_guard io_lk(io_mutex_); raw = port_ ? &port_ : nullptr; }
            if (raw && !(*raw)->needs_reconfigure_when_unchanged() && cfg == (*raw)->applied_config()) {
                start_waiter_if_needed(raw);
                return true;
            }
            stop_waiter(raw);
            packet::EndpointTunPort existing;
            { std::lock_guard io_lk(io_mutex_); existing = std::move(port_); ++fd_gen_; }
            if (existing) {
                auto rec = existing->reconfigure(cfg);
                if (rec) {
                    { std::lock_guard io_lk(io_mutex_); port_ = std::move(existing); ++fd_gen_; }
                    start_waiter_if_needed(&port_);
                    return true;
                }
                existing->close();
                if (!existing->drained()) { std::lock_guard lock(mutex_); drain_failed_ = true; failed_ = true; }
                return false;
            }
            bool open_drained = true;
            auto opened = packet::EndpointSystemTunDevice::open(cfg, &open_drained);
            if (!opened) {
                if (!open_drained) { std::lock_guard lock(mutex_); drain_failed_ = true; failed_ = true; }
                return false;
            }
            { std::lock_guard io_lk(io_mutex_); port_ = std::move(*opened); ++fd_gen_; }
            start_waiter_if_needed(&port_);
            return true;
        }
        auto drain_probes_and_wake(std::unique_lock<std::mutex>& lock) noexcept -> void {
            probe_pending_ = false;
            lock.unlock();
            std::vector<UnderlayKey> todo;
            { std::lock_guard plk(probe_mu_); todo.swap(probe_queue_); }
            bool changed = false;
            for (auto const& k : todo) {
                if ([&] { std::lock_guard lk(mutex_); return shutdown_; }()) break;
                auto val = packet::has_physical_underlay_route(k.family, k.address);
                auto now = std::chrono::steady_clock::now();
                std::lock_guard plk(probe_mu_);
                auto it = std::ranges::find(underlay_cache_, k, [](auto const& x) noexcept -> auto const& { return x.key; });
                if (it != underlay_cache_.end()) {
                    if (it->reachable.value_or(true) != val.value_or(true)) changed = true;
                    it->reachable = val; it->probed_at = now;
                } else {
                    try {
                        if (underlay_cache_.size() >= 1024) {
                            auto oldest = std::ranges::min_element(underlay_cache_, {}, [](auto const& x) noexcept { return x.probed_at; });
                            if (oldest != underlay_cache_.end()) *oldest = {k, val, now};
                        } else underlay_cache_.push_back({k, val, now});
                        if (val == std::optional<bool>(false)) changed = true;
                    } catch (...) {}
                }
            }
            lock.lock();
            if (changed) { underlay_ver_.fetch_add(1, std::memory_order_release); wake_notify_locked(lock); }
        }
        auto run() noexcept -> void {
            std::unique_lock lock(mutex_);
            for (;;) {
                cv_.wait(lock, [&] { return shutdown_ || need_revoke_ || desired_gen_ != completed_gen_ || probe_pending_; });
                if (need_revoke_ || shutdown_) {
                    auto gen = desired_gen_; bool ending = shutdown_;
                    need_revoke_ = false; busy_ = true; applied_config_.reset(); ++applied_version_;
                    lock.unlock();
                    stop_port();
                    lock.lock();
                    if (desired_op_ == Op::revoke && desired_gen_ == gen) {
                        completed_gen_ = gen;
                        busy_ = false;
                        revoked_.notify_all();
                        wake_notify_locked(lock);
                    }
                    if (ending && !need_revoke_) { busy_ = false; break; }
                    continue;
                }
                if (probe_pending_) { drain_probes_and_wake(lock); continue; }
                if (failed_) { completed_gen_ = desired_gen_; busy_ = false; wake_notify_locked(lock); continue; }
                if (desired_gen_ == completed_gen_) continue;
                auto gen = desired_gen_; auto op = desired_op_;
                packet::EndpointTunConfig cfg;
                try { cfg = desired_config_; } catch (...) {
                    failed_ = true; applied_config_.reset(); ++applied_version_;
                    completed_gen_ = desired_gen_; busy_ = false; wake_notify_locked(lock); continue;
                }
                busy_ = true;
                lock.unlock();
                bool ok = op == Op::apply ? apply_port(cfg) : (stop_port(), true);
                lock.lock();
                if (!ok) {
                    failed_ = true; applied_config_.reset(); ++applied_version_;
                    completed_gen_ = desired_gen_; busy_ = false; wake_notify_locked(lock);
                } else if (desired_gen_ == gen && !need_revoke_ && !shutdown_) {
                    try {
                        if (op == Op::apply) { applied_config_ = std::move(cfg); }
                        else applied_config_.reset();
                    } catch (...) { failed_ = true; applied_config_.reset(); }
                    ++applied_version_;
                    completed_gen_ = gen; busy_ = false; wake_notify_locked(lock);
                }
            }
        }
        auto ensure_started() noexcept -> bool {
            std::lock_guard slk(start_mu_);
            if (worker_.joinable()) return true;
            { std::lock_guard lock(mutex_); if (shutdown_ || failed_) return false; }
            try { worker_ = std::thread([this] { run(); }); return true; }
            catch (...) { std::lock_guard lock(mutex_); failed_ = true; return false; }
        }
    public:
        explicit NetlinkWorker(std::string_view iface) : interface_(iface) {}
        ~NetlinkWorker() { shutdown_and_join(); }

        auto set_notify_cb(void (*fn)(void*) noexcept, void* ctx) noexcept -> void {
            std::unique_lock lock(mutex_);
            notify_cb_ = fn; notify_ctx_ = ctx;
            if (!fn) notify_done_cv_.wait(lock, [&] { return notify_active_ == 0; });
        }
        auto request_apply(packet::EndpointTunConfig cfg) -> bool {
            if (!ensure_started()) return false;
            {
                std::lock_guard lock(mutex_);
                if (failed_) return false;
                desired_op_ = Op::apply; desired_config_ = std::move(cfg);
                ++desired_gen_; busy_ = true;
            }
            cv_.notify_one();
            return true;
        }
        auto request_revoke() noexcept -> void {
            std::lock_guard slk(start_mu_);
            if (!worker_.joinable()) return;
            { std::lock_guard lock(mutex_); need_revoke_ = true; desired_op_ = Op::revoke; ++desired_gen_; busy_ = true; }
            cv_.notify_one();
        }
        // The previous executor is drained. Finish restoring its routes
        // before resolving any peer through the replacement underlay.
        [[nodiscard]] auto drain_generation() -> bool {
            request_revoke();
            std::unique_lock lock(mutex_);
            revoked_.wait(lock,[&]{ return !busy_ && desired_gen_==completed_gen_; });
            if (failed_ || drain_failed_) return false;
            probe_pending_=false;
            std::lock_guard probes(probe_mu_);
            underlay_cache_.clear();
            probe_queue_.clear();
            underlay_ver_.fetch_add(1,std::memory_order_release);
            return true;
        }
        auto shutdown_and_join() noexcept -> void {
            std::thread doomed;
            {
                std::lock_guard slk(start_mu_);
                doomed = std::move(worker_);
                if (doomed.joinable()) {
                    std::lock_guard lock(mutex_);
                    shutdown_ = true; need_revoke_ = true; desired_op_ = Op::revoke; ++desired_gen_;
                }
            }
            if (doomed.joinable()) { cv_.notify_one(); doomed.join(); }
            stop_port();
        }
        struct Sync {
            bool failed = false, ready = false, changed = false;
            std::uint64_t version = 0;
            std::optional<packet::EndpointTunConfig> config;
        };
        auto sync(std::uint64_t seen_version) -> Sync {
            std::lock_guard lock(mutex_);
            Sync out{.failed = failed_, .version = applied_version_};
            bool port_ok = false;
            { std::lock_guard io_lk(io_mutex_); port_ok = port_ && port_->healthy(); }
            if (!failed_ && !busy_ && completed_gen_ == desired_gen_ && desired_op_ == Op::apply && port_ok) {
                out.ready = true;
                if (applied_version_ != seen_version) {
                    out.changed = true;
                    out.config = applied_config_;
                }
            }
            return out;
        }
        auto read_packet(std::span<std::uint8_t> out) -> std::expected<std::optional<std::size_t>, std::error_code> {
            std::lock_guard io_lk(io_mutex_);
            if (!port_) return std::optional<std::size_t>{};
            return port_->read_packet(out);
        }
        auto write_packet(std::span<std::uint8_t const> pkt) -> std::expected<void, std::error_code> {
            std::lock_guard io_lk(io_mutex_);
            if (!port_) return {};
            return port_->write_packet(pkt);
        }
        auto native_fd() const noexcept -> int {
            if (!uses_native_tun_fd()) return -1;
            std::lock_guard io_lk(io_mutex_);
            return port_ ? port_->native_fd() : -1;
        }
        auto native_fd_with_gen() const noexcept -> std::pair<int, std::uint64_t> {
            std::lock_guard io_lk(io_mutex_);
            return {(uses_native_tun_fd() && port_) ? port_->native_fd() : -1, fd_gen_};
        }
        auto device_name() const -> std::string {
            std::lock_guard io_lk(io_mutex_);
            return port_ ? std::string(port_->device_name()) : std::string{};
        }
        [[nodiscard]] auto applied_excludes() const -> std::optional<std::vector<packet::TunCidr>> {
            std::lock_guard io_lk(io_mutex_);
            return port_ ? port_->active_excludes() : std::nullopt;
        }
        auto failed() const noexcept -> bool { std::lock_guard lock(mutex_); return failed_; }
        [[nodiscard]] auto needs_reconfigure_when_unchanged() const noexcept -> bool {
            std::lock_guard io_lk(io_mutex_);
            return port_ && port_->needs_reconfigure_when_unchanged();
        }
        auto drained() const noexcept -> bool {
            std::lock_guard lock(mutex_);
            if (drain_failed_) return false;
            std::lock_guard io_lk(io_mutex_);
            return !port_ || port_->drained();
        }
        [[nodiscard]] auto underlay_version() const noexcept -> std::uint64_t {
            return underlay_ver_.load(std::memory_order_acquire);
        }
        [[nodiscard]] auto cached_underlay_reachable(std::uint8_t family, std::array<std::uint8_t, 16> const& addr) noexcept -> std::optional<bool> {
            UnderlayKey key{family, addr};
            std::optional<bool> result;
            bool need_probe = false;
            {
                std::lock_guard plk(probe_mu_);
                auto now = std::chrono::steady_clock::now();
                if (auto it = std::ranges::find(underlay_cache_, key, [](auto const& x) noexcept -> auto const& { return x.key; }); it != underlay_cache_.end()) {
                    result = it->reachable;
                    if (now - it->probed_at >= std::chrono::seconds(5)) need_probe = true;
                } else need_probe = true;
                if (need_probe && !std::ranges::contains(probe_queue_, key) && probe_queue_.size() < 256) {
                    try { probe_queue_.push_back(key); } catch (...) { need_probe = false; }
                } else need_probe = false;
            }
            if (need_probe && ensure_started()) {
                { std::lock_guard lock(mutex_); probe_pending_ = true; }
                cv_.notify_one();
            }
            return result;
        }
        auto pending() const noexcept -> bool { std::lock_guard lock(mutex_); return busy_ || desired_gen_ != completed_gen_; }
        auto resume_waiter() noexcept -> void {
            std::lock_guard wlk(wait_mu_);
            if (!waiter_armed_) {
                waiter_armed_ = true;
                wait_cv_.notify_one();
            }
        }
    };
}
