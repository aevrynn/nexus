// OS TUN owner with serialized reconfiguration and route restoration.
export module cli.mesh_tun;
import std;
import cli.endpoint_tun_config;
import packet.endpoint_tun;
import cli.mesh_pkt_wait;
import cli.mesh_registry;

export namespace cli::mesh_endpoint {
    class TunWorker {
        mutable std::mutex start_mu_, mutex_, io_mutex_;
        std::condition_variable cv_, revoked_;
        std::thread worker_;
        std::jthread wait_thread_;
        packet::EndpointTunPort port_;
        std::uint64_t desired_gen_ = 0, completed_gen_ = 0, fd_gen_ = 0;
        std::optional<packet::EndpointTunConfig> desired_config_;
        TunSnapshot applied_;
        void (*notify_cb_)(void*) noexcept = nullptr;
        void* notify_ctx_ = nullptr;
        std::size_t notify_active_ = 0;
        std::condition_variable notify_done_cv_;
        bool need_revoke_ = false, failed_ = false, shutdown_ = false, drain_failed_ = false;
        std::atomic_bool waiter_armed_{true};
        struct UnderlayKey {
            std::uint8_t family = 0;
            std::array<std::uint8_t, 16> address{};
            auto operator==(UnderlayKey const&) const noexcept -> bool = default;
        };
        struct UnderlayEntry { UnderlayKey key; std::optional<bool> reachable; std::chrono::steady_clock::time_point probed_at; };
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
        auto stop_waiter() noexcept -> void {
            if (!wait_thread_.joinable()) return;
            wait_thread_.request_stop();
            waiter_armed_.store(true, std::memory_order_release);
            waiter_armed_.notify_one();
            if (port_) port_->wake();
            wait_thread_.join();
        }
        auto start_waiter() noexcept -> bool {
            if (uses_native_tun_fd() && port_->native_fd() >= 0) return true;
            waiter_armed_.store(true, std::memory_order_relaxed);
            try {
                wait_thread_ = std::jthread([this](std::stop_token st) noexcept {
                    while (!st.stop_requested()) {
                        waiter_armed_.wait(false, std::memory_order_acquire);
                        if (st.stop_requested()) break;
                        auto r = port_->wait_readable(packet::tun_wait_forever);
                        if (r == packet::EndpointTunWaitResult::readable) {
                            waiter_armed_.store(false, std::memory_order_release);
                            std::unique_lock lk(mutex_);
                            wake_notify_locked(lk);
                        } else if (r == packet::EndpointTunWaitResult::error) {
                            std::unique_lock lk(mutex_);
                            if (!st.stop_requested()) {
                                failed_ = true;
                                wake_notify_locked(lk);
                            }
                            break;
                        }
                    }
                });
                return true;
            } catch (...) { return false; }
        }
        // Only this worker replaces a port. Retire a platform waiter first,
        // then bump the generation even if the OS recycles its fd immediately.
        auto take_port() noexcept -> packet::EndpointTunPort {
            stop_waiter();
            std::lock_guard lock(io_mutex_);
            ++fd_gen_;
            return std::move(port_);
        }
        auto retire(packet::EndpointTunPort port, bool open_drained = true) noexcept -> void {
            if (!endpoint_tun_detail::close_tun(std::move(port)) || !open_drained) {
                std::lock_guard lock(mutex_);
                drain_failed_ = failed_ = true;
            }
        }
        auto stop_port() noexcept -> void { retire(take_port()); }
        auto apply_port(packet::EndpointTunConfig&& cfg) noexcept -> TunSnapshot {
            auto port = take_port();
            bool open_drained = true;
            try {
                auto state = std::make_shared<AppliedTun>();
                if (endpoint_tun_detail::apply_tun(port, std::move(cfg), open_drained, &state->plan)) {
                    state->device_name = port->device_name();
                    state->active_excludes = port->active_excludes();
                    { std::lock_guard lock(io_mutex_); port_ = std::move(port); ++fd_gen_; }
                    if (start_waiter()) return state;
                    stop_port();
                    return {};
                }
            } catch (...) {
                // A failed allocation can occur after a partial reconfiguration.
            }
            retire(std::move(port), open_drained);
            return {};
        }
        auto drain_probes_and_wake(std::unique_lock<std::mutex>& lock) noexcept -> void {
            // A route lookup may block. Keep the key visible for deduplication
            // and yield to a pending reconfiguration after each system call.
            auto const count = probe_queue_.size();
            std::size_t done = 0;
            bool changed = false;
            while (done < count && !desired_config_) {
                auto k = probe_queue_[done++];
                lock.unlock();
                auto val = packet::has_physical_underlay_route(k.family, k.address);
                lock.lock();
                // Revoke clears the old queue. Discard its last in-flight
                // result without touching keys submitted by the next lease.
                if (need_revoke_ || shutdown_) return;
                auto now = std::chrono::steady_clock::now();
                auto it = std::ranges::find(underlay_cache_, k, &UnderlayEntry::key);
                if (it != underlay_cache_.end()) {
                    if (it->reachable.value_or(true) != val.value_or(true)) changed = true;
                    it->reachable = val; it->probed_at = now;
                } else {
                    try {
                        if (underlay_cache_.size() >= 1024) {
                            auto oldest = std::ranges::min_element(underlay_cache_, {}, &UnderlayEntry::probed_at);
                            if (oldest != underlay_cache_.end()) *oldest = {k, val, now};
                        } else underlay_cache_.push_back({k, val, now});
                        if (val == std::optional<bool>(false)) changed = true;
                    } catch (...) {}
                }
            }
            probe_queue_.erase(probe_queue_.begin(), probe_queue_.begin() + done);
            if (changed) { underlay_ver_.fetch_add(1, std::memory_order_release); wake_notify_locked(lock); }
        }
        auto run() noexcept -> void {
            std::unique_lock lock(mutex_);
            for (;;) {
                cv_.wait(lock, [&] { return shutdown_ || need_revoke_ || desired_config_ || !probe_queue_.empty(); });
                if (need_revoke_ || shutdown_) {
                    auto gen = desired_gen_;
                    need_revoke_ = false;
                    applied_.reset();
                    lock.unlock();
                    stop_port();
                    lock.lock();
                    if (desired_gen_ == gen && !desired_config_) {
                        completed_gen_ = gen;
                        revoked_.notify_all();
                        wake_notify_locked(lock);
                    }
                    if (shutdown_ && !need_revoke_) break;
                    continue;
                }
                if (!desired_config_) { drain_probes_and_wake(lock); continue; }
                auto gen = desired_gen_;
                auto cfg = std::exchange(desired_config_, std::nullopt);
                TunSnapshot state;
                if (!failed_) {
                    lock.unlock();
                    state = apply_port(std::move(*cfg));
                    lock.lock();
                    if (!state) failed_ = true;
                }
                // A newer publication or withdrawal owns the next snapshot.
                if (gen != desired_gen_) continue;
                applied_ = std::move(state);
                completed_gen_ = gen;
                revoked_.notify_all();
                wake_notify_locked(lock);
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
        ~TunWorker() { shutdown_and_join(); }

        auto set_notify_cb(void (*fn)(void*) noexcept, void* ctx) noexcept -> void {
            std::unique_lock lock(mutex_);
            notify_cb_ = fn; notify_ctx_ = ctx;
            if (!fn) notify_done_cv_.wait(lock, [&] { return notify_active_ == 0; });
        }
        auto request_apply(packet::EndpointTunConfig cfg) -> bool {
            if (!ensure_started()) return false;
            {
                std::lock_guard lock(mutex_);
                if (failed_ || shutdown_) return false;
                desired_config_ = std::move(cfg);
                ++desired_gen_;
            }
            cv_.notify_one();
            return true;
        }
        auto request_revoke() noexcept -> void {
            std::lock_guard slk(start_mu_);
            if (!worker_.joinable()) return;
            {
                std::lock_guard lock(mutex_);
                need_revoke_ = true;
                desired_config_.reset();
                probe_queue_.clear();
                ++desired_gen_;
            }
            cv_.notify_one();
        }
        // The previous executor is drained. Finish restoring its routes
        // before resolving any peer through the replacement underlay.
        [[nodiscard]] auto drain_generation() -> bool {
            request_revoke();
            std::unique_lock lock(mutex_);
            revoked_.wait(lock, [&] { return desired_gen_ == completed_gen_; });
            if (failed_ || drain_failed_) return false;
            underlay_cache_.clear();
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
                    shutdown_ = true; need_revoke_ = true; desired_config_.reset(); ++desired_gen_;
                }
            }
            if (doomed.joinable()) { cv_.notify_one(); doomed.join(); }
            stop_port();
        }
        struct Sync {
            bool failed = false, ready = false, pending = false;
            std::uint64_t version = 0;
            TunSnapshot state;
        };
        auto sync(std::uint64_t seen_version) -> Sync {
            std::lock_guard lock(mutex_);
            Sync out{.failed = failed_, .pending = completed_gen_ != desired_gen_, .version = completed_gen_};
            if (failed_ || !applied_ || out.pending) return out;
            std::lock_guard io_lock(io_mutex_);
            if (!port_ || !port_->healthy()) return out;
            out.ready = true;
            if (completed_gen_ != seen_version) out.state = applied_;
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
        auto native_fd_with_gen() const noexcept -> std::pair<int, std::uint64_t> {
            std::lock_guard io_lk(io_mutex_);
            return {(uses_native_tun_fd() && port_) ? port_->native_fd() : -1, fd_gen_};
        }
        auto device_name() const -> std::string {
            std::lock_guard io_lk(io_mutex_);
            return port_ ? std::string(port_->device_name()) : std::string{};
        }
        auto failed() const noexcept -> bool { std::lock_guard lock(mutex_); return failed_; }
        [[nodiscard]] auto unchanged(packet::EndpointTunConfig const& cfg) const noexcept -> bool {
            std::lock_guard lock(mutex_);
            if (failed_ || desired_gen_ != completed_gen_ || !applied_) return false;
            std::lock_guard io_lk(io_mutex_);
            return port_ && port_->healthy() && !port_->needs_reconfigure_when_unchanged() &&
                   cfg == port_->applied_config();
        }
        auto drained() const noexcept -> bool {
            std::lock_guard lock(mutex_);
            if (drain_failed_ || desired_gen_ != completed_gen_) return false;
            std::lock_guard io_lk(io_mutex_);
            return !port_ || port_->drained();
        }
        [[nodiscard]] auto underlay_version() const noexcept -> std::uint64_t {
            return underlay_ver_.load(std::memory_order_acquire);
        }
        [[nodiscard]] auto cached_underlay_reachable(std::uint8_t family, std::array<std::uint8_t, 16> const& addr) noexcept -> std::optional<bool> {
            UnderlayKey key{family, addr};
            std::optional<bool> result;
            bool wake = false;
            {
                std::lock_guard lock(mutex_);
                if (auto it = std::ranges::find(underlay_cache_, key, &UnderlayEntry::key); it != underlay_cache_.end()) {
                    result = it->reachable;
                    if (std::chrono::steady_clock::now() - it->probed_at < std::chrono::seconds(5)) return result;
                }
                if (shutdown_ || failed_ || probe_queue_.size() >= 256 ||
                    std::ranges::contains(probe_queue_, key)) return result;
                wake = probe_queue_.empty();
                try { probe_queue_.push_back(key); } catch (...) { return result; }
            }
            if (wake && ensure_started()) cv_.notify_one();
            return result;
        }
        auto resume_waiter() noexcept -> void {
            // Native descriptor waits never disarm the helper thread.
            if (waiter_armed_.load(std::memory_order_acquire)) return;
            waiter_armed_.store(true, std::memory_order_release);
            waiter_armed_.notify_one();
        }
    };
}
