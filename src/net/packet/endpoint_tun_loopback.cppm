// Bounded in-memory loopback EndpointTunPort for non-root cross-endpoint unit tests.
export module packet.endpoint_tun_loopback;
import std;
export import packet.endpoint_tun;

export namespace packet {
    struct LoopbackTunWire {
        std::mutex mu;
        std::condition_variable cv;
        std::deque<std::vector<std::uint8_t>> rx_queue; // Host writes into TUN -> read_packet() consumes.
        std::deque<std::vector<std::uint8_t>> tx_queue; // Tunnel write_packet() -> test harness pops.
        std::vector<EndpointTunConfig> history;
        bool wake_pending = false;
        bool closed = false;

        auto push_rx(std::vector<std::uint8_t> pkt) -> void {
            {
                std::lock_guard lk(mu);
                if (closed || rx_queue.size() >= 1024) return;
                rx_queue.push_back(std::move(pkt));
            }
            cv.notify_all();
        }

        auto pop_tx(std::chrono::milliseconds timeout) -> std::optional<std::vector<std::uint8_t>> {
            std::unique_lock lk(mu);
            if (!cv.wait_for(lk, timeout, [&] { return closed || !tx_queue.empty(); })) return std::nullopt;
            if (tx_queue.empty()) return std::nullopt;
            auto pkt = std::move(tx_queue.front());
            tx_queue.pop_front();
            return pkt;
        }
    };

    class LoopbackEndpointTunDevice final {
        std::shared_ptr<LoopbackTunWire> wire_;
        EndpointTunConfig cfg_;
        bool fail_reconfigure_ = false;
    public:
        explicit LoopbackEndpointTunDevice(std::shared_ptr<LoopbackTunWire> wire, EndpointTunConfig cfg,
                                           bool fail_reconfigure = false)
            : wire_(std::move(wire)), cfg_(std::move(cfg)), fail_reconfigure_(fail_reconfigure) {
            if (wire_) {
                std::lock_guard lk(wire_->mu);
                wire_->history.push_back(cfg_);
            }
        }
        ~LoopbackEndpointTunDevice() { close(); }

        [[nodiscard]] auto read_packet(std::span<std::uint8_t> out)
            -> std::expected<std::optional<std::size_t>, std::error_code> {
            if (!wire_) return std::unexpected(std::make_error_code(std::errc::bad_file_descriptor));
            std::lock_guard lk(wire_->mu);
            if (wire_->closed) return std::unexpected(std::make_error_code(std::errc::bad_file_descriptor));
            if (wire_->rx_queue.empty()) return std::optional<std::size_t>{};
            auto const& pkt = wire_->rx_queue.front();
            if (pkt.size() > out.size()) {
                wire_->rx_queue.pop_front();
                return std::unexpected(std::make_error_code(std::errc::message_size));
            }
            std::ranges::copy(pkt, out.begin());
            std::size_t n = pkt.size();
            wire_->rx_queue.pop_front();
            return std::optional<std::size_t>{n};
        }

        [[nodiscard]] auto write_packet(std::span<std::uint8_t const> ip_packet)
            -> std::expected<void, std::error_code> {
            if (!wire_) return std::unexpected(std::make_error_code(std::errc::bad_file_descriptor));
            {
                std::lock_guard lk(wire_->mu);
                if (wire_->closed) return std::unexpected(std::make_error_code(std::errc::bad_file_descriptor));
                if (wire_->tx_queue.size() < 1024)
                    wire_->tx_queue.emplace_back(ip_packet.begin(), ip_packet.end());
            }
            wire_->cv.notify_all();
            return {};
        }

        [[nodiscard]] auto wait_readable(std::chrono::milliseconds timeout) -> EndpointTunWaitResult {
            if (!wire_) return EndpointTunWaitResult::error;
            std::unique_lock lk(wire_->mu);
            auto ready = [&] { return wire_->closed || wire_->wake_pending || !wire_->rx_queue.empty(); };
            if (timeout==tun_wait_forever) wire_->cv.wait(lk,ready);
            else if (!wire_->cv.wait_for(lk,timeout,ready)) return EndpointTunWaitResult::timeout;
            if (!wire_->rx_queue.empty()) return EndpointTunWaitResult::readable;
            if (wire_->wake_pending || wire_->closed) {
                wire_->wake_pending = false;
                return EndpointTunWaitResult::woken;
            }
            return EndpointTunWaitResult::timeout;
        }

        auto wake() noexcept -> void {
            if (!wire_) return;
            { std::lock_guard lk(wire_->mu); wire_->wake_pending = true; }
            wire_->cv.notify_all();
        }

        [[nodiscard]] auto reconfigure(EndpointTunConfig const& cfg, TunRoutePlan* applied_plan = nullptr)
            -> std::expected<void, std::string> {
            if (fail_reconfigure_) return std::unexpected("injected reconfigure failure");
            auto plan = build_endpoint_tun_route_plan(cfg);
            if (!plan) return std::unexpected(plan.error());
            cfg_ = cfg;
            if (wire_) {
                std::lock_guard lk(wire_->mu);
                wire_->history.push_back(cfg_);
            }
            if (applied_plan) *applied_plan = std::move(*plan);
            return {};
        }

        [[nodiscard]] auto native_fd() const noexcept -> int { return -1; }
        [[nodiscard]] auto device_name() const noexcept -> std::string_view { return cfg_.interface_name; }
        [[nodiscard]] auto applied_config() const noexcept -> EndpointTunConfig const& { return cfg_; }
        [[nodiscard]] auto healthy() const noexcept -> bool { return wire_ && !wire_->closed; }
        [[nodiscard]] auto drained() const noexcept -> bool { return true; }
        [[nodiscard]] auto needs_reconfigure_when_unchanged() const noexcept -> bool { return false; }
        [[nodiscard]] auto active_excludes() const -> std::optional<std::vector<TunCidr>> { return std::nullopt; }

        auto close() noexcept -> void {
            if (!wire_) return;
            { std::lock_guard lk(wire_->mu); wire_->closed = true; wire_->wake_pending = true; }
            wire_->cv.notify_all();
        }
    };
}
