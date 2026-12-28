// Windows Wintun + WindowsTunNetwork backend for EndpointSystemTunDevice.
module;
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

module packet.endpoint_tun;
import std;
import packet.tun_windows;
import packet.tun_network_windows;

namespace packet::endpoint_tun_detail {
    namespace {
        class WindowsEndpointTunBackend final {
            WindowsTun tun_;
            WindowsTunNetwork network_;
            TunRoutePlan current_plan_;
            std::string dev_name_;
            HANDLE wake_event_ = nullptr;
            std::atomic_bool closed_{false};
            std::mutex io_mu_;
            std::condition_variable io_cv_;
            std::uint32_t io_inflight_ = 0;
            bool failed_ = false;

            struct IoGuard {
                WindowsEndpointTunBackend* self = nullptr;
                IoGuard() = default;
                explicit IoGuard(WindowsEndpointTunBackend* s) noexcept : self(s) {}
                IoGuard(IoGuard const&) = delete;
                auto operator=(IoGuard const&) -> IoGuard& = delete;
                IoGuard(IoGuard&& o) noexcept : self(std::exchange(o.self, nullptr)) {}
                auto operator=(IoGuard&& o) noexcept -> IoGuard& {
                    if (this != &o) { reset(); self = std::exchange(o.self, nullptr); }
                    return *this;
                }
                ~IoGuard() { reset(); }
                auto reset() noexcept -> void {
                    if (auto* s = std::exchange(self, nullptr)) {
                        std::lock_guard lk(s->io_mu_);
                        if (--s->io_inflight_ == 0) s->io_cv_.notify_all();
                    }
                }
            };
            auto enter_io() noexcept -> std::optional<IoGuard> {
                std::optional<IoGuard> g;
                {
                    std::lock_guard lk(io_mu_);
                    if (closed_.load(std::memory_order_acquire)) return g;
                    ++io_inflight_;
                    g.emplace(this);
                }
                return g;
            }
            auto wake_locked() noexcept -> void {
                if (wake_event_) (void)::SetEvent(wake_event_);
            }

        public:
            WindowsEndpointTunBackend(WindowsTun tun, WindowsTunNetwork net, TunRoutePlan plan,
                                      std::string dev_name) noexcept
                : tun_(std::move(tun)), network_(std::move(net)), current_plan_(std::move(plan)),
                  dev_name_(std::move(dev_name)) {}

            auto attach_wake(HANDLE wake_ev) noexcept -> void { wake_event_ = wake_ev; }

            ~WindowsEndpointTunBackend() { close(); }

            auto read_packet(std::span<std::uint8_t> out)
                -> std::expected<std::optional<std::size_t>, std::error_code> {
                auto g = enter_io();
                if (!g) return std::unexpected(std::make_error_code(std::errc::bad_file_descriptor));
                auto res = tun_.read_packet(out);
                if (res) return *res;
                if (auto const* ec = std::get_if<std::error_code>(&res.error())) return std::unexpected(*ec);
                return std::unexpected(std::make_error_code(std::errc::io_error));
            }

            auto write_packet(std::span<std::uint8_t const> ip_packet)
                -> std::expected<void, std::error_code> {
                auto g = enter_io();
                if (!g) return std::unexpected(std::make_error_code(std::errc::bad_file_descriptor));
                auto res = tun_.write_packet(ip_packet);
                if (res) return {};
                if (auto const* ec = std::get_if<std::error_code>(&res.error())) return std::unexpected(*ec);
                return std::unexpected(std::make_error_code(std::errc::io_error));
            }

            auto wait_readable(std::chrono::milliseconds timeout) -> EndpointTunWaitResult {
                HANDLE read_ev = nullptr, wake_ev = nullptr;
                {
                    std::lock_guard lk(io_mu_);
                    if (closed_.load(std::memory_order_acquire)) return EndpointTunWaitResult::error;
                    read_ev = static_cast<HANDLE>(tun_.read_wait_handle());
                    wake_ev = wake_event_;
                    if (!read_ev || !wake_ev) return EndpointTunWaitResult::error;
                    ++io_inflight_;
                }
                IoGuard guard{this};
                DWORD const ms = timeout.count() >= static_cast<std::chrono::milliseconds::rep>(INFINITE - 1)
                    ? INFINITE
                    : static_cast<DWORD>(std::max<std::chrono::milliseconds::rep>(0, timeout.count()));
                HANDLE handles[2]{wake_ev, read_ev};
                DWORD rc = ::WaitForMultipleObjects(2, handles, FALSE, ms);
                if (rc == WAIT_OBJECT_0) {
                    {
                        std::lock_guard lk(io_mu_);
                        if (!closed_.load(std::memory_order_acquire) && wake_event_) ::ResetEvent(wake_event_);
                    }
                    return EndpointTunWaitResult::woken;
                }
                if (rc == WAIT_OBJECT_0 + 1) return EndpointTunWaitResult::readable;
                if (rc == WAIT_TIMEOUT) return EndpointTunWaitResult::timeout;
                return EndpointTunWaitResult::error;
            }

            auto wake() noexcept -> void {
                std::lock_guard lk(io_mu_);
                if (closed_.load(std::memory_order_acquire)) return;
                wake_locked();
            }

            auto reconfigure(EndpointTunConfig const&, TunRoutePlan const& plan)
                -> std::expected<void, std::string> {
                if (closed_.load(std::memory_order_acquire))
                    return std::unexpected("Windows endpoint TUN is closed");
                auto const luid = tun_.luid();
                network_.stop();
                if (auto st = network_.start(luid, plan); !st) {
                    if (network_.start(luid, current_plan_))
                        return std::unexpected("Windows Wintun reconfigure failed (rolled back): " + st.error().message());
                    failed_ = true;
                    return std::unexpected("Windows Wintun reconfigure failed: " + st.error().message());
                }
                current_plan_ = plan;
                return {};
            }

            auto native_fd() const noexcept -> int { return -1; }
            auto device_name() const noexcept -> std::string_view { return dev_name_; }
            auto healthy() const noexcept -> bool { return !failed_ && !closed_.load(std::memory_order_acquire); }
            auto drained() const noexcept -> bool { return network_.drained(); }
            auto needs_reconfigure_when_unchanged() const noexcept -> bool { return false; }
            auto active_excludes() const -> std::optional<std::vector<TunCidr>> { return network_.active_excludes(); }

            auto close() noexcept -> void {
                HANDLE wake_to_close = nullptr;
                {
                    std::unique_lock lk(io_mu_);
                    if (closed_.exchange(true, std::memory_order_acq_rel)) return;
                    wake_locked();
                    io_cv_.wait(lk, [&] { return io_inflight_ == 0; });
                    wake_to_close = std::exchange(wake_event_, nullptr);
                }
                network_.stop();
                tun_.close();
                (void)network_.close_final();
                if (wake_to_close) (void)::CloseHandle(wake_to_close);
            }
        };
    }

    auto open_platform_backend(EndpointTunConfig const& cfg, TunRoutePlan const& plan, bool* cleanup_drained_out)
        -> std::expected<EndpointSystemTunDevice::Backend, std::string> {
        HANDLE wake_ev = ::CreateEventW(nullptr, TRUE, FALSE, nullptr);
        if (!wake_ev) return std::unexpected("cannot create Windows Wintun wake event");
        struct EventGuard {
            HANDLE h = nullptr;
            ~EventGuard() { if (h) (void)::CloseHandle(h); }
            auto release() noexcept -> HANDLE { return std::exchange(h, nullptr); }
        } ev_guard{wake_ev};
        auto tun = WindowsTun::open(WintunConfig{
            .name = cfg.interface_name.empty() ? std::string("Nexus") : cfg.interface_name,
            .tunnel_type = "Nexus",
            .ring_capacity = 0x400000});
        if (!tun) {
            if (auto const* werr = std::get_if<WintunError>(&tun.error())) {
                if (*werr == WintunError::dll_missing)
                    return std::unexpected("Windows system TUN requires wintun.dll next to the running executable");
            }
            return std::unexpected("cannot create Windows Wintun adapter (requires Administrator privileges)");
        }
        std::string dev_name(tun->adapter_name());
        WindowsTunNetwork network;
        if (auto st = network.start(tun->luid(), plan); !st) {
            network.stop();
            tun->close();
            if (!network.close_final() && cleanup_drained_out) *cleanup_drained_out = false;
            return std::unexpected("cannot configure Windows Wintun routes: " + st.error().message());
        }
        auto backend = std::make_unique<WindowsEndpointTunBackend>(
            std::move(*tun), std::move(network), plan, std::move(dev_name));
        backend->attach_wake(ev_guard.release());
        return EndpointSystemTunDevice::Backend(std::move(backend));
    }
}
namespace packet {
    auto has_physical_underlay_route(std::uint8_t family, std::array<std::uint8_t, 16> const& address) noexcept -> std::optional<bool> {
        return has_windows_physical_underlay_route(family, address);
    }
}
