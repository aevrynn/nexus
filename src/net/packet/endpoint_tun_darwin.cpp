// macOS utun + DarwinTunNetwork backend for EndpointSystemTunDevice.
module;
#include <cerrno>
#include <fcntl.h>
#include <poll.h>
#include <unistd.h>

module packet.endpoint_tun;
import std;
import packet.tun_darwin;
import packet.tun_network_darwin;

namespace packet::endpoint_tun_detail {
    namespace {
        auto set_nonblock_cloexec(int fd) noexcept -> bool {
            int fl = ::fcntl(fd, F_GETFL, 0);
            int fdfl = ::fcntl(fd, F_GETFD, 0);
            return fl >= 0 && fdfl >= 0 &&
                   ::fcntl(fd, F_SETFL, fl | O_NONBLOCK) == 0 &&
                   ::fcntl(fd, F_SETFD, fdfl | FD_CLOEXEC) == 0;
        }

        class DarwinEndpointTunBackend final {
            DarwinTun tun_;
            DarwinTunNetwork network_;
            TunRoutePlan current_plan_;
            std::string dev_name_;
            int wake_rd_ = -1;
            int wake_wr_ = -1;
            std::atomic_bool closed_{false};
            std::mutex io_mu_;
            std::condition_variable io_cv_;
            std::uint32_t io_inflight_ = 0;
            bool failed_ = false;

            struct IoGuard {
                DarwinEndpointTunBackend* self = nullptr;
                IoGuard() = default;
                explicit IoGuard(DarwinEndpointTunBackend* s) noexcept : self(s) {}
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
                if (wake_wr_ < 0) return;
                std::uint8_t b = 1;
                ssize_t rc = 0;
                do { rc = ::write(wake_wr_, &b, 1); } while (rc < 0 && errno == EINTR);
            }

        public:
            DarwinEndpointTunBackend(DarwinTun tun, DarwinTunNetwork net, TunRoutePlan plan,
                                     std::string dev_name) noexcept
                : tun_(std::move(tun)), network_(std::move(net)), current_plan_(std::move(plan)),
                  dev_name_(std::move(dev_name)) {}

            auto attach_wake(std::pair<int, int> wake_fds) noexcept -> void {
                wake_rd_ = wake_fds.first;
                wake_wr_ = wake_fds.second;
            }

            ~DarwinEndpointTunBackend() { close(); }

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
                int tun_fd = -1, wake_r = -1;
                {
                    std::lock_guard lk(io_mu_);
                    if (closed_.load(std::memory_order_acquire)) return EndpointTunWaitResult::error;
                    tun_fd = tun_.native_handle();
                    wake_r = wake_rd_;
                    if (tun_fd < 0) return EndpointTunWaitResult::error;
                    ++io_inflight_;
                }
                IoGuard guard{this};
                std::array<pollfd, 2> fds{pollfd{tun_fd, POLLIN, 0}, pollfd{wake_r, POLLIN, 0}};
                nfds_t const nfds = wake_r >= 0 ? 2 : 1;
                if (timeout==tun_wait_forever && wake_r<0) return EndpointTunWaitResult::error;
                int const ms = tun_poll_timeout(timeout);
                int rc = 0;
                do { rc = ::poll(fds.data(), nfds, ms); } while (rc < 0 && errno == EINTR);
                if (rc < 0) return EndpointTunWaitResult::error;
                if (rc == 0) return EndpointTunWaitResult::timeout;
                if (nfds == 2 && (fds[1].revents & POLLIN)) {
                    if (!closed_.load(std::memory_order_acquire)) {
                        std::lock_guard lk(io_mu_);
                        if (!closed_.load(std::memory_order_acquire) && wake_r >= 0) {
                            std::array<std::uint8_t, 64> scratch{};
                            while (::read(wake_r, scratch.data(), scratch.size()) > 0) {}
                        }
                    }
                    if (!closed_.load(std::memory_order_acquire) && (fds[0].revents & POLLIN)) return EndpointTunWaitResult::readable;
                    return EndpointTunWaitResult::woken;
                }
                if (fds[0].revents & (POLLERR | POLLNVAL | POLLHUP)) return EndpointTunWaitResult::error;
                return (fds[0].revents & POLLIN) ? EndpointTunWaitResult::readable : EndpointTunWaitResult::timeout;
            }

            auto wake() noexcept -> void {
                std::lock_guard lk(io_mu_);
                if (closed_.load(std::memory_order_acquire)) return;
                wake_locked();
            }

            auto reconfigure(EndpointTunConfig const&, TunRoutePlan const& plan)
                -> std::expected<void, std::string> {
                if (closed_.load(std::memory_order_acquire))
                    return std::unexpected("macOS endpoint TUN is closed");
                network_.stop();
                if (auto st = network_.start(dev_name_, plan); !st) {
                    if (network_.start(dev_name_, current_plan_))
                        return std::unexpected("macOS TUN reconfigure failed (rolled back): " + st.error().message());
                    failed_ = true;
                    return std::unexpected("macOS TUN reconfigure failed: " + st.error().message());
                }
                current_plan_ = plan;
                return {};
            }

            auto native_fd() const noexcept -> int { return tun_.native_handle(); }
            auto device_name() const noexcept -> std::string_view { return dev_name_; }
            auto healthy() const noexcept -> bool { return !failed_ && !closed_.load(std::memory_order_acquire); }
            auto drained() const noexcept -> bool { return network_.drained(); }
            auto needs_reconfigure_when_unchanged() const noexcept -> bool { return false; }
            auto active_excludes() const -> std::optional<std::vector<TunCidr>> { return network_.active_excludes(); }

            auto close() noexcept -> void {
                int rd = -1, wr = -1;
                {
                    std::unique_lock lk(io_mu_);
                    if (closed_.exchange(true, std::memory_order_acq_rel)) return;
                    wake_locked();
                    io_cv_.wait(lk, [&] { return io_inflight_ == 0; });
                    rd = std::exchange(wake_rd_, -1);
                    wr = std::exchange(wake_wr_, -1);
                }
                network_.stop();
                tun_.close();
                (void)network_.close_final();
                if (rd >= 0) (void)::close(rd);
                if (wr >= 0) (void)::close(wr);
            }
        };
    }

    auto open_platform_backend(EndpointTunConfig const& cfg, TunRoutePlan const& plan, bool* cleanup_drained_out)
        -> std::expected<EndpointSystemTunDevice::Backend, std::string> {
        int pfds[2]{-1, -1};
        if (::pipe(pfds) != 0) return std::unexpected("cannot create macOS TUN wake pipe");
        struct PipeGuard {
            int fds[2];
            ~PipeGuard() {
                if (fds[0] >= 0) (void)::close(fds[0]);
                if (fds[1] >= 0) (void)::close(fds[1]);
            }
            auto release() noexcept -> std::pair<int, int> {
                return {std::exchange(fds[0], -1), std::exchange(fds[1], -1)};
            }
        } pipe_guard{{pfds[0], pfds[1]}};
        if (!set_nonblock_cloexec(pipe_guard.fds[0]) || !set_nonblock_cloexec(pipe_guard.fds[1]))
            return std::unexpected("cannot configure macOS TUN wake pipe");
        std::string utun_hint = cfg.interface_name.starts_with("utun") ? cfg.interface_name : std::string{};
        auto tun = DarwinTun::open(DarwinTunConfig{.name = utun_hint, .mtu = cfg.mtu});
        if (!tun)
            return std::unexpected("cannot open macOS utun device (requires root/entitlement)");
        std::string dev_name(tun->device_name());
        DarwinTunNetwork network;
        if (auto st = network.start(dev_name, plan); !st) {
            network.stop();
            tun->close();
            if (!network.close_final() && cleanup_drained_out) *cleanup_drained_out = false;
            return std::unexpected("cannot configure macOS utun routes: " + st.error().message());
        }
        auto backend = std::make_unique<DarwinEndpointTunBackend>(
            std::move(*tun), std::move(network), plan, std::move(dev_name));
        backend->attach_wake(pipe_guard.release());
        return EndpointSystemTunDevice::Backend(std::move(backend));
    }
}
namespace packet {
    auto has_physical_underlay_route(std::uint8_t family, std::array<std::uint8_t, 16> const& address) noexcept -> std::optional<bool> {
        return has_darwin_physical_underlay_route(family, address);
    }
}
