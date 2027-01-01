module;
#include <cerrno>
#include <fcntl.h>
#include <poll.h>
#include <unistd.h>

export module cli.svc_bridge_posix_core;
import std;
import cli.proxy_services;
import config;
import logging;
import logging.cli;
import packet;
import packet.bridge;

export namespace cli::bridge_detail {
    inline auto make_bridge_cfg(config::BridgeServiceConfig const& cfg) -> packet::bridge::BridgeConfig {
        return {
            .tun_interface = cfg.tun_interface,
            .physical_interface = cfg.physical_interface,
            .mtu = cfg.mtu,
            .allow_ipv4 = cfg.allow_ipv4,
            .allow_ipv6 = cfg.allow_ipv6,
            .drop_link_local = cfg.drop_link_local,
        };
    }

    inline auto set_nonblock(int fd) noexcept -> bool {
        int flags = ::fcntl(fd, F_GETFL, 0);
        return flags >= 0 && ::fcntl(fd, F_SETFL, flags | O_NONBLOCK) == 0;
    }

    struct PlainPhysOps {
        auto on_stop() noexcept -> void {}
        [[nodiscard]] auto send_to_phys(int phys_fd, std::span<std::uint8_t const> pkt) noexcept -> bool {
            if (pkt.empty()) return false;
            ssize_t written = ::write(phys_fd, pkt.data(), pkt.size());
            return written == static_cast<ssize_t>(pkt.size());
        }
        [[nodiscard]] auto recv_from_phys(int phys_fd, std::span<std::uint8_t> buf,
                                          std::optional<std::array<std::uint8_t, 6>>& src_mac,
                                          bool& skip_packet) noexcept -> ssize_t {
            src_mac.reset();
            skip_packet = false;
            return ::read(phys_fd, buf.data(), buf.size());
        }
        auto on_phys_ingress(std::span<std::uint8_t const>, std::optional<std::array<std::uint8_t, 6>> const&) noexcept -> void {}
    };

    template<class PhysOps>
    struct PosixBridgeState {
        packet::bridge::Layer3Bridge bridge;
        int tun_fd = -1;
        int phys_fd = -1;
        PhysOps phys{};
        int wake_pipe[2]{-1, -1};
        std::atomic_bool stopping{false};
        std::uint64_t tx_ok_v4 = 0;
        std::uint64_t tx_ok_v6 = 0;
        std::uint64_t tx_err = 0;
        std::atomic<std::uint64_t> forwarded_v4{0};
        std::atomic<std::uint64_t> forwarded_v6{0};
        std::atomic<std::uint64_t> dropped_ttl{0};
        std::atomic<std::uint64_t> dropped_mtu{0};
        std::atomic<std::uint64_t> dropped_loop{0};
        std::atomic<std::uint64_t> dropped_filtered{0};
        std::atomic<std::uint64_t> dropped_tx{0};
        std::jthread worker;

        template<class... Args>
        PosixBridgeState(packet::bridge::BridgeConfig cfg, int tfd, int pfd, Args&&... args)
            : bridge(std::move(cfg)), tun_fd(tfd), phys_fd(pfd), phys(std::forward<Args>(args)...) {}

        ~PosixBridgeState() { stop(); }

        auto sync_stats() noexcept -> void {
            auto const& s = bridge.stats();
            forwarded_v4.store(tx_ok_v4, std::memory_order_relaxed);
            forwarded_v6.store(tx_ok_v6, std::memory_order_relaxed);
            dropped_ttl.store(s.dropped_ttl, std::memory_order_relaxed);
            dropped_mtu.store(s.dropped_mtu, std::memory_order_relaxed);
            dropped_loop.store(s.dropped_loop, std::memory_order_relaxed);
            dropped_filtered.store(s.dropped_filtered, std::memory_order_relaxed);
            dropped_tx.store(tx_err, std::memory_order_relaxed);
        }

        auto stop() noexcept -> void {
            if (!stopping.exchange(true, std::memory_order_acq_rel)) {
                if (wake_pipe[1] >= 0) {
                    std::uint8_t b = 1;
                    (void)::write(wake_pipe[1], &b, 1);
                }
            }
            if (worker.joinable()) worker.join();
            phys.on_stop();
            if (wake_pipe[0] >= 0) { ::close(wake_pipe[0]); wake_pipe[0] = -1; }
            if (wake_pipe[1] >= 0) { ::close(wake_pipe[1]); wake_pipe[1] = -1; }
            if (tun_fd >= 0) { ::close(tun_fd); tun_fd = -1; }
            if (phys_fd >= 0) { ::close(phys_fd); phys_fd = -1; }
        }

        auto record_egress(std::span<std::uint8_t const> pkt, bool ok) noexcept -> void {
            if (!ok) { ++tx_err; return; }
            bool const is_v6 = !pkt.empty() && (((pkt[0] >> 4) & 0x0f) == 6);
            if (is_v6) ++tx_ok_v6; else ++tx_ok_v4;
        }

        auto pump_loop() -> void {
            std::vector<std::uint8_t> buf(std::max<std::size_t>(bridge.config().mtu + 64u, 2048u));
            pollfd pfds[3]{
                {tun_fd, POLLIN, 0},
                {phys_fd, POLLIN, 0},
                {wake_pipe[0], POLLIN, 0},
            };
            while (!stopping.load(std::memory_order_acquire)) {
                int r = ::poll(pfds, 3, -1);
                if (r < 0) {
                    if (errno == EINTR) continue;
                    break;
                }
                if (pfds[2].revents & (POLLIN | POLLHUP | POLLERR)) break;
                if (pfds[0].revents & POLLIN) {
                    for (int i = 0; i < 64 && !stopping.load(std::memory_order_relaxed); ++i) {
                        auto n = ::read(tun_fd, buf.data(), buf.size());
                        if (n <= 0) break;
                        auto fwd = bridge.forward(packet::bridge::Direction::tun_to_phys,
                            bridge.config().tun_interface, std::span(buf.data(), static_cast<std::size_t>(n)));
                        if (fwd) record_egress(*fwd, phys.send_to_phys(phys_fd, *fwd));
                        sync_stats();
                    }
                }
                if (pfds[1].revents & POLLIN) {
                    for (int i = 0; i < 64 && !stopping.load(std::memory_order_relaxed); ++i) {
                        std::optional<std::array<std::uint8_t, 6>> src_mac;
                        bool skip_packet = false;
                        ssize_t n = phys.recv_from_phys(phys_fd, buf, src_mac, skip_packet);
                        if (n <= 0) break;
                        if (skip_packet) continue;
                        auto raw = std::span(buf.data(), static_cast<std::size_t>(n));
                        phys.on_phys_ingress(raw, src_mac);
                        auto fwd = bridge.forward(packet::bridge::Direction::phys_to_tun,
                            bridge.config().physical_interface, raw, src_mac);
                        if (fwd) {
                            ssize_t written = ::write(tun_fd, fwd->data(), fwd->size());
                            record_egress(*fwd, written == static_cast<ssize_t>(fwd->size()));
                        }
                        sync_stats();
                    }
                }
                if ((pfds[0].revents | pfds[1].revents) & (POLLERR | POLLNVAL | POLLHUP)) break;
            }
        }

        [[nodiscard]] auto snapshot() const noexcept -> BridgeStatsSnapshot {
            return {
                forwarded_v4.load(std::memory_order_relaxed),
                forwarded_v6.load(std::memory_order_relaxed),
                dropped_ttl.load(std::memory_order_relaxed),
                dropped_mtu.load(std::memory_order_relaxed),
                dropped_loop.load(std::memory_order_relaxed),
                dropped_filtered.load(std::memory_order_relaxed),
                dropped_tx.load(std::memory_order_relaxed),
            };
        }
    };

    template<class PhysOps, class... Args>
    auto start_posix_bridge_pump(config::BridgeServiceConfig const& cfg, int tun_fd, int phys_fd,
                                 logging::Runtime& logs, Args&&... args)
        -> std::expected<ServiceHandle, std::string> {
        if (tun_fd < 0 || phys_fd < 0) return std::unexpected("bridge: invalid packet file descriptors");
        if (!set_nonblock(tun_fd) || !set_nonblock(phys_fd)) {
            ::close(tun_fd); ::close(phys_fd);
            return std::unexpected("bridge: failed to configure nonblocking FDs");
        }
        auto st = std::make_unique<PosixBridgeState<PhysOps>>(
            make_bridge_cfg(cfg), tun_fd, phys_fd, std::forward<Args>(args)...);
        if (::pipe(st->wake_pipe) != 0)
            return std::unexpected(std::string("bridge: wake pipe failed: ") + std::strerror(errno));
        (void)set_nonblock(st->wake_pipe[0]);
        (void)set_nonblock(st->wake_pipe[1]);
        st->worker = std::jthread([ptr = st.get()] { ptr->pump_loop(); });
        logs.emit(logging::Level::info, logging::Domain::core, 101, {},
            "bridge active: {} <-> {} (mtu={})", cfg.tun_interface, cfg.physical_interface, cfg.mtu);
        return ServiceHandle::create(std::move(st));
    }
}
