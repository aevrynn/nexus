module;
#include <arpa/inet.h>
#include <cerrno>
#include <fcntl.h>
#include <net/if.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <linux/if_tun.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>

module cli.proxy_services;
import std;
import config;
import logging;
import packet;
import packet.bridge;
import platform.network_state;
import cli.svc_bridge_posix_core;

namespace cli {
    namespace {
        struct LinuxPhysOps {
            bool phys_is_af_packet = false;
            int phys_ifindex = 0;
            std::optional<platform::network::Monitor> net_monitor;
            std::uint64_t cached_net_gen = 0;
            std::chrono::steady_clock::time_point last_net_poll{};
            std::vector<packet::bridge::RouteHint> cached_routes;
            std::vector<packet::bridge::NeighborEntry> cached_neighbors;
            std::vector<packet::bridge::NeighborEntry> learned_neighbors;

            LinuxPhysOps(bool af_pkt, int ifidx) : phys_is_af_packet(af_pkt), phys_ifindex(ifidx) {
                if (phys_is_af_packet && phys_ifindex > 0) {
                    net_monitor.emplace(true);
                    (void)net_monitor->start(platform::network::Clock::now() + std::chrono::milliseconds(25));
                }
            }

            auto on_stop() noexcept -> void {
                if (net_monitor) net_monitor->stop();
            }

            auto refresh_neighbor_cache() noexcept -> void {
                if (!net_monitor) return;
                auto now = platform::network::Clock::now();
                if (last_net_poll != platform::network::Clock::time_point{} &&
                    now - last_net_poll < std::chrono::milliseconds(250)) {
                    return;
                }
                last_net_poll = now;
                if (!net_monitor->started()) (void)net_monitor->start(now + std::chrono::milliseconds(25));
                else (void)net_monitor->poll(now + std::chrono::milliseconds(10));
                auto snap = net_monitor->get();
                if (!snap || snap->generation == cached_net_gen) return;
                cached_net_gen = snap->generation;
                cached_routes.clear();
                cached_neighbors.clear();
                auto const target_idx = static_cast<std::uint32_t>(phys_ifindex);
                for (auto const& r : snap->routes) {
                    if (r.index != target_idx || r.table != platform::network::constants::rt_table_main ||
                        r.source_prefix != 0 || r.type != platform::network::constants::rtn_unicast ||
                        (r.flags & platform::network::constants::rtnh_f_linkdown)) continue;
                    std::uint8_t fam = r.family == platform::network::constants::af_inet ? 4 :
                        (r.family == platform::network::constants::af_inet6 ? 6 : 0);
                    if (!fam) continue;
                    cached_routes.push_back({r.destination, r.gateway, r.priority, fam, r.prefix});
                }
                for (auto const& n : snap->neighbors) {
                    if (n.index != target_idx) continue;
                    std::uint8_t fam = n.family == platform::network::constants::af_inet ? 4 :
                        (n.family == platform::network::constants::af_inet6 ? 6 : 0);
                    if (!fam) continue;
                    cached_neighbors.push_back({n.address, n.mac, fam});
                }
            }

            auto on_phys_ingress(std::span<std::uint8_t const> pkt,
                                 std::optional<std::array<std::uint8_t, 6>> const& mac_opt) noexcept -> void {
                if (!phys_is_af_packet || !mac_opt) return;
                auto const& mac = *mac_opt;
                if (pkt.empty() || (mac[0] & 0x01u) != 0 || std::ranges::all_of(mac, [](std::uint8_t b) { return b == 0; }))
                    return;
                auto const ver = static_cast<std::uint8_t>((pkt[0] >> 4) & 0x0f);
                packet::bridge::NeighborEntry entry{.mac = mac};
                if (ver == 4 && pkt.size() >= 20) {
                    entry.family = 4;
                    std::copy_n(pkt.data() + 12, 4, entry.address.begin());
                } else if (ver == 6 && pkt.size() >= 40) {
                    entry.family = 6;
                    std::copy_n(pkt.data() + 8, 16, entry.address.begin());
                } else return;
                auto const len = entry.family == 4 ? 4uz : 16uz;
                for (auto& existing : learned_neighbors) {
                    if (existing.family == entry.family &&
                        std::ranges::equal(std::span(existing.address).first(len), std::span(entry.address).first(len))) {
                        existing.mac = mac;
                        return;
                    }
                }
                if (learned_neighbors.size() >= 256) learned_neighbors.erase(learned_neighbors.begin());
                learned_neighbors.push_back(entry);
            }

            [[nodiscard]] auto resolve_egress_mac(std::span<std::uint8_t const> pkt) noexcept
                -> std::optional<packet::bridge::MacAddress> {
                refresh_neighbor_cache();
                if (auto mac = packet::bridge::resolve_destination_mac(pkt, cached_routes, cached_neighbors))
                    return mac;
                return packet::bridge::resolve_destination_mac(pkt, cached_routes, learned_neighbors);
            }

            [[nodiscard]] auto send_to_phys(int phys_fd, std::span<std::uint8_t const> pkt) noexcept -> bool {
                if (pkt.empty()) return false;
                if (phys_is_af_packet) {
                    auto mac = resolve_egress_mac(pkt);
                    if (!mac) return false;
                    sockaddr_ll sll{};
                    sll.sll_family = AF_PACKET;
                    sll.sll_ifindex = phys_ifindex;
                    auto ver = static_cast<std::uint8_t>((pkt[0] >> 4) & 0x0f);
                    sll.sll_protocol = htons(ver == 6 ? ETH_P_IPV6 : ETH_P_IP);
                    sll.sll_halen = ETH_ALEN;
                    std::memcpy(sll.sll_addr, mac->data(), ETH_ALEN);
                    ssize_t sent = ::sendto(phys_fd, pkt.data(), pkt.size(), MSG_DONTWAIT,
                        reinterpret_cast<sockaddr*>(&sll), sizeof(sll));
                    return sent == static_cast<ssize_t>(pkt.size());
                }
                ssize_t written = ::write(phys_fd, pkt.data(), pkt.size());
                return written == static_cast<ssize_t>(pkt.size());
            }

            [[nodiscard]] auto recv_from_phys(int phys_fd, std::span<std::uint8_t> buf,
                                              std::optional<std::array<std::uint8_t, 6>>& src_mac,
                                              bool& skip_packet) noexcept -> ssize_t {
                src_mac.reset();
                skip_packet = false;
                if (!phys_is_af_packet) return ::read(phys_fd, buf.data(), buf.size());
                sockaddr_ll sll{};
                socklen_t sl = sizeof(sll);
                ssize_t n = ::recvfrom(phys_fd, buf.data(), buf.size(), MSG_DONTWAIT,
                    reinterpret_cast<sockaddr*>(&sll), &sl);
                if (n <= 0) return n;
                if (sll.sll_pkttype == PACKET_OUTGOING) { skip_packet = true; return n; }
                if (sll.sll_halen == 6) {
                    std::array<std::uint8_t, 6> mac{};
                    std::copy_n(sll.sll_addr, 6, mac.begin());
                    src_mac = mac;
                }
                return n;
            }
        };

        using BridgeState = bridge_detail::PosixBridgeState<LinuxPhysOps>;
    }

    auto init_bridge_service(config::BridgeServiceConfig const& cfg, logging::Runtime& logs)
        -> std::expected<ServiceHandle, std::string> {
        if (cfg.tun_interface.empty() || cfg.physical_interface.empty() || cfg.tun_interface.size() >= IFNAMSIZ)
            return std::unexpected("bridge: valid tun-interface and physical-interface are required");
        unsigned ifidx = ::if_nametoindex(cfg.physical_interface.c_str());
        if (ifidx == 0)
            return std::unexpected("bridge: physical interface not found: " + cfg.physical_interface);
        int tun_fd = ::open("/dev/net/tun", O_RDWR | O_NONBLOCK | O_CLOEXEC);
        if (tun_fd < 0)
            return std::unexpected(std::string("bridge: cannot open /dev/net/tun: ") + std::strerror(errno));
        ifreq ifr{};
        std::copy(cfg.tun_interface.begin(), cfg.tun_interface.end(), ifr.ifr_name);
        ifr.ifr_flags = IFF_TUN | IFF_NO_PI | IFF_TUN_EXCL;
        if (::ioctl(tun_fd, TUNSETIFF, &ifr) < 0) {
            auto err = std::strerror(errno);
            ::close(tun_fd);
            return std::unexpected("bridge: TUNSETIFF failed for " + cfg.tun_interface + ": " + err);
        }
        int raw = ::socket(AF_PACKET, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, htons(ETH_P_ALL));
        if (raw < 0) {
            auto err = std::strerror(errno);
            ::close(tun_fd);
            return std::unexpected(std::string("bridge: AF_PACKET socket failed: ") + err);
        }
        sockaddr_ll sll{};
        sll.sll_family = AF_PACKET;
        sll.sll_protocol = htons(ETH_P_ALL);
        sll.sll_ifindex = static_cast<int>(ifidx);
        if (::bind(raw, reinterpret_cast<sockaddr*>(&sll), sizeof(sll)) != 0) {
            auto err = std::strerror(errno);
            ::close(tun_fd);
            ::close(raw);
            return std::unexpected(std::string("bridge: AF_PACKET bind failed: ") + err);
        }
        return bridge_detail::start_posix_bridge_pump<LinuxPhysOps>(cfg, tun_fd, raw, logs, true, static_cast<int>(ifidx));
    }

    auto init_bridge_service_with_fds(config::BridgeServiceConfig const& cfg, int tun_fd, int phys_fd, logging::Runtime& logs)
        -> std::expected<ServiceHandle, std::string> {
        return bridge_detail::start_posix_bridge_pump<LinuxPhysOps>(cfg, tun_fd, phys_fd, logs, false, 0);
    }

    auto bridge_stats(ServiceHandle const& h) noexcept -> BridgeStatsSnapshot {
        if (!h.state) return {};
        return static_cast<BridgeState const*>(h.state.get())->snapshot();
    }
}
