module;
#include <arpa/inet.h>
#include <cerrno>
#include <fcntl.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <net/if_dl.h>
#include <net/route.h>
#include <netinet/in.h>
#include <netinet6/in6_var.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

module packet.tun_network_darwin;
import std;

namespace packet {
    struct DarwinTunNetworkHelper {
        using GatewayAddr = DarwinTunNetwork::GatewayRecord;
        using RouteRecord = DarwinTunNetwork::RouteRecord;
        static_assert(sizeof(sockaddr_storage) <= sizeof(GatewayAddr::storage) &&
            alignof(sockaddr_storage) <= alignof(GatewayAddr));

        static auto same_gateway_key(GatewayAddr const& a, GatewayAddr const& b) noexcept -> bool {
            return a.flags == b.flags && a.ifindex == b.ifindex && a.len == b.len &&
                std::memcmp(a.storage.data(), b.storage.data(), a.len) == 0;
        }
    };

    namespace {
        using GatewayAddr = DarwinTunNetworkHelper::GatewayAddr;

        // Darwin XNU bsd/net/rtsock.c uses 32-bit sockaddr alignment (ROUNDUP32).
        constexpr auto roundup_sa(std::size_t len) noexcept -> std::size_t {
            constexpr std::size_t align = sizeof(std::uint32_t);
            return len > 0 ? (1u + ((len - 1u) | (align - 1u))) : align;
        }

        struct DarwinBypassEntry { TunCidr dst; GatewayAddr gw; std::size_t refs = 0; bool owned = false; };
        auto darwin_bypass_registry() -> std::pair<std::mutex, std::vector<DarwinBypassEntry>>& {
            static std::pair<std::mutex, std::vector<DarwinBypassEntry>> reg; return reg;
        }
        auto find_darwin_bypass(std::vector<DarwinBypassEntry>& entries, TunCidr const& dst, GatewayAddr const& gw) {
            return std::ranges::find_if(entries, [&](auto const& e) {
                return e.dst == dst && DarwinTunNetworkHelper::same_gateway_key(e.gw, gw);
            });
        }
        auto active_darwin_tun_registry() -> std::pair<std::mutex, std::vector<unsigned int>>& {
            static std::pair<std::mutex, std::vector<unsigned int>> reg; return reg;
        }
        auto register_darwin_tun(unsigned int idx) -> void {
            if (idx == 0) return;
            auto& [mu, list] = active_darwin_tun_registry(); std::lock_guard lk(mu);
            if (!std::ranges::contains(list, idx)) list.push_back(idx);
        }
        auto unregister_darwin_tun(unsigned int idx) noexcept -> void {
            if (idx == 0) return;
            auto& [mu, list] = active_darwin_tun_registry(); std::lock_guard lk(mu);
            std::erase(list, idx);
        }
        auto is_active_darwin_tun(unsigned int idx, unsigned int self_idx) noexcept -> bool {
            if (idx == 0) return false;
            if (idx == self_idx) return true;
            auto& [mu, list] = active_darwin_tun_registry(); std::lock_guard lk(mu);
            return std::ranges::contains(list, idx);
        }

        auto mask_from_prefix(std::uint8_t prefix, sockaddr_in& out) noexcept -> void {
            std::memset(&out, 0, sizeof(out)); out.sin_len = sizeof(out); out.sin_family = AF_INET;
            out.sin_addr.s_addr = htonl(prefix == 0 ? 0u : (0xffffffffu << (32u - prefix)));
        }
        auto mask_from_prefix6(std::uint8_t prefix, sockaddr_in6& out) noexcept -> void {
            std::memset(&out, 0, sizeof(out)); out.sin6_len = sizeof(out); out.sin6_family = AF_INET6;
            for (unsigned i = 0; i < prefix; ++i) out.sin6_addr.s6_addr[i / 8] |= static_cast<std::uint8_t>(0x80u >> (i % 8));
        }
        auto make_iface_gateway(unsigned int ifindex) noexcept -> GatewayAddr {
            GatewayAddr out{}; sockaddr_dl sdl{}; sdl.sdl_len = sizeof(sockaddr_dl); sdl.sdl_family = AF_LINK; sdl.sdl_index = static_cast<u_short>(ifindex);
            std::memcpy(out.storage.data(), &sdl, sizeof(sdl)); out.len = sizeof(sdl); out.valid = true; return out;
        }

        auto append_sa(std::span<std::uint8_t> buf, std::size_t& off, void const* sa, std::size_t len) noexcept -> bool {
            std::size_t step = roundup_sa(len);
            if (len > step || step > buf.size() - off) return false;
            std::memcpy(buf.data() + off, sa, len);
            if (step > len) std::memset(buf.data() + off + len, 0, step - len);
            off += step;
            return true;
        }

        auto append_route_addrs(std::span<std::uint8_t> buf, std::size_t& off, TunCidr const& dst,
                                GatewayAddr const* gw) noexcept -> bool {
            if (dst.family == 4) {
                sockaddr_in d{}, m{};
                d.sin_len = sizeof(d); d.sin_family = AF_INET;
                std::memcpy(&d.sin_addr, dst.address.data(), 4);
                mask_from_prefix(dst.prefix, m);
                return append_sa(buf, off, &d, sizeof(d)) && (!gw || append_sa(buf, off, gw->storage.data(), gw->len)) && append_sa(buf, off, &m, sizeof(m));
            }
            sockaddr_in6 d{}, m{};
            d.sin6_len = sizeof(d); d.sin6_family = AF_INET6;
            std::memcpy(&d.sin6_addr, dst.address.data(), 16);
            mask_from_prefix6(dst.prefix, m);
            return append_sa(buf, off, &d, sizeof(d)) && (!gw || append_sa(buf, off, gw->storage.data(), gw->len)) && append_sa(buf, off, &m, sizeof(m));
        }

        auto route_msg(int rtm_fd, int cmd, TunCidr const& dst, GatewayAddr const& gw, int seq) noexcept -> std::error_code {
            std::array<std::uint8_t, 512> buf{};
            rt_msghdr hdr{};
            hdr.rtm_type = static_cast<u_char>(cmd);
            hdr.rtm_version = RTM_VERSION;
            hdr.rtm_flags = RTF_UP | RTF_STATIC | gw.flags;
            hdr.rtm_seq = seq; hdr.rtm_pid = ::getpid();
            hdr.rtm_addrs = RTA_DST | RTA_GATEWAY | RTA_NETMASK;
            std::size_t off = sizeof(rt_msghdr);
            if (!append_route_addrs(buf, off, dst, &gw)) return std::make_error_code(std::errc::message_size);
            hdr.rtm_msglen = static_cast<u_short>(off);
            std::memcpy(buf.data(), &hdr, sizeof(hdr));
            if (::write(rtm_fd, buf.data(), off) < 0)
                return (cmd == RTM_DELETE && errno == ESRCH) ? std::error_code{} : std::error_code{errno, std::generic_category()};
            return {};
        }

        auto open_cloexec_socket(int domain, int type, int proto) noexcept -> int {
            int const fd = ::socket(domain, type, proto);
            if (fd < 0) return -1;
            int const fl = ::fcntl(fd, F_GETFD, 0);
            if (fl < 0 || ::fcntl(fd, F_SETFD, fl | FD_CLOEXEC) != 0) { ::close(fd); return -1; }
            return fd;
        }

        auto validate_cidr(TunCidr const& c, bool allow_zero) noexcept -> bool {
            return (c.family == 4 && c.prefix <= 32u && (allow_zero || c.prefix > 0u)) ||
                   (c.family == 6 && c.prefix <= 128u && (allow_zero || c.prefix > 0u));
        }

        auto sa_equal(sockaddr const* a, sockaddr const* b, std::uint8_t fam) noexcept -> bool {
            if (!a || !b || a->sa_family != b->sa_family) return false;
            if (fam == 4) {
                sockaddr_in ia{}, ib{}; std::memcpy(&ia, a, sizeof(ia)); std::memcpy(&ib, b, sizeof(ib));
                return std::memcmp(&ia.sin_addr, &ib.sin_addr, 4) == 0;
            }
            sockaddr_in6 ia{}, ib{}; std::memcpy(&ia, a, sizeof(ia)); std::memcpy(&ib, b, sizeof(ib));
            return std::memcmp(&ia.sin6_addr, &ib.sin6_addr, 16) == 0;
        }

        auto has_matching_ifaddr(std::string_view ifname, TunCidr const& addr) noexcept -> bool {
            ifaddrs* list = nullptr;
            if (::getifaddrs(&list) != 0 || !list) return false;
            struct FreeIf { ifaddrs* p; ~FreeIf() { ::freeifaddrs(p); } } guard{list};
            for (ifaddrs* it = list; it != nullptr; it = it->ifa_next) {
                if (!it->ifa_name || !it->ifa_addr || !it->ifa_netmask || ifname != it->ifa_name) continue;
                if (addr.family == 4 && it->ifa_addr->sa_family == AF_INET) {
                    sockaddr_in t{}, m{}; t.sin_family = AF_INET; std::memcpy(&t.sin_addr, addr.address.data(), 4); mask_from_prefix(addr.prefix, m);
                    if (sa_equal(it->ifa_addr, reinterpret_cast<sockaddr*>(&t), 4) && sa_equal(it->ifa_netmask, reinterpret_cast<sockaddr*>(&m), 4)) return true;
                } else if (addr.family == 6 && it->ifa_addr->sa_family == AF_INET6) {
                    sockaddr_in6 t{}, m{}; t.sin6_family = AF_INET6; std::memcpy(&t.sin6_addr, addr.address.data(), 16); mask_from_prefix6(addr.prefix, m);
                    if (sa_equal(it->ifa_addr, reinterpret_cast<sockaddr*>(&t), 6) && sa_equal(it->ifa_netmask, reinterpret_cast<sockaddr*>(&m), 6)) return true;
                }
            }
            return false;
        }

        auto query_route_for(int rtm_fd, TunCidr const& dst, unsigned int* out_ifindex, int seq) noexcept
            -> std::expected<GatewayAddr, std::error_code> {
            std::array<std::uint8_t, 512> req{}; rt_msghdr hdr{}; pid_t const pid = ::getpid();
            hdr.rtm_type = RTM_GET; hdr.rtm_version = RTM_VERSION; hdr.rtm_flags = RTF_UP;
            hdr.rtm_seq = seq; hdr.rtm_pid = pid; hdr.rtm_addrs = RTA_DST | RTA_NETMASK;
            std::size_t off = sizeof(rt_msghdr);
            if (!append_route_addrs(req, off, dst, nullptr)) return std::unexpected(std::make_error_code(std::errc::message_size));
            hdr.rtm_msglen = static_cast<u_short>(off); std::memcpy(req.data(), &hdr, sizeof(hdr));
            timeval tv{.tv_sec = 1, .tv_usec = 0};
            (void)::setsockopt(rtm_fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
            if (::write(rtm_fd, req.data(), off) < 0) {
                if (errno == ESRCH || errno == ENETUNREACH || errno == EHOSTUNREACH) return GatewayAddr{};
                return std::unexpected(std::error_code{errno, std::generic_category()});
            }
            std::array<std::uint8_t, 2048> rep{};
            for (int tries = 0; tries < 16; ++tries) {
                ssize_t n = ::read(rtm_fd, rep.data(), rep.size());
                if (n < 0) { if (errno == EINTR) continue; return std::unexpected(std::error_code{errno, std::generic_category()}); }
                if (n < static_cast<ssize_t>(sizeof(rt_msghdr))) return std::unexpected(std::make_error_code(std::errc::io_error));
                rt_msghdr rh{}; std::memcpy(&rh, rep.data(), sizeof(rh));
                if (rh.rtm_type != RTM_GET || rh.rtm_pid != pid || rh.rtm_seq != seq) continue;
                if (rh.rtm_errno != 0) {
                    if (rh.rtm_errno == ESRCH || rh.rtm_errno == ENETUNREACH || rh.rtm_errno == EHOSTUNREACH) return GatewayAddr{};
                    return std::unexpected(std::error_code{rh.rtm_errno, std::generic_category()});
                }
                if (out_ifindex) *out_ifindex = rh.rtm_index;
                std::size_t pos = sizeof(rt_msghdr), end = std::min<std::size_t>(static_cast<std::size_t>(n), rh.rtm_msglen);
                for (int bit = 1; bit <= RTA_NETMASK && pos < end; bit <<= 1) {
                    if (!(rh.rtm_addrs & bit)) continue;
                    sockaddr sa{};
                    if (end - pos < sizeof(sa.sa_len) + sizeof(sa.sa_family)) break;
                    std::memcpy(&sa, rep.data() + pos, std::min<std::size_t>(sizeof(sa), end - pos));
                    std::size_t salen = sa.sa_len, step = roundup_sa(salen);
                    if (bit == RTA_GATEWAY && salen > 0 && salen <= sizeof(sockaddr_storage) && pos + salen <= end) {
                        GatewayAddr gw{}; std::memcpy(gw.storage.data(), rep.data() + pos, salen);
                        gw.len = salen; gw.flags = (rh.rtm_flags & RTF_GATEWAY) ? RTF_GATEWAY : 0; gw.valid = true; return gw;
                    }
                    if (step > end - pos) break;
                    pos += step;
                }
                return GatewayAddr{};
            }
            return std::unexpected(std::make_error_code(std::errc::timed_out));
        }

        auto route_matches(int rtm_fd, TunCidr const& dst, GatewayAddr const& gw, unsigned int expected_ifindex, int& seq) noexcept -> bool {
            unsigned int got_idx = 0;
            auto got = query_route_for(rtm_fd, dst, &got_idx, seq++);
            if (!got || !got->valid) return false;
            if ((gw.flags & RTF_GATEWAY) == 0) return (got->flags & RTF_GATEWAY) == 0 && got_idx == expected_ifindex;
            return (got->flags & RTF_GATEWAY) != 0 && (expected_ifindex == 0 || got_idx == expected_ifindex) &&
                   got->len == gw.len && std::memcmp(got->storage.data(), gw.storage.data(), gw.len) == 0;
        }

        auto query_default_gateway(int rtm_fd, std::uint8_t family, unsigned int tun_ifindex, int seq) noexcept
            -> std::expected<GatewayAddr, std::error_code> {
            TunCidr zero{.family = family, .prefix = 0}; unsigned int idx = 0;
            auto gw = query_route_for(rtm_fd, zero, &idx, seq);
            if (!gw) return std::unexpected(gw.error());
            if (!gw->valid || is_active_darwin_tun(idx, tun_ifindex)) return GatewayAddr{};
            gw->ifindex = idx; return *gw;
        }

        auto resolve_egress_gateway(int rtm_fd, TunCidr const& exc, unsigned int tun_ifindex, int& seq) noexcept
            -> std::expected<GatewayAddr, std::error_code> {
            unsigned int idx = 0;
            auto specific = query_route_for(rtm_fd, exc, &idx, seq++);
            if (!specific) return std::unexpected(specific.error());
            if (specific->valid && idx != 0 && !is_active_darwin_tun(idx, tun_ifindex)) { specific->ifindex = idx; return *specific; }
            return query_default_gateway(rtm_fd, exc.family, tun_ifindex, seq++);
        }
    }

    DarwinTunNetwork::DarwinTunNetwork() = default;
    DarwinTunNetwork::~DarwinTunNetwork() { shutdown(true); }
    DarwinTunNetwork::DarwinTunNetwork(DarwinTunNetwork&& other) noexcept
        : ifname_(std::exchange(other.ifname_, {})),
          ifindex_(std::exchange(other.ifindex_, 0)),
          installed_v4_(std::exchange(other.installed_v4_, {})),
          installed_v6_(std::exchange(other.installed_v6_, {})),
          installed_routes_(std::exchange(other.installed_routes_, {})),
          has_saved_mtu_(std::exchange(other.has_saved_mtu_, false)),
          has_saved_flags_(std::exchange(other.has_saved_flags_, false)),
          active_(std::exchange(other.active_, false)),
          final_dropped_(std::exchange(other.final_dropped_, false)),
          leak_observed_(std::exchange(other.leak_observed_, false)),
          saved_mtu_(std::exchange(other.saved_mtu_, 0)),
          saved_flags_(std::exchange(other.saved_flags_, 0)) {}
    auto DarwinTunNetwork::operator=(DarwinTunNetwork&& other) noexcept -> DarwinTunNetwork& {
        if (this != &other) {
            shutdown(true);
            ifname_ = std::exchange(other.ifname_, {});
            ifindex_ = std::exchange(other.ifindex_, 0);
            installed_v4_ = std::exchange(other.installed_v4_, {});
            installed_v6_ = std::exchange(other.installed_v6_, {});
            installed_routes_ = std::exchange(other.installed_routes_, {});
            has_saved_mtu_ = std::exchange(other.has_saved_mtu_, false);
            has_saved_flags_ = std::exchange(other.has_saved_flags_, false);
            active_ = std::exchange(other.active_, false);
            final_dropped_ = std::exchange(other.final_dropped_, false);
            leak_observed_ = std::exchange(other.leak_observed_, false);
            saved_mtu_ = std::exchange(other.saved_mtu_, 0);
            saved_flags_ = std::exchange(other.saved_flags_, 0);
        }
        return *this;
    }

    auto DarwinTunNetwork::start(std::string_view ifname, TunRoutePlan const& plan)
        -> std::expected<void, std::error_code> {
        stop();
        if (!drained()) return std::unexpected(std::make_error_code(std::errc::device_or_resource_busy));
        if (ifname.empty() || ifname.size() >= IFNAMSIZ || plan.mtu < 68 || plan.mtu > 65535)
            return std::unexpected(std::make_error_code(std::errc::invalid_argument));
        for (auto const& a : plan.addresses) if (!validate_cidr(a, false)) return std::unexpected(std::make_error_code(std::errc::invalid_argument));
        for (auto const& r : plan.routes) if (!validate_cidr(r, true)) return std::unexpected(std::make_error_code(std::errc::invalid_argument));
        for (auto const& e : plan.excludes) if (!validate_cidr(e, true)) return std::unexpected(std::make_error_code(std::errc::invalid_argument));
        for (auto const& e : plan.optional_excludes) if (!validate_cidr(e, true)) return std::unexpected(std::make_error_code(std::errc::invalid_argument));
        final_dropped_ = false;
        ifname_ = std::string(ifname);
        ifindex_ = ::if_nametoindex(ifname_.c_str());
        if (!ifindex_) return std::unexpected(std::make_error_code(std::errc::no_such_device));

        int rtm = -1;
        bool const need_v6_pfx = std::ranges::any_of(plan.addresses, [](auto const& a) { return a.family == 6 && a.prefix > 0 && a.prefix < 128; });
        if (!plan.routes.empty() || !plan.excludes.empty() || !plan.optional_excludes.empty() || need_v6_pfx) {
            rtm = open_cloexec_socket(PF_ROUTE, SOCK_RAW, 0);
            if (rtm < 0) return std::unexpected(std::error_code{errno, std::generic_category()});
        }
        struct FdGuard { int fd; ~FdGuard() { if (fd >= 0) ::close(fd); } } gr{rtm};
        int seq = 1;
        auto req_excludes = required_tun_excludes(plan);
        auto opt_excludes = required_tun_optional_excludes(plan);
        installed_v4_.reserve(plan.addresses.size());
        installed_v6_.reserve(plan.addresses.size());
        installed_routes_.reserve(req_excludes.size() + opt_excludes.size() + plan.routes.size());
        auto resolve_exclude = [&](TunCidr const& exc) -> std::expected<GatewayAddr, std::error_code> {
            auto gw = resolve_egress_gateway(rtm, exc, ifindex_, seq);
            if (!gw) return std::unexpected(gw.error());
            if (!gw->valid) return std::unexpected(std::make_error_code(std::errc::network_unreachable));
            return *gw;
        };
        auto configure_interface = [&]() -> std::error_code {
            int s4 = open_cloexec_socket(AF_INET, SOCK_DGRAM, 0);
            if (s4 < 0) return {errno, std::generic_category()};
            FdGuard g4{s4};

            ifreq mtu_req{};
            std::strncpy(mtu_req.ifr_name, ifname_.c_str(), IFNAMSIZ - 1);
            if (::ioctl(s4, SIOCGIFMTU, &mtu_req) == 0) {
                saved_mtu_ = mtu_req.ifr_mtu;
                has_saved_mtu_ = true;
            }
            mtu_req.ifr_mtu = static_cast<int>(plan.mtu);
            if (::ioctl(s4, SIOCSIFMTU, &mtu_req) < 0) return {errno, std::generic_category()};

            bool has_v6_addr = false;
            for (auto const& addr : plan.addresses) {
                if (addr.family == 6) { has_v6_addr = true; continue; }
                if (addr.family == 4) {
                    ifaliasreq a4{};
                    std::strncpy(a4.ifra_name, ifname_.c_str(), IFNAMSIZ - 1);
                    sockaddr_in sin{}, mask{};
                    sin.sin_len = sizeof(sin); sin.sin_family = AF_INET;
                    std::memcpy(&sin.sin_addr, addr.address.data(), 4);
                    mask_from_prefix(addr.prefix, mask);
                    std::memcpy(&a4.ifra_addr, &sin, sizeof(sin));
                    std::memcpy(&a4.ifra_broadaddr, &sin, sizeof(sin));
                    std::memcpy(&a4.ifra_mask, &mask, sizeof(mask));
                    if (::ioctl(s4, SIOCAIFADDR, &a4) < 0) {
                        if (errno != EEXIST || !has_matching_ifaddr(ifname_, addr))
                            return {errno ? errno : EEXIST, std::generic_category()};
                    } else installed_v4_.push_back(addr);
                }
            }
            if (has_v6_addr) {
                int s6 = open_cloexec_socket(AF_INET6, SOCK_DGRAM, 0);
                if (s6 < 0) return {errno, std::generic_category()};
                FdGuard g6{s6};
                for (auto const& addr : plan.addresses) {
                    if (addr.family != 6) continue;
                    in6_aliasreq a6{};
                    std::strncpy(a6.ifra_name, ifname_.c_str(), IFNAMSIZ - 1);
                    a6.ifra_addr.sin6_len = sizeof(sockaddr_in6); a6.ifra_addr.sin6_family = AF_INET6;
                    std::memcpy(&a6.ifra_addr.sin6_addr, addr.address.data(), 16);
                    if (addr.prefix == 128) {
                        auto peer = addr.address;
                        for (int b = 15; b >= 0; --b) { if (++peer[static_cast<std::size_t>(b)] != 0) break; }
                        a6.ifra_dstaddr.sin6_len = sizeof(sockaddr_in6); a6.ifra_dstaddr.sin6_family = AF_INET6;
                        std::memcpy(&a6.ifra_dstaddr.sin6_addr, peer.data(), 16);
                    }
                    mask_from_prefix6(addr.prefix, a6.ifra_prefixmask);
                    a6.ifra_flags = IN6_IFF_NODAD | IN6_IFF_SECURED;
                    constexpr std::uint32_t kNd6InfiniteLifetime = 0xffffffffU;
                    a6.ifra_lifetime.ia6t_vltime = kNd6InfiniteLifetime;
                    a6.ifra_lifetime.ia6t_pltime = kNd6InfiniteLifetime;
                    if (::ioctl(s6, SIOCAIFADDR_IN6, &a6) < 0) {
                        if (errno != EEXIST || !has_matching_ifaddr(ifname_, addr))
                            return {errno ? errno : EEXIST, std::generic_category()};
                    } else installed_v6_.push_back(addr);
                }
            }
            ifreq flags_req{};
            std::strncpy(flags_req.ifr_name, ifname_.c_str(), IFNAMSIZ - 1);
            if (::ioctl(s4, SIOCGIFFLAGS, &flags_req) < 0) return {errno, std::generic_category()};
            saved_flags_ = flags_req.ifr_flags;
            has_saved_flags_ = true;
            flags_req.ifr_flags |= IFF_UP | IFF_RUNNING;
            if (::ioctl(s4, SIOCSIFFLAGS, &flags_req) < 0) return {errno, std::generic_category()};
            return {};
        };
        auto install_exclude = [&](TunCidr const& exc, GatewayAddr const& gw) -> std::error_code {
            auto& [mu, entries] = darwin_bypass_registry(); std::lock_guard lk(mu);
            installed_routes_.reserve(installed_routes_.size() + 1);
            if (auto eit = find_darwin_bypass(entries, exc, gw); eit != entries.end()) {
                if (!route_matches(rtm, exc, gw, gw.ifindex, seq)) {
                    auto err = route_msg(rtm, RTM_ADD, exc, gw, seq++);
                    if (!err) eit->owned = true;
                    else if (err != std::errc::file_exists || !route_matches(rtm, exc, gw, gw.ifindex, seq)) return err;
                }
                ++eit->refs; installed_routes_.push_back({exc, gw, false}); return {};
            }
            entries.reserve(entries.size() + 1);
            auto err = route_msg(rtm, RTM_ADD, exc, gw, seq++);
            if (!err) { entries.push_back({exc, gw, 1, true}); installed_routes_.push_back({exc, gw, false}); }
            else if (err == std::errc::file_exists && route_matches(rtm, exc, gw, gw.ifindex, seq)) { entries.push_back({exc, gw, 1, false}); installed_routes_.push_back({exc, gw, false}); }
            else return err;
            return {};
        };
        auto tun_gw = make_iface_gateway(ifindex_);
        auto install_capture = [&](TunCidr const& rt) -> std::error_code {
            installed_routes_.reserve(installed_routes_.size() + 1);
            auto err = route_msg(rtm, RTM_ADD, rt, tun_gw, seq++);
            if (!err) installed_routes_.push_back({rt, tun_gw, true});
            else if (err != std::errc::file_exists || !route_matches(rtm, rt, tun_gw, ifindex_, seq)) return err;
            return {};
        };
        register_darwin_tun(ifindex_);
        auto applied = apply_tun_route_plan(plan, resolve_exclude, configure_interface, install_exclude, install_capture, [&]() noexcept { stop(); });
        if (!applied) return std::unexpected(applied.error());
        for (auto const& addr : installed_v6_) {
            if (addr.prefix == 0 || addr.prefix >= 128) continue;
            TunCidr pfx{.family = 6, .address = addr.address, .prefix = addr.prefix};
            for (unsigned i = addr.prefix; i < 128; ++i) pfx.address[i / 8] &= static_cast<std::uint8_t>(~(0x80u >> (i % 8)));
            if (!std::ranges::contains(plan.routes, pfx)) {
                if (auto err = install_capture(pfx)) { stop(); return std::unexpected(err); }
            }
        }
        active_ = true; return {};
    }

    auto DarwinTunNetwork::shutdown(bool final_destroy) noexcept -> void {
        auto drop_bypass_refs = [&] {
            if (final_dropped_) return;
            final_dropped_ = true;
            auto& [mu, entries] = darwin_bypass_registry(); std::lock_guard lk(mu);
            for (auto it = installed_routes_.begin(); it != installed_routes_.end();) {
                if (it->is_capture) { ++it; continue; }
                if (auto eit = find_darwin_bypass(entries, it->dst, it->gw); eit != entries.end()) {
                    if (eit->refs > 1) --eit->refs; else if (!eit->owned) entries.erase(eit); else { eit->refs = 0; leak_observed_ = true; }
                }
                it = installed_routes_.erase(it);
            }
        };
        if (!installed_routes_.empty()) {
            if (int rtm = open_cloexec_socket(PF_ROUTE, SOCK_RAW, 0); rtm >= 0) {
                int seq = 100;
                for (auto it = installed_routes_.end(); it != installed_routes_.begin();) {
                    --it;
                    if (it->is_capture && (!route_matches(rtm, it->dst, it->gw, ifindex_, seq) || !route_msg(rtm, RTM_DELETE, it->dst, it->gw, seq++))) it = installed_routes_.erase(it);
                }
                if (std::ranges::none_of(installed_routes_, [](auto const& r) { return r.is_capture; })) {
                    unregister_darwin_tun(ifindex_);
                    auto& [mu, entries] = darwin_bypass_registry();
                    std::lock_guard lk(mu);
                    for (auto it = installed_routes_.end(); it != installed_routes_.begin();) {
                        --it;
                        auto eit = find_darwin_bypass(entries, it->dst, it->gw);
                        if (eit == entries.end()) { it = installed_routes_.erase(it); continue; }
                        if (eit->refs > 1) { --eit->refs; it = installed_routes_.erase(it); continue; }
                        if (!eit->owned || !route_matches(rtm, it->dst, it->gw, it->gw.ifindex, seq) || !route_msg(rtm, RTM_DELETE, it->dst, it->gw, seq++)) { entries.erase(eit); it = installed_routes_.erase(it); }
                        else if (final_destroy && !final_dropped_) { eit->refs = 0; leak_observed_ = true; it = installed_routes_.erase(it); }
                        else ++it;
                    }
                    if (final_destroy) final_dropped_ = true;
                } else if (final_destroy) drop_bypass_refs();
                ::close(rtm);
            } else if (final_destroy) drop_bypass_refs();
        }
        if (std::ranges::none_of(installed_routes_, [](auto const& r) { return r.is_capture; })) unregister_darwin_tun(ifindex_);
        unsigned int const cur_idx = ifname_.empty() ? 0 : ::if_nametoindex(ifname_.c_str());
        if (cur_idx == 0 || cur_idx != ifindex_) {
            unregister_darwin_tun(ifindex_);
            installed_v6_.clear(); installed_v4_.clear(); has_saved_mtu_ = false; has_saved_flags_ = false; active_ = false; return;
        }
        if (!installed_v6_.empty()) {
            if (int s6 = open_cloexec_socket(AF_INET6, SOCK_DGRAM, 0); s6 >= 0) {
                for (auto it = installed_v6_.begin(); it != installed_v6_.end();) {
                    in6_ifreq a6{}; std::strncpy(a6.ifr_name, ifname_.c_str(), IFNAMSIZ - 1);
                    a6.ifr_addr.sin6_len = sizeof(sockaddr_in6); a6.ifr_addr.sin6_family = AF_INET6;
                    std::memcpy(&a6.ifr_addr.sin6_addr, it->address.data(), 16);
                    if (::ioctl(s6, SIOCDIFADDR_IN6, &a6) == 0 || errno == EADDRNOTAVAIL || errno == ENXIO) it = installed_v6_.erase(it); else ++it;
                }
                ::close(s6);
            }
        }
        if (!installed_v4_.empty() || has_saved_mtu_ || has_saved_flags_) {
            if (int s4 = open_cloexec_socket(AF_INET, SOCK_DGRAM, 0); s4 >= 0) {
                for (auto it = installed_v4_.begin(); it != installed_v4_.end();) {
                    ifreq a4{}; std::strncpy(a4.ifr_name, ifname_.c_str(), IFNAMSIZ - 1);
                    sockaddr_in sin{}; sin.sin_len = sizeof(sin); sin.sin_family = AF_INET;
                    std::memcpy(&sin.sin_addr, it->address.data(), 4); std::memcpy(&a4.ifr_addr, &sin, sizeof(sin));
                    if (::ioctl(s4, SIOCDIFADDR, &a4) == 0 || errno == EADDRNOTAVAIL || errno == ENXIO) it = installed_v4_.erase(it); else ++it;
                }
                if (has_saved_mtu_) { ifreq m{}; std::strncpy(m.ifr_name, ifname_.c_str(), IFNAMSIZ - 1); m.ifr_mtu = saved_mtu_; if (::ioctl(s4, SIOCSIFMTU, &m) == 0 || errno == ENXIO || errno == ENODEV) has_saved_mtu_ = false; }
                if (has_saved_flags_) { ifreq f{}; std::strncpy(f.ifr_name, ifname_.c_str(), IFNAMSIZ - 1); f.ifr_flags = saved_flags_; if (::ioctl(s4, SIOCSIFFLAGS, &f) == 0 || errno == ENXIO || errno == ENODEV) has_saved_flags_ = false; }
                ::close(s4);
            }
        }
        active_ = false;
    }

    auto DarwinTunNetwork::stop() noexcept -> void { shutdown(false); }
    auto DarwinTunNetwork::close_final() noexcept -> bool { shutdown(true); return drained(); }
    auto DarwinTunNetwork::active() const noexcept -> bool { return active_; }
    auto DarwinTunNetwork::drained() const noexcept -> bool { return !leak_observed_ && installed_routes_.empty() && installed_v6_.empty() && installed_v4_.empty() && !has_saved_mtu_ && !has_saved_flags_; }
    auto DarwinTunNetwork::active_excludes() const -> std::vector<TunCidr> { std::vector<TunCidr> out; for (auto const& r : installed_routes_) if (!r.is_capture) out.push_back(r.dst); return out; }
    auto has_darwin_physical_underlay_route(std::uint8_t family, std::array<std::uint8_t, 16> const& address) noexcept -> std::optional<bool> {
        if (family != 4 && family != 6) return std::nullopt;
        int rtm = open_cloexec_socket(PF_ROUTE, SOCK_RAW, 0); if (rtm < 0) return std::nullopt;
        int seq = 1; auto gw = resolve_egress_gateway(rtm, TunCidr{family, address, static_cast<std::uint8_t>(family == 6 ? 128 : 32)}, 0, seq);
        ::close(rtm); return gw ? std::optional<bool>(gw->valid) : std::nullopt;
    }
}
