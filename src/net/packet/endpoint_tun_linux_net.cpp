// Linux netlink-backed EndpointSystemTunDevice implementation with underlay bypass routes.
module;
#include <cerrno>
#include <poll.h>
#include <sys/eventfd.h>
#include <unistd.h>

module packet.endpoint_tun;
import std;
import platform.netlink_abi;
import platform.netlink_codec;
import platform.netlink_socket;
import packet.tun_linux;
import packet.tun_network;
import packet.tun_network_types;
import packet.tun_network_records;
import packet.tun_network_requests;
import packet.tun_network_view;

namespace packet::endpoint_tun_detail {
    namespace {
        using Clock = std::chrono::steady_clock;
        namespace abi = platform::netlink_abi;
        namespace nl = platform::netlink;
        using RouteRec = tun_network_detail::GatewayRouteRecord;

        auto to_linux_network(TunRoutePlan const& plan) -> std::expected<TunNetworkOptions, std::string> {
            TunNetworkOptions out{.mtu = plan.mtu, .allow_more_specific_other_iface = true};
            for (auto const& a : plan.addresses) {
                if (out.address_count >= out.addresses.size())
                    return std::unexpected("endpoint TUN exceeds Linux address limit (16)");
                out.addresses[out.address_count++] = TunAddress{a.family, a.address, a.prefix};
            }
            for (auto const& r : plan.routes) {
                if (out.route_count >= out.routes.size())
                    return std::unexpected("endpoint TUN exceeds Linux route limit (64)");
                out.routes[out.route_count++] = TunAddress{r.family, r.address, r.prefix};
            }
            if (!tun_network_detail::validate(out))
                return std::unexpected("endpoint TUN network configuration rejected by Linux validator");
            return out;
        }

        auto open_nl_socket(nl::Socket<>& sock) -> std::expected<void, std::string> { if (auto r = sock.open(); !r) return std::unexpected("cannot open netlink socket for endpoint bypass"); return {}; }
        auto make_bypass_record(TunCidr const& exc, RouteRec const& egress) -> RouteRec {
            RouteRec rec{};
            rec.destination = {exc.family, exc.address, exc.prefix}; rec.table = abi::RT_TABLE_MAIN; rec.index = egress.index;
            rec.priority = 100; rec.protocol = abi::RTPROT_BOOT;
            rec.scope = egress.gateway ? static_cast<std::uint8_t>(abi::RT_SCOPE_UNIVERSE) : static_cast<std::uint8_t>(abi::RT_SCOPE_LINK);
            rec.type = abi::RTN_UNICAST; rec.gateway = egress.gateway;
            return rec;
        }

        auto active_linux_tun_ifindices() -> std::pair<std::mutex, std::vector<std::uint32_t>>& {
            static std::pair<std::mutex, std::vector<std::uint32_t>> reg;
            return reg;
        }
        auto register_linux_tun(std::uint32_t idx) -> void {
            if (!idx) return;
            auto& [mu, list] = active_linux_tun_ifindices();
            std::lock_guard lk(mu);
            if (!std::ranges::contains(list, idx)) list.push_back(idx);
        }
        auto unregister_linux_tun(std::uint32_t idx) noexcept -> void {
            if (!idx) return;
            auto& [mu, list] = active_linux_tun_ifindices();
            std::lock_guard lk(mu);
            std::erase(list, idx);
        }
        auto is_linux_tun_index(std::uint32_t idx, std::int32_t cur_idx) noexcept -> bool {
            if (!idx) return true;
            if (cur_idx > 0 && idx == static_cast<std::uint32_t>(cur_idx)) return true;
            auto& [mu, list] = active_linux_tun_ifindices();
            std::lock_guard lk(mu);
            return std::ranges::contains(list, idx);
        }

        auto resolve_destination_egress(nl::Socket<>& sock, TunCidr const& exc, std::int32_t tun_ifindex,
                                        Clock::time_point dl) -> std::expected<std::optional<RouteRec>, std::string> {
            abi::rtmsg header{};
            header.rtm_family = exc.family == 6 ? abi::AF_INET6 : abi::AF_INET;
            header.rtm_dst_len = exc.prefix;
            nl::Request req(abi::RTM_GETROUTE, abi::NLM_F_REQUEST, header);
            req.append(abi::RTA_DST, std::span(exc.address).first(exc.family == 6 ? std::size_t{16} : std::size_t{4}));
            std::optional<RouteRec> exact;
            bool matched_tun = false, saw_non_unicast = false;
            auto qres = sock.query(std::move(req), dl, [&](nl::Message msg) -> std::expected<void, nl::Failure> {
                if (msg.header.nlmsg_type != abi::RTM_NEWROUTE) return {};
                auto parsed = tun_network_detail::parse_route<RouteRec>(msg);
                if (!parsed) return {};
                if (is_linux_tun_index(parsed->index, tun_ifindex)) { matched_tun = true; return {}; }
                if (parsed->type != abi::RTN_UNICAST) { saw_non_unicast = true; return {}; }
                if (!exact) exact = *parsed;
                return {};
            });
            if (!qres) {
                auto const sys = qres.error().system;
                if (qres.error().rejected && (sys == std::errc::network_unreachable || sys == std::errc::host_unreachable ||
                    sys == std::errc::no_such_process || sys == std::errc::address_not_available)) return std::optional<RouteRec>{};
                return std::unexpected("failed to inspect underlay routing table");
            }
            if (exact) return exact;
            if (saw_non_unicast || !matched_tun) return std::optional<RouteRec>{};
            tun_network_detail::View view(sock, 0, dl);
            std::optional<RouteRec> best;
            auto res = view.template routes<RouteRec>(exc.family, [&](RouteRec const& r) -> std::expected<void, nl::Failure> {
                if (r.table != abi::RT_TABLE_MAIN || r.type != abi::RTN_UNICAST || is_linux_tun_index(r.index, tun_ifindex)) return {};
                TunCidr cand{r.destination.family, r.destination.bytes, r.destination.prefix};
                if (cand.prefix > exc.prefix || !tun_cidr_covers(cand, exc)) return {};
                if (!best || r.destination.prefix > best->destination.prefix ||
                    (r.destination.prefix == best->destination.prefix && r.priority < best->priority))
                    best = r;
                return {};
            });
            if (!res) return std::unexpected("failed to inspect underlay routing table");
            return best;
        }

        struct BypassRefEntry { RouteRec route; std::size_t refs = 0; bool owned = false; };
        auto bypass_registry() -> std::pair<std::mutex, std::vector<BypassRefEntry>>& {
            static std::pair<std::mutex, std::vector<BypassRefEntry>> reg;
            return reg;
        }

        auto route_matches_egress(nl::Socket<>& sock, RouteRec const& r, Clock::time_point dl) noexcept -> std::optional<bool> {
            tun_network_detail::View view(sock, 0, dl);
            bool matched = false;
            auto res = view.template routes<RouteRec>(r.destination.family, [&](RouteRec const& g) -> std::expected<void, nl::Failure> {
                if (g.table == r.table && g.destination == r.destination && g.priority == r.priority &&
                    g.index == r.index && g.gateway == r.gateway)
                    matched = true;
                return {};
            });
            if (!res) return std::nullopt;
            return matched;
        }

        auto release_bypass_locked(nl::Socket<>& sock, std::vector<BypassRefEntry>& entries,
                                   std::vector<RouteRec>& routes, Clock::time_point dl, bool final_destroy = false) -> void {
            for (auto it = routes.begin(); it != routes.end();) {
                auto eit = std::ranges::find(entries, *it, &BypassRefEntry::route);
                if (eit == entries.end()) { it = routes.erase(it); continue; }
                if (eit->refs > 1) { --eit->refs; it = routes.erase(it); continue; }
                if (!eit->owned) { entries.erase(eit); it = routes.erase(it); continue; }
                auto ack = sock.acknowledge(tun_network_detail::route_record_request<true>(*it, false), dl);
                if (ack || (!ack && ack.error().system == std::errc::no_such_process) || route_matches_egress(sock, *it, dl) == false) {
                    entries.erase(eit); it = routes.erase(it);
                } else if (final_destroy) { eit->refs = 0; it = routes.erase(it); } else { ++it; }
            }
        }

        auto release_bypass_shared(nl::Socket<>& sock, std::vector<RouteRec>& routes, Clock::time_point dl, bool final_destroy = false) -> void {
            auto& [mu, entries] = bypass_registry();
            std::lock_guard lk(mu);
            release_bypass_locked(sock, entries, routes, dl, final_destroy);
        }

        auto remove_bypass_routes(std::vector<RouteRec>& routes, Clock::time_point dl, bool final_destroy = false) noexcept -> bool {
            if (routes.empty()) return true;
            nl::Socket<> sock;
            if (!sock.open()) {
                if (final_destroy) {
                    auto& [mu, entries] = bypass_registry();
                    std::lock_guard lk(mu);
                    for (auto const& r : routes)
                        if (auto eit = std::ranges::find(entries, r, &BypassRefEntry::route); eit != entries.end() && eit->refs > 0) --eit->refs;
                    routes.clear();
                }
                return false;
            }
            release_bypass_shared(sock, routes, dl, final_destroy);
            return routes.empty();
        }

        auto plan_bypass_routes(TunRoutePlan const& plan, std::int32_t tun_ifindex, Clock::time_point dl) -> std::expected<std::vector<RouteRec>, std::string> {
            auto reqs = required_tun_excludes(plan), opt_reqs = required_tun_optional_excludes(plan);
            std::vector<RouteRec> desired;
            if (reqs.empty() && opt_reqs.empty()) return desired;
            nl::Socket<> sock;
            if (auto r = open_nl_socket(sock); !r) return std::unexpected(r.error());
            desired.reserve(reqs.size() + opt_reqs.size());
            for (auto const& exc : reqs) {
                auto egress = resolve_destination_egress(sock, exc, tun_ifindex, dl);
                if (!egress) return std::unexpected(egress.error());
                if (!*egress) return std::unexpected("no physical underlay egress route for endpoint exclusion");
                desired.push_back(make_bypass_record(exc, **egress));
            }
            for (auto const& exc : opt_reqs) {
                auto egress = resolve_destination_egress(sock, exc, tun_ifindex, dl);
                if (!egress) return std::unexpected(egress.error());
                if (*egress) desired.push_back(make_bypass_record(exc, **egress));
            }
            return desired;
        }
        auto add_bypass_delta(nl::Socket<>& sock, std::vector<RouteRec> const& desired, std::vector<RouteRec> const& existing,
                              std::vector<RouteRec>& added, Clock::time_point dl) -> std::expected<void, std::string> {
            added.reserve(desired.size());
            auto& [mu, entries] = bypass_registry();
            std::optional<std::string> fail_msg;
            std::lock_guard lk(mu); entries.reserve(entries.size() + desired.size());
            for (auto const& r : desired) {
                bool const held = std::ranges::contains(existing, r);
                auto bump = [&](BypassRefEntry& e) { if (!held) { ++e.refs; added.push_back(r); } else if (e.refs == 0) ++e.refs; };
                if (auto eit = std::ranges::find(entries, r, &BypassRefEntry::route); eit != entries.end()) {
                    if (route_matches_egress(sock, r, dl) == true) { bump(*eit); continue; }
                    auto reack = sock.acknowledge(tun_network_detail::route_record_request<true>(r, true), dl);
                    if (reack || (reack.error().system == std::errc::file_exists && route_matches_egress(sock, r, dl) == true)) {
                        if (reack) eit->owned = true;
                        bump(*eit); continue;
                    }
                    if (reack.error().system != std::errc::file_exists && reack.error().may_have_changed && !reack.error().rejected) {
                        if (eit->refs == 0) {
                            auto del = sock.acknowledge(tun_network_detail::route_record_request<true>(r, false), Clock::now() + std::chrono::seconds(1));
                            if (!del && del.error().system != std::errc::no_such_process && route_matches_egress(sock, r, dl) != false) { eit->owned = true; bump(*eit); }
                        } else { eit->owned = true; }
                    }
                    fail_msg = "stale Linux underlay bypass route could not be verified or reinstalled"; break;
                }
                auto ack = sock.acknowledge(tun_network_detail::route_record_request<true>(r, true), dl);
                if (!ack) {
                    if (ack.error().system == std::errc::file_exists && route_matches_egress(sock, r, dl) == true) {
                        entries.push_back({r, 1, false}); if (!held) added.push_back(r); continue;
                    }
                    if (ack.error().system != std::errc::file_exists && ack.error().may_have_changed && !ack.error().rejected) {
                        auto del = sock.acknowledge(tun_network_detail::route_record_request<true>(r, false), Clock::now() + std::chrono::seconds(1));
                        if (!del && del.error().system != std::errc::no_such_process && route_matches_egress(sock, r, dl) != false) { entries.push_back({r, 1, true}); if (!held) added.push_back(r); }
                    }
                    fail_msg = ack.error().system == std::errc::file_exists ? "conflicting existing route blocks Linux underlay bypass route" : "failed to install Linux underlay bypass route"; break;
                }
                entries.push_back({r, 1, true}); if (!held) added.push_back(r);
            }
            if (fail_msg) { release_bypass_locked(sock, entries, added, Clock::now() + std::chrono::seconds(1)); return std::unexpected(std::move(*fail_msg)); }
            return {};
        }

        class LinuxEndpointTunBackend final {
            std::optional<LinuxTun> tun_;
            std::optional<TunNetworkLease<>> lease_;
            std::vector<RouteRec> bypass_routes_;
            std::string dev_name_;
            std::uint32_t ifindex_ = 0;
            int wake_fd_ = -1;
            std::atomic<int> raw_fd_{-1};
            std::atomic_bool closed_{false};
            std::mutex fd_mu_;
            std::condition_variable fd_cv_;
            std::uint32_t io_inflight_ = 0;
            bool fd_closing_ = false, failed_ = false, lease_drain_failed_ = false;

            struct IoGuard {
                LinuxEndpointTunBackend* self = nullptr; int fd = -1;
                auto ok() const noexcept -> bool { return fd >= 0; }
                ~IoGuard() { if (self) { std::lock_guard lk(self->fd_mu_); if (--self->io_inflight_ == 0) self->fd_cv_.notify_all(); } }
            };
            auto acquire_io_fd() noexcept -> IoGuard {
                std::lock_guard lk(fd_mu_); int fd = raw_fd_.load(std::memory_order_acquire);
                if (closed_.load(std::memory_order_acquire) || fd_closing_ || fd < 0) return {};
                ++io_inflight_; return {this, fd};
            }
            auto wake_locked() noexcept -> void {
                if (wake_fd_ < 0) return;
                std::uint64_t one = 1; ssize_t rc = 0; do { rc = ::write(wake_fd_, &one, sizeof(one)); } while (rc < 0 && errno == EINTR);
            }
            static auto drain_wake_fd(int wfd) noexcept -> void { if (wfd >= 0) { std::uint64_t v = 0; while (::read(wfd, &v, sizeof(v)) > 0) {} } }
            template <class Fn> auto pause_waiters_and_run(Fn&& fn) -> void {
                { std::unique_lock lk(fd_mu_); fd_closing_ = true; wake_locked(); fd_cv_.wait(lk, [&] { return io_inflight_ == 0; }); }
                fn();
                if (!closed_.load(std::memory_order_acquire)) {
                    std::lock_guard lk(fd_mu_); if (!closed_.load(std::memory_order_acquire)) drain_wake_fd(wake_fd_);
                    fd_closing_ = false;
                }
            }
        public:
            LinuxEndpointTunBackend() = default;
            ~LinuxEndpointTunBackend() {
                close();
                if (!bypass_routes_.empty()) (void)remove_bypass_routes(bypass_routes_, Clock::now() + std::chrono::seconds(1), true);
            }
            auto init_and_start(EndpointTunConfig const& cfg, TunRoutePlan const& plan, TunNetworkOptions const& opts) -> std::expected<void, std::string> {
                wake_fd_ = ::eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
                if (wake_fd_ < 0) return std::unexpected("cannot create Linux TUN wake eventfd");
                auto tun = LinuxTun::create(cfg.interface_name);
                if (!tun) return std::unexpected("cannot create Linux TUN device '" + cfg.interface_name + "'");
                tun_.emplace(std::move(*tun)); dev_name_ = std::string(tun_->name());
                auto const apply = Clock::now() + std::chrono::milliseconds(750);
                {
                    nl::Socket<> idx_sock; if (auto o = open_nl_socket(idx_sock); !o) return std::unexpected(o.error());
                    auto lk = tun_network_detail::View(idx_sock, 0, apply).link(dev_name_);
                    if (!lk || !*lk || (*lk)->index <= 0) return std::unexpected("cannot resolve Linux TUN interface index");
                    ifindex_ = static_cast<std::uint32_t>((*lk)->index); register_linux_tun(ifindex_);
                }
                auto desired = plan_bypass_routes(plan, static_cast<std::int32_t>(ifindex_), apply); if (!desired) return std::unexpected(desired.error());
                if (!desired->empty()) {
                    nl::Socket<> sock; if (auto o = open_nl_socket(sock); !o) return std::unexpected(o.error());
                    std::vector<RouteRec> added;
                    if (auto a = add_bypass_delta(sock, *desired, bypass_routes_, added, apply); !a) {
                        if (!added.empty()) { bypass_routes_.insert(bypass_routes_.end(), added.begin(), added.end()); failed_ = true; }
                        return std::unexpected(a.error());
                    }
                    bypass_routes_ = std::move(added);
                }
                auto token = tun_->claim_network();
                if (!token) { (void)remove_bypass_routes(bypass_routes_, Clock::now() + std::chrono::seconds(2)); return std::unexpected("cannot claim Linux TUN network ownership"); }
                if (auto placed = TunNetworkLease<>::emplace_into(lease_, std::move(*token), opts); !placed) {
                    (void)remove_bypass_routes(bypass_routes_, Clock::now() + std::chrono::seconds(2)); return std::unexpected(placed.error().describe("Linux endpoint TUN failure"));
                }
                if (auto started = lease_->start(Clock::now() + std::chrono::milliseconds(750), Clock::now() + std::chrono::milliseconds(1750)); !started) {
                    (void)remove_bypass_routes(bypass_routes_, Clock::now() + std::chrono::seconds(2));
                    if (!lease_->drained()) lease_drain_failed_ = true;
                    lease_.reset(); return std::unexpected(started.error().describe("Linux endpoint TUN failure"));
                }
                raw_fd_.store(lease_->native_handle(), std::memory_order_release);
                return {};
            }
            auto read_packet(std::span<std::uint8_t> out) -> std::expected<std::optional<std::size_t>, std::error_code> {
                auto g = acquire_io_fd(); if (!g.ok()) return std::unexpected(std::make_error_code(std::errc::bad_file_descriptor));
                ssize_t n = 0; do { n = ::read(g.fd, out.data(), out.size()); } while (n < 0 && errno == EINTR);
                if (n > 0) return std::optional<std::size_t>{static_cast<std::size_t>(n)};
                if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) return std::optional<std::size_t>{};
                if (n == 0) return std::unexpected(std::make_error_code(std::errc::broken_pipe));
                return std::unexpected(std::error_code{errno, std::generic_category()});
            }
            auto write_packet(std::span<std::uint8_t const> ip_packet) -> std::expected<void, std::error_code> {
                auto g = acquire_io_fd(); if (!g.ok()) return std::unexpected(std::make_error_code(std::errc::bad_file_descriptor));
                if (ip_packet.empty()) return std::unexpected(std::make_error_code(std::errc::invalid_argument));
                ssize_t n = 0; do { n = ::write(g.fd, ip_packet.data(), ip_packet.size()); } while (n < 0 && errno == EINTR);
                if (n == static_cast<ssize_t>(ip_packet.size())) return {};
                return std::unexpected(n < 0 ? std::error_code{errno, std::generic_category()} : std::make_error_code(std::errc::io_error));
            }

            auto wait_readable(std::chrono::milliseconds timeout) -> EndpointTunWaitResult {
                int fd = -1, wake_r = -1;
                {
                    std::lock_guard lk(fd_mu_);
                    if (closed_.load(std::memory_order_acquire) || fd_closing_)
                        return closed_.load(std::memory_order_acquire) ? EndpointTunWaitResult::error : EndpointTunWaitResult::woken;
                    fd = raw_fd_.load(std::memory_order_acquire); wake_r = wake_fd_;
                    if (fd < 0) return EndpointTunWaitResult::error;
                    ++io_inflight_;
                }
                IoGuard guard{this, fd};
                std::array<pollfd, 2> fds{pollfd{fd, POLLIN, 0}, pollfd{wake_r, POLLIN, 0}};
                nfds_t const nfds = wake_r >= 0 ? 2 : 1;
                int const ms = timeout.count() > std::numeric_limits<int>::max() ? std::numeric_limits<int>::max()
                    : static_cast<int>(std::max<std::chrono::milliseconds::rep>(0, timeout.count()));
                int rc = 0; do { rc = ::poll(fds.data(), nfds, ms); } while (rc < 0 && errno == EINTR);
                if (rc < 0) return EndpointTunWaitResult::error;
                if (rc == 0) return EndpointTunWaitResult::timeout;
                if (nfds == 2 && (fds[1].revents & POLLIN)) {
                    bool pausing = false;
                    { std::lock_guard lk(fd_mu_); pausing = closed_.load(std::memory_order_acquire) || fd_closing_; if (!pausing) drain_wake_fd(wake_r); }
                    return (!pausing && (fds[0].revents & POLLIN)) ? EndpointTunWaitResult::readable : EndpointTunWaitResult::woken;
                }
                if (fds[0].revents & (POLLERR | POLLNVAL | POLLHUP)) return EndpointTunWaitResult::error;
                return (fds[0].revents & POLLIN) ? EndpointTunWaitResult::readable : EndpointTunWaitResult::timeout;
            }
            auto wake() noexcept -> void { std::lock_guard lk(fd_mu_); if (!closed_.load(std::memory_order_acquire)) wake_locked(); }
            auto reconfigure(EndpointTunConfig const&, TunRoutePlan const& plan) -> std::expected<void, std::string> {
                if (!lease_ || closed_.load(std::memory_order_acquire)) return std::unexpected("Linux endpoint TUN is closed");
                auto next = to_linux_network(plan); if (!next) return std::unexpected(next.error());
                auto const apply = Clock::now() + std::chrono::milliseconds(750);
                auto desired = plan_bypass_routes(plan, lease_->status().ifindex, apply);
                if (!desired) return std::unexpected(desired.error());
                nl::Socket<> sock; std::vector<RouteRec> added;
                if (!desired->empty() || !bypass_routes_.empty()) {
                    if (auto o = open_nl_socket(sock); !o) return std::unexpected(o.error());
                    if (auto a = add_bypass_delta(sock, *desired, bypass_routes_, added, apply); !a) {
                        if (!added.empty()) { bypass_routes_.insert(bypass_routes_.end(), added.begin(), added.end()); failed_ = true; }
                        return std::unexpected(a.error());
                    }
                }
                auto const prev_opts = lease_->network_options();
                if (*next != prev_opts) {
                    std::expected<void, TunNetworkFailure> res; int post_fd = -1;
                    pause_waiters_and_run([&]() {
                        res = lease_->replace(*next, apply, apply + std::chrono::seconds(1));
                        post_fd = (!res && lease_->status().stopped) ? -1 : lease_->native_handle();
                        raw_fd_.store(post_fd, std::memory_order_release);
                    });
                    if (!res) {
                        if (!added.empty()) { release_bypass_shared(sock, added, Clock::now() + std::chrono::seconds(1)); if (!added.empty()) { bypass_routes_.insert(bypass_routes_.end(), added.begin(), added.end()); failed_ = true; } }
                        if (post_fd < 0) failed_ = true;
                        return std::unexpected(res.error().describe("Linux endpoint TUN failure"));
                    }
                }
                std::vector<RouteRec> obsolete;
                for (auto const& r : bypass_routes_) if (!std::ranges::contains(*desired, r)) obsolete.push_back(r);
                auto orig_obsolete = obsolete;
                if (!obsolete.empty()) release_bypass_shared(sock, obsolete, Clock::now() + std::chrono::seconds(1));
                if (!obsolete.empty()) {
                    std::vector<RouteRec> rel_obs, kept, reacquired;
                    for (auto const& r : orig_obsolete) if (!std::ranges::contains(obsolete, r)) rel_obs.push_back(r);
                    for (auto const& r : bypass_routes_) if (!std::ranges::contains(rel_obs, r)) kept.push_back(r);
                    bool const reaq_ok = orig_obsolete.empty() || add_bypass_delta(sock, orig_obsolete, kept, reacquired, Clock::now() + std::chrono::seconds(1)).has_value();
                    std::expected<void, TunNetworkFailure> rb_res; int post_fd = -1;
                    if (reaq_ok && *next != prev_opts) pause_waiters_and_run([&]() {
                        rb_res = lease_->replace(prev_opts, Clock::now() + std::chrono::milliseconds(750), Clock::now() + std::chrono::seconds(2));
                        post_fd = (!rb_res && lease_->status().stopped) ? -1 : lease_->native_handle(); raw_fd_.store(post_fd, std::memory_order_release);
                    });
                    if (reaq_ok && rb_res && !added.empty()) release_bypass_shared(sock, added, Clock::now() + std::chrono::seconds(1));
                    if (!reaq_ok || !rb_res || !added.empty()) {
                        pause_waiters_and_run([&]() { raw_fd_.store(-1, std::memory_order_release); if (lease_) { (void)lease_->stop(Clock::now() + std::chrono::seconds(2)); if (!lease_->drained()) lease_drain_failed_ = true; lease_.reset(); } });
                        failed_ = true;
                        if (!lease_drain_failed_ && !added.empty()) release_bypass_shared(sock, added, Clock::now() + std::chrono::seconds(1));
                    }
                    kept.insert(kept.end(), reacquired.begin(), reacquired.end()); kept.insert(kept.end(), added.begin(), added.end());
                    bypass_routes_ = std::move(kept);
                    return std::unexpected("failed to remove obsolete Linux underlay bypass route");
                }
                std::vector<RouteRec> remaining_active; remaining_active.reserve(bypass_routes_.size() + added.size());
                for (auto const& r : bypass_routes_) if (std::ranges::contains(*desired, r)) remaining_active.push_back(r);
                remaining_active.insert(remaining_active.end(), added.begin(), added.end());
                bypass_routes_ = std::move(remaining_active);
                return {};
            }

            auto native_fd() const noexcept -> int { return raw_fd_.load(std::memory_order_acquire); }
            auto device_name() const noexcept -> std::string_view { return dev_name_; }
            auto healthy() const noexcept -> bool { return !failed_ && !closed_.load(std::memory_order_acquire); }
            auto drained() const noexcept -> bool { return bypass_routes_.empty() && !lease_ && !lease_drain_failed_; }
            auto needs_reconfigure_when_unchanged() const noexcept -> bool { return true; }
            auto active_excludes() const -> std::optional<std::vector<TunCidr>> {
                std::vector<TunCidr> out; out.reserve(bypass_routes_.size());
                for (auto const& r : bypass_routes_) out.push_back({r.destination.family, r.destination.bytes, r.destination.prefix});
                return out;
            }
            auto close() noexcept -> void {
                if (closed_.exchange(true, std::memory_order_acq_rel)) return;
                int doomed_wake = -1;
                pause_waiters_and_run([&]() {
                    raw_fd_.store(-1, std::memory_order_release);
                    { std::lock_guard lk(fd_mu_); doomed_wake = std::exchange(wake_fd_, -1); }
                    if (lease_) {
                        (void)lease_->stop(Clock::now() + std::chrono::seconds(2));
                        if (!lease_->drained()) { lease_drain_failed_ = true; failed_ = true; }
                        lease_.reset();
                    }
                });
                if (!lease_drain_failed_) { unregister_linux_tun(ifindex_); ifindex_ = 0; }
                if (!remove_bypass_routes(bypass_routes_, Clock::now() + std::chrono::seconds(2))) failed_ = true;
                tun_.reset();
                if (doomed_wake >= 0) (void)::close(doomed_wake);
            }
        };
    }

    auto open_platform_backend(EndpointTunConfig const& cfg, TunRoutePlan const& plan, bool* cleanup_drained_out)
        -> std::expected<EndpointSystemTunDevice::Backend, std::string> {
#ifdef NEXUS_ANDROID_SIDECAR
        (void)cfg; (void)plan; (void)cleanup_drained_out;
        return std::unexpected("endpoint system #true TUN requires host VpnService on Android");
#else
        auto opts = to_linux_network(plan); if (!opts) return std::unexpected(opts.error());
        auto backend = std::make_unique<LinuxEndpointTunBackend>();
        if (auto started = backend->init_and_start(cfg, plan, *opts); !started) {
            backend->close();
            if (!backend->drained() && cleanup_drained_out) *cleanup_drained_out = false;
            return std::unexpected(started.error());
        }
        return EndpointSystemTunDevice::Backend(std::move(backend));
#endif
    }
}
namespace packet {
    auto has_physical_underlay_route(std::uint8_t family, std::array<std::uint8_t, 16> const& address) noexcept -> std::optional<bool> {
#ifdef NEXUS_ANDROID_SIDECAR
        (void)family; (void)address; return std::nullopt;
#else
        if (family != 4 && family != 6) return std::nullopt;
        try {
            platform::netlink::Socket<> sock; if (!sock.open()) return std::nullopt;
            auto egress = endpoint_tun_detail::resolve_destination_egress(sock,
                TunCidr{family, address, static_cast<std::uint8_t>(family == 6 ? 128 : 32)}, 0,
                std::chrono::steady_clock::now() + std::chrono::milliseconds(50));
            return egress ? std::optional<bool>(egress->has_value()) : std::nullopt;
        } catch (...) { return std::nullopt; }
#endif
    }
}
