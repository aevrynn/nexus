#include <arpa/inet.h>
#include <cerrno>
#include <cstdlib>
#include <cstring>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

import std;
import capy;
import corosio;
import cli.dns_transports;
import cli.outbounds;
import cli.proxy_listener;
import cli.proxy_providers;
import cli.route_files;
import cli.udp_enabled;
import config;
import dns.message;
import net.udp_socket;
import platform.wall_clock;
import relay;
import relay.principal_limits;
import rulefile;
import rules;
import shadowsocks.udp_client;

namespace io = ::corosio;
namespace fs = std::filesystem;
using Clock = std::chrono::steady_clock;

namespace {
    int g_failures = 0;
    auto check(bool ok, std::string_view msg) -> void {
        if (!ok) { std::cerr << "FAIL [dns-cache-provider-audit]: " << msg << '\n'; ++g_failures; }
    }
    struct TempDir {
        fs::path path;
        explicit TempDir(std::string_view tag) {
            static std::atomic<std::uint64_t> seq{0};
            path = fs::temp_directory_path() / std::format("{}-{}-{}", tag, static_cast<unsigned long>(::getpid()), ++seq);
            fs::create_directories(path); ::chmod(path.c_str(), 0700);
        }
        ~TempDir() { std::error_code ec; fs::remove_all(path, ec); }
    };
    struct Fd {
        int fd = -1; explicit Fd(int v = -1) noexcept : fd(v) {}
        Fd(Fd&& o) noexcept : fd(std::exchange(o.fd, -1)) {}
        auto operator=(Fd&& o) noexcept -> Fd& { if (this != &o) { if (fd >= 0) ::close(fd); fd = std::exchange(o.fd, -1); } return *this; }
        ~Fd() { if (fd >= 0) ::close(fd); }
        Fd(Fd const&) = delete; auto operator=(Fd const&) -> Fd& = delete;
    };
    auto addr4(std::array<std::uint8_t, 4> ip, std::uint16_t port) -> sockaddr_in {
        sockaddr_in sa{}; sa.sin_family = AF_INET; sa.sin_port = htons(port); std::memcpy(&sa.sin_addr, ip.data(), 4); return sa;
    }
    auto bind_udp(std::array<std::uint8_t, 4> ip, std::uint16_t port = 0) -> std::pair<Fd, std::uint16_t> {
        Fd s(::socket(AF_INET, SOCK_DGRAM, 0)); auto sa = addr4(ip, port); socklen_t len = sizeof(sa);
        check(s.fd >= 0 && ::bind(s.fd, reinterpret_cast<sockaddr*>(&sa), sizeof(sa)) == 0 && ::getsockname(s.fd, reinterpret_cast<sockaddr*>(&sa), &len) == 0, "bind udp");
        return {std::move(s), ntohs(sa.sin_port)};
    }
    auto wait_readable(int fd, int timeout_ms) -> bool {
        for (auto end = Clock::now() + std::chrono::milliseconds(timeout_ms);;) {
            auto rem = std::chrono::duration_cast<std::chrono::milliseconds>(end - Clock::now()).count();
            if (rem <= 0) return false;
            pollfd p{fd, POLLIN, 0}; int r = ::poll(&p, 1, static_cast<int>(rem));
            if (r < 0 && errno == EINTR) continue; return r > 0 && (p.revents & POLLIN) != 0;
        }
    }
    auto make_dns_reply(std::span<std::uint8_t const> req, std::array<std::uint8_t, 4> ip, std::uint32_t ttl = 300) -> std::vector<std::uint8_t> {
        auto parsed = dns::parse_query(req); if (!parsed) return {};
        auto wire = dns::make_query(parsed->id, parsed->question); if (!wire) return {};
        (*wire)[2] = 0x81; (*wire)[3] = 0x80;
        if (parsed->question.type == 1) {
            (*wire)[6] = 0x00; (*wire)[7] = 0x01;
            wire->insert(wire->end(), {0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, static_cast<std::uint8_t>(ttl >> 24), static_cast<std::uint8_t>(ttl >> 16),
                static_cast<std::uint8_t>(ttl >> 8), static_cast<std::uint8_t>(ttl), 0x00, 0x04, ip[0], ip[1], ip[2], ip[3]});
        } else {
            (*wire)[9] = 0x01;
            wire->insert(wire->end(), {0,0,6,0,1,0,0,0,60,0,22,0,0,0,0,0,1,0,0,0,60,0,0,0,60,0,0,0,60,0,0,0,60});
        }
        return *wire;
    }

    struct MockDnsServer {
        Fd sock; std::uint16_t port = 0; std::uint32_t ttl = 300;
        std::atomic<std::uint32_t> ip_packed{0};
        std::atomic<bool> stop{false}, hold_next{false}, held_arrived{false}, release_held{false};
        std::atomic<unsigned> a_hits{0}, aaaa_hits{0};
        std::jthread thr;
        auto set_ip(std::array<std::uint8_t, 4> ip) noexcept -> void {
            ip_packed.store((std::uint32_t(ip[0]) << 24) | (std::uint32_t(ip[1]) << 16) | (std::uint32_t(ip[2]) << 8) | ip[3], std::memory_order_release);
        }
        auto get_ip() const noexcept -> std::array<std::uint8_t, 4> {
            auto v = ip_packed.load(std::memory_order_acquire);
            return {static_cast<std::uint8_t>(v >> 24), static_cast<std::uint8_t>(v >> 16), static_cast<std::uint8_t>(v >> 8), static_cast<std::uint8_t>(v)};
        }
        explicit MockDnsServer(std::array<std::uint8_t, 4> initial, std::uint32_t reply_ttl = 300) : ttl(reply_ttl) {
            set_ip(initial); auto [s, p] = bind_udp({127, 0, 0, 1}, 0); sock = std::move(s); port = p;
            thr = std::jthread([this] {
                std::array<std::uint8_t, 1500> buf{};
                std::optional<std::pair<sockaddr_in, std::vector<std::uint8_t>>> held;
                while (!stop.load(std::memory_order_relaxed)) {
                    if (held && release_held.load(std::memory_order_acquire)) {
                        (void)::sendto(sock.fd, held->second.data(), held->second.size(), 0,
                            reinterpret_cast<sockaddr*>(&held->first), sizeof(held->first));
                        held.reset(); release_held.store(false, std::memory_order_release);
                    }
                    if (!wait_readable(sock.fd, 5)) continue;
                    sockaddr_in peer{}; socklen_t plen = sizeof(peer);
                    auto n = ::recvfrom(sock.fd, buf.data(), buf.size(), 0, reinterpret_cast<sockaddr*>(&peer), &plen);
                    if (n <= 0) continue;
                    auto span = std::span(buf.data(), static_cast<std::size_t>(n));
                    auto parsed = dns::parse_query(span);
                    if (parsed && parsed->question.type == 1) a_hits.fetch_add(1, std::memory_order_relaxed);
                    if (parsed && parsed->question.type == 28) aaaa_hits.fetch_add(1, std::memory_order_relaxed);
                    auto reply = make_dns_reply(span, get_ip(), ttl);
                    if (reply.empty()) continue;
                    if (hold_next.exchange(false, std::memory_order_acq_rel)) {
                        held.emplace(peer, std::move(reply));
                        held_arrived.store(true, std::memory_order_release);
                        continue;
                    }
                    (void)::sendto(sock.fd, reply.data(), reply.size(), 0, reinterpret_cast<sockaddr*>(&peer), plen);
                }
            });
        }
        ~MockDnsServer() { stop.store(true, std::memory_order_relaxed); }
    };

    struct LoopbackTcpBanner {
        Fd sock; std::uint16_t port = 0; std::string banner; std::atomic<bool> stop{false}; std::jthread thr;
        LoopbackTcpBanner(std::array<std::uint8_t, 4> ip, std::uint16_t bind_port, std::string text) : banner(std::move(text)) {
            sock = Fd(::socket(AF_INET, SOCK_STREAM, 0)); int one = 1;
            ::setsockopt(sock.fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
            auto sa = addr4(ip, bind_port); socklen_t len = sizeof(sa);
            check(sock.fd >= 0 && ::bind(sock.fd, reinterpret_cast<sockaddr*>(&sa), sizeof(sa)) == 0 &&
                  ::listen(sock.fd, 16) == 0 && ::getsockname(sock.fd, reinterpret_cast<sockaddr*>(&sa), &len) == 0, "tcp banner");
            port = ntohs(sa.sin_port);
            thr = std::jthread([this] {
                while (!stop.load(std::memory_order_relaxed)) {
                    if (!wait_readable(sock.fd, 15)) continue;
                    Fd cli(::accept(sock.fd, nullptr, nullptr));
                    if (cli.fd >= 0) (void)::send(cli.fd, banner.data(), banner.size(), MSG_NOSIGNAL);
                }
            });
        }
        ~LoopbackTcpBanner() { stop.store(true, std::memory_order_relaxed); }
    };

    struct LoopbackUdpBanner {
        Fd sock; std::uint16_t port = 0; std::string reply; std::atomic<bool> stop{false}; std::jthread thr;
        LoopbackUdpBanner(std::array<std::uint8_t, 4> ip, std::uint16_t bind_port, std::string text) : reply(std::move(text)) {
            auto [s, p] = bind_udp(ip, bind_port); sock = std::move(s); port = p;
            thr = std::jthread([this] {
                std::array<char, 512> buf{};
                while (!stop.load(std::memory_order_relaxed)) {
                    if (!wait_readable(sock.fd, 15)) continue;
                    sockaddr_in peer{}; socklen_t plen = sizeof(peer);
                    if (::recvfrom(sock.fd, buf.data(), buf.size(), 0, reinterpret_cast<sockaddr*>(&peer), &plen) >= 0)
                        (void)::sendto(sock.fd, reply.data(), reply.size(), 0, reinterpret_cast<sockaddr*>(&peer), plen);
                }
            });
        }
        ~LoopbackUdpBanner() { stop.store(true, std::memory_order_relaxed); }
    };

    auto socks5_connect_banner(std::uint16_t proxy_port, std::string_view host, std::uint16_t dst_port) -> std::string {
        Fd fd(::socket(AF_INET, SOCK_STREAM, 0)); if (fd.fd < 0) return {};
        timeval tv{.tv_sec = 4, .tv_usec = 0};
        ::setsockopt(fd.fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        ::setsockopt(fd.fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
        auto sa = addr4({127, 0, 0, 1}, proxy_port);
        if (::connect(fd.fd, reinterpret_cast<sockaddr*>(&sa), sizeof(sa)) != 0) return {};
        auto write_all = [&](std::span<std::uint8_t const> d) {
            for (std::size_t off = 0; off < d.size();) { auto n = ::send(fd.fd, d.data() + off, d.size() - off, MSG_NOSIGNAL); if (n < 0 && errno == EINTR) continue; if (n <= 0) return false; off += static_cast<std::size_t>(n); }
            return true;
        };
        auto read_exact = [&](std::span<std::uint8_t> d) {
            for (std::size_t off = 0; off < d.size();) { auto n = ::recv(fd.fd, d.data() + off, d.size() - off, 0); if (n < 0 && errno == EINTR) continue; if (n <= 0) return false; off += static_cast<std::size_t>(n); }
            return true;
        };
        std::array<std::uint8_t, 3> greet{5, 1, 0}; std::array<std::uint8_t, 2> gresp{};
        if (!write_all(greet) || !read_exact(gresp) || gresp[0] != 5 || gresp[1] != 0) return {};
        std::vector<std::uint8_t> req{5, 1, 0, 3, static_cast<std::uint8_t>(host.size())};
        req.insert(req.end(), host.begin(), host.end());
        req.push_back(static_cast<std::uint8_t>(dst_port >> 8)); req.push_back(static_cast<std::uint8_t>(dst_port & 0xff));
        std::array<std::uint8_t, 4> hdr{};
        if (!write_all(req) || !read_exact(hdr) || hdr[0] != 5 || hdr[1] != 0) return {};
        std::size_t rem = hdr[3] == 1 ? 6 : hdr[3] == 4 ? 18 : 0;
        if (hdr[3] == 3) { std::array<std::uint8_t, 1> l{}; if (!read_exact(l)) return {}; rem = l[0] + 2; }
        std::vector<std::uint8_t> tail(rem); if (rem && !read_exact(tail)) return {};
        std::string out; std::array<char, 256> buf{};
        for (;;) { auto n = ::recv(fd.fd, buf.data(), buf.size(), 0); if (n < 0 && errno == EINTR) continue; if (n <= 0) break; out.append(buf.data(), static_cast<std::size_t>(n)); }
        return out;
    }

    struct SocksHost {
        config::Config cfg;
        std::unique_ptr<relay::SharedDnsGeneration> dns_gen;
        std::vector<cli::run_detail::Listener> listeners;
        std::uint16_t port = 0; std::atomic<bool> stop{false}; std::jthread thr;
        ~SocksHost() {
            if (stop.exchange(true)) return;
            for (auto& l : listeners) if (l.server) l.server->executor_context().stop();
            if (thr.joinable()) thr.join();
            for (auto& l : listeners) if (l.server) l.server->stop();
        }
    };

    auto start_socks_host(std::string_view kdl) -> std::unique_ptr<SocksHost> {
        auto parsed = config::parse_kdl(kdl);
        check(bool(parsed), parsed ? "parse_kdl" : std::format("parse_kdl: {}", parsed.error()));
        if (!parsed) return nullptr;
        auto h = std::make_unique<SocksHost>(); h->cfg = std::move(*parsed);
        auto rf = cli::load_route_files(h->cfg, ""); auto dt = cli::prepare_dns_transports(h->cfg);
        auto srv = relay::Server::create();
        check(bool(rf) && bool(dt) && bool(srv), "prepare socks host");
        if (!rf || !dt || !srv) return nullptr;
        std::shared_ptr<relay::SnellReplayRegistry> snell; relay::PrincipalRegistry principals;
        auto noop_ss = [](std::span<std::uint8_t const>, std::span<relay::ShadowsocksUserKey const>) {};
        auto ok = cli::run_detail::configure_listener(**srv, h->cfg, h->cfg.inbounds[0], *dt, *rf, snell, noop_ss, principals);
        check(bool(ok), ok ? "configure_listener" : std::format("configure_listener: {}", ok.error()));
        if (!ok) return nullptr;
        h->dns_gen = std::make_unique<relay::SharedDnsGeneration>(1, 1, 0);
        check(bool((*srv)->bind_shared_dns(*h->dns_gen, 0, 0)), "bind_shared_dns");
        h->dns_gen->seal();
        auto bound = (*srv)->start(0, relay::Inbound::socks5, 1, false, std::array<std::uint8_t, 16>{127, 0, 0, 1});
        check(bool(bound), "start socks5"); if (!bound) return nullptr;
        h->port = *bound;
        h->listeners.push_back(cli::run_detail::make_listener(std::move(*srv), h->cfg.inbounds[0]));
        h->thr = std::jthread([raw = h.get()] {
            while (!raw->stop.load(std::memory_order_relaxed)) {
                raw->listeners[0].server->executor_context().restart();
                (void)raw->listeners[0].server->executor_context().run_for(std::chrono::milliseconds(15));
            }
        });
        return h;
    }

    // R5-0 [P2]: clear-cache dns must prevent in-flight hijack-dns queries from coalescing post-clear or publishing stale replies.
    auto test_r5_0_clear_cache_inflight_hijack_dns() -> void {
        MockDnsServer up({198, 51, 100, 1});
        auto srv = relay::Server::create(); check(bool(srv), "R5-0: create server"); if (!srv) return;
        relay::DnsRouting dr{}; relay::DnsServer ds{}; ds.address = {127, 0, 0, 1}; ds.port = up.port;
        dr.servers = {ds}; dr.final = 0;
        check(bool((*srv)->set_dns_routing(dr)) && bool((*srv)->prepare_routing(1)) && bool((*srv)->activate_context()), "R5-0: activate");
        auto& ctx = (*srv)->executor_context();
        auto last_ip = [](std::optional<std::vector<std::uint8_t>> const& w) -> std::uint8_t {
            return (w && w->size() >= 4) ? w->back() : 0;
        };
        auto q_in = *dns::make_query(0x1111, dns::Question{"inflight.test", 1, 1});
        net::UdpEndpoint src{.family = 4, .address = {127, 0, 0, 1}, .port = 5555};
        up.hold_next.store(true, std::memory_order_release);

        auto s1 = std::make_unique<relay::Session>(ctx), s2 = std::make_unique<relay::Session>(ctx), s3 = std::make_unique<relay::Session>(ctx);
        for (auto* s : {s1.get(), s2.get(), s3.get()}) (*srv)->attach_session(*s, *(*srv)->acquire_session());
        std::optional<std::vector<std::uint8_t>> r1, r2, r3; bool d1 = false, d2 = false, d3 = false;
        auto run_q = [&](relay::Session& s, std::optional<std::vector<std::uint8_t>>& out, bool& done) {
            auto coro = [](relay::Session& sess, io::io_context& io, std::vector<std::uint8_t> const& q,
                           net::UdpEndpoint ep, std::optional<std::vector<std::uint8_t>>& res, bool& flg) -> capy::task<> {
                res = co_await relay::hijack_dns_query(sess, io, q, ep, Clock::now() + std::chrono::seconds(4)); flg = true;
            };
            capy::run_async(ctx.get_executor())(coro(s, ctx, q_in, src, out, done));
        };
        auto spin = [&](auto&& pred) { for (int i = 0; i < 200 && !pred(); ++i) { ctx.restart(); (void)ctx.run_for(std::chrono::milliseconds(10)); } };
        run_q(*s1, r1, d1); spin([&] { return up.held_arrived.load(std::memory_order_acquire); });
        check(up.held_arrived.load() && !d1, "R5-0: query #1 in-flight at upstream");
        (*srv)->clear_dns_caches(); up.set_ip({198, 51, 100, 2});
        run_q(*s2, r2, d2); spin([&] { return d2; });
        check(d2 && !d1 && last_ip(r2) == 2 && up.a_hits.load() == 2, "R5-0: post-clear query #2 did NOT coalesce onto stale query #1");
        up.release_held.store(true, std::memory_order_release); spin([&] { return d1; });
        check(d1 && last_ip(r1) == 1, "R5-0: stale query #1 completed cleanly");
        run_q(*s3, r3, d3); spin([&] { return d3; });
        check(d3 && last_ip(r3) == 2 && up.a_hits.load() == 2, "R5-0: stale query #1 did NOT publish back; query #3 hits .2");
        s1.reset(); s2.reset(); s3.reset(); (*srv)->stop();
    }

    // R5-1 [P2]: resolve server="..." inherits global disable-cache #true unless disable-cache is explicitly overridden.
    auto test_r5_1_resolve_server_inherits_global_disable_cache() -> void {
        LoopbackTcpBanner b1({127, 0, 0, 1}, 0, "v1"), b2({127, 0, 0, 2}, b1.port, "v2");
        MockDnsServer up0({127, 0, 0, 3}), up1({127, 0, 0, 1});
        auto kdl = std::format(R"kdl(schema-version 1; role "client"
inbounds {{ socks5 "in" {{ listen "127.0.0.1:1080"; authentication "none"; }} }}
outbounds {{ direct "direct"; }}
dns {{ disable-cache #true; servers {{ udp "up0" host="127.0.0.1" port={}; udp "up1" host="127.0.0.1" port={}; }}; final "up0"; }}
routing {{ rules sniff-timeout-ms=100 unknown="skip" udp=#true {{
    - action="resolve" server="up1" {{ domain "inherit.test"; }}
    - action="resolve" server="up1" disable-cache=#false {{ domain "explicit-cache.test"; }}
    - action="route" outbound="direct"
  }}; final "direct"; }})kdl", up0.port, up1.port);
        auto host = start_socks_host(kdl); if (!host) return;
        check(socks5_connect_banner(host->port, "inherit.test", b1.port) == "v1" && up1.a_hits.load() == 1, "R5-1: first inherit query");
        up1.set_ip({127, 0, 0, 2});
        check(socks5_connect_banner(host->port, "inherit.test", b1.port) == "v2" && up1.a_hits.load() == 2,
            "R5-1: resolve server without disable-cache inherits global disable-cache=#true");
        check(socks5_connect_banner(host->port, "explicit-cache.test", b1.port) == "v2" && up1.a_hits.load() == 3, "R5-1: explicit-cache fill");
        up1.set_ip({127, 0, 0, 1});
        check(socks5_connect_banner(host->port, "explicit-cache.test", b1.port) == "v2" && up1.a_hits.load() == 3,
            "R5-1: explicit disable-cache=#false still caches");
    }

    // R5-2 [P2]: Native UDP uses the configured address families on explicit and fallback routes.
    auto test_r5_2_ss_udp_honors_dns_strategy(TempDir const& tmp, bool dual) -> void {
        LoopbackUdpBanner echo1({127, 0, 0, 1}, 0, "ok-udp");
        MockDnsServer udp_dns({127, 0, 0, 1});
        auto [cli_sock, _cp] = bind_udp({127, 0, 0, 1}, 0);
        auto [probe_ss, ss_port] = bind_udp({127, 0, 0, 1}, 0); probe_ss = Fd{};
        auto key_path = tmp.path / "ss-strat.key";
        { std::ofstream f(key_path, std::ios::binary); f << "AQEBAQEBAQEBAQEBAQEBAQ=="; }
        ::chmod(key_path.c_str(), 0600);
        std::array<std::uint8_t, 16> psk{}; psk.fill(0x01);
        auto kdl = std::format(R"kdl(schema-version 1; role "server"
inbounds {{ shadowsocks "ss" {{ listen host="127.0.0.1" port={}; method "2022-blake3-aes-128-gcm"; key-file "{}"; }} }}
outbounds {{ direct "direct"; }}; routing {{ final "direct"; }}
dns {{ servers {{ udp "up" host="127.0.0.1" port={}; }}
  strategy "{}"
  rules {{ - domain="typed.test" query-type="A" server="up"; }}; final "up"; }})kdl",
            ss_port, key_path.string(), udp_dns.port, dual ? "prefer_ipv4" : "ipv4_only");
        auto cfg = config::parse_kdl(kdl); auto files = cfg ? cli::load_route_files(*cfg, "") : std::unexpected(std::string("cfg"));
        auto parent = relay::Server::create();
        check(bool(cfg) && bool(files) && bool(parent), "R5-2: setup SS UDP"); if (!cfg || !files || !parent) return;
        check(bool(cli::configure_outbounds(**parent, *cfg, {})), "R5-2: outbounds");
        std::vector<cli::run_detail::Listener> listeners; listeners.push_back(cli::run_detail::make_listener(std::move(*parent), cfg->inbounds[0]));
        relay::SharedDnsGeneration gen(1, 2, 0); cli::ShadowsocksUdpRuntime udp;
        udp.resize(1, true); udp.remember(0, psk, {});
        check(bool(cli::run_detail::configure_native_udp(udp, *cfg, *files, listeners, {}, false)) && udp.bind_shared_dns(gen, 0, 0), "R5-2: bind");
        gen.seal(); check(bool(udp.start()), "R5-2: start");
        std::atomic<bool> stop_udp{false};
        std::jthread udp_thr([&] { while (!stop_udp.load(std::memory_order_relaxed)) udp.poll(); });
        auto send_dom = [&](std::array<std::uint8_t, 8> cid, std::string_view dom) -> std::string {
            shadowsocks::UdpClientSession cli(psk, cid, 4);
            std::vector<std::uint8_t> addr{3, static_cast<std::uint8_t>(dom.size())};
            addr.insert(addr.end(), dom.begin(), dom.end());
            addr.push_back(static_cast<std::uint8_t>(echo1.port >> 8)); addr.push_back(static_cast<std::uint8_t>(echo1.port & 0xff));
            auto wall = static_cast<std::uint64_t>(platform::calibrated_wall_seconds());
            std::array<std::uint8_t, 4> pay{'p','i','n','g'};
            auto req = cli.request(addr, pay, {}, Clock::now(), wall); if (!req) return {};
            auto dst = addr4({127, 0, 0, 1}, ss_port);
            (void)::sendto(cli_sock.fd, req->data(), req->size(), 0, reinterpret_cast<sockaddr*>(&dst), sizeof(dst));
            if (!wait_readable(cli_sock.fd, 1500)) return {};
            std::array<std::uint8_t, 512> resp{};
            auto n = ::recvfrom(cli_sock.fd, resp.data(), resp.size(), 0, nullptr, nullptr); if (n <= 0) return {};
            auto pkt = cli.receive(std::span(resp).first(static_cast<std::size_t>(n)), Clock::now(), wall);
            return pkt ? std::string(reinterpret_cast<char const*>(pkt->payload.data()), pkt->payload.size()) : std::string{};
        };
        check(send_dom({1,1,1,1,1,1,1,1}, "typed.test") == "ok-udp" && udp_dns.a_hits.load() == 1 &&
            udp_dns.aaaa_hits.load() == (dual ? 1 : 0), "R5-2: SS UDP strategy with a typed rule");
        check(send_dom({2,2,2,2,2,2,2,2}, "fallback.test") == "ok-udp" && udp_dns.a_hits.load() == 2 &&
            udp_dns.aaaa_hits.load() == (dual ? 2 : 0), "R5-2: SS UDP strategy on the fallback route");
        stop_udp.store(true); udp_thr.join(); udp.stop();
    }

    // R5-3 [P2]: Concurrent evaluate (race=#true) applies route resolve rewrite-ttl BEFORE matching response-record-ttl-max.
    auto test_r5_3_concurrent_evaluate_rewrite_ttl() -> void {
        LoopbackTcpBanner b_e1({127, 0, 0, 2}, 0, "e1-ttl60"), b_e2({127, 0, 0, 3}, b_e1.port, "e2-other");
        MockDnsServer up1({127, 0, 0, 2}, 300), up2({127, 0, 0, 3}, 300);
        auto kdl = std::format(R"kdl(schema-version 1; role "client"
inbounds {{ socks5 "in" {{ listen "127.0.0.1:1080"; authentication "none"; }} }}
outbounds {{ direct "direct"; }}
dns {{ servers {{ udp "up1" host="127.0.0.1" port={}; udp "up2" host="127.0.0.1" port={}; }}
  rules {{
    - domain="ttl-race.test" action="evaluate" server="up1" tag="e1"
    - domain="ttl-race.test" match-response="e1" race=#true response-record-ttl-max=60 action="respond"
    - domain="ttl-race.test" action="evaluate" server="up2" tag="e2" speculative=#true
    - domain="ttl-race.test" match-response="e2" action="respond"
  }}; final "up2"; }}
routing {{ rules sniff-timeout-ms=100 unknown="skip" udp=#true {{
    - action="resolve" rewrite-ttl=60 strategy="ipv4-only" {{ domain "ttl-race.test"; }}
    - action="route" outbound="direct"
  }}; final "direct"; }})kdl", up1.port, up2.port);
        auto host = start_socks_host(kdl); if (!host) return;
        auto got = socks5_connect_banner(host->port, "ttl-race.test", b_e1.port);
        check(got == "e1-ttl60", std::format("R5-3: concurrent evaluate matches response-record-ttl-max=60 after rewrite-ttl=60 (got='{}')", got));
    }

    // R5-4 [P2] & R5-5 [P2]: Provider rollback must NOT delete secrets committed by FG reload; global CA change re-materializes reused HTTP provider.
    struct FetchFixture {
        std::mutex mu;
        std::condition_variable cv;
        std::string body_p1;
        bool block_p2 = false, p2_entered = false, release_p2 = false;
        std::atomic<int> p1_fetches{0};
    };
    FetchFixture* g_fix = nullptr;
    auto test_fetcher(config::Config const& cfg, config::ProxyProviderConfig const& spec,
        std::string_view, bool, std::stop_token, void*) -> std::expected<cli::ManagedProviderFetchResult, std::string> {
        cli::ManagedProviderFetchResult res;
        res.fetched_at = cli::current_unix_seconds();
        res.http_client_sig = cli::http_client_signature(cfg, spec.http_client);
        res.format = spec.format;
        if (spec.name == "p1") {
            g_fix->p1_fetches.fetch_add(1, std::memory_order_relaxed);
            std::lock_guard lk(g_fix->mu); res.body = g_fix->body_p1;
            return res;
        }
        std::unique_lock lk(g_fix->mu);
        if (g_fix->block_p2) {
            g_fix->p2_entered = true; g_fix->cv.notify_all();
            g_fix->cv.wait(lk, [&] { return g_fix->release_p2; });
        }
        res.body = "trojan://pw-p2@198.51.100.8:443?sni=p2.test#P2\n";
        return res;
    }

    auto test_r5_4_and_r5_5_provider_secret_rollback_and_global_ca(TempDir const& tmp) -> void {
        FetchFixture fix; g_fix = &fix;
        cli::ensure_http_fetchers_registered();
        cli::register_managed_provider_fetcher(&test_fetcher);
        auto ca_cli = tmp.path / "client-ca.pem", ca1 = tmp.path / "global-ca1.pem", ca2 = tmp.path / "global-ca2.pem";
        for (auto const& p : {ca_cli, ca1, ca2}) { std::ofstream(p) << "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n"; }
        auto cache_dir = tmp.path / "prov-cache";
        auto cfg_path = (tmp.path / "prov.kdl").string();
        auto make_kdl = [&](std::string_view global_ca, std::uint32_t interval_ms) {
            return std::format(R"kdl(schema-version 1; role "client"
certificate {{ ca-file "{}" }}
dns {{ servers {{ local "sys" }}; final "sys"; }}
http-clients {{ hc {{ outbound "direct"; domain-resolver "sys"; ca-file "{}"; }} }}
proxy-providers {{
  http "p1" {{ url "https://sub.test/p1"; http-client "hc"; format "uri"; update-interval-ms {}; cache-dir "{}"; }}
  http "p2" {{ url "https://sub.test/p2"; http-client "hc"; format "uri"; update-interval-ms {}; cache-dir "{}"; }}
}}
inbounds {{ socks5 "in" {{ listen "127.0.0.1:1080"; authentication "none"; }} }}
outbounds {{ direct; selector "g" {{ use "p1"; use "p2"; }} }}
routing {{ final "g"; }})kdl", global_ca, ca_cli.string(), interval_ms, cache_dir.string(), interval_ms, cache_dir.string());
        };
        auto extract_secret_path = [](std::string_view kdl, std::string_view needle) -> std::string {
            auto pos = kdl.find(needle); if (pos == std::string_view::npos) return {};
            auto q1 = kdl.find('"', pos + needle.size()); auto q2 = q1 == kdl.npos ? q1 : kdl.find('"', q1 + 1);
            return (q1 != kdl.npos && q2 != kdl.npos) ? std::string(kdl.substr(q1 + 1, q2 - q1 - 1)) : std::string{};
        };

        fix.body_p1 = "trojan://pw-v1@198.51.100.1:443?sni=p1.test#P1\n";
        cli::ProxyProviderManager mgr;
        auto init = mgr.prepare_initial(make_kdl(ca1.string(), 60000), cfg_path, false);
        check(bool(init) && init->find(ca1.string()) != std::string::npos, "R5-5: initial KDL uses global ca1");
        if (!init) { g_fix = nullptr; return; }
        check(fix.p1_fetches.load() == 1, "R5-5: initial fetch count == 1");

        // R5-5: Reload changing ONLY global certificate.ca-file while http-client CA & refresh interval stay unchanged!
        auto staged_ca2 = mgr.prepare_candidate(make_kdl(ca2.string(), 60000), cfg_path, false);
        check(bool(staged_ca2), staged_ca2 ? "R5-5: prepare_candidate with ca2" : staged_ca2.error());
        if (staged_ca2) {
            check(fix.p1_fetches.load() == 1, "R5-5: reused in-interval subscription without HTTP refetch");
            check(staged_ca2->expanded_kdl.find(ca2.string()) != std::string::npos &&
                  staged_ca2->expanded_kdl.find(ca1.string()) == std::string::npos,
                "R5-5: reused HTTP provider re-materialized TLS outbounds with new global ca2");
            mgr.commit_candidate(std::move(*staged_ca2));
        }

        // R5-4: Concurrent refresh creates pw-v2 secret -> FG reload commits pw-v2 -> BG refresh aborts on generation mismatch.
        { std::lock_guard lk(fix.mu); fix.body_p1 = "trojan://pw-v2@198.51.100.2:443?sni=p1.test#P1\n"; fix.block_p2 = true; }
        std::jthread bg_thr([&] { (void)mgr.sync_once(false); });
        { std::unique_lock lk(fix.mu); check(fix.cv.wait_for(lk, std::chrono::seconds(5), [&] { return fix.p2_entered; }), "R5-4: bg reached p2"); }
        auto fg_kdl = make_kdl(ca2.string(), 60000);
        fg_kdl.replace(fg_kdl.find("https://sub.test/p1"), 19, "https://sub.test/p1?v=2");
        { std::lock_guard lk(fix.mu); fix.block_p2 = false; }
        auto fg_staged = mgr.prepare_candidate(fg_kdl, cfg_path, false);
        check(bool(fg_staged), fg_staged ? "R5-4: FG prepare_candidate reuses pw-v2 secret" : fg_staged.error());
        std::string committed_secret = fg_staged ? extract_secret_path(fg_staged->expanded_kdl, "password-file ") : std::string{};
        check(!committed_secret.empty() && fs::exists(committed_secret), "R5-4: committed secret file exists before BG abort");
        if (fg_staged) mgr.commit_candidate(std::move(*fg_staged));
        { std::lock_guard lk(fix.mu); fix.release_p2 = true; fix.cv.notify_all(); }
        bg_thr.join();
        auto content = ::rulefile::read_regular_file(committed_secret);
        check(fs::exists(committed_secret) && content && *content == "pw-v2", "R5-4: BG rollback keeps FG-committed secret");
        { std::lock_guard lk(fix.mu); fix.body_p1 = "trojan://pw-v3-sync@198.51.100.3:443?sni=p1.test#P1\n"; }
        auto fg_kdl3 = make_kdl(ca2.string(), 60000);
        fg_kdl3.replace(fg_kdl3.find("https://sub.test/p1"), 19, "https://sub.test/p1?v=3");
        std::string synced_secret;
        {
            auto discarded = mgr.prepare_candidate(fg_kdl3, cfg_path, false);
            check(bool(discarded), "R5-4b: staged candidate prepare");
            cli::ProxyProviderManager sync_mgr;
            auto synced = sync_mgr.prepare_initial(fg_kdl3, cfg_path, false);
            check(bool(synced), "R5-4b: concurrent independent provider sync succeeds");
            if (synced) synced_secret = extract_secret_path(*synced, "password-file ");
        }
        auto sc = ::rulefile::read_regular_file(synced_secret);
        check(!synced_secret.empty() && sc && *sc == "pw-v3-sync", "R5-4b: rollback keeps provider sync secret");
        g_fix = nullptr;
    }
}

auto main() -> int {
    TempDir tmp("nexus-w38-r5");
    test_r5_0_clear_cache_inflight_hijack_dns(); test_r5_1_resolve_server_inherits_global_disable_cache();
    for (bool dual : {false, true}) test_r5_2_ss_udp_honors_dns_strategy(tmp, dual);
    test_r5_3_concurrent_evaluate_rewrite_ttl();
    test_r5_4_and_r5_5_provider_secret_rollback_and_global_ca(tmp);
    if (g_failures) { std::cerr << "dns_cache_provider_audit_unit FAILED (" << g_failures << ")\n"; return 1; }
    std::println("dns_cache_provider_audit_unit: PASS"); return 0;
}
