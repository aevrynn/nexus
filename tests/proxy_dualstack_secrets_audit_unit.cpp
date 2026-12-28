#include <arpa/inet.h>
#include <cerrno>
#include <cstring>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

import std;
import corosio;
import cli.dns_transports;
import cli.proxy_listener;
import cli.proxy_providers;
import cli.route_files;
import config;
import dns.message;
import relay;
import relay.principal_limits;
import rulefile;

namespace fs = std::filesystem;
using Clock = std::chrono::steady_clock;

namespace {
    int g_failures = 0;
    auto check(bool ok, std::string_view msg) -> void {
        if (!ok) { std::cerr << "FAIL [proxy-dualstack-secrets-audit]: " << msg << '\n'; ++g_failures; }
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
    auto write_text(fs::path const& p, std::string_view s) -> void {
        std::ofstream f(p, std::ios::binary | std::ios::trunc);
        f.write(s.data(), static_cast<std::streamsize>(s.size()));
    }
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
    auto wait_readable(int fd, int timeout_ms) -> bool {
        for (auto end = Clock::now() + std::chrono::milliseconds(timeout_ms);;) {
            auto rem = std::chrono::duration_cast<std::chrono::milliseconds>(end - Clock::now()).count();
            if (rem <= 0) return false;
            pollfd p{fd, POLLIN, 0}; int r = ::poll(&p, 1, static_cast<int>(rem));
            if (r < 0 && errno == EINTR) continue; return r > 0 && (p.revents & POLLIN) != 0;
        }
    }
    auto make_dns_wire(std::span<std::uint8_t const> req, std::optional<std::array<std::uint8_t, 4>> a4,
        std::optional<std::array<std::uint8_t, 16>> a6, std::uint32_t ttl = 300) -> std::vector<std::uint8_t> {
        auto parsed = dns::parse_query(req); if (!parsed) return {};
        auto wire = dns::make_query(parsed->id, parsed->question); if (!wire) return {};
        (*wire)[2] = 0x81; (*wire)[3] = 0x80;
        auto push32 = [&](std::uint32_t v) {
            wire->push_back(static_cast<std::uint8_t>((v >> 24) & 0xff)); wire->push_back(static_cast<std::uint8_t>((v >> 16) & 0xff));
            wire->push_back(static_cast<std::uint8_t>((v >> 8) & 0xff)); wire->push_back(static_cast<std::uint8_t>(v & 0xff));
        };
        if (parsed->question.type == 1 && a4) {
            (*wire)[6] = 0x00; (*wire)[7] = 0x01;
            wire->insert(wire->end(), {0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01}); push32(ttl);
            wire->insert(wire->end(), {0x00, 0x04}); wire->insert(wire->end(), a4->begin(), a4->end());
        } else if (parsed->question.type == 28 && a6) {
            (*wire)[6] = 0x00; (*wire)[7] = 0x01;
            wire->insert(wire->end(), {0xc0, 0x0c, 0x00, 0x1c, 0x00, 0x01}); push32(ttl);
            wire->insert(wire->end(), {0x00, 0x10}); wire->insert(wire->end(), a6->begin(), a6->end());
        } else {
            (*wire)[8] = 0x00; (*wire)[9] = 0x01;
            wire->insert(wire->end(), {0x00, 0x00, 0x06, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c, 0x00, 0x16,
                0x00, 0x00, 0,0,0,1, 0,0,0,60, 0,0,0,60, 0,0,0,60, 0,0,0,60});
        }
        return *wire;
    }

    struct TcpBanner {
        Fd sock; std::uint16_t port = 0; std::string banner; std::atomic<bool> stop{false}; std::jthread thr;
        TcpBanner(bool ipv6, std::array<std::uint8_t, 16> ip, std::uint16_t bind_port, std::string text) : banner(std::move(text)) {
            sock = Fd(::socket(ipv6 ? AF_INET6 : AF_INET, SOCK_STREAM, 0));
            int one = 1; ::setsockopt(sock.fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
            if (ipv6) {
                ::setsockopt(sock.fd, IPPROTO_IPV6, IPV6_V6ONLY, &one, sizeof(one));
                sockaddr_in6 sa{}; sa.sin6_family = AF_INET6; sa.sin6_port = htons(bind_port);
                std::memcpy(&sa.sin6_addr, ip.data(), 16); socklen_t len = sizeof(sa);
                check(::bind(sock.fd, reinterpret_cast<sockaddr*>(&sa), sizeof(sa)) == 0 && ::listen(sock.fd, 16) == 0 &&
                      ::getsockname(sock.fd, reinterpret_cast<sockaddr*>(&sa), &len) == 0, "tcp6 banner");
                port = ntohs(sa.sin6_port);
            } else {
                sockaddr_in sa = addr4({ip[0], ip[1], ip[2], ip[3]}, bind_port); socklen_t len = sizeof(sa);
                check(::bind(sock.fd, reinterpret_cast<sockaddr*>(&sa), sizeof(sa)) == 0 && ::listen(sock.fd, 16) == 0 &&
                      ::getsockname(sock.fd, reinterpret_cast<sockaddr*>(&sa), &len) == 0, "tcp4 banner");
                port = ntohs(sa.sin_port);
            }
            thr = std::jthread([this] {
                while (!stop.load(std::memory_order_relaxed)) {
                    if (!wait_readable(sock.fd, 15)) continue;
                    Fd cli(::accept(sock.fd, nullptr, nullptr));
                    if (cli.fd >= 0) (void)::send(cli.fd, banner.data(), banner.size(), MSG_NOSIGNAL);
                }
            });
        }
        ~TcpBanner() { stop.store(true, std::memory_order_relaxed); }
    };

    auto socks5_connect_banner(std::uint16_t proxy_port, std::string_view host, std::uint16_t dst_port) -> std::string {
        Fd fd(::socket(AF_INET, SOCK_STREAM, 0)); if (fd.fd < 0) return {};
        timeval tv{.tv_sec = 4, .tv_usec = 0};
        ::setsockopt(fd.fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        ::setsockopt(fd.fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
        auto sa = addr4({127, 0, 0, 1}, proxy_port);
        if (::connect(fd.fd, reinterpret_cast<sockaddr*>(&sa), sizeof(sa)) != 0) return {};
        auto write_all = [&](std::span<std::uint8_t const> d) {
            for (std::size_t off = 0; off < d.size();) {
                auto n = ::send(fd.fd, d.data() + off, d.size() - off, MSG_NOSIGNAL);
                if (n < 0 && errno == EINTR) continue; if (n <= 0) return false; off += static_cast<std::size_t>(n);
            }
            return true;
        };
        auto read_exact = [&](std::span<std::uint8_t> d) {
            for (std::size_t off = 0; off < d.size();) {
                auto n = ::recv(fd.fd, d.data() + off, d.size() - off, 0);
                if (n < 0 && errno == EINTR) continue; if (n <= 0) return false; off += static_cast<std::size_t>(n);
            }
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
        check(bool(parsed), parsed ? "parse_kdl" : parsed.error());
        if (!parsed) return nullptr;
        auto h = std::make_unique<SocksHost>(); h->cfg = std::move(*parsed);
        auto rf = cli::load_route_files(h->cfg, ""); auto dt = cli::prepare_dns_transports(h->cfg);
        auto srv = relay::Server::create();
        check(bool(rf) && bool(dt) && bool(srv), "prepare socks host");
        if (!rf || !dt || !srv) return nullptr;
        std::shared_ptr<relay::SnellReplayRegistry> snell; relay::PrincipalRegistry principals;
        auto noop_ss = [](std::span<std::uint8_t const>, std::span<relay::ShadowsocksUserKey const>) {};
        auto ok = cli::run_detail::configure_listener(**srv, h->cfg, h->cfg.inbounds[0], *dt, *rf, snell, noop_ss, principals);
        check(bool(ok), ok ? "configure_listener" : ok.error());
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

    // R6-1 [P2]: prepare_readonly stays disk-clean; persist_secrets (used by check --print-merged) materializes 0600 secrets.
    auto test_r6_1_print_merged_persists_secrets(TempDir const& tmp) -> void {
        auto sub = tmp.path / "sub.txt", cache = tmp.path / "cache", ca = tmp.path / "ca.pem", cfg_p = tmp.path / "cfg.kdl";
        write_text(ca, "dummy\n");
        write_text(sub, "trojan://pw-init-v1@198.51.100.1:443?sni=a.test#edge\n");
        auto raw = std::format(
            "schema-version 1\nrole \"client\"\ncertificate {{ ca-file \"{}\"; }}\n"
            "proxy-providers {{ provider \"sub\" {{ type \"file\"; path \"{}\"; cache-dir \"{}\"; }} }}\n"
            "inbounds {{ inbound \"in\" type=\"socks5\" {{ listen \"127.0.0.1:1080\"; authentication \"none\"; }} }}\n"
            "outbounds {{ direct; selector \"g\" {{ use \"sub\"; }} }}\nrouting {{ final \"g\"; }}\n",
            ca.string(), sub.string(), cache.string());
        cli::ProxyProviderManager mgr;
        auto ro1 = mgr.prepare_readonly(raw, cfg_p.string(), true);
        check(bool(ro1), ro1 ? "R6-1: prepare_readonly v1" : ro1.error());
        if (!ro1) return;
        auto p1 = config::parse_kdl(ro1->expanded_kdl);
        check(bool(p1) && p1->trojan_outbounds.size() == 1, "R6-1: parsed v1");
        if (!p1 || p1->trojan_outbounds.empty()) return;
        fs::path sec1 = p1->trojan_outbounds[0].config.password_file;
        check(!fs::exists(sec1), "R6-1: prepare_readonly writes zero secrets before persist_secrets");
        auto flushed1 = ro1->persist_secrets();
        check(bool(flushed1), flushed1 ? "R6-1: persist_secrets v1 ok" : flushed1.error());
        check(rulefile::read_regular_file(sec1.string()) == "pw-init-v1", "R6-1: v1 secret materialized");
        struct stat st{}; check(::stat(sec1.c_str(), &st) == 0 && (st.st_mode & 0777) == 0600, "R6-1: v1 secret mode 0600");

        write_text(sub, "trojan://pw-rotated-v2@198.51.100.1:443?sni=a.test#edge\n");
        auto ro2 = mgr.prepare_readonly(raw, cfg_p.string(), true);
        check(bool(ro2), "R6-1: prepare_readonly v2");
        if (!ro2) return;
        auto p2 = config::parse_kdl(ro2->expanded_kdl);
        check(bool(p2) && p2->trojan_outbounds.size() == 1, "R6-1: parsed v2");
        if (!p2 || p2->trojan_outbounds.empty()) return;
        fs::path sec2 = p2->trojan_outbounds[0].config.password_file;
        check(sec2 != sec1 && !fs::exists(sec2), "R6-1: rotated v2 path absent before persist_secrets");
        check(bool(ro2->persist_secrets()), "R6-1: persist_secrets v2 ok");
        check(rulefile::read_regular_file(sec2.string()) == "pw-rotated-v2", "R6-1: v2 secret materialized");
        check(rulefile::read_regular_file(sec1.string()) == "pw-init-v1", "R6-1: v1 secret preserved");
    }

    // R6-2 [P2]: A resolve override selects both address families before DNS routing.
    auto test_r6_2_proxy_dual_stack_resolve_override() -> void {
        struct CountingDns {
            Fd sock; std::uint16_t port = 0; std::atomic<bool> stop{false}; std::jthread thr;
            std::atomic<int> a_hits{0}, aaaa_hits{0};
            std::optional<std::array<std::uint8_t, 4>> a4;
            std::optional<std::array<std::uint8_t, 16>> a6;
            CountingDns(std::optional<std::array<std::uint8_t, 4>> r4, std::optional<std::array<std::uint8_t, 16>> r6) : a4(r4), a6(r6) {
                sock = Fd(::socket(AF_INET, SOCK_DGRAM, 0)); auto sa = addr4({127, 0, 0, 1}, 0); socklen_t len = sizeof(sa);
                check(::bind(sock.fd, reinterpret_cast<sockaddr*>(&sa), sizeof(sa)) == 0 &&
                      ::getsockname(sock.fd, reinterpret_cast<sockaddr*>(&sa), &len) == 0, "bind counting dns");
                port = ntohs(sa.sin_port);
                thr = std::jthread([this] {
                    std::array<std::uint8_t, 512> buf{};
                    while (!stop.load(std::memory_order_relaxed)) {
                        if (!wait_readable(sock.fd, 15)) continue;
                        sockaddr_in peer{}; socklen_t plen = sizeof(peer);
                        auto n = ::recvfrom(sock.fd, buf.data(), buf.size(), 0, reinterpret_cast<sockaddr*>(&peer), &plen);
                        if (n <= 0) continue;
                        auto req = std::span<std::uint8_t const>(buf.data(), static_cast<std::size_t>(n));
                        if (auto q = dns::parse_query(req)) {
                            if (q->question.type == 1) a_hits.fetch_add(1, std::memory_order_relaxed);
                            else if (q->question.type == 28) aaaa_hits.fetch_add(1, std::memory_order_relaxed);
                        }
                        auto rep = make_dns_wire(req, a4, a6, 60);
                        if (!rep.empty()) (void)::sendto(sock.fd, rep.data(), rep.size(), 0, reinterpret_cast<sockaddr*>(&peer), plen);
                    }
                });
            }
            ~CountingDns() { stop.store(true, std::memory_order_relaxed); }
        };
        std::array<std::uint8_t, 16> lo6{}; lo6[15] = 1;
        TcpBanner echo6(true, lo6, 0, "V6-OK");
        TcpBanner echo4(false, {127, 0, 0, 1}, echo6.port, "V4-OK");
        CountingDns upA(std::nullopt, std::nullopt), upA4(std::array<std::uint8_t, 4>{127, 0, 0, 1}, std::nullopt), upB(std::nullopt, lo6);
        auto kdl = std::format(R"kdl(
schema-version 1
role "client"
inbounds {{ socks5 "in" {{ listen "127.0.0.1:1080"; authentication "none"; }} }}
outbounds {{ direct; }}
dns {{
  strategy "ipv4_only"
  servers {{
    udp "upA" host="127.0.0.1" port={}
    udp "upA4" host="127.0.0.1" port={}
    udp "upB" host="127.0.0.1" port={}
  }}
  rules {{
    - domain="dual.test" query-type="A" server="upA"
    - domain="dual.test" query-type="AAAA" server="upB"
    - domain="pref6.test" query-type="A" server="upA4"
    - domain="pref6.test" query-type="AAAA" server="upB"
    - domain="rej6.test" query-type="A" server="upA4"
    - domain="rej6.test" query-type="AAAA" action="reject"
  }}
  final "upA"
}}
routing {{ rules {{
    - action="resolve" strategy="prefer-ipv4" {{ domain "dual.test"; }}
    - action="resolve" strategy="prefer-ipv6" {{ domain "pref6.test"; }}
    - action="resolve" strategy="prefer-ipv4" {{ domain "rej6.test"; }}
    - action="route" outbound="direct"
  }}; final "direct"; }}
)kdl", upA.port, upA4.port, upB.port);
        auto host = start_socks_host(kdl);
        if (!host) return;
        check(socks5_connect_banner(host->port, "dual.test", echo6.port) == "V6-OK", "R6-2a: ipv4-only -> prefer-ipv4 routes AAAA to upB");
        check(upA.a_hits.load() == 1 && upA.aaaa_hits.load() == 0, "R6-2a: upA received only A, zero AAAA");
        check(upB.aaaa_hits.load() == 1 && upB.a_hits.load() == 0, "R6-2a: upB received AAAA, zero A");

        check(socks5_connect_banner(host->port, "pref6.test", echo6.port) == "V6-OK", "R6-2b: ipv4-only -> prefer-ipv6 routes AAAA first to upB");
        check(upA4.aaaa_hits.load() == 0 && upB.aaaa_hits.load() == 2, "R6-2b: upA4 received zero AAAA and upB answered AAAA");

        int before_a4 = upA4.a_hits.load(), before_b = upB.aaaa_hits.load();
        check(socks5_connect_banner(host->port, "rej6.test", echo6.port).empty(), "R6-2c: ipv4-only -> prefer-ipv4 honors AAAA reject rule");
        check(upA4.a_hits.load() == before_a4 && upB.aaaa_hits.load() == before_b, "R6-2c: rejected AAAA emits zero upstream queries");
    }

    // R6-3 [P2]: clear-cache dns prevents post-clear SOCKS5 connections from coalescing onto pre-clear in-flight queries.
    auto run_r6_3_case(std::string_view label, bool response_mode) -> void {
        struct HeldQuery { std::vector<std::uint8_t> req; sockaddr_in peer{}; socklen_t plen = 0; };
        struct GatedDns {
            Fd sock; std::uint16_t port = 0; std::atomic<bool> stop{false};
            std::mutex mu; std::condition_variable cv;
            std::vector<HeldQuery> held;
            std::atomic<int> total_a{0};
            std::jthread thr;
            GatedDns() {
                sock = Fd(::socket(AF_INET, SOCK_DGRAM, 0)); auto sa = addr4({127, 0, 0, 1}, 0); socklen_t len = sizeof(sa);
                check(::bind(sock.fd, reinterpret_cast<sockaddr*>(&sa), sizeof(sa)) == 0 &&
                      ::getsockname(sock.fd, reinterpret_cast<sockaddr*>(&sa), &len) == 0, "bind gated dns");
                port = ntohs(sa.sin_port);
                thr = std::jthread([this] {
                    std::array<std::uint8_t, 512> buf{};
                    while (!stop.load(std::memory_order_relaxed)) {
                        if (!wait_readable(sock.fd, 10)) continue;
                        sockaddr_in peer{}; socklen_t plen = sizeof(peer);
                        auto n = ::recvfrom(sock.fd, buf.data(), buf.size(), 0, reinterpret_cast<sockaddr*>(&peer), &plen);
                        if (n <= 0) continue;
                        std::vector<std::uint8_t> req(buf.data(), buf.data() + n);
                        auto q = dns::parse_query(req);
                        if (q && q->question.type == 1) {
                            int idx = total_a.fetch_add(1, std::memory_order_acq_rel);
                            if (idx < 2) {
                                std::lock_guard lk(mu); held.push_back({std::move(req), peer, plen}); cv.notify_all();
                                continue;
                            }
                            auto rep = make_dns_wire(req, std::array<std::uint8_t, 4>{127, 0, 0, 2}, std::nullopt, 300);
                            (void)::sendto(sock.fd, rep.data(), rep.size(), 0, reinterpret_cast<sockaddr*>(&peer), plen);
                        } else {
                            auto rep = make_dns_wire(req, std::nullopt, std::nullopt, 300);
                            if (!rep.empty()) (void)::sendto(sock.fd, rep.data(), rep.size(), 0, reinterpret_cast<sockaddr*>(&peer), plen);
                        }
                    }
                });
            }
            auto wait_held(std::size_t n) -> bool {
                std::unique_lock lk(mu);
                return cv.wait_for(lk, std::chrono::seconds(3), [&] { return held.size() >= n; });
            }
            auto release_one(std::size_t idx, std::array<std::uint8_t, 4> ip) -> void {
                HeldQuery q; { std::lock_guard lk(mu); q = held[idx]; }
                auto rep = make_dns_wire(q.req, ip, std::nullopt, 300);
                (void)::sendto(sock.fd, rep.data(), rep.size(), 0, reinterpret_cast<sockaddr*>(&q.peer), q.plen);
            }
            ~GatedDns() { stop.store(true, std::memory_order_relaxed); }
        };

        TcpBanner old_srv(false, {127, 0, 0, 1}, 0, "OLD-IP");
        TcpBanner new_srv(false, {127, 0, 0, 2}, old_srv.port, "NEW-IP");
        GatedDns dns_srv;
        std::string dns_rules = response_mode
            ? "  rules {\n    - domain=\"inflight.test\" action=\"evaluate\" tag=\"e1\" server=\"up\"\n    - match-response=\"e1\" action=\"respond\"\n  }\n"
            : "";
        auto kdl = std::format(R"kdl(
schema-version 1
role "client"
inbounds {{ socks5 "in" {{ listen "127.0.0.1:1080"; authentication "none"; }} }}
outbounds {{ direct; }}
dns {{
  strategy "ipv4_only"
  servers {{ udp "up" host="127.0.0.1" port={}; }}
{}  final "up"
}}
routing {{ final "direct"; }}
)kdl", dns_srv.port, dns_rules);
        auto host = start_socks_host(kdl);
        if (!host) return;

        std::string r1, r2;
        std::jthread t1([&] { r1 = socks5_connect_banner(host->port, "inflight.test", old_srv.port); });
        check(dns_srv.wait_held(1), std::format("R6-3 ({}): pre-clear query #1 held in-flight", label));
        host->dns_gen->clear_caches();
        std::jthread t2([&] { r2 = socks5_connect_banner(host->port, "inflight.test", old_srv.port); });
        bool got_second = dns_srv.wait_held(2);
        check(got_second, std::format("R6-3 ({}): post-clear conn started fresh query #2 instead of coalescing", label));
        // Release stale query #1 FIRST so a coalesced conn 2 would receive OLD-IP.
        dns_srv.release_one(0, {127, 0, 0, 1});
        t1.join();
        if (got_second) dns_srv.release_one(1, {127, 0, 0, 2});
        t2.join();
        check(r1 == "OLD-IP", std::format("R6-3 ({}): pre-clear conn 1 finished with OLD-IP (got '{}')", label, r1));
        check(r2 == "NEW-IP", std::format("R6-3 ({}): post-clear conn 2 received NEW-IP (got '{}')", label, r2));
        auto r3 = socks5_connect_banner(host->port, "inflight.test", old_srv.port);
        check(r3 == "NEW-IP" && dns_srv.total_a.load() == 2,
            std::format("R6-3 ({}): follow-up conn 3 hit post-clear cache NEW-IP (got '{}', queries={})", label, r3, dns_srv.total_a.load()));
    }

    // R6-4 & R6-5 [P2]: Cross-manager provider sync survives candidate rollback; failed multi-provider candidate writes zero secrets; 64-secret stress.
    auto test_r6_4_and_r6_5_cross_manager_and_many_secrets(TempDir const& tmp) -> void {
        auto sub1 = tmp.path / "sub1.txt", cache = tmp.path / "cache4", ca = tmp.path / "ca4.pem", cfg_p = tmp.path / "cfg4.kdl";
        write_text(ca, "dummy\n");
        write_text(sub1, "trojan://live-v1@198.51.100.1:443?sni=a.test#edge\n");
        auto make_raw = [&](bool add_broken_second) {
            return std::format(
                "schema-version 1\nrole \"client\"\ncertificate {{ ca-file \"{}\"; }}\nproxy-providers {{\n"
                "  provider \"sub\" {{ type \"file\"; path \"{}\"; cache-dir \"{}\"; }}\n{}\n}}\n"
                "inbounds {{ inbound \"in\" type=\"socks5\" {{ listen \"127.0.0.1:1080\"; authentication \"none\"; }} }}\n"
                "outbounds {{ direct; selector \"g\" {{ use \"sub\"; }} }}\nrouting {{ final \"g\"; }}\n",
                ca.string(), sub1.string(), cache.string(),
                add_broken_second ? "  provider \"missing\" { type \"file\"; path \"/nonexistent-nexus-r6/bad.txt\"; }" : "");
        };
        cli::ProxyProviderManager live_mgr;
        auto init = live_mgr.prepare_initial(make_raw(false), cfg_p.string(), true);
        auto p_v1 = init ? config::parse_kdl(*init) : std::unexpected(std::string("none"));
        check(bool(p_v1) && p_v1->trojan_outbounds.size() == 1, "R6-4: initial live v1");
        if (!p_v1 || p_v1->trojan_outbounds.empty()) return;
        fs::path sec_v1 = p_v1->trojan_outbounds[0].config.password_file;

        // Rotate to v2: live_mgr stages candidate -> independent sync_mgr (provider sync) exports v2 -> live_mgr rolls back!
        write_text(sub1, "trojan://rotated-v2@198.51.100.1:443?sni=a.test#edge\n");
        fs::path exported_sec;
        {
            auto cand = live_mgr.prepare_candidate(make_raw(false), cfg_p.string(), true);
            check(bool(cand), "R6-4: live_mgr staged candidate v2");
            cli::ProxyProviderManager sync_mgr;
            auto synced = sync_mgr.prepare_initial(make_raw(false), cfg_p.string(), true);
            check(bool(synced), "R6-4: independent sync_mgr exported v2");
            if (synced) if (auto ps = config::parse_kdl(*synced); ps && !ps->trojan_outbounds.empty())
                exported_sec = ps->trojan_outbounds[0].config.password_file;
        }
        check(!exported_sec.empty() && exported_sec != sec_v1 && rulefile::read_regular_file(exported_sec.string()) == "rotated-v2",
            "R6-4: exported provider sync secret survives live_mgr rollback");
        check(rulefile::read_regular_file(sec_v1.string()) == "live-v1", "R6-4: live v1 secret untouched");

        // Broken 2nd provider in prepare_candidate must write ZERO secrets for provider 1 (v3).
        write_text(sub1, "trojan://never-written-v3@198.51.100.1:443?sni=a.test#edge\n");
        auto count_secrets = [&] {
            std::size_t n = 0;
            if (fs::exists(cache)) for (auto const& e : fs::recursive_directory_iterator(cache)) if (e.path().extension() == ".secret") ++n;
            return n;
        };
        auto before_fail = count_secrets();
        check(!live_mgr.prepare_candidate(make_raw(true), cfg_p.string(), true).has_value(), "R6-4b: broken 2nd provider rejected");
        check(count_secrets() == before_fail, "R6-4b: failed multi-provider candidate writes zero secrets for provider 1");

        // R6-5: 64 distinct secrets materialize & parse cleanly without iterator invalidation or UB.
        std::string many;
        for (int i = 0; i < 64; ++i)
            many += std::format("trojan://secret-pass-{}@198.51.100.{}:443?sni=n{}.test#node{}\n", i, (i % 200) + 1, i, i);
        write_text(sub1, many);
        cli::ProxyProviderManager bulk_mgr;
        auto bulk = bulk_mgr.prepare_initial(make_raw(false), cfg_p.string(), true);
        auto p_bulk = bulk ? config::parse_kdl(*bulk) : std::unexpected(std::string("none"));
        check(bool(p_bulk) && p_bulk->trojan_outbounds.size() == 64, "R6-5: 64-node subscription parsed");
        if (p_bulk && p_bulk->trojan_outbounds.size() == 64) {
            bool all_ok = true;
            for (int i = 0; i < 64; ++i)
                if (rulefile::read_regular_file(p_bulk->trojan_outbounds[i].config.password_file) != std::format("secret-pass-{}", i)) all_ok = false;
            check(all_ok, "R6-5: all 64 materialized secrets match exact content");
        }
    }
}

auto main() -> int {
    TempDir tmp("nexus-w38-r6");
    auto credential = (tmp.path / "credential").string();
    write_text(credential, "fixture\n");
    for (auto mode : {0600, 0640, 0644}) {
        check(::chmod(credential.c_str(), mode) == 0, "set credential mode");
        check(rulefile::read_password_file(credential) == "fixture", "OS-readable password");
        check(rulefile::read_private_file(credential).has_value(), "OS-readable key");
    }
    auto link = (tmp.path / "credential-link").string();
    fs::create_symlink(credential, link);
    check(!rulefile::read_password_file(link) && !rulefile::read_private_file(link), "reject credential symlinks");
    check(!rulefile::read_password_file(tmp.path.string()) && !rulefile::read_private_file(tmp.path.string()),
          "reject credential directories");
    test_r6_1_print_merged_persists_secrets(tmp);
    test_r6_2_proxy_dual_stack_resolve_override();
    run_r6_3_case("address", false);
    run_r6_3_case("response", true);
    test_r6_4_and_r6_5_cross_manager_and_many_secrets(tmp);
    if (g_failures) { std::cerr << "proxy_dualstack_secrets_audit_unit FAILED (" << g_failures << ")\n"; return 1; }
    std::println("proxy_dualstack_secrets_audit_unit: PASS");
    return 0;
}
