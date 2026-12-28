#if !defined(_WIN32)
#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>
#endif
#include <openssl/bio.h>
#include <openssl/ec.h>
#include <openssl/evp.h>
#include <openssl/nid.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

import std;
import capy;
import corosio;
import config;
import crypto;
import rules;
import socks5;
import relay;
import relay.tuic_host;
import relay.hysteria2_host;
import hysteria2.credential;
import cli.masque_enabled;
import tls.fingerprint;
import tls.server_credential;
import tuic.wire;
import tuic.application;
import tuic.client;
import tuic.transport_options;

namespace io = ::corosio;
using Clock = std::chrono::steady_clock;

namespace {
    void require(bool cond, std::string_view msg) { if (!cond) { std::cerr << "FAIL: " << msg << '\n'; std::exit(1); } }
    auto ms_since(Clock::time_point t0) -> long long { return std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now() - t0).count(); }
    auto as_u8(std::string_view s) noexcept -> std::span<std::uint8_t const> { return {reinterpret_cast<std::uint8_t const*>(s.data()), s.size()}; }
    auto payload_sv(std::span<std::uint8_t const> b) noexcept -> std::string_view { return {reinterpret_cast<char const*>(b.data()), b.size()}; }

    template<class T, auto Free> struct SslPtr {
        T* p = nullptr;
        explicit SslPtr(T* ptr = nullptr) : p(ptr) {}
        ~SslPtr() { if (p) Free(p); }
        SslPtr(SslPtr const&) = delete; auto operator=(SslPtr const&) -> SslPtr& = delete;
        auto get() const noexcept -> T* { return p; }
    };

    struct TempFixture {
        std::filesystem::path dir;
        std::string cert_file, key_file, uuid_file, pass_file, cert_pem, key_pem;
        TempFixture() {
            dir = std::filesystem::temp_directory_path() / ("nexus-quic-evloop-" + std::to_string(Clock::now().time_since_epoch().count()));
            std::filesystem::create_directories(dir);
            cert_file = (dir / "cert.pem").string(); key_file = (dir / "key.pem").string();
            uuid_file = (dir / "uuid.txt").string(); pass_file = (dir / "pass.txt").string();
            SslPtr<EC_KEY, EC_KEY_free> ec(EC_KEY_new_by_curve_name(NID_X9_62_prime256v1));
            require(ec.get() && EC_KEY_generate_key(ec.get()) == 1, "ec keygen");
            SslPtr<EVP_PKEY, EVP_PKEY_free> pkey(EVP_PKEY_new());
            require(pkey.get() && EVP_PKEY_set1_EC_KEY(pkey.get(), ec.get()) == 1, "evp pkey");
            SslPtr<X509, X509_free> x(X509_new());
            X509_set_version(x.get(), 2); ASN1_INTEGER_set(X509_get_serialNumber(x.get()), 42);
            X509_gmtime_adj(X509_getm_notBefore(x.get()), -3600); X509_gmtime_adj(X509_getm_notAfter(x.get()), 86400 * 7);
            X509_set_pubkey(x.get(), pkey.get());
            auto* sub = X509_get_subject_name(x.get());
            X509_NAME_add_entry_by_txt(sub, "CN", MBSTRING_ASC, reinterpret_cast<unsigned char const*>("localhost"), 9, -1, 0);
            X509_set_issuer_name(x.get(), sub);
            auto add_ext = [&](int nid, std::string val) {
                SslPtr<X509_EXTENSION, X509_EXTENSION_free> ext(X509V3_EXT_nconf_nid(nullptr, nullptr, nid, val.data()));
                require(ext.get() && X509_add_ext(x.get(), ext.get(), -1) == 1, "x509 ext");
            };
            add_ext(NID_basic_constraints, "critical,CA:TRUE"); add_ext(NID_key_usage, "critical,digitalSignature,keyCertSign");
            add_ext(NID_ext_key_usage, "serverAuth"); add_ext(NID_subject_alt_name, "DNS:localhost,IP:127.0.0.1");
            require(X509_sign(x.get(), pkey.get(), EVP_sha256()) > 0, "x509 sign");
            auto bio_str = [](BIO* b) -> std::string {
                BUF_MEM* m = nullptr; BIO_get_mem_ptr(b, &m);
                return (m && m->data && m->length) ? std::string(m->data, m->length) : std::string{};
            };
            SslPtr<BIO, BIO_free> cb(BIO_new(BIO_s_mem())), kb(BIO_new(BIO_s_mem()));
            PEM_write_bio_X509(cb.get(), x.get()); PEM_write_bio_PrivateKey(kb.get(), pkey.get(), nullptr, nullptr, 0, nullptr, nullptr);
            cert_pem = bio_str(cb.get()); key_pem = bio_str(kb.get());
            std::ofstream(cert_file, std::ios::binary) << cert_pem;
            std::ofstream(key_file, std::ios::binary) << key_pem;
            std::ofstream(uuid_file) << "b7c2f3e8-1d44-4a5b-9e6c-0a1b2c3d4e5f\n";
            std::ofstream(pass_file) << "quic-evloop-pass\n";
            auto priv = std::filesystem::perms::owner_read | std::filesystem::perms::owner_write;
            for (auto const& f : {key_file, uuid_file, pass_file})
                std::filesystem::permissions(f, priv, std::filesystem::perm_options::replace);
        }
        ~TempFixture() { std::error_code ec; std::filesystem::remove_all(dir, ec); }
        auto credential() const -> tls::ServerCredential {
            auto cred = tls::ServerCredential::create_file_contents(as_u8(cert_pem), as_u8(key_pem));
            require(cred.has_value(), "server credential"); return std::move(*cred);
        }
    };

#if !defined(_WIN32)
    constexpr int kSendFlags =
#ifdef MSG_NOSIGNAL
        MSG_NOSIGNAL;
#else
        0;
#endif
    auto open_posix_socket(int domain, int type, bool nonblock) -> int {
        int fd = ::socket(domain, type, 0);
        if (fd < 0) return -1;
        (void)::fcntl(fd, F_SETFD, FD_CLOEXEC);
        if (nonblock) {
            int fl = ::fcntl(fd, F_GETFL, 0);
            if (fl >= 0) (void)::fcntl(fd, F_SETFL, fl | O_NONBLOCK);
        }
#ifdef SO_NOSIGPIPE
        int one = 1; (void)::setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
#endif
        return fd;
    }

    auto run_client_pair(tuic::Client<>& client, capy::task<capy::results<>> ops) -> capy::task<> {
        (void)co_await capy::when_all(client.run(), std::move(ops));
    }

    class UdpEchoServer {
        int fd_ = -1; std::uint16_t port_ = 0; std::atomic_bool stop_{false}; std::thread th_;
    public:
        explicit UdpEchoServer(bool ipv6 = false) {
            fd_ = open_posix_socket(ipv6 ? AF_INET6 : AF_INET, SOCK_DGRAM, true);
            if (fd_ < 0) return;
            if (ipv6) {
                int one = 1; ::setsockopt(fd_, IPPROTO_IPV6, IPV6_V6ONLY, &one, sizeof(one));
                sockaddr_in6 a{}; a.sin6_family = AF_INET6; a.sin6_addr = in6addr_loopback;
                if (::bind(fd_, reinterpret_cast<sockaddr*>(&a), sizeof(a)) != 0) { ::close(fd_); fd_ = -1; return; }
                socklen_t l = sizeof(a); ::getsockname(fd_, reinterpret_cast<sockaddr*>(&a), &l); port_ = ntohs(a.sin6_port);
            } else {
                sockaddr_in a{}; a.sin_family = AF_INET; a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
                if (::bind(fd_, reinterpret_cast<sockaddr*>(&a), sizeof(a)) != 0) { ::close(fd_); fd_ = -1; return; }
                socklen_t l = sizeof(a); ::getsockname(fd_, reinterpret_cast<sockaddr*>(&a), &l); port_ = ntohs(a.sin_port);
            }
            th_ = std::thread([this] {
                std::vector<std::uint8_t> buf(65535);
                while (!stop_.load(std::memory_order_acquire)) {
                    pollfd pfd{fd_, POLLIN, 0};
                    if (::poll(&pfd, 1, 5) <= 0) continue;
                    for (;;) {
                        sockaddr_storage peer{}; socklen_t plen = sizeof(peer);
                        auto n = ::recvfrom(fd_, buf.data(), buf.size(), MSG_DONTWAIT, reinterpret_cast<sockaddr*>(&peer), &plen);
                        if (n < 0) break;
                        (void)::sendto(fd_, buf.data(), static_cast<std::size_t>(n), MSG_DONTWAIT | kSendFlags,
                            reinterpret_cast<sockaddr const*>(&peer), plen);
                    }
                }
            });
        }
        ~UdpEchoServer() { stop_.store(true, std::memory_order_release); if (th_.joinable()) th_.join(); if (fd_ >= 0) ::close(fd_); }
        auto port() const noexcept -> std::uint16_t { return port_; }
        explicit operator bool() const noexcept { return fd_ >= 0 && port_ != 0; }
    };

    class TcpTestServer {
        int fd_ = -1; std::uint16_t port_ = 0; std::atomic_bool stop_{false};
        std::atomic<std::size_t> accepted_{0}; std::thread th_;
    public:
        enum class Mode { echo, http_204, stall };
        explicit TcpTestServer(Mode mode) {
            fd_ = open_posix_socket(AF_INET, SOCK_STREAM, true); require(fd_ >= 0, "tcp socket");
            int one = 1; ::setsockopt(fd_, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
            sockaddr_in a{}; a.sin_family = AF_INET; a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            require(::bind(fd_, reinterpret_cast<sockaddr*>(&a), sizeof(a)) == 0 && ::listen(fd_, 64) == 0, "tcp listen");
            socklen_t l = sizeof(a); ::getsockname(fd_, reinterpret_cast<sockaddr*>(&a), &l); port_ = ntohs(a.sin_port);
            th_ = std::thread([this, mode] {
                std::vector<int> stalled;
                while (!stop_.load(std::memory_order_acquire)) {
                    pollfd pfd{fd_, POLLIN, 0};
                    if (::poll(&pfd, 1, 5) <= 0) continue;
                    int c = ::accept(fd_, nullptr, nullptr);
                    if (c < 0) continue;
                    (void)::fcntl(c, F_SETFD, FD_CLOEXEC);
#ifdef SO_NOSIGPIPE
                    int one_c = 1; (void)::setsockopt(c, SOL_SOCKET, SO_NOSIGPIPE, &one_c, sizeof(one_c));
#endif
                    accepted_.fetch_add(1, std::memory_order_release);
                    if (mode == Mode::stall) { stalled.push_back(c); continue; }
                    std::thread([c, mode] {
                        std::array<char, 4096> buf{};
                        if (mode == Mode::http_204) {
                            (void)::recv(c, buf.data(), buf.size(), 0);
                            constexpr std::string_view r = "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                            (void)::send(c, r.data(), r.size(), kSendFlags);
                        } else {
                            for (;;) {
                                auto n = ::recv(c, buf.data(), buf.size(), 0);
                                if (n <= 0) break;
                                for (std::size_t off = 0; off < static_cast<std::size_t>(n); ) {
                                    auto w = ::send(c, buf.data() + off, static_cast<std::size_t>(n) - off, kSendFlags);
                                    if (w <= 0) { off = static_cast<std::size_t>(n); break; }
                                    off += static_cast<std::size_t>(w);
                                }
                            }
                        }
                        ::close(c);
                    }).detach();
                }
                for (int c : stalled) ::close(c);
            });
        }
        ~TcpTestServer() { stop_.store(true, std::memory_order_release); if (th_.joinable()) th_.join(); if (fd_ >= 0) ::close(fd_); }
        auto port() const noexcept -> std::uint16_t { return port_; }
        auto accepted_count() const noexcept -> std::size_t { return accepted_.load(std::memory_order_acquire); }
        auto wait_accepted(std::size_t target, std::chrono::milliseconds limit) const -> bool {
            for (auto const dl = Clock::now() + limit; Clock::now() < dl; ) {
                if (accepted_count() >= target) return true;
                std::this_thread::sleep_for(std::chrono::milliseconds(1));
            }
            return accepted_count() >= target;
        }
    };

    auto make_probe(std::uint16_t port, std::chrono::milliseconds timeout) -> std::shared_ptr<relay::OutboundProbe> {
        auto route = rules::RouteProgram::compile_policy({}, 0, 2); require(route.has_value(), "probe route");
        auto p = std::make_shared<relay::OutboundProbe>();
        p->route = std::move(*route);
        auto plan = std::make_shared<relay::OutboundProbeTarget>();
        plan->target.status = socks5::Status::accepted; plan->target.address_type = 1; plan->target.address_length = 4;
        plan->target.address = {127, 0, 0, 1}; plan->target.port = port;
        plan->request = "HEAD /generate_204 HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n";
        p->plan = std::move(plan);
        p->deadline = Clock::now() + timeout;
        return p;
    }
    auto make_tuic_v4(std::uint16_t port) -> tuic::TargetAddress { return {tuic::AddressType::ipv4, {}, {127, 0, 0, 1}, port}; }
    auto make_tuic_v6(std::uint16_t port) -> tuic::TargetAddress {
        tuic::TargetAddress t{}; t.type = tuic::AddressType::ipv6; t.address[15] = 1; t.port = port; return t;
    }
    auto wait_probe_result(relay::OutboundProbe const& p, std::chrono::milliseconds limit) -> std::uint32_t {
        for (auto const dl = Clock::now() + limit; Clock::now() < dl; ) {
            if (auto r = p.result.load(std::memory_order_acquire); r != 0) return r;
            std::this_thread::sleep_for(std::chrono::milliseconds(1));
        }
        return p.result.load(std::memory_order_acquire);
    }

    auto verify_host_wakeups(std::string_view label, TcpTestServer& fast_srv, TcpTestServer& stall_srv,
        auto&& start_fn, auto&& queue_fn, auto&& stop_fn, auto&& healthy_fn) -> void {
        require(start_fn(), std::string(label) + ": initial start");
        std::this_thread::sleep_for(std::chrono::milliseconds(80));
        auto p1 = make_probe(fast_srv.port(), std::chrono::milliseconds(3000));
        auto const t_probe = Clock::now();
        require(queue_fn(p1), std::string(label) + ": queue probe");
        auto const res = wait_probe_result(*p1, std::chrono::milliseconds(1000));
        auto const probe_ms = ms_since(t_probe);
        require(res > 1 && p1->status_code.load(std::memory_order_relaxed) == 204, std::string(label) + ": probe 204 up");
        require(probe_ms < 250, std::string(label) + ": probe woke too slowly (" + std::to_string(probe_ms) + "ms)");

        std::this_thread::sleep_for(std::chrono::milliseconds(80));
        auto const t_stop = Clock::now();
        stop_fn();
        auto const stop_ms = ms_since(t_stop);
        require(healthy_fn(), std::string(label) + ": healthy after idle stop");
        require(stop_ms < 200, std::string(label) + ": idle stop too slow (" + std::to_string(stop_ms) + "ms)");

        // Verify stop() cancels an in-flight stalled outbound probe (10s deadline) immediately.
        require(start_fn(), std::string(label) + ": restart for stalled probe");
        std::this_thread::sleep_for(std::chrono::milliseconds(30));
        auto const accepted_before = stall_srv.accepted_count();
        auto p2 = make_probe(stall_srv.port(), std::chrono::milliseconds(10000));
        require(queue_fn(p2), std::string(label) + ": queue stalled probe");
        require(stall_srv.wait_accepted(accepted_before + 1, std::chrono::milliseconds(1000)),
            std::string(label) + ": stalled probe was not accepted before stop");
        auto const t_cancel = Clock::now();
        stop_fn();
        auto const cancel_ms = ms_since(t_cancel);
        require(healthy_fn(), std::string(label) + ": healthy after stalled-probe stop");
        require(cancel_ms < 400, std::string(label) + ": stalled-probe stop hung (" + std::to_string(cancel_ms) + "ms)");
        std::println("  [{}] probe_wake={}ms idle_stop={}ms stalled_probe_stop={}ms", label, probe_ms, stop_ms, cancel_ms);
    }

    auto test_tuic_high_rate_udp_and_features(TempFixture const& fx, UdpEchoServer& udp4, UdpEchoServer& udp6, TcpTestServer& tcp_echo) -> void {
        auto uuid = tuic::parse_uuid("b7c2f3e8-1d44-4a5b-9e6c-0a1b2c3d4e5f"); require(uuid.has_value(), "uuid");
        auto cred = fx.credential();
        relay::Server parent; require(parent.enable_traffic_stats(64), "tuic single traffic");
        relay::TuicHost host(parent, cred, {tuic::UserCredential{*uuid, "quic-evloop-pass", "u1"}}, tuic::ClientTransportOptions{});
        auto bound = host.start(io::endpoint(io::ipv4_address::loopback(), 0), 1);
        require(bound.has_value() && *bound != 0, "tuic single-worker start");
        auto const server_ep = io::endpoint(io::ipv4_address::loopback(), *bound);

        long long native_ms = 0, uos_ms = 0;
        {
            io::io_context ctx;
            auto prof = tuic::ClientProfile::load("localhost", fx.cert_file, fx.uuid_file, fx.pass_file, 0x001d, false,
                tuic::ClientTransportOptions{.udp_over_stream = false}, tls::Fingerprint::chrome);
            require(prof.has_value(), "tuic native profile");
            tuic::Client<> client(ctx, **prof);
            require(client.start(server_ep).has_value(), "tuic client start");
            bool ok = false;
            auto ops = [&]() -> capy::task<capy::results<>> {
                struct Fin { tuic::Client<>& c; ~Fin() { c.finish(); } } fin{client};
                auto const dl = Clock::now() + std::chrono::seconds(8);
                require(co_await client.ready(dl), "tuic client ready");
                auto const t4 = make_tuic_v4(udp4.port());
                require(client.send_udp(1, t4, as_u8("warmup")), "udp warmup send");
                auto w = co_await client.wait_udp(dl);
                require(w && w->assoc_id == 1 && payload_sv(w->payload) == "warmup", "udp warmup recv");

                // 200 sequential ping-pong UDP packets (old 10ms polling loop took ~1000-2000ms)
                auto const t0 = Clock::now();
                for (int i = 0; i < 200; ++i) {
                    std::string msg = "ping-" + std::to_string(i);
                    require(client.send_udp(1, t4, as_u8(msg)), "udp ping send");
                    auto pkt = co_await client.wait_udp(dl);
                    require(pkt && pkt->assoc_id == 1 && payload_sv(pkt->payload) == msg, "udp ping echo mismatch");
                }
                native_ms = ms_since(t0);
                require(native_ms < 300, "200 sequential TUIC UDP ping-pongs too slow (" + std::to_string(native_ms) + "ms)");

                // 0-byte UDP payload
                require(client.send_udp(1, t4, {}), "udp zero-byte send");
                auto z = co_await client.wait_udp(dl);
                require(z && z->assoc_id == 1 && z->payload.empty(), "udp zero-byte echo");

                // Interleaved IPv6 + IPv4 on the same assoc_id
                if (udp6) {
                    auto const t6 = make_tuic_v6(udp6.port());
                    require(client.send_udp(1, t6, as_u8("v6-pkt")), "udp v6 send");
                    auto r6 = co_await client.wait_udp(dl);
                    require(r6 && r6->assoc_id == 1 && r6->destination.type == tuic::AddressType::ipv6 && payload_sv(r6->payload) == "v6-pkt", "udp v6 echo");
                    require(client.send_udp(1, t4, as_u8("v4-after-v6")), "udp v4 after v6");
                    auto r4 = co_await client.wait_udp(dl);
                    require(r4 && r4->assoc_id == 1 && r4->destination.type == tuic::AddressType::ipv4 && payload_sv(r4->payload) == "v4-after-v6", "udp v4 echo");
                }

                // TCP stream echo (16 KiB)
                auto ch = client.open_channel(make_tuic_v4(tcp_echo.port()));
                require(ch.has_value(), "tuic open tcp");
                std::string big(16384, 'x');
                for (std::size_t i = 0; i < big.size(); ++i) big[i] = static_cast<char>('a' + (i % 26));
                require(co_await (*ch)->send(as_u8(big)) && co_await (*ch)->close_output(), "tuic tcp send");
                std::string rx; std::array<std::uint8_t, 2048> buf{};
                for (;;) { auto n = co_await (*ch)->read(buf); require(n.has_value(), "tuic tcp read"); if (*n == 0) break; rx.append(reinterpret_cast<char const*>(buf.data()), *n); }
                require(rx == big, "tuic tcp echo exact");
                auto has_udp = [&] { return std::ranges::any_of(parent.traffic_snapshot().active, [](auto const& r) { return r.protocol == relay::TrafficProtocol::tuic_udp; }); };
                require(has_udp(), "tuic udp active before dissociate");
                require(client.dissociate(1), "tuic dissociate");
                for (int i = 0; i < 40 && has_udp(); ++i) (void)co_await io::delay(std::chrono::milliseconds(10));
                require(!has_udp() && client.active(), "tuic dissociate closed server udp association");
                ok = true; co_return capy::results<>{};
            };
            capy::run_async(ctx.get_executor())(run_client_pair(client, ops()));
            ctx.run(); require(ok, "tuic native test completed");
        }
        {
            io::io_context ctx;
            auto prof = tuic::ClientProfile::load("localhost", fx.cert_file, fx.uuid_file, fx.pass_file, 0x001d, false,
                tuic::ClientTransportOptions{.udp_over_stream = true}, tls::Fingerprint::safari);
            require(prof.has_value(), "tuic uos profile");
            tuic::Client<> client(ctx, **prof);
            require(client.start(server_ep).has_value(), "tuic uos start");
            bool ok = false;
            auto ops = [&]() -> capy::task<capy::results<>> {
                struct Fin { tuic::Client<>& c; ~Fin() { c.finish(); } } fin{client};
                auto const dl = Clock::now() + std::chrono::seconds(8);
                require(co_await client.ready(dl), "tuic uos ready");
                auto const t4 = make_tuic_v4(udp4.port());
                auto const t0 = Clock::now();
                for (int i = 0; i < 100; ++i) {
                    std::string msg = "uos-" + std::to_string(i);
                    require(client.send_udp(2, t4, as_u8(msg)), "uos send");
                    auto pkt = co_await client.wait_udp(dl);
                    require(pkt && pkt->assoc_id == 2 && payload_sv(pkt->payload) == msg, "uos echo");
                }
                uos_ms = ms_since(t0);
                require(uos_ms < 350, "100 sequential TUIC UoS ping-pongs too slow (" + std::to_string(uos_ms) + "ms)");
                ok = true; co_return capy::results<>{};
            };
            capy::run_async(ctx.get_executor())(run_client_pair(client, ops()));
            ctx.run(); require(ok, "tuic uos test completed");
        }
        auto const t_stop = Clock::now();
        host.stop();
        require(host.healthy() && ms_since(t_stop) < 200, "tuic single-worker clean fast stop");
        std::println("  [tuic-udp] 200 native ping-pongs={}ms, 100 uos ping-pongs={}ms", native_ms, uos_ms);
    }

#if defined(__linux__)
    auto test_tuic_multi_worker_lifecycle(TempFixture const& fx, UdpEchoServer& udp4, TcpTestServer& tcp_echo) -> void {
        auto uuid = tuic::parse_uuid("b7c2f3e8-1d44-4a5b-9e6c-0a1b2c3d4e5f"); require(uuid.has_value(), "uuid");
        auto cred = fx.credential();
        relay::Server parent; require(parent.enable_traffic_stats(64), "tuic single traffic");
        relay::TuicHost host(parent, cred, {tuic::UserCredential{*uuid, "quic-evloop-pass", "u1"}}, tuic::ClientTransportOptions{});
        require(!host.start(io::endpoint(io::ipv4_address::loopback(), 0), 0).has_value(), "workers=0 rejected");

        auto bound = host.start(io::endpoint(io::ipv4_address::loopback(), 0), 4);
        require(bound.has_value() && *bound != 0 && host.healthy(), "tuic 4-worker start");
        auto const server_ep = io::endpoint(io::ipv4_address::loopback(), *bound);

        auto run_client = [&](int id) {
            io::io_context ctx;
            auto prof = tuic::ClientProfile::load("localhost", fx.cert_file, fx.uuid_file, fx.pass_file, 0x001d, false,
                tuic::ClientTransportOptions{}, tls::Fingerprint::chrome);
            require(prof.has_value(), "mw client profile");
            tuic::Client<> client(ctx, **prof);
            require(client.start(server_ep).has_value(), "mw client start");
            bool ok = false;
            auto ops = [&]() -> capy::task<capy::results<>> {
                struct Fin { tuic::Client<>& c; ~Fin() { c.finish(); } } fin{client};
                auto const dl = Clock::now() + std::chrono::seconds(8);
                require(co_await client.ready(dl), "mw client ready");
                std::string msg = "mw-client-" + std::to_string(id);
                require(client.send_udp(static_cast<std::uint16_t>(id + 1), make_tuic_v4(udp4.port()), as_u8(msg)), "mw udp send");
                auto pkt = co_await client.wait_udp(dl);
                require(pkt && payload_sv(pkt->payload) == msg, "mw udp echo");
                auto ch = client.open_channel(make_tuic_v4(tcp_echo.port()));
                require(ch.has_value() && co_await (*ch)->send(as_u8(msg)) && co_await (*ch)->close_output(), "mw tcp send");
                std::array<std::uint8_t, 64> buf{}; std::string rx;
                for (;;) { auto n = co_await (*ch)->read(buf); require(n.has_value(), "mw tcp read"); if (*n == 0) break; rx.append(reinterpret_cast<char const*>(buf.data()), *n); }
                require(rx == msg, "mw tcp echo");
                ok = true; co_return capy::results<>{};
            };
            capy::run_async(ctx.get_executor())(run_client_pair(client, ops()));
            ctx.run(); require(ok, "mw client ok");
        };

        std::vector<std::thread> clients;
        for (int i = 0; i < 8; ++i) clients.emplace_back([&, i] { run_client(i); });
        for (auto& t : clients) t.join();

        auto const t_stop = Clock::now();
        host.stop();
        require(host.healthy() && ms_since(t_stop) < 250, "tuic 4-worker stop");

        int fd = open_posix_socket(AF_INET, SOCK_DGRAM, false); require(fd >= 0, "rebind socket");
        sockaddr_in a{}; a.sin_family = AF_INET; a.sin_addr.s_addr = htonl(INADDR_LOOPBACK); a.sin_port = htons(*bound);
        int rc = ::bind(fd, reinterpret_cast<sockaddr*>(&a), sizeof(a)); ::close(fd);
        require(rc == 0, "tuic 4-worker port released after stop");

        auto restarted = host.start(io::endpoint(io::ipv4_address::loopback(), *bound), 2);
        require(restarted.has_value() && *restarted == *bound && host.healthy(), "tuic 2-worker restart");
        run_client(99);
        host.stop();
        require(host.healthy(), "tuic 2-worker restart stop");
        std::println("  [tuic-multi-worker] 4-worker 8-client relay + port release + 2-worker restart passed");
    }
#endif

    auto test_all_host_wakeups(TempFixture const& fx, TcpTestServer& fast_srv, TcpTestServer& stall_srv) -> void {
        auto cred = fx.credential();
        {
            auto uuid = tuic::parse_uuid("b7c2f3e8-1d44-4a5b-9e6c-0a1b2c3d4e5f");
            relay::Server parent;
            relay::TuicHost host(parent, cred, {tuic::UserCredential{*uuid, "quic-evloop-pass", "u1"}}, tuic::ClientTransportOptions{});
#if defined(__linux__)
            constexpr unsigned kTuicWakeWorkers = 2;
#else
            constexpr unsigned kTuicWakeWorkers = 1;
#endif
            verify_host_wakeups("tuic-host", fast_srv, stall_srv,
                [&] { return host.start(io::endpoint(io::ipv4_address::loopback(), 0), kTuicWakeWorkers).has_value(); },
                [&](auto p) { return host.queue_outbound_probe(std::move(p)); },
                [&] { host.stop(); }, [&] { return host.healthy(); });
        }
        {
            auto pass = hysteria2::Password::create(as_u8("quic-evloop-pass")); require(pass.has_value(), "hy2 pass");
            std::array<hysteria2::Password, 1> passes{std::move(*pass)}; std::array<std::string, 1> names{"u1"};
            relay::Server parent; relay::Hysteria2Host host(parent, cred, passes, names);
            verify_host_wakeups("hy2-host", fast_srv, stall_srv,
                [&] { return host.start(0, false, 2).has_value(); }, [&](auto p) { return host.queue_outbound_probe(std::move(p)); },
                [&] { host.stop(); }, [&] { return host.healthy() && !host.failure().has_value(); });
        }
        {
            cli::masque_enabled::Runtime rt(io::should_use_uring()); rt.resize(1);
            config::InboundConfig entry{}; entry.listen_ipv6 = false; auto& m = entry.masque.emplace();
            m.listen_host = "127.0.0.1"; m.listen_address = {127, 0, 0, 1}; m.authority = "localhost";
            m.certificate_file = fx.cert_file; m.private_key_file = fx.key_file; m.bearer_file = fx.pass_file;
            m.destinations.push_back({{127, 0, 0, 1}, 4, 32, 1, 65535});
            require(rt.configure(0, entry).has_value(), "masque configure");
            relay::Server accounting;
            verify_host_wakeups("masque-host", fast_srv, stall_srv,
                [&] { return rt.start(0, accounting, 0, 1).has_value(); }, [&](auto p) { return rt.queue_outbound_probe(0, std::move(p)); },
                [&] { rt.stop(); accounting.stop(); }, [&] { return rt.healthy(); });
        }
    }
#endif
}

auto main() -> int {
#if !defined(_WIN32)
    TempFixture fx; UdpEchoServer udp4(false); require(bool(udp4), "udp4 echo server"); UdpEchoServer udp6(true);
    TcpTestServer tcp_echo(TcpTestServer::Mode::echo), fast_204(TcpTestServer::Mode::http_204), stall_srv(TcpTestServer::Mode::stall);
    test_tuic_high_rate_udp_and_features(fx, udp4, udp6, tcp_echo);
#if defined(__linux__)
    test_tuic_multi_worker_lifecycle(fx, udp4, tcp_echo);
#endif
    test_all_host_wakeups(fx, fast_204, stall_srv);
    std::println("quic_host_eventloop_unit: ALL PASSED");
#endif
    return 0;
}
