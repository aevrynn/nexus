#include <errno.h>
#include <arpa/inet.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

import std;
import relay;
import rules;
import rulefile;
import platform.stream_peer;

static_assert(sizeof(::platform::stream_peer_abi::Descriptor)==sizeof(pollfd));
static_assert(alignof(::platform::stream_peer_abi::Descriptor)==alignof(pollfd));
static_assert(__builtin_offsetof(::platform::stream_peer_abi::Descriptor,events)==__builtin_offsetof(pollfd,events));
static_assert(__builtin_offsetof(::platform::stream_peer_abi::Descriptor,revents)==__builtin_offsetof(pollfd,revents));
static_assert(std::is_same_v<::platform::stream_peer_abi::Count,nfds_t>);
static_assert(::platform::stream_peer_abi::read_hangup==POLLRDHUP && ::platform::stream_peer_abi::hangup==POLLHUP &&
    ::platform::stream_peer_abi::error==POLLERR && ::platform::stream_peer_abi::invalid==POLLNVAL);

using namespace std::chrono_literals;

struct Fd {
    int fd = -1;
    explicit Fd(int value = -1) : fd(value) {}
    Fd(Fd const&) = delete;
    auto operator=(Fd const&) -> Fd& = delete;
    ~Fd() { if (fd >= 0) ::close(fd); }
};

static auto timeout(int fd) -> void {
    timeval limit{3, 0};
    (void)::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &limit, sizeof(limit));
    (void)::setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &limit, sizeof(limit));
}

using Clock = std::chrono::steady_clock;

static auto wait_ready(int fd, short events, Clock::time_point deadline) -> bool {
    pollfd event{fd, events, 0};
    while (fd >= 0) {
        auto remaining = std::chrono::ceil<std::chrono::milliseconds>(deadline - Clock::now());
        if (remaining <= 0ms) return false;
        auto ready = ::poll(&event, 1, static_cast<int>(remaining.count()));
        if (ready < 0 && errno == EINTR) continue;
        return ready > 0 && (event.revents & (events | POLLHUP | POLLERR));
    }
    return false;
}

static auto accept_client(int listener) -> int {
    auto deadline = Clock::now() + 3s;
    while (wait_ready(listener, POLLIN, deadline)) {
        auto fd = ::accept(listener, nullptr, nullptr);
        if (fd < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)) continue;
        return fd;
    }
    return -1;
}

static auto expect_eof(int fd, std::string_view label) -> bool {
    auto deadline = Clock::now() + 3s;
    std::uint8_t extra{};
    while (wait_ready(fd, POLLIN, deadline)) {
        auto n = ::recv(fd, &extra, 1, MSG_DONTWAIT);
        if (n == 0) return true;
        auto error = errno;
        if (n < 0 && (error == EINTR || error == EAGAIN || error == EWOULDBLOCK)) continue;
        if (n < 0) std::cerr << label << " EOF failed, errno=" << error << '\n';
        else std::cerr << label << " unexpected trailing byte\n";
        return false;
    }
    std::cerr << label << " failed waiting for EOF\n";
    return false;
}

static auto connect_to(std::uint16_t port) -> int {
    int fd = ::socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    timeout(fd);
    sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    address.sin_port = htons(port);
    if (::connect(fd, reinterpret_cast<sockaddr*>(&address), sizeof(address)) != 0) {
        if (errno != EINTR) { ::close(fd); return -1; }
        int error = 0; socklen_t length = sizeof(error);
        if (!wait_ready(fd, POLLOUT, Clock::now() + 3s) || ::getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &length) != 0 || error != 0) {
            ::close(fd); return -1;
        }
    }
    return fd;
}

static auto send_all(int fd, std::span<std::uint8_t const> data, bool fragmented = false) -> bool {
    while (!data.empty()) {
        auto n = ::send(fd, data.data(), fragmented ? 1 : data.size(), MSG_NOSIGNAL);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return false;
        data = data.subspan(static_cast<std::size_t>(n));
    }
    return true;
}

static auto read_all(int fd, std::span<std::uint8_t> data) -> bool {
    while (!data.empty()) {
        auto n = ::recv(fd, data.data(), data.size(), 0);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return false;
        data = data.subspan(static_cast<std::size_t>(n));
    }
    return true;
}

static auto greet(int fd) -> bool {
    std::array<std::uint8_t, 3> hello{5, 1, 0};
    std::array<std::uint8_t, 2> reply{};
    return send_all(fd, hello, true) && read_all(fd, reply) && reply == std::array<std::uint8_t, 2>{5, 0};
}

static auto request(int fd, std::span<std::uint8_t const> bytes, std::uint8_t expected) -> bool {
    std::array<std::uint8_t, 10> reply{};
    bool sent = send_all(fd, bytes, true);
    bool read = sent && read_all(fd, reply);
    if (!read || reply[1] != expected) std::cerr << "request sent=" << sent << " read=" << read << " reply=" << int(reply[0]) << "," << int(reply[1]) << " errno=" << errno << "\n";
    return read && reply[0] == 5 && reply[1] == expected && reply[2] == 0 && reply[3] == 1;
}

static auto failures(std::uint16_t proxy_port) -> bool {
    {
        Fd client(connect_to(proxy_port));
        std::array<std::uint8_t, 3> hello{5, 1, 2};
        std::array<std::uint8_t, 2> reply{};
        if (client.fd < 0 || !send_all(client.fd, hello) || !read_all(client.fd, reply) ||
            reply != std::array<std::uint8_t, 2>{5, 255}) { std::cerr << "no acceptable method failed, fd=" << client.fd << " reply=" << int(reply[0]) << "," << int(reply[1]) << " errno=" << errno << "\n"; return false; }
    }
    for (auto const& [bytes, code] : std::vector<std::pair<std::vector<std::uint8_t>, std::uint8_t>>{
        {{5, 2, 0, 1}, 7}, {{5, 1, 0, 9}, 8}}) {
        Fd client(connect_to(proxy_port));
        if (client.fd < 0 || !greet(client.fd) || !request(client.fd, bytes, code)) { std::cerr << "invalid request failed, code=" << int(code) << " errno=" << errno << "\n"; return false; }
    }
    Fd reserved(::socket(AF_INET, SOCK_STREAM, 0));
    sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (reserved.fd < 0 || ::bind(reserved.fd, reinterpret_cast<sockaddr*>(&address), sizeof(address)) != 0) return false;
    socklen_t size = sizeof(address);
    if (::getsockname(reserved.fd, reinterpret_cast<sockaddr*>(&address), &size) != 0) return false;
    auto port = ntohs(address.sin_port);
    std::array<std::uint8_t, 10> destination{5, 1, 0, 1, 127, 0, 0, 1,
        static_cast<std::uint8_t>(port >> 8), static_cast<std::uint8_t>(port)};
    Fd client(connect_to(proxy_port));
    bool ok = client.fd >= 0 && greet(client.fd) && request(client.fd, destination, 5);
    if (!ok) std::cerr << "connection refusal failed, errno=" << errno << "\n";
    return ok;
}

static auto transfer(std::uint16_t proxy_port, bool domain = false) -> bool {
    Fd listener(::socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0));
    sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (listener.fd < 0 || ::bind(listener.fd, reinterpret_cast<sockaddr*>(&address), sizeof(address)) != 0 ||
        ::listen(listener.fd, 1) != 0) return false;
    socklen_t size = sizeof(address);
    if (::getsockname(listener.fd, reinterpret_cast<sockaddr*>(&address), &size) != 0) return false;
    auto const port = ntohs(address.sin_port);
    std::vector<std::uint8_t> payload(131072);
    for (std::size_t n = 0; n < payload.size(); ++n) payload[n] = static_cast<std::uint8_t>(n);
    std::atomic_bool target_ok{false};
    std::jthread target([&] {
        Fd socket(accept_client(listener.fd));
        if (socket.fd < 0) return;
        timeout(socket.fd);
        std::vector<std::uint8_t> received(payload.size());
        if (!read_all(socket.fd, received) || received != payload) return;
        if (!expect_eof(socket.fd, "target")) return;
        std::array<std::uint8_t, 5> response{'r','e','p','l','y'};
        target_ok = send_all(socket.fd, response);
    });
    Fd client(connect_to(proxy_port));
    if (client.fd < 0 || !greet(client.fd)) return false;
    std::vector<std::uint8_t> data = domain ?
        std::vector<std::uint8_t>{5, 1, 0, 3, 9, 'l','o','c','a','l','h','o','s','t'} :
        std::vector<std::uint8_t>{5, 1, 0, 1, 127, 0, 0, 1};
    data.push_back(static_cast<std::uint8_t>(port >> 8));
    data.push_back(static_cast<std::uint8_t>(port));
    data.insert(data.end(), payload.begin(), payload.end());
    if (!send_all(client.fd, data) || ::shutdown(client.fd, SHUT_WR) != 0) return false;
    std::array<std::uint8_t, 10> reply{};
    std::array<std::uint8_t, 5> response{};
    if (!read_all(client.fd, reply) || reply[0] != 5 || reply[1] != 0 || reply[3] != 1 ||
        reply[4] != 127 || reply[5] != 0 || reply[6] != 0 || reply[7] != 1 ||
        (reply[8] == 0 && reply[9] == 0) ||
        !read_all(client.fd, response) || response != std::array<std::uint8_t, 5>{'r','e','p','l','y'}) return false;
    if (!expect_eof(client.fd, "client")) return false;
    target.join();
    return target_ok;
}

static auto transfer_ipv6(std::uint16_t proxy_port) -> bool {
    Fd listener(::socket(AF_INET6, SOCK_STREAM | SOCK_NONBLOCK, 0));
    sockaddr_in6 address{};
    address.sin6_family = AF_INET6;
    address.sin6_addr = in6addr_loopback;
    if (listener.fd < 0 || ::bind(listener.fd, reinterpret_cast<sockaddr*>(&address), sizeof(address)) != 0) {
        std::cout << "IPv6 loopback unavailable; IPv6 transfer skipped\n";
        return true;
    }
    if (::listen(listener.fd, 1) != 0) return false;
    socklen_t size = sizeof(address);
    if (::getsockname(listener.fd, reinterpret_cast<sockaddr*>(&address), &size) != 0) return false;
    auto const port = ntohs(address.sin6_port);
    std::atomic_bool target_ok{false};
    std::jthread target([&] {
        Fd socket(accept_client(listener.fd));
        if (socket.fd < 0) return;
        timeout(socket.fd);
        std::array<std::uint8_t, 1> byte{};
        if (!read_all(socket.fd, byte)) return;
        target_ok = send_all(socket.fd, byte);
    });
    Fd client(connect_to(proxy_port));
    if (client.fd < 0 || !greet(client.fd)) return false;
    std::array<std::uint8_t, 22> request{5, 1, 0, 4};
    request[19] = 1;
    request[20] = static_cast<std::uint8_t>(port >> 8);
    request[21] = static_cast<std::uint8_t>(port);
    std::array<std::uint8_t, 22> reply{};
    std::array<std::uint8_t, 1> byte{42}, received{};
    if (!send_all(client.fd, request, true) || !read_all(client.fd, reply) ||
        reply[0] != 5 || reply[1] != 0 || reply[3] != 4 ||
        !send_all(client.fd, byte) || !read_all(client.fd, received) || received != byte) return false;
    target.join();
    return target_ok;
}

static auto policy_test(relay::RuleFormat format) -> bool {
    constexpr std::string_view kdl = R"(
rule type="ip-cidr" value="127.0.0.0/8"
rule type="ip-cidr" value="::1/128"
rule type="domain-suffix" value="blocked.test"
)";
    std::string data(kdl);
    if (format == relay::RuleFormat::beve) {
        auto rules = ::rules::parse_kdl(kdl);
        if (!rules) return false;
        auto encoded = ::rules::write_beve(*rules);
        if (!encoded) return false;
        data = std::move(*encoded);
    }
    auto path = std::filesystem::temp_directory_path() /
                ("nexus-policy-" + std::to_string(::getpid()) +
                 (format == relay::RuleFormat::kdl ? ".kdl" : ".beve"));
    auto published = ::rulefile::publish_new_file(path.string(), data);
    if (!published) return false;
    auto input = ::rulefile::read_regular_file(path.string());
    std::filesystem::remove(path);
    if (!input) return false;
    relay::Server server;
    if (!server.set_block_rules(*input, format)) return false;
    if (server.set_block_rules("invalid", format)) return false;
    if (!server.set_proxy_request("module:socks5")) return false;
    auto port = server.start(0, relay::Inbound::request);
    if (!port || server.set_block_rules(data, format)) return false;
    std::atomic_bool stop{false};
    std::jthread loop([&] { while (!stop) server.poll(20ms); server.stop(); });
    Fd blocked_ip(connect_to(*port));
    std::array<std::uint8_t, 10> ip{5, 1, 0, 1, 127, 0, 0, 1, 0, 80};
    Fd blocked_domain(connect_to(*port));
    std::vector<std::uint8_t> domain{5, 1, 0, 3, 14, 'a','.','b','l','o','c','k','e','d','.','t','e','s','t', 0, 80};
    Fd resolved_domain(connect_to(*port));
    std::vector<std::uint8_t> local{5, 1, 0, 3, 9, 'l','o','c','a','l','h','o','s','t', 0, 80};
    Fd invalid_domain(connect_to(*port));
    std::vector<std::uint8_t> invalid{5, 1, 0, 3, 3, 'a', 0, 'b', 0, 80};
    bool ok = blocked_ip.fd >= 0 && greet(blocked_ip.fd) && request(blocked_ip.fd, ip, 2) &&
              blocked_domain.fd >= 0 && greet(blocked_domain.fd) && request(blocked_domain.fd, domain, 2) &&
              resolved_domain.fd >= 0 && greet(resolved_domain.fd) && request(resolved_domain.fd, local, 2) &&
              invalid_domain.fd >= 0 && greet(invalid_domain.fd) && request(invalid_domain.fd, invalid, 1);
    stop = true;
    loop.join();
    auto replaced = server.set_block_rules(data, format);
    auto restarted = server.start(0, relay::Inbound::request);
    if (restarted) server.stop();
    return ok && replaced.has_value() && restarted.has_value();
}

static auto credential_lifecycle() -> bool {
    relay::Server server;
    if (server.set_listener_credentials("", "password") || server.set_listener_credentials("user", "") ||
        server.set_listener_credentials(std::string(256, 'x'), "password")) return false;
    if (!server.set_listener_credentials("user:colon", "password")) return false;
    if (!server.set_proxy_request("module:socks5")) return false;
    if (server.start(0, relay::Inbound::mixed)) return false;
    if (!server.set_listener_credentials("user", "password")) return false;
    if (server.start(0, relay::Inbound::redirect)) return false;
    auto mixed_auth = server.start(0, relay::Inbound::mixed);
    if (!mixed_auth) return false;
    server.stop();
    auto port = server.start(0, relay::Inbound::request);
    if (!port || server.clear_listener_credentials() || server.set_listener_credentials("user", "other")) return false;
    server.stop();
    if (!server.clear_listener_credentials()) return false;
    auto mixed = server.start(0, relay::Inbound::mixed);
    if (!mixed) return false;
    server.stop();
    return true;
}

static auto active_relay_stop(unsigned workers) -> bool {
    Fd listener(::socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0));
    sockaddr_in address{}; address.sin_family=AF_INET; address.sin_addr.s_addr=htonl(INADDR_LOOPBACK);
    if (listener.fd<0 || ::bind(listener.fd,reinterpret_cast<sockaddr*>(&address),sizeof(address)) ||
        ::listen(listener.fd,1)) return false;
    socklen_t size=sizeof(address);
    if (::getsockname(listener.fd,reinterpret_cast<sockaddr*>(&address),&size)) return false;
    auto target=ntohs(address.sin_port);
    relay::Server server;
    if (!server.set_proxy_request("module:socks5")) return false;
    auto port=server.start(0,relay::Inbound::request,workers);
    if (!port) return false;
    std::atomic_bool stop{false};
    std::jthread loop([&] { while (!stop) server.poll(20ms); server.stop(); });
    Fd client(connect_to(*port));
    std::array<std::uint8_t,10> destination{5,1,0,1,127,0,0,1,
        static_cast<std::uint8_t>(target>>8),static_cast<std::uint8_t>(target)};
    bool ok=client.fd>=0 && greet(client.fd) && request(client.fd,destination,0);
    Fd peer(ok ? accept_client(listener.fd) : -1);
    if (peer.fd>=0) timeout(peer.fd);
    std::array<std::uint8_t,1> ping{'x'}, received{};
    ok=ok && peer.fd>=0 && send_all(client.fd,ping) && read_all(peer.fd,received) && received==ping;
    stop=true; loop.join();
    ok = ok && expect_eof(client.fd, "active client") && expect_eof(peer.fd, "active peer");
    auto restarted=server.start(0,relay::Inbound::request,workers);
    if (restarted) server.stop();
    else std::cerr << "active relay restart failed: " << restarted.error().message() << '\n';
    return ok && restarted.has_value();
}

static auto pending_dns_stop(unsigned workers) -> bool {
    Fd upstream(::socket(AF_INET, SOCK_DGRAM, 0));
    sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    socklen_t size = sizeof(address);
    if (upstream.fd < 0 || ::bind(upstream.fd, reinterpret_cast<sockaddr*>(&address), size) != 0 ||
        ::getsockname(upstream.fd, reinterpret_cast<sockaddr*>(&address), &size) != 0) return false;
    relay::DnsRouting routing;
    routing.strategy = relay::DnsStrategy::ipv4_only;
    auto& resolver = routing.servers.emplace_back();
    resolver.address = {127, 0, 0, 1};
    resolver.port = ntohs(address.sin_port);
    relay::Server server;
    if (!server.set_dns_routing(std::move(routing))) return false;
    if (!server.set_proxy_request("module:socks5")) return false;
    auto port = server.start(0, relay::Inbound::request, workers);
    if (!port) return false;
    std::atomic_bool stop{false};
    std::jthread loop([&] { while (!stop) server.poll(20ms); server.stop(); });
    Fd client(connect_to(*port));
    std::array<std::uint8_t, 23> request{5, 1, 0, 3, 16,
        'n','e','x','u','s','-','d','e','l','a','y','.','t','e','s','t', 0, 80};
    // Leave the query unanswered while another client connects and the relay stops.
    bool ok = client.fd >= 0 && greet(client.fd) && send_all(client.fd, request) &&
              wait_ready(upstream.fd, POLLIN, Clock::now() + 3s);
    Fd concurrent(connect_to(*port));
    ok = ok && concurrent.fd >= 0 && greet(concurrent.fd);
    stop = true;
    loop.join();
    return ok && expect_eof(client.fd, "pending DNS") && expect_eof(concurrent.fd, "concurrent client");
}

int main(int argc, char** argv) {
    unsigned workers=argc==2 ? static_cast<unsigned>(std::stoul(argv[1])) : 1;
    relay::Server server;
    if (!server.set_proxy_request("module:socks5")) return 1;
    auto port = server.start(0, relay::Inbound::request);
    if (!port) { std::cerr << "proxy start failed: " << port.error() << '\n'; return 1; }
    std::atomic_bool stop{false};
    std::jthread loop([&] { while (!stop) server.poll(20ms); server.stop(); });
    auto check = [](bool value, char const* label) { if (!value) std::cerr << label << " failed\n"; return value; };
    bool ok = check(failures(*port), "failures") && check(transfer(*port), "IPv4 transfer") && check(transfer(*port, true), "DNS transfer") && check(transfer_ipv6(*port), "IPv6 transfer");
    Fd stalled(connect_to(*port));
    std::array<std::uint8_t, 1> partial{5};
    ok = ok && check(stalled.fd >= 0, "stalled connect") && check(greet(stalled.fd), "stalled greet") && check(send_all(stalled.fd, partial), "stalled send");
    stop = true;
    loop.join();
    ok = ok && expect_eof(stalled.fd, "stalled client");
    ok = ok && check(policy_test(relay::RuleFormat::kdl), "KDL policy") && check(policy_test(relay::RuleFormat::beve), "BEVE policy") &&
         check(pending_dns_stop(workers), "pending DNS stop") && check(credential_lifecycle(), "credential lifecycle") &&
         check(active_relay_stop(workers), "active relay stop");
    if (!ok) { std::cerr << "proxy end-to-end test failed\n"; return 1; }
    std::cout << "SOCKS5 direct TCP, DNS, block rules, pipelining, half-close and stop passed\n";
}
