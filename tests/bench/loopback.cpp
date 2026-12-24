// Linux loopback load generator. The Python supervisor owns the asynchronous deadline.
// Each lane has its own destination so concurrent SOCKS connections cannot be mispaired.
#include <algorithm>
#include <barrier>
#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <memory>
#include <random>
#include <span>
#include <string>
#include <thread>
#include <vector>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

namespace {
using Bytes = std::span<unsigned char>;
using Ns = std::int64_t;
constexpr int mib = 1 << 20;

[[noreturn]] void fail(char const* message, int error = 0) {
    std::fprintf(stderr, "%s%s%s\n", message, error ? ": " : "", error ? std::strerror(error) : "");
    // A failed lane cannot arrive at the next barrier. Discard the entire run.
    std::_Exit(1);
}

int checked(int rc, char const* operation) {
    if (rc < 0) fail(operation, errno);
    return rc;
}

Ns now(clockid_t id = CLOCK_MONOTONIC) {
    timespec ts{};
    checked(clock_gettime(id, &ts), "clock_gettime");
    return ts.tv_sec * 1'000'000'000LL + ts.tv_nsec;
}

struct Socket {
    int fd;
    explicit Socket(int sock = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0)) : fd(checked(sock, "socket")) {
        int on = 1;
        checked(setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &on, sizeof(on)), "TCP_NODELAY");
    }
    Socket(Socket const&) = delete;
    Socket& operator=(Socket const&) = delete;
    ~Socket() { close(fd); }

    void transfer(Bytes bytes, bool send_data) const {
        while (!bytes.empty()) {
            auto n = send_data ? send(fd, bytes.data(), bytes.size(), MSG_NOSIGNAL)
                               : recv(fd, bytes.data(), bytes.size(), 0);
            if (n < 0 && errno == EINTR) continue;
            if (n < 0) fail(send_data ? "send" : "recv", errno);
            if (!n) fail("unexpected EOF");
            bytes = bytes.subspan(n);
        }
    }
};

struct Destination {
    Socket listener;
    sockaddr_in addr{};
    Destination() {
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        auto* address = reinterpret_cast<sockaddr*>(&addr);
        checked(bind(listener.fd, address, sizeof(addr)), "bind");
        checked(listen(listener.fd, 8), "listen");
        socklen_t size = sizeof(addr);
        checked(getsockname(listener.fd, address, &size), "getsockname");
    }

    int open(Socket const& client, int proxy) const {
        auto endpoint = addr;
        if (proxy) endpoint.sin_port = htons(proxy);
        checked(connect(client.fd, reinterpret_cast<sockaddr*>(&endpoint), sizeof(endpoint)), "connect");
        if (proxy) {
            unsigned char greeting[]{5, 1, 0};
            unsigned char reply[10]{};
            client.transfer(greeting, true);
            client.transfer(Bytes(reply).first(2), false);
            if (reply[0] != 5 || reply[1]) fail("SOCKS greeting rejected");
            unsigned char request[10]{5, 1, 0, 1, 127, 0, 0, 1};
            std::memcpy(request + 8, &addr.sin_port, 2);
            client.transfer(request, true);
            client.transfer(reply, false);
            if (reply[0] != 5 || reply[1] || reply[2] || reply[3] != 1) {
                std::fprintf(stderr, "SOCKS CONNECT failed, destination 127.0.0.1:%u, "
                                    "version=%u status=%u reserved=%u address_type=%u\n",
                             unsigned(ntohs(addr.sin_port)), unsigned(reply[0]), unsigned(reply[1]),
                             unsigned(reply[2]), unsigned(reply[3]));
                std::_Exit(1);
            }
        }
        unsigned char marker[]{0x5a};
        client.transfer(marker, true);
        return checked(accept4(listener.fd, nullptr, nullptr, SOCK_CLOEXEC), "accept");
    }
};

struct Flow {
    Socket client;
    Socket peer;
    Flow(Destination const& dst, int proxy) : peer(dst.open(client, proxy)) {
        unsigned char byte[1]{};
        peer.transfer(byte, false);
        if (byte[0] != 0x5a) fail("bad upload marker");
        byte[0] = 0xa5;
        peer.transfer(byte, true);
        client.transfer(byte, false);
        if (byte[0] != 0xa5) fail("bad download marker");
    }
};

// Record the interval between barrier completions. Process clocks include all
// Nexus workers and exclude the generator, startup, warmup and socket teardown.
struct Measure {
    std::vector<clockid_t> clocks;
    std::vector<Ns> cpu;
    Ns elapsed = 0;
    explicit Measure(std::span<char*> pids) {
        for (auto pid : pids) {
            clockid_t id;
            if (int rc = clock_getcpuclockid(std::stoi(pid), &id)) fail("process clock", rc);
            clocks.push_back(id);
        }
        cpu.resize(clocks.size());
    }
    template<class Work>
    void run(int workers, Work work) {
        bool started = false;
        std::barrier gate(workers, [&]() noexcept {
            if (started) elapsed = now() - elapsed;
            for (std::size_t i = 0; i < clocks.size(); ++i)
                cpu[i] = now(clocks[i]) - cpu[i];
            if (!started) elapsed = now();
            started = true;
        });
        std::vector<std::jthread> threads;
        for (int i = 0; i < workers; ++i)
            threads.emplace_back([&, i] { work(i, gate); });
    }
    void print(char const* kind, int lanes, Ns count, Ns p50 = 0, Ns p95 = 0, Ns p99 = 0) const {
        std::cout << kind << ' ' << lanes << ' ' << count << ' ' << elapsed << ' ' << p50 << ' ' << p95 << ' ' << p99;
        for (auto time : cpu) std::cout << ' ' << time;
        std::cout << '\n';
    }
};

void throughput(int proxy, int lanes, int volume, bool download, std::span<char*> pids) {
    Measure measure(pids);
    std::vector<Destination> targets(lanes);
    std::vector<std::unique_ptr<Flow>> flows;
    for (auto& dst : targets) flows.push_back(std::make_unique<Flow>(dst, proxy));
    measure.run(lanes * 2, [&](int i, auto& gate) {
        auto& flow = *flows[i / 2];
        bool sending = i % 2 == 0;
        auto& socket = sending != download ? flow.client : flow.peer;
        std::mt19937 rng(1234 + i / 2 + (download ? lanes : 0));
        // Keep the verification window cache-resident, including at eight lanes.
        constexpr int chunk = 64 * 1024;
        std::vector<unsigned char> pattern(chunk), buffer(chunk);
        std::generate(pattern.begin(), pattern.end(), [&] { return static_cast<unsigned char>(rng()); });
        auto block = [&](Ns sequence) {
            std::memcpy(pattern.data(), &sequence, sizeof(sequence));
            socket.transfer(sending ? pattern : buffer, sending);
            if (!sending && pattern != buffer) fail("bad stream payload");
        };
        for (int n = -mib / chunk; n < 0; ++n) block(n);
        gate.arrive_and_wait();
        for (Ns n = 0; n < Ns(volume / lanes) * mib / chunk; ++n) block(n);
        gate.arrive_and_wait();
    });
    measure.print(download ? "download" : "upload", lanes, Ns(volume) * mib);
}

void connections(int proxy, int lanes, int count, std::span<char*> pids) {
    Measure measure(pids);
    std::vector<Ns> latency(count);
    measure.run(lanes, [&](int i, auto& gate) {
        Destination dst;
        { Flow warmup(dst, proxy); }
        gate.arrive_and_wait();
        for (int n = i; n < count; n += lanes) {
            auto start = now();
            Flow flow(dst, proxy);
            latency[n] = now() - start;
        }
        gate.arrive_and_wait();
    });
    std::sort(latency.begin(), latency.end());
    measure.print("connections", lanes, count, latency[(count - 1) / 2], latency[(95 * count - 1) / 100],
                  latency[(99 * count - 1) / 100]);
}
} // namespace

int main(int argc, char** argv) {
    if (argc < 4 || argc > 6) fail("usage: loopback SOCKS_PORT_OR_ZERO TOTAL_MIB CONNECTIONS [CLIENT_PID [SERVER_PID]]");
    int proxy = std::stoi(argv[1]), volume = std::stoi(argv[2]), count = std::stoi(argv[3]);
    if (proxy < 0 || proxy > 65535 || volume < 8 || volume % 8 || (count != 0 && count < 32) || count > 1000000)
        fail("invalid load parameters");
    std::span<char*> pids(argv + 4, argc - 4);
    auto const* mode = std::getenv("NEXUS_BENCH_SEQUENCE");
    if (!mode || !std::strcmp(mode, "full")) {
        throughput(proxy, 1, volume, false, pids);
        throughput(proxy, 1, volume, true, pids);
    } else if (std::strcmp(mode, "duplex8") && std::strcmp(mode, "download8")) {
        fail("invalid sequence");
    }
    if (!mode || std::strcmp(mode, "download8")) throughput(proxy, 8, volume, false, pids);
    throughput(proxy, 8, volume, true, pids);
    if (count) connections(proxy, 32, count, pids);
}
