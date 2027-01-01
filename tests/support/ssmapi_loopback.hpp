#pragma once

namespace {
    struct Fd {
        int fd = -1;
        Fd() = default;
        explicit Fd(int f) noexcept : fd(f) {}
        ~Fd() { if (fd >= 0) ::close(fd); }
        Fd(Fd const&) = delete;
        auto operator=(Fd const&) -> Fd& = delete;
    };

    auto wait_readable(int fd, std::chrono::steady_clock::time_point dl) -> int {
        for (;;) {
            auto now = std::chrono::steady_clock::now();
            if (now >= dl) { errno = EAGAIN; return 0; }
            auto rem = std::chrono::duration_cast<std::chrono::milliseconds>(dl - now).count();
            pollfd pfd{fd, POLLIN, 0};
            int r = ::poll(&pfd, 1, static_cast<int>(std::clamp<long long>(rem, 1, 1000)));
            if (r < 0 && errno == EINTR) continue;
            return r;
        }
    }

    auto recv_exact(int fd, void* dst, std::size_t n, std::chrono::milliseconds to = 1000ms) -> ssize_t {
        auto* out = static_cast<std::uint8_t*>(dst);
        auto dl = std::chrono::steady_clock::now() + to;
        for (std::size_t got = 0; got < n; ) {
            if (wait_readable(fd, dl) <= 0) return -1;
            auto r = ::recv(fd, out + got, n - got, MSG_DONTWAIT);
            if (r < 0) { if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) continue; return -1; }
            if (r == 0) return 0;
            got += static_cast<std::size_t>(r);
        }
        return static_cast<ssize_t>(n);
    }

    auto recv_dgram_retry(int fd, void* dst, std::size_t cap, std::chrono::milliseconds to = 400ms) -> ssize_t {
        auto dl = std::chrono::steady_clock::now() + to;
        for (;;) {
            if (wait_readable(fd, dl) <= 0) return -1;
            auto r = ::recv(fd, dst, cap, MSG_DONTWAIT);
            if (r < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)) continue;
            return r;
        }
    }

    auto echo_session(corosio::tcp_socket sock) -> capy::task<> {
        std::array<char, 128> b{};
        for (;;) {
            auto [re, n] = co_await sock.read_some(capy::mutable_buffer(b.data(), b.size()));
            if (re || !n) co_return;
            for (std::size_t sent = 0; sent < n;) {
                auto [we, k] = co_await sock.write_some(capy::const_buffer(b.data() + sent, n - sent));
                if (we || !k) co_return;
                sent += k;
            }
        }
    }

    auto echo_accept_loop(corosio::io_context& ctx, corosio::tcp_acceptor& acc, std::atomic<bool>& stop) -> capy::task<> {
        while (!stop) {
            auto [ec, s] = co_await acc.accept();
            if (ec) break;
            capy::run_async(ctx.get_executor())(echo_session(std::move(s)));
        }
    }

    auto ss_tcp_client_task(corosio::io_context& ctx, std::uint16_t ss_port, std::uint16_t echo_port,
        relay::plugin::Profile const& profile, std::string_view msg, bool& ok) -> capy::task<> {
        corosio::tcp_socket s(ctx);
        if (s.open()) co_return;
        auto dl = std::chrono::steady_clock::now() + 2s;
        auto [ce] = co_await corosio::timeout(s.connect({corosio::ipv4_address::loopback(), ss_port}), dl);
        if (ce) co_return;
        net::SocketByteStream carrier(s);
        relay::plugin::Stream stream(profile, carrier);
        if (!co_await stream.connect({corosio::ipv4_address::loopback(), echo_port}, {}, false, dl, {})) co_return;
        auto payload = std::span(reinterpret_cast<std::uint8_t const*>(msg.data()), msg.size());
        if (!co_await stream.send(payload, dl)) co_return;
        std::vector<std::uint8_t> response(msg.size());
        for (std::size_t offset = 0; offset < response.size();) {
            auto n = co_await stream.read(std::span(response).subspan(offset), dl);
            if (!n || !*n || *n > response.size() - offset) co_return;
            offset += *n;
        }
        ok = std::ranges::equal(response, payload);
    }

    auto await_counters(auto&& http, std::size_t bytes, unsigned packets) -> void {
        auto deadline = std::chrono::steady_clock::now() + 2s;
        auto expected = std::format(R"("uplinkBytes":{},"downlinkBytes":{},"uplinkPackets":{},"downlinkPackets":{},)",
            bytes, bytes, packets, packets);
        do {
            auto reply = http("GET", "/ssmapi/users/alice");
            require(reply.contains("200 OK") && !reply.contains("uPSK"), "SSMAPI account query redacts the credential");
            if (reply.contains(expected)) return;
            std::this_thread::sleep_for(1ms);
        } while (std::chrono::steady_clock::now() < deadline);
        require(false, "SSMAPI charges each delivered byte and packet once");
    }

    auto alloc_udp_port() -> std::uint16_t {
        Fd f(::socket(AF_INET, SOCK_DGRAM, 0));
        require(f.fd >= 0, "udp socket");
        sockaddr_in addr{.sin_family = AF_INET, .sin_port = 0, .sin_addr = {htonl(INADDR_LOOPBACK)}};
        require(::bind(f.fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0, "udp bind");
        socklen_t len = sizeof(addr);
        require(::getsockname(f.fd, reinterpret_cast<sockaddr*>(&addr), &len) == 0, "udp getsockname");
        return ntohs(addr.sin_port);
    }
}
