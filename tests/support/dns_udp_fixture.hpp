#pragma once

// Local DNS peers, loopback port selection and isolated cache storage.
namespace {
    struct TempDir {
        fs::path path;
        explicit TempDir(std::string_view tag) {
            static std::atomic<std::uint64_t> seq{0};
            path = fs::temp_directory_path() / (std::string(tag) + "-" +
                std::to_string(static_cast<unsigned long>(::getpid())) + "-" + std::to_string(++seq));
            fs::create_directories(path);
#if !defined(_WIN32)
            ::chmod(path.c_str(), 0700);
#endif
        }
        ~TempDir() { std::error_code ec; fs::remove_all(path, ec); }
    };

    struct SocketFd {
        int fd = -1;
        explicit SocketFd(int v = -1) noexcept : fd(v) {}
        SocketFd(SocketFd&& o) noexcept : fd(std::exchange(o.fd, -1)) {}
        auto operator=(SocketFd&& o) noexcept -> SocketFd& { if (this != &o) { if (fd >= 0) ::close(fd); fd = std::exchange(o.fd, -1); } return *this; }
        ~SocketFd() { if (fd >= 0) ::close(fd); }
        SocketFd(SocketFd const&) = delete;
        auto operator=(SocketFd const&) -> SocketFd& = delete;
    };

    auto open_loopback_udp(std::uint16_t port = 0) -> std::pair<SocketFd, std::uint16_t> {
        int fd = ::socket(AF_INET, SOCK_DGRAM, 0);
        require(fd >= 0, "socket");
        sockaddr_in addr{}; addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        addr.sin_port = htons(port);
        require(::bind(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0, "bind loopback udp");
        socklen_t len = sizeof(addr);
        require(::getsockname(fd, reinterpret_cast<sockaddr*>(&addr), &len) == 0, "getsockname");
        timeval tv{.tv_sec = 2, .tv_usec = 0};
        ::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        return {SocketFd{fd}, ntohs(addr.sin_port)};
    }

    auto make_a_reply(std::span<std::uint8_t const> req, std::array<std::uint8_t, 4> ip, std::uint32_t ttl = 60) -> std::vector<std::uint8_t> {
        auto parsed = dns::parse_query(req);
        require(parsed.has_value(), "parse mock dns query");
        auto wire = dns::make_query(parsed->id, parsed->question);
        require(wire.has_value(), "encode mock dns reply");
        (*wire)[2] = 0x81; (*wire)[3] = 0x80; (*wire)[6] = 0x00; (*wire)[7] = 0x01;
        wire->insert(wire->end(), {
            0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01,
            static_cast<std::uint8_t>(ttl >> 24), static_cast<std::uint8_t>(ttl >> 16),
            static_cast<std::uint8_t>(ttl >> 8), static_cast<std::uint8_t>(ttl),
            0x00, 0x04, ip[0], ip[1], ip[2], ip[3]
        });
        return *wire;
    }

    struct MockDnsServer {
        SocketFd sock;
        std::uint16_t port = 0;
        std::array<std::uint8_t, 4> ip{};
        std::atomic<bool> stop{false};
        std::atomic<unsigned> hits{0};
        std::thread thread;

        explicit MockDnsServer(std::array<std::uint8_t, 4> answer_ip) : ip(answer_ip) {
            auto [s, p] = open_loopback_udp(0);
            sock.fd = std::exchange(s.fd, -1);
            port = p;
            timeval tv{.tv_sec = 0, .tv_usec = 50000};
            ::setsockopt(sock.fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
            thread = std::thread([this] {
                std::array<std::uint8_t, 1500> buf{};
                while (!stop.load(std::memory_order_relaxed)) {
                    sockaddr_in peer{}; socklen_t plen = sizeof(peer);
                    auto n = ::recvfrom(sock.fd, buf.data(), buf.size(), 0, reinterpret_cast<sockaddr*>(&peer), &plen);
                    if (n <= 0) continue;
                    ++hits;
                    auto reply = make_a_reply(std::span(buf.data(), static_cast<std::size_t>(n)), ip, 120);
                    (void)::sendto(sock.fd, reply.data(), reply.size(), 0, reinterpret_cast<sockaddr*>(&peer), plen);
                }
            });
        }
        ~MockDnsServer() { stop.store(true, std::memory_order_relaxed); if (thread.joinable()) thread.join(); }
    };

    auto query_dns_a(std::uint16_t port, std::string_view name, std::uint16_t id) -> std::array<std::uint8_t, 4> {
        auto [c, _] = open_loopback_udp(0);
        auto req = dns::make_query(id, dns::Question{std::string(name), 1, 1});
        require(req.has_value(), "make_query");
        sockaddr_in dst{}; dst.sin_family = AF_INET;
        dst.sin_addr.s_addr = htonl(INADDR_LOOPBACK); dst.sin_port = htons(port);
        require(::sendto(c.fd, req->data(), req->size(), 0, reinterpret_cast<sockaddr*>(&dst), sizeof(dst)) == static_cast<ssize_t>(req->size()), "sendto dns");
        std::array<std::uint8_t, 1500> rx{}; ssize_t n = -1;
        do { n = ::recvfrom(c.fd, rx.data(), rx.size(), 0, nullptr, nullptr); } while (n < 0 && errno == EINTR);
        require(n > 12, "recvfrom dns reply");
        auto parsed = dns::parse_response(std::span(rx.data(), static_cast<std::size_t>(n)), id, dns::Question{std::string(name), 1, 1});
        require(parsed.has_value() && parsed->rcode == 0 && !parsed->records.empty(), "valid dns A reply");
        for (auto const& r : parsed->records) {
            if (r.section == dns::Section::answer && r.type == 1 && r.data_length == 4) {
                std::array<std::uint8_t, 4> out{};
                std::copy_n(parsed->wire.data() + r.data_offset, 4, out.begin());
                return out;
            }
        }
        require(false, "missing A record in reply");
        return {};
    }

    auto make_udp_server(std::string name, std::uint16_t port) -> config::DnsServer {
        config::DnsServer s{}; s.name = std::move(name);
        config::DnsUpstream u{}; u.address = {127, 0, 0, 1}; u.port = port;
        s.upstream = u;
        return s;
    }

    auto make_domain_rule(std::string domain, std::size_t server) -> policy::DnsRule {
        policy::DnsRule r{}; r.domain = std::move(domain); r.server = server;
        return r;
    }

    auto reserve_free_port() -> std::uint16_t {
        // The DNS runtime binds TCP first, then UDP on the same port.
        // An ephemeral UDP port can already be in use by a TCP listener.
        for (int attempt = 0; attempt < 32; ++attempt) {
            auto [probe, port] = open_loopback_udp();
            SocketFd tcp(::socket(AF_INET, SOCK_STREAM, 0));
            require(tcp.fd >= 0, "TCP probe socket");
            sockaddr_in addr{};
            addr.sin_family = AF_INET;
            addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            addr.sin_port = htons(port);
            if (::bind(tcp.fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0) return port;
            require(errno == EADDRINUSE, "TCP probe bind");
        }
        throw std::runtime_error("no free TCP and UDP port");
    }
}
