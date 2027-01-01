#pragma once
#include "protocol/snell_records.hpp"

namespace io = ::corosio;
namespace fs = std::filesystem;
using Clock = std::chrono::steady_clock;
using namespace std::chrono_literals;

namespace {
    auto require(bool ok, std::string_view msg) -> void {
        if (!ok) { std::println(std::cerr, "FAIL: {}", msg); std::exit(1); }
    }
    struct TempDir {
        fs::path path;
        ~TempDir() { if (!path.empty()) { std::error_code ec; fs::remove_all(path, ec); } }
    };
    auto make_temp_dir(std::string_view prefix) -> TempDir {
        auto dir = fs::temp_directory_path() / (std::string(prefix) + "-" + std::to_string(Clock::now().time_since_epoch().count()));
        fs::create_directories(dir);
        return TempDir{dir};
    }
    auto write_private(fs::path const& file, std::string_view content) -> void {
        { std::ofstream out(file, std::ios::binary | std::ios::trunc); require(bool(out), "open secret"); out.write(content.data(), static_cast<std::streamsize>(content.size())); }
        std::error_code ec; fs::permissions(file, fs::perms::owner_read | fs::perms::owner_write, fs::perm_options::replace, ec);
        require(!ec, "chmod 0600");
    }
    auto make_cert(fs::path const& cert, fs::path const& key, std::string_view cn, std::string_view san) -> void {
        auto cmd = std::format("openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout '{}' -out '{}' -subj '/CN={}' -addext 'subjectAltName={}' -days 1 >/dev/null 2>&1", key.string(), cert.string(), cn, san);
        require(std::system(cmd.c_str()) == 0, "openssl cert");
        std::error_code ec; fs::permissions(key, fs::perms::owner_read | fs::perms::owner_write, fs::perm_options::replace, ec);
        require(!ec, "chmod key");
    }
    auto read_bytes(fs::path const& file) -> crypto::Bytes { std::ifstream f(file, std::ios::binary); return {std::istreambuf_iterator<char>(f), {}}; }
    auto now_ms() noexcept -> std::uint64_t { return static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now().time_since_epoch()).count()); }

    auto open_tcp_listener(io::tcp_acceptor& acc) -> std::uint16_t {
        require(!acc.open(io::family::v4) && !acc.bind(io::endpoint(io::ipv4_address::loopback(), 0)) && !acc.listen(32), "tcp listen");
        return acc.local_endpoint().port();
    }
    auto open_udp_listener(io::udp_socket& udp) -> std::uint16_t {
        require(!udp.open(io::family::v4) && !udp.bind(io::endpoint(io::ipv4_address::loopback(), 0)), "udp bind");
        return udp.local_endpoint().port();
    }
    auto write_all(io::tcp_socket& sock, std::span<std::uint8_t const> data, Clock::time_point dl) -> capy::task<bool> {
        for (std::size_t off = 0; off < data.size();) {
            auto [ec, n] = co_await io::timeout(sock.write_some(capy::const_buffer(data.data() + off, data.size() - off)), dl);
            if (ec || !n) co_return false;
            off += n;
        }
        co_return true;
    }
    auto read_exact(io::tcp_socket& sock, std::span<std::uint8_t> out, Clock::time_point dl) -> capy::task<bool> {
        for (std::size_t off = 0; off < out.size();) {
            auto [ec, n] = co_await io::timeout(sock.read_some(capy::mutable_buffer(out.data() + off, out.size() - off)), dl);
            if (ec || !n) co_return false;
            off += n;
        }
        co_return true;
    }
    auto socks5_handshake(io::tcp_socket& sock, std::uint16_t socks_port, std::uint8_t cmd, std::uint16_t dst_port,
                          std::array<std::uint8_t, 10>& resp, Clock::time_point dl) -> capy::task<bool> {
        if (sock.open(io::family::v4)) co_return false;
        auto [ce] = co_await io::timeout(sock.connect(io::endpoint(io::ipv4_address::loopback(), socks_port)), dl);
        if (ce) co_return false;
        std::array<std::uint8_t, 3> greet{5, 1, 0}; std::array<std::uint8_t, 2> gresp{};
        if (!co_await write_all(sock, greet, dl) || !co_await read_exact(sock, gresp, dl) || gresp[0] != 5 || gresp[1] != 0) co_return false;
        std::array<std::uint8_t, 10> req{5, cmd, 0, 1,
            static_cast<std::uint8_t>(cmd == 1 ? 127 : 0), 0, 0, static_cast<std::uint8_t>(cmd == 1 ? 1 : 0),
            static_cast<std::uint8_t>(dst_port >> 8), static_cast<std::uint8_t>(dst_port & 0xff)};
        if (!co_await write_all(sock, req, dl) || !co_await read_exact(sock, resp, dl) || resp[0] != 5 || resp[1] != 0) co_return false;
        co_return true;
    }
    auto socks5_tcp_echo(io::io_context& ctx, std::uint16_t socks_port, std::uint16_t dst_port,
                         std::string_view payload, std::string& reply_out) -> capy::task<bool> {
        auto dl = Clock::now() + 5s;
        io::tcp_socket sock(ctx); std::array<std::uint8_t, 10> resp{};
        if (!co_await socks5_handshake(sock, socks_port, 1, dst_port, resp, dl)) { sock.close(); co_return false; }
        if (!co_await write_all(sock, {reinterpret_cast<std::uint8_t const*>(payload.data()), payload.size()}, dl)) { sock.close(); co_return false; }
        (void)sock.shutdown(io::shutdown_send);
        reply_out.clear(); std::array<char, 2048> buf{};
        for (;;) {
            auto [re, n] = co_await io::timeout(sock.read_some(capy::mutable_buffer(buf.data(), buf.size())), dl);
            if (n) reply_out.append(buf.data(), n);
            if (re) { if (capy::is_eof(re)) break; sock.close(); co_return false; }
            if (!n) break;
        }
        sock.close();
        co_return true;
    }
    auto socks5_udp_echo(io::io_context& ctx, std::uint16_t socks_port, std::uint16_t dst_port,
                         std::string_view payload, std::string& reply_out) -> capy::task<bool> {
        auto dl = Clock::now() + 5s;
        io::tcp_socket ctrl(ctx); std::array<std::uint8_t, 10> resp{};
        if (!co_await socks5_handshake(ctrl, socks_port, 3, 0, resp, dl) || resp[3] != 1) { ctrl.close(); co_return false; }
        auto const relay_port = static_cast<std::uint16_t>((std::uint16_t(resp[8]) << 8) | resp[9]);
        io::udp_socket udp(ctx);
        if (udp.open(io::family::v4) || udp.bind(io::endpoint(io::ipv4_address::loopback(), 0))) { ctrl.close(); co_return false; }
        std::vector<std::uint8_t> dgram{0, 0, 0, 1, 127, 0, 0, 1, static_cast<std::uint8_t>(dst_port >> 8), static_cast<std::uint8_t>(dst_port & 0xff)};
        dgram.insert(dgram.end(), payload.begin(), payload.end());
        auto [se, sn] = co_await io::timeout(udp.send_to(capy::const_buffer(dgram.data(), dgram.size()), io::endpoint(io::ipv4_address::loopback(), relay_port)), dl);
        if (se || sn != dgram.size()) { udp.close(); ctrl.close(); co_return false; }
        std::vector<std::uint8_t> rx(payload.size() + 256); io::endpoint from;
        auto [re, rn] = co_await io::timeout(udp.recv_from(capy::mutable_buffer(rx.data(), rx.size()), from), dl);
        udp.close(); ctrl.close();
        if (re || rn < 10 || rx[3] != 1) co_return false;
        reply_out.assign(reinterpret_cast<char const*>(rx.data() + 10), rn - 10);
        co_return true;
    }
    auto serve_tcp_echo(io::tcp_acceptor& acc, int count) -> capy::task<> {
        for (int i = 0; i < count; ++i) {
            auto [ec, peer] = co_await acc.accept();
            if (ec) break;
            std::array<char, 4096> buf{}; std::string received;
            for (;;) {
                auto [re, n] = co_await peer.read_some(capy::mutable_buffer(buf.data(), buf.size()));
                if (n) received.append(buf.data(), n);
                if (re || !n) break;
            }
            for (std::size_t off = 0; off < received.size();) {
                auto [we, wn] = co_await peer.write_some(capy::const_buffer(received.data() + off, received.size() - off));
                if (we || !wn) break;
                off += wn;
            }
            (void)peer.shutdown(io::shutdown_send); peer.close();
        }
        acc.close();
    }
    auto serve_udp_echo(io::udp_socket& udp, int count) -> capy::task<> {
        std::vector<std::uint8_t> buf(65536);
        for (int i = 0; i < count; ++i) {
            io::endpoint peer;
            auto [re, n] = co_await udp.recv_from(capy::mutable_buffer(buf.data(), buf.size()), peer);
            if (re || !n) break;
            (void)co_await udp.send_to(capy::const_buffer(buf.data(), n), peer);
        }
        udp.close();
    }
    auto pump_one_way(io::tcp_socket& src, io::tcp_socket& dst) -> capy::task<capy::results<>> {
        std::array<std::uint8_t, 4096> buf{};
        for (;;) {
            auto [re, n] = co_await src.read_some(capy::mutable_buffer(buf.data(), buf.size()));
            for (std::size_t off = 0; off < n;) {
                auto [we, wn] = co_await dst.write_some(capy::const_buffer(buf.data() + off, n - off));
                if (we || !wn) co_return capy::results<>{};
                off += wn;
            }
            if (re || !n) break;
        }
        (void)dst.shutdown(io::shutdown_send);
        co_return capy::results<>{};
    }
    auto serve_counting_forwarder(io::io_context& ctx, io::tcp_acceptor& acc, std::uint16_t dst_port, int& count) -> capy::task<> {
        for (;;) {
            auto [ec, client] = co_await acc.accept();
            if (ec) break;
            ++count;
            auto bridge = [](io::io_context& io_ctx, std::uint16_t upstream, io::tcp_socket c) -> capy::task<> {
                io::tcp_socket up(io_ctx);
                if (!up.open(io::family::v4)) {
                    auto [ce] = co_await up.connect(io::endpoint(io::ipv4_address::loopback(), upstream));
                    if (!ce) (void)co_await capy::when_all(pump_one_way(c, up), pump_one_way(up, c));
                }
                c.close(); up.close();
            };
            capy::run_async(ctx.get_executor(), [] {}, [](std::exception_ptr) noexcept {})(bridge(ctx, dst_port, std::move(client)));
        }
    }
    auto drive_until(io::io_context& ctx, bool const& done, int max_ticks = 600) -> void {
        for (int i = 0; i < max_ticks && !done; ++i) (void)ctx.run_for(10ms);
        require(done, "async loopback test timed out");
    }

    auto spec(fs::path const& psk, unsigned version, std::string_view extra = {}) -> config::PluginSpec {
        auto block = std::format("version {}; psk-file {:?}; {}", version, psk.generic_string(), extra);
        return {.library = "builtin:snell",
                .structured_options = config::PluginSpec::parse_options(block).value()};
    }

    auto proxy(std::uint16_t port, config::PluginSpec spec) -> config::TcpProxyOutbound {
        config::TcpProxyOutbound result;
        result.protocol = config::TcpProxyProtocol::plugin;
        result.udp = true;
        result.plugin = std::move(spec);
        result.host = "127.0.0.1";
        result.port = port;
        return result;
    }

    auto configure(relay::Server& server, config::TcpProxyOutbound outbound) -> void {
        auto slot = server.add_tcp_proxy(outbound);
        if (!slot) require(false, slot.error());
        require(server.set_indexed_routes({}, *slot).has_value(), "set route to Snell plugin");
    }

    auto raw_response(io::io_context& ctx, std::uint16_t port, snell_test::Source const& source,
                      snell_test::View wire, std::optional<std::uint8_t> expected) -> capy::task<> {
        auto dl = Clock::now() + 3s;
        io::tcp_socket socket(ctx);
        require(!socket.open(io::family::v4), "open raw socket");
        auto [ec] = co_await io::timeout(socket.connect(io::endpoint(io::ipv4_address::loopback(), port)), dl);
        require(!ec && co_await write_all(socket, wire, dl), "write complete encrypted request");
        snell::Reader reader(source.cfg);
        std::array<std::uint8_t, 256> buf;
        for (;;) {
            auto [error, n] = co_await io::timeout(socket.read_some(capy::mutable_buffer(buf.data(), buf.size())), dl);
            if (!n) {
                require(!expected && !capy::is_timeout(error), "rejected request closed without a reply");
                break;
            }
            require(expected.has_value(), "rejected request must not leak response bytes");
            snell_test::View data(buf.data(), n);
            auto result = reader.next(data);
            require(result.has_value(), "valid encrypted response");
            if (*result) {
                auto reply = **result;
                require(reply.size() == 1 && reply.front() == *expected && data.empty(), "exact ACK or PONG");
                break;
            }
            require(!error, "truncated encrypted response");
        }
        socket.close();
    }

    // Open more logical streams than the idle budget. Hold every upload
    // open while acquiring the next so no lease can be reused prematurely.
    auto concurrent_streams(io::io_context& ctx, relay::Server& client, std::uint16_t socks,
                            std::uint16_t port, bool reset) -> capy::task<> {
        auto dl = Clock::now() + 5s;
        std::vector<io::tcp_socket> streams;
        streams.reserve(11);
        for (std::uint8_t byte = 0; byte < 11; ++byte) {
            auto& stream = streams.emplace_back(ctx);
            std::array<std::uint8_t, 10> response;
            require(co_await socks5_handshake(stream, socks, 1, port, response, dl) &&
                    co_await write_all(stream, {&byte, 1}, dl), "acquire concurrent lease");
        }
        if (reset) {
            client.request_network_change({{}, std::make_shared<platform::network::Snapshot>()});
            (void)client.prepare_poll();
        }
        for (auto& stream : streams) (void)stream.shutdown(io::shutdown_send);
        std::uint8_t expected = 0;
        for (auto& stream : streams) {
            std::array<std::uint8_t, 1> echo;
            require(co_await read_exact(stream, echo, dl) && echo[0] == expected++, "active lease drains after reset");
            auto [ec, n] = co_await io::timeout(stream.read_some(capy::mutable_buffer(echo.data(), 1)), dl);
            require(!n && (!ec || capy::is_eof(ec)), "logical EOF");
            stream.close();
        }
    }
}
