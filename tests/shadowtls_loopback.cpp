#include "../include/nexus/protocol_keyed.h"
#include "../include/nexus/protocol_secure_stream.h"
import std;
import config;
import net.socket_stream;
import relay;
import relay.plugin;
import plugin.shadowtls.records;
import crypto;
import tls.profiles;
import tls.fingerprint;
import tls.hello;
import tls.server_hello;
import tls.handshake;
import tls.server_keys;
import tls.server_flight;
import tls.server_credential;
import tls.server_handshake_io;
import tls.corosio_server_handshake;
import tls.client_handshake_io;
import tls.corosio_client;
import capy;
import corosio;
#include "support/shadowtls_fixture.hpp"

namespace io = ::corosio;
using namespace std::chrono_literals;
using namespace shadowtls_test;
using Raw = net::SocketByteStream<io::tcp_socket>;
using Clock = std::chrono::steady_clock;

namespace {
    struct TempCertDir {
        std::filesystem::path dir;
        std::string cert_file;
        std::string key_file;
        TempCertDir(std::filesystem::path d, std::string c, std::string k)
            : dir(std::move(d)), cert_file(std::move(c)), key_file(std::move(k)) {}
        TempCertDir(TempCertDir&& o) noexcept
            : dir(std::exchange(o.dir, {})), cert_file(std::move(o.cert_file)), key_file(std::move(o.key_file)) {}
        TempCertDir& operator=(TempCertDir&&) = delete;
        ~TempCertDir() { if (!dir.empty()) { std::error_code ec; std::filesystem::remove_all(dir, ec); } }
    };

    auto make_temp_cert() -> std::optional<TempCertDir> {
        auto dir = std::filesystem::temp_directory_path() /
                   ("nexus-stls-loopback-" + std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
        std::filesystem::create_directories(dir);
        TempCertDir out{dir, (dir / "cert.pem").string(), (dir / "key.pem").string()};
        auto cmd = std::format(
            "openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes "
            "-keyout '{}' -out '{}' -subj /CN=localhost -addext 'subjectAltName=DNS:localhost,IP:127.0.0.1' -days 1 >/dev/null 2>&1",
            out.key_file, out.cert_file);
        if (std::system(cmd.c_str()) != 0) return std::nullopt;
        return out;
    }

    auto as_u8(std::string_view s) noexcept -> std::span<std::uint8_t const> {
        return {reinterpret_cast<std::uint8_t const*>(s.data()), s.size()};
    }

    auto read_bytes(std::string const& path) -> ::crypto::Bytes {
        std::ifstream f(path, std::ios::binary);
        return {std::istreambuf_iterator<char>(f), {}};
    }

    auto now_ms() noexcept -> std::uint64_t {
        return static_cast<std::uint64_t>(
            std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now().time_since_epoch()).count());
    }

    auto read_exact(Raw& raw, std::span<std::uint8_t> out, Clock::time_point until) -> capy::task<bool> {
        while (!out.empty()) {
            auto n = co_await raw.read(out, until);
            if (!n || !*n) co_return false;
            out = out.subspan(*n);
        }
        co_return true;
    }

    auto next_handshake(Raw& raw, Clock::time_point until) -> capy::task<st::Buffer> {
        for (;;) {
            std::array<std::uint8_t, 5> header;
            if (!(co_await read_exact(raw, header, until))) co_return st::Buffer{};
            auto size = static_cast<unsigned>(header[3]) * 256 + header[4];
            if (!size || size > 16384) co_return st::Buffer{};
            st::Buffer payload(size);
            if (!(co_await read_exact(raw, payload, until))) co_return st::Buffer{};
            if (header.front() == st::handshake) co_return payload;
            if (header.front() != 20) co_return st::Buffer{};
        }
    }

    auto hello_retry(Raw& raw, tls::ServerCredential const& credential) -> capy::task<bool> {
        auto deadline = Clock::now() + 4s;
        auto ch1 = co_await next_handshake(raw, deadline);
        if (ch1.size() < 5 || ch1.front() != 1) co_return false;
        auto hello = tls::ClientHello::parse(std::span(ch1).subspan(4), 65535);
        if (!hello) co_return false;
        tls::ServerHello retry{};
        retry.random = {
            0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
            0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
        };
        retry.session_id_echo = hello->session_id;
        retry.cipher_suite = 0x1301;
        retry.extensions = {{43, {3, 4}}, {51, {0x00, 0x17}}}; // Request secp256r1.
        auto encoded = retry.encode();
        if (!encoded) co_return false;
        auto hrr = tls::HandshakeDecoder::encode(2, *encoded, 65535);
        if (!hrr || !(co_await raw.send(wrap(*hrr), deadline))) co_return false;
        auto ch2 = co_await next_handshake(raw, deadline);
        if (ch2.size() < 5 || ch2.front() != 1) co_return false;
        auto secrets = tls::make_server_secrets(ch2, credential.signature_schemes(), ch1, *hrr,
            tls::PeerSignaturePolicy::require_offered, {}, tls::HandshakeTransport::tcp);
        if (!secrets) co_return false;
        auto keys = tls::server_record_keys(std::move(*secrets));
        if (!keys) co_return false;
        auto sh = wrap(keys->server_hello);
        auto flight = tls::ServerFlight::create(std::move(*keys), credential, as_u8("h2"));
        if (!flight || !(co_await raw.send(sh, deadline))) co_return false;
        for (auto const& wire : flight->records())
            if (!(co_await raw.send(wire, deadline))) co_return false;
        co_return true;
    }
}

auto main() -> int {
    auto tmp = make_temp_cert();
    if (!tmp) return 1;
    auto cert = read_bytes(tmp->cert_file);
    auto key = read_bytes(tmp->key_file);
    auto cred = tls::ServerCredential::create_file_contents(cert, key);
    ::crypto::cleanse(key);
    if (!cred) return 2;
    auto file = (tmp->dir / "password").string();
    constexpr std::string_view password = "shadowtls-secret";
    std::ofstream(file) << password << '\n';

    io::io_context ctx;
    io::tcp_acceptor cover(ctx), target(ctx);
    auto local = [](std::uint16_t port) { return io::endpoint(io::ipv4_address::loopback(), port); };
    if (cover.open() || cover.bind(local(0)) || cover.listen()) return 3;
    if (target.open() || target.bind(local(0)) || target.listen()) return 4;
    auto target_port = target.local_endpoint().port();
    relay::plugin::ListenerResources listeners;
    relay::Server server(ctx);
    auto listener = server.set_plugin(inbound(file, cover.local_endpoint().port(), target_port), &listeners);
    if (!listener) {
        std::println("ShadowTLS inbound failed with {}", listener.error());
        return 5;
    }
    auto port = server.start(0, relay::Inbound::plugin, 1, false, std::array<std::uint8_t, 16>{127, 0, 0, 1});
    if (!port) return 6;
    config::TcpProxyTls settings{.server_name = "localhost", .ca_file = tmp->cert_file,
                                 .fingerprint = config::TlsFingerprint::chrome, .alpn = {"h2"}};
    auto client = relay::plugin::load(outbound(file), false, false, true, &settings);
    if (!client) {
        std::println("ShadowTLS outbound failed with {}", client.error());
        return 7;
    }

    bool malformed_sent = false, retry_completed = false;
    auto serve_cover = [&]() -> capy::task<> {
        for (auto round : {1, 2, 3, 4}) {
            auto [ec, sock] = co_await cover.accept();
            if (ec) co_return;
            Raw raw(sock);
            if (round <= 2) {
                auto copy = cred->clone();
                if (!copy) co_return;
                auto hs = tls::ServerHandshakeIo::create(std::move(*copy), now_ms(), now_ms() + 5000);
                if (!hs || !(co_await tls::detail::server_handshake(sock, *hs))) co_return;
            } else if (round == 3) {
                auto until = Clock::now() + 2s;
                auto hello = co_await next_handshake(raw, until);
                if (hello.empty() || hello.front() != 1) co_return;
                st::Random random;
                std::iota(random.begin(), random.end(), 0x30);
                auto response = make_server_hello(random, true);
                response.insert(response.end(), {st::application, 3, 3, 0x7f, 0xff, 0});
                malformed_sent = co_await raw.send(response, until);
                if (!malformed_sent) co_return;
            } else {
                retry_completed = co_await hello_retry(raw, *cred);
                if (!retry_completed) co_return;
            }
            std::array<std::uint8_t, 512> hold{};
            auto until = Clock::now() + 2s;
            while (true) {
                auto n = co_await raw.read(hold, until);
                if (!n || !*n) break;
            }
            sock.close();
        }
    };
    int echoed = 0;
    auto serve_target = [&]() -> capy::task<> {
        while (echoed != 2) {
            auto [ec, sock] = co_await target.accept();
            if (ec) co_return;
            auto until = Clock::now() + 4s;
            Raw raw(sock);
            std::array<std::uint8_t, 256> buf;
            for (;;) {
                auto n = co_await raw.read(buf, until);
                if (!n) co_return;
                if (!*n) break;
                if (!(co_await raw.send(std::span(buf).first(*n), until))) co_return;
            }
            if (!(co_await raw.close_output(until))) co_return;
            ++echoed;
        }
    };

    auto authenticated = [&](std::string_view message) -> capy::task<int> {
        auto until = Clock::now() + 5s;
        io::tcp_socket sock(ctx);
        if (sock.open()) co_return 11;
        auto [ec] = co_await io::timeout(sock.connect(local(*port)), until);
        if (ec) co_return 12;
        Raw raw(sock);
        relay::plugin::Stream stream(**client, raw);
        if (!(co_await stream.connect(local(target_port), {}, false, until, {}))) co_return 13;
        if (!(co_await stream.send(as_u8(message), until))) co_return 14;
        st::Buffer reply(message.size());
        for (auto remaining = std::span(reply); !remaining.empty();) {
            auto n = co_await stream.read(remaining, until);
            if (!n || !*n) co_return 15;
            remaining = remaining.subspan(*n);
        }
        if (!std::ranges::equal(reply, as_u8(message))) co_return 15;
        if (!(co_await stream.close_output())) co_return 16;
        auto eof = co_await stream.read(reply, until);
        if (!eof || *eof) co_return 16;
        co_return 0;
    };

    std::optional<int> result;
    auto run_clients = [&]() -> capy::task<> {
        if (auto error = co_await authenticated("hello-shadowtls-v3")) { result = error; co_return; }
        // Unauthenticated Firefox TLS must reach the cover, never the private target.
        {
            auto until = Clock::now() + 5s;
            constexpr std::array<std::string_view, 1> alpn{"h2"};
            auto prof = tls::ClientProfile::load("localhost", tmp->cert_file, 0x001d, false, alpn);
            if (!prof) { result = 10; co_return; }
            io::tcp_socket sock(ctx);
            if (sock.open()) { result = 17; co_return; }
            auto [ec] = co_await io::timeout(sock.connect(local(*port)), until);
            if (ec) { result = 18; co_return; }
            auto hello = tls::make_fingerprint_hello(std::string_view("localhost"), alpn,
                tls::make_profile_fingerprint_config(tls::Fingerprint::firefox, 0x001d, false, tls::HandshakeTransport::tcp));
            if (!hello) { result = 19; co_return; }
            auto now = std::chrono::duration_cast<std::chrono::seconds>(
                std::chrono::system_clock::now().time_since_epoch()).count();
            auto session = tls::ClientSessionHandshake::create(std::move(hello->hello), hello->initial_groups(),
                prof->anchors, tls::PeerNameKind::dns, as_u8("localhost"), now);
            if (!session) { result = 20; co_return; }
            auto handshake = tls::ClientHandshakeIo::create(std::move(*session), now_ms(), now_ms() + 5000);
            if (!handshake) { result = 21; co_return; }
            if (!(co_await tls::detail::corosio_handshake(sock, *handshake))) { result = 22; co_return; }
            sock.close();
        }
        // Keep the client open. The malformed cover record must terminate the exchange promptly.
        {
            auto start = Clock::now();
            auto until = start + 3s;
            io::tcp_socket sock(ctx);
            if (sock.open()) { result = 23; co_return; }
            auto [ec] = co_await io::timeout(sock.connect(local(*port)), until);
            Raw raw(sock);
            std::array<std::uint8_t, 28> random;
            std::iota(random.begin(), random.end(), 0x11);
            if (ec || !(co_await raw.send(make_client_hello(password, random), until))) { result = 23; co_return; }
            std::array<std::uint8_t, 512> sink;
            for (;;) {
                auto n = co_await raw.read(sink, until);
                if (!n || !*n) break;
            }
            if (!malformed_sent || Clock::now() - start >= 1500ms || echoed != 1) { result = 24; co_return; }
        }
        // Both peers use the plugin exchange with a real RFC 8446 HelloRetryRequest.
        if (auto error = co_await authenticated("hrr-prod-ok")) { result = 30 + error; co_return; }
        result = (retry_completed && echoed == 2) ? 0 : 26;
    };
    capy::run_async(ctx.get_executor())(serve_cover());
    capy::run_async(ctx.get_executor())(serve_target());
    capy::run_async(ctx.get_executor())(run_clients());
    auto until = Clock::now() + 12s;
    while (!result && Clock::now() < until) {
        ctx.restart();
        ctx.run_for(10ms);
    }
    cover.close();
    target.close();
    server.stop();
    if (result != 0) return result.value_or(27);
    std::println("ShadowTLS v3 plugin echo, TLS passthrough, malformed cover and HelloRetryRequest passed");
}
