import std;
import capy;
import config;
import corosio;
import crypto;
import crypto.mlkem;
import encoding.base64;
import net.socket_stream;
import vless.encryption_config;
import vless.encryption_handshake;

namespace {
    using Clock = std::chrono::steady_clock;
    namespace enc = vless::encryption;

    auto read_all(auto& stream, std::size_t n, Clock::time_point deadline)
        -> capy::task<std::optional<std::vector<std::uint8_t>>> {
        std::vector<std::uint8_t> out(n);
        std::size_t off = 0;
        while (off < n) {
            auto r = co_await stream.read(std::span(out).subspan(off), deadline);
            if (!r || *r == 0) co_return std::nullopt;
            off += *r;
        }
        co_return out;
    }

    auto run_loopback_case(corosio::io_context& io,
        std::shared_ptr<enc::ClientContext> const& cli_ctx,
        std::shared_ptr<enc::ServerContext> const& srv_ctx,
        bool client_use_aes, std::size_t payload_size) -> capy::task<bool> {
        corosio::tcp_acceptor acceptor(io);
        corosio::endpoint bind_ep(corosio::ipv4_address::loopback(), 0);
        if (auto ec = acceptor.open()) co_return false;
        if (auto ec = acceptor.bind(bind_ep)) co_return false;
        if (auto ec = acceptor.listen()) co_return false;
        auto listen_ep = acceptor.local_endpoint();

        corosio::tcp_socket srv_sock(io);
        corosio::tcp_socket cli_sock(io);
        auto deadline = Clock::now() + std::chrono::seconds(10);

        std::vector<std::uint8_t> tx_data(payload_size);
        for (std::size_t i = 0; i < tx_data.size(); ++i) tx_data[i] = static_cast<std::uint8_t>((i * 37 + 13) & 0xffu);
        std::vector<std::uint8_t> reply_data(payload_size);
        for (std::size_t i = 0; i < reply_data.size(); ++i) reply_data[i] = static_cast<std::uint8_t>((i * 53 + 7) & 0xffu);

        bool server_ok = false;
        bool client_ok = false;

        auto server_coro = [&]() -> capy::task<capy::results<>> {
            auto [aec] = co_await acceptor.accept(srv_sock);
            if (aec) co_return capy::results<>{};
            net::SocketByteStream<corosio::tcp_socket> raw(srv_sock);
            auto hs = co_await enc::server_handshake(srv_ctx, raw, deadline, &io);
            if (!hs) co_return capy::results<>{};
            auto received = co_await read_all(*hs, tx_data.size(), deadline);
            if (!received || *received != tx_data) co_return capy::results<>{};
            if (!co_await hs->send(reply_data, deadline)) co_return capy::results<>{};
            server_ok = true;
            co_return capy::results<>{};
        };

        auto client_coro = [&]() -> capy::task<capy::results<>> {
            if (auto oec = cli_sock.open()) co_return capy::results<>{};
            auto [cec] = co_await cli_sock.connect(listen_ep);
            if (cec) co_return capy::results<>{};
            net::SocketByteStream<corosio::tcp_socket> raw(cli_sock);
            auto hs = co_await enc::client_handshake(cli_ctx, raw, deadline, &io, client_use_aes);
            if (!hs) co_return capy::results<>{};
            if (!co_await hs->send(tx_data, deadline)) co_return capy::results<>{};
            auto received = co_await read_all(*hs, reply_data.size(), deadline);
            if (!received || *received != reply_data) co_return capy::results<>{};
            client_ok = true;
            co_return capy::results<>{};
        };

        (void)co_await capy::when_all(server_coro(), client_coro());
        srv_sock.close();
        cli_sock.close();
        acceptor.close();
        co_return server_ok && client_ok;
    }
}

auto main() -> int {
    // 1. Key generation (X25519 + ML-KEM-768) & config string parser tests.
    std::array<std::uint8_t, 32> x_priv_raw{};
    if (!crypto::random_bytes(x_priv_raw)) return 1;
    auto x_priv = crypto::X25519Private::from_bytes(x_priv_raw);
    if (!x_priv) return 2;
    auto x_pub = x_priv->public_key();
    if (!x_pub) return 3;

    std::array<std::uint8_t, 64> mlkem_seed{};
    auto mlkem_pub = crypto::Mlkem768Private::generate_seed(mlkem_seed);
    if (!mlkem_pub) return 4;

    auto x_priv_b64 = encoding::encode_base64url(x_priv_raw, false);
    auto x_pub_b64 = encoding::encode_base64url(*x_pub, false);
    auto m_priv_b64 = encoding::encode_base64url(mlkem_seed, false);
    auto m_pub_b64 = encoding::encode_base64url(*mlkem_pub, false);

    // "none" disables encryption.
    auto none_c = enc::parse_client_config("none");
    auto none_s = enc::parse_server_config("none");
    if (!none_c || none_c->has_value() || !none_s || none_s->has_value()) return 5;

    // Invalid configs rejected.
    if (enc::parse_client_config("aes-256-gcm.native.1rtt." + x_pub_b64)) return 6;
    if (enc::parse_client_config("mlkem768x25519plus.badmode.1rtt." + x_pub_b64)) return 7;
    if (enc::parse_client_config("mlkem768x25519plus.native.2rtt." + x_pub_b64)) return 8;
    if (enc::parse_client_config("mlkem768x25519plus.native.1rtt.100-10-20." + x_pub_b64)) return 9;

    // KDL config parsing (zero-TLS VLESS encryption + decryption).
    {
        auto cli_enc = std::format("mlkem768x25519plus.native.0rtt.{}.{}", x_pub_b64, m_pub_b64);
        auto srv_dec = std::format("mlkem768x25519plus.native.600s.{}.{}", x_priv_b64, m_priv_b64);
        auto kdl = std::format(R"(
inbounds {{
    inbound "vless-in" type="vless" {{
        listen host="127.0.0.1" port=1443
        authentication {{ user "alice" uuid-file="/tmp/alice.uuid" }}
        decryption "{}"
    }}
}}
outbounds {{
    outbound "direct" type="direct"
    outbound "vless-out" type="vless" {{
        server host="127.0.0.1" port=1443
        authentication {{ uuid-file "/tmp/alice.uuid" }}
        encryption "{}"
    }}
}}
routing {{ final "vless-out" }}
)", srv_dec, cli_enc);
        auto parsed = config::parse_kdl(kdl);
        if (!parsed) { std::println(std::cerr, "KDL err: {}", parsed.error()); return 11; }
        if (parsed->inbounds.size() != 1 || !parsed->inbounds[0].vless ||
            parsed->inbounds[0].vless->decryption != srv_dec ||
            parsed->vless_outbounds.size() != 1 || parsed->vless_outbounds[0].config.encryption != cli_enc)
            return 13;
        // Vision + encryption must be rejected in KDL.
        auto bad_kdl = std::format(R"(
inbounds {{ inbound "in" type="socks5" {{ listen host="127.0.0.1" port=1080; authentication "none"; }} }}
outbounds {{
    outbound "direct" type="direct"
    outbound "vless-bad" type="vless" {{
        server host="127.0.0.1" port=1443
        authentication {{ uuid-file "/tmp/alice.uuid" }}
        flow "xtls-rprx-vision"
        encryption "{}"
    }}
}}
routing {{ final "vless-out" }}
)", cli_enc);
        if (config::parse_kdl(bad_kdl)) return 12;
    }

    corosio::io_context io;
    bool all_passed = true;

    auto run_all = [&]() -> capy::task<void> {
        // Test all 3 XorModes (native, xorpub, random) + 1-RTT + 0-RTT + ChaCha20 + multi-hop relays!
        constexpr std::array<std::string_view, 3> modes{"native", "xorpub", "random"};
        for (auto mode : modes) {
            // Multi-hop: X25519 + ML-KEM-768 with custom minimal-delay padding for fast test execution.
            auto cli_str = std::format("mlkem768x25519plus.{}.0rtt.100-40-80.0-0-0.{}.{}", mode, x_pub_b64, m_pub_b64);
            auto srv_str = std::format("mlkem768x25519plus.{}.600s.100-40-80.0-0-0.{}.{}", mode, x_priv_b64, m_priv_b64);
            auto c_cfg = enc::parse_client_config(cli_str);
            auto s_cfg = enc::parse_server_config(srv_str);
            if (!c_cfg || !*c_cfg || !s_cfg || !*s_cfg) { all_passed = false; co_return; }
            auto c_ctx = enc::ClientContext::create(**c_cfg);
            auto s_ctx = enc::ServerContext::create(**s_cfg);
            if (!c_ctx || !s_ctx) { all_passed = false; co_return; }

            // First connection: 1-RTT (AES-256-GCM, 24 KiB multi-chunk transfer) -> caches 0-RTT ticket!
            if (!co_await run_loopback_case(io, *c_ctx, *s_ctx, true, 24576)) {
                all_passed = false;
                co_return;
            }
            // Second connection: 0-RTT (AES-256-GCM) using cached ticket!
            if (!(*c_ctx)->acquire_ticket()) {
                all_passed = false;
                co_return;
            }
            if (!co_await run_loopback_case(io, *c_ctx, *s_ctx, true, 12000)) {
                all_passed = false;
                co_return;
            }
            // Third connection: 0-RTT with ChaCha20-Poly1305 (tests server cipher auto-negotiation!).
            if (!co_await run_loopback_case(io, *c_ctx, *s_ctx, false, 9000)) {
                all_passed = false;
                co_return;
            }

            // Fourth connection: server restarts (fresh ServerContext -> expired ticket!).
            // Client's 0-RTT attempt MUST fail cleanly AND invalidate its cached ticket,
            // so the immediate retry succeeds via 1-RTT!
            auto fresh_srv = enc::ServerContext::create(**s_cfg);
            if (!fresh_srv) { all_passed = false; co_return; }
            if (co_await run_loopback_case(io, *c_ctx, *fresh_srv, true, 2048)) {
                all_passed = false; // expired ticket must NOT succeed
                co_return;
            }
            if ((*c_ctx)->acquire_ticket().has_value()) {
                all_passed = false; // client MUST have invalidated expired ticket
                co_return;
            }
            if (!co_await run_loopback_case(io, *c_ctx, *fresh_srv, true, 4096)) {
                all_passed = false; // 1-RTT fallback after ticket invalidation MUST succeed
                co_return;
            }
        }
    };

    capy::run_async(io.get_executor())(run_all());
    io.run();
    if (!all_passed) return 10;

    std::println("VLESS Encryption (mlkem768x25519plus: native/xorpub/random, 1-RTT/0-RTT, multi-hop, AES/ChaCha20) passed");
    return 0;
}
