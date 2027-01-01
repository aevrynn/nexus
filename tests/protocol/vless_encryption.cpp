import std;
import capy;
import config;
import config.kdl_common;
import corosio;
import crypto;
import crypto.mlkem;
import encoding.base64;
import glaze;
import net.socket_stream;
import net.datagram_frame;
import plugin.vless.wire;
import plugin.vless.options;
import plugin.vless.encryption;
import plugin.vless.exchange;
import plugin.vless.records;
import relay.plugin;
#include "../endpoint_options.hpp"
#include "vless_stream_fixture.hpp"

namespace {
    using Clock = std::chrono::steady_clock;
    namespace enc = nexus::vless::encryption;
    namespace fixture = vless_fixture;

    auto cached(relay::plugin::Handle const& profile) -> bool {
        auto& cfg = *static_cast<nexus::vless::Profile const*>(profile->configuration);
        enc::Secret<64> material(cfg.services);
        return cfg.encryption && cfg.encryption->tickets.acquire(material.data).has_value();
    }

    // Exercise the alternate cipher using the plugin's exchange and record
    // implementation directly. The ordinary stream factory selects AES.
    auto alternate_cipher(relay::plugin::Handle const& client, relay::plugin::Handle const& server) -> bool {
        auto const& dial = *static_cast<nexus::vless::Profile const*>(client->configuration);
        auto const& listen = *static_cast<nexus::vless::Profile const*>(server->configuration);
        enc::Records writer(*dial.encryption), reader(*listen.encryption);
        writer.algorithm = NX_CHACHA20_POLY1305;
        enc::Exchange outgoing(writer), incoming(reader);
        std::array<std::uint8_t, 4096> wire;
        std::size_t written{}, required{};
        if (outgoing.step(wire, 0, written) != NX_WRITE ||
            incoming.step(wire, 0, required) != NX_READ || required >= written) return false;
        auto initial = required;
        if (incoming.step(wire, initial, required) != NX_READ || required != written - initial) return false;
        std::memmove(wire.data(), wire.data() + initial, required);
        if (incoming.step(wire, required, required) != NX_READY ||
            outgoing.step(wire, 0, written) != NX_READY || reader.algorithm != writer.algorithm) return false;
        auto exchange = [&](enc::Records& from, enc::Records& to) {
            std::vector<std::uint8_t> payload(9000, 0x5a);
            for (auto part : {std::span(payload).first(8000), std::span(payload).subspan(8000)}) {
                std::array<std::uint8_t, 8200> bytes;
                auto n = from.send(part,bytes);
                if (!n) return false;
                auto input = nexus::vless::Bytes(bytes).first(*n);
                while (!input.empty()) {
                    auto block = input.first(std::min<std::size_t>(input.size(), 137));
                    input = input.subspan(block.size());
                    auto plain = to.receive(block,false);
                    if (!plain || !block.empty()) return false;
                    if (input.empty() ? !std::ranges::equal(*plain,part) : !plain->empty()) return false;
                    to.consume(plain->size());
                }
            }
            return to.at_boundary();
        };
        return exchange(writer,reader) && exchange(reader,writer);
    }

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
        relay::plugin::Handle const& cli_ctx,
        relay::plugin::Handle const& srv_ctx, std::size_t payload_size) -> capy::task<bool> {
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
            relay::plugin::Stream hs(*srv_ctx, raw);
            auto request = co_await hs.accept(deadline, {});
            if (!request || !*request || (**request).port != 443 || hs.principal() != "user-0" ||
                !co_await hs.reply(true, deadline)) co_return capy::results<>{};
            auto received = co_await read_all(hs, tx_data.size(), deadline);
            if (!received || *received != tx_data) co_return capy::results<>{};
            if (!co_await hs.send(reply_data, deadline)) co_return capy::results<>{};
            server_ok = true;
            co_return capy::results<>{};
        };

        auto client_coro = [&]() -> capy::task<capy::results<>> {
            if (auto oec = cli_sock.open()) co_return capy::results<>{};
            auto [cec] = co_await cli_sock.connect(listen_ep);
            if (cec) co_return capy::results<>{};
            net::SocketByteStream<corosio::tcp_socket> raw(cli_sock);
            relay::plugin::Stream hs(*cli_ctx, raw);
            if (!co_await hs.connect({corosio::ipv4_address::loopback(),443}, {}, false, deadline, {}))
                co_return capy::results<>{};
            if (!co_await hs.send(tx_data, deadline)) co_return capy::results<>{};
            auto received = co_await read_all(hs, reply_data.size(), deadline);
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
    for (bool server : {false, true}) {
        auto none = fixture::profile(server, false, "none");
        if (!none || static_cast<nexus::vless::Profile const*>(none->configuration)->encryption) return 5;
    }
    for (auto prefix : {"aes-256-gcm.native.1rtt.", "mlkem768x25519plus.badmode.1rtt.",
                        "mlkem768x25519plus.native.2rtt.", "mlkem768x25519plus.native.1rtt.100-10-20."})
        if (fixture::profile(false, false, prefix + x_pub_b64)) return 6;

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
        if (parsed->inbounds.size() != 1 || !parsed->inbounds[0].plugin ||
            parsed->tcp_proxy_outbounds.size() != 1 || !parsed->tcp_proxy_outbounds[0].config.plugin) return 13;
        endpoint_options::Profile server(*parsed->inbounds.front().plugin);
        endpoint_options::Profile client(*parsed->tcp_proxy_outbounds.front().config.plugin);
        if (server.text("decryption") != srv_dec || client.text("encryption") != cli_enc ||
            server.child("authentication").property("user", "uuid-file") != "/tmp/alice.uuid" ||
            client.child("authentication").text("uuid-file") != "/tmp/alice.uuid") return 13;
        // The plugin owns the flow/encryption conflict after KDL projection.
        if (fixture::profile(false, true, cli_enc) || fixture::profile(true, true, srv_dec)) return 12;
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
            auto c_ctx = fixture::profile(false, false, cli_str);
            auto s_ctx = fixture::profile(true, false, srv_str);
            if (!c_ctx || !s_ctx) { all_passed = false; co_return; }

            // First connection: 1-RTT (AES-256-GCM, 24 KiB multi-chunk transfer) -> caches 0-RTT ticket!
            if (!co_await run_loopback_case(io, c_ctx, s_ctx, 24576)) {
                all_passed = false;
                co_return;
            }
            // Second connection: 0-RTT (AES-256-GCM) using cached ticket!
            if (!cached(c_ctx)) {
                all_passed = false;
                co_return;
            }
            if (!co_await run_loopback_case(io, c_ctx, s_ctx, 12000)) {
                all_passed = false;
                co_return;
            }
            // Third connection: 0-RTT with ChaCha20-Poly1305 (tests server cipher auto-negotiation!).
            if (!alternate_cipher(c_ctx,s_ctx)) {
                all_passed = false;
                co_return;
            }

            // Fourth connection: server restarts (fresh ServerContext -> expired ticket!).
            // Client's 0-RTT attempt MUST fail cleanly AND invalidate its cached ticket,
            // so the immediate retry succeeds via 1-RTT!
            auto fresh_srv = fixture::profile(true,false,srv_str);
            if (!fresh_srv) { all_passed = false; co_return; }
            if (co_await run_loopback_case(io, c_ctx, fresh_srv, 2048)) {
                all_passed = false; // expired ticket must NOT succeed
                co_return;
            }
            if (cached(c_ctx)) {
                all_passed = false; // client MUST have invalidated expired ticket
                co_return;
            }
            if (!co_await run_loopback_case(io, c_ctx, fresh_srv, 4096)) {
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
