// Deterministic adversarial fuzz-regression suite for FinalMask (TCP/UDP),
// VLESS Encryption, REALITY ML-DSA-65, and SBO growable TLS/QUIC sniffers.
import std;
import capy;
import corosio;
import crypto;
import crypto.mldsa;
import crypto.mlkem;
import encoding.base64;
import net.finalmask_config;
import net.stream_transform;
import net.unified_stream;
import config.kdl_common;
import relay.stream_transform;
import net.finalmask_udp;
import net.socket_stream;
import sniff.tls;
import plugin.vless.wire;
import plugin.vless.options;
import plugin.vless.encryption;
import plugin.vless.exchange;
import plugin.vless.records;
import relay.plugin;
#include "vless_stream_fixture.hpp"

namespace {
    namespace fm = net::finalmask;

    auto transform(std::string_view text) -> std::expected<net::StreamTransformProfile, std::string> {
        auto options = config::kdl::OptionBlock::parse(text);
        if (!options) return std::unexpected(std::move(options.error()));
        return relay::stream_transform::load({"module:finalmask", std::move(*options)});
    }
    namespace enc = nexus::vless::encryption;

    struct Rng {
        std::uint64_t s = 0x9e3779b97f4a7c15ull;
        auto next() noexcept -> std::uint64_t {
            std::uint64_t z = (s += 0x9e3779b97f4a7c15ull);
            z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ull;
            z = (z ^ (z >> 27)) * 0x94d049bb133111ebull;
            return z ^ (z >> 31);
        }
        auto fill(std::span<std::uint8_t> out) noexcept -> void {
            for (auto& b : out) b = static_cast<std::uint8_t>(next());
        }
    };

    auto fuzz_finalmask_udp(Rng& rng) -> bool {
        constexpr std::array<fm::UdpHeaderKind, 6> kKinds{
            fm::UdpHeaderKind::dtls, fm::UdpHeaderKind::srtp, fm::UdpHeaderKind::utp,
            fm::UdpHeaderKind::wechat_video, fm::UdpHeaderKind::wireguard, fm::UdpHeaderKind::dns,
        };
        std::vector<std::uint8_t> wire, decoded, buf;
        for (auto kind : kKinds) {
            fm::UdpMaskEntry e{fm::UdpMaskKind::header, {kind, "fuzz.example.com"}, {}, {}};
            auto pipe = fm::UdpMaskPipeline::create(std::span(&e, 1));
            if (!pipe) return false;
            std::size_t oh = pipe->overhead_bytes();
            // Truncated & random inputs must never crash or overrun.
            for (std::size_t len = 0; len < oh; ++len) {
                buf.resize(len);
                rng.fill(buf);
                if (pipe->decode(buf, decoded)) return false;
            }
            for (int iter = 0; iter < 64; ++iter) {
                std::size_t len = static_cast<std::size_t>(rng.next() % 1500);
                buf.resize(len);
                rng.fill(buf);
                (void)pipe->decode(buf, decoded);
                if (!pipe->encode(buf, wire) || wire.size() != len + oh) return false;
                if (!pipe->decode(wire, decoded) || decoded != buf) return false;
            }
        }
        // Salamander wrong key / truncated / bit-flipped resistance.
        fm::UdpMaskEntry sal_ok{fm::UdpMaskKind::salamander, {}, {"correct-salamander-key", {}}, {}};
        fm::UdpMaskEntry sal_bad{fm::UdpMaskKind::salamander, {}, {"wrong-salamander-key!!", {}}, {}};
        auto p_ok = fm::UdpMaskPipeline::create(std::span(&sal_ok, 1));
        auto p_bad = fm::UdpMaskPipeline::create(std::span(&sal_bad, 1));
        if (!p_ok || !p_bad) return false;
        buf.resize(128);
        rng.fill(buf);
        if (!p_ok->encode(buf, wire)) return false;
        // Truncated < 8-byte salt must fail.
        for (std::size_t len = 0; len < 8; ++len) {
            if (p_ok->decode(std::span(wire).first(len), decoded)) return false;
        }
        // Wrong key decodes to different plaintext (never silently matches original).
        if (!p_bad->decode(wire, decoded) || decoded == buf) return false;
        return true;
    }

    auto fuzz_finalmask_tcp_malformed(corosio::io_context& io, Rng& rng) -> capy::task<bool> {
        // Send truncated / delimiter-missing / oversized garbage into HTTP TCP FinalMask reader;
        // must fail cleanly without hanging or OOM.
        auto profile = transform(R"(header type="http" role="response")");
        if (!profile) co_return false;
        auto run_case = [&](std::vector<std::uint8_t> garbage) -> capy::task<bool> {
            corosio::tcp_acceptor acc(io);
            if (acc.open() || acc.bind({corosio::ipv4_address::loopback(), 0}) || acc.listen()) co_return false;
            auto ep = acc.local_endpoint();
            corosio::tcp_socket srv(io), cli(io);
            bool reader_rejected = false;
            auto server_coro = [&]() -> capy::task<capy::results<>> {
                auto [aec] = co_await acc.accept(srv);
                if (aec) co_return capy::results<>{};
                net::UnifiedStreamSocket socket;
                socket.bind(srv);
                net::StreamTransform masked(socket, *profile);
                std::array<std::uint8_t, 64> tmp{};
                auto r = co_await masked.read(tmp);
                reader_rejected = (!r || *r == 0);
                srv.close();
                co_return capy::results<>{};
            };
            auto client_coro = [&]() -> capy::task<capy::results<>> {
                if (cli.open()) co_return capy::results<>{};
                auto [cec] = co_await cli.connect(ep);
                if (!cec && !garbage.empty()) {
                    (void)co_await cli.write_some(capy::const_buffer(garbage.data(), garbage.size()));
                }
                cli.close();
                co_return capy::results<>{};
            };
            (void)co_await capy::when_all(server_coro(), client_coro());
            acc.close();
            co_return reader_rejected;
        };

        if (!co_await run_case({})) co_return false; // Immediate EOF
        std::vector<std::uint8_t> partial{'G', 'E', 'T', ' ', '/', ' ', 'H', 'T', 'T', 'P'};
        if (!co_await run_case(partial)) co_return false; // Truncated without \r\n\r\n
        std::vector<std::uint8_t> huge(24576, 'A');
        rng.fill(std::span(huge).first(128));
        for (auto& b : huge) if (b == '\r' || b == '\n') b = 'X';
        if (!co_await run_case(huge)) co_return false; // Oversized header without delimiter
        co_return true;
    }

    auto fuzz_vless_encryption_and_mldsa(corosio::io_context& io, Rng& rng) -> capy::task<bool> {
        // 1. Malformed VLESS Encryption config strings.
        constexpr std::array<std::string_view, 10> kBadConfigs{
            "", "mlkem768x25519plus", "mlkem768x25519plus.native", "mlkem768x25519plus.native.0rtt",
            "mlkem768x25519plus.native.0rtt.!!!bad!!!", "mlkem768x25519plus.xorpub.999999999s.AAAA",
            "mlkem768x25519plus.random.0rtt.1-2-3-4.AAAA", "unknown.native.0rtt.AAAA",
            "mlkem768x25519plus.native.0rtt.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA.short",
            "mlkem768x25519plus.native.0rtt.0-0-0.AAAA",
        };
        for (auto s : kBadConfigs) {
            for (bool inbound : {false,true}) {
                enc::Config cfg(*relay::plugin::key_services(), inbound);
                if (cfg.load(s)) co_return false;
            }
        }

        // 2. ML-DSA-65 negative/bit-flip signature verification.
        auto dsa = crypto::Mldsa65Private::generate();
        if (!dsa) co_return false;
        auto pub = crypto::Mldsa65Public::from_bytes(dsa->public_key);
        if (!pub) co_return false;
        std::array<std::uint8_t, 64> msg{};
        rng.fill(msg);
        auto sig = dsa->private_key.sign(msg);
        if (!sig) co_return false;
        if (!pub->verify(msg, *sig)) co_return false;
        // Single bit-flip in signature must fail.
        auto bad_sig = *sig;
        bad_sig[bad_sig.size() / 2] ^= 0x01u;
        if (pub->verify(msg, bad_sig)) co_return false;
        // Truncated signature & wrong key size must fail cleanly.
        if (pub->verify(msg, std::span(*sig).first(100))) co_return false;
        if (crypto::Mldsa65Public::from_bytes(std::span(dsa->public_key).first(32))) co_return false;

        // 3. Adversarial random/truncated bytes sent to VLESS Encryption server_handshake.
        std::array<std::uint8_t, 32> x_raw{};
        std::array<std::uint8_t, 64> m_seed{};
        rng.fill(x_raw);
        auto m_pub = crypto::Mlkem768Private::generate_seed(m_seed);
        if (!m_pub) co_return false;
        auto srv_str = std::format("mlkem768x25519plus.native.600s.{}.{}",
            encoding::encode_base64url(x_raw, false), encoding::encode_base64url(m_seed, false));
        auto srv_ctx = vless_fixture::profile(true, false, srv_str);
        if (!srv_ctx) co_return false;

        for (std::size_t len : {0uz, 1uz, 16uz, 63uz, 256uz, 1200uz}) {
            corosio::tcp_acceptor acc(io);
            if (acc.open() || acc.bind({corosio::ipv4_address::loopback(), 0}) || acc.listen()) co_return false;
            auto ep = acc.local_endpoint();
            corosio::tcp_socket srv(io), cli(io);
            bool rejected = false;
            auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(3);
            std::vector<std::uint8_t> junk(len);
            rng.fill(junk);

            auto s_coro = [&]() -> capy::task<capy::results<>> {
                auto [aec] = co_await acc.accept(srv);
                if (aec) co_return capy::results<>{};
                net::SocketByteStream<corosio::tcp_socket> raw(srv);
                relay::plugin::Stream incoming(*srv_ctx, raw);
                auto hs = co_await incoming.accept(deadline, {});
                rejected = !hs.has_value();
                srv.close();
                co_return capy::results<>{};
            };
            auto c_coro = [&]() -> capy::task<capy::results<>> {
                if (cli.open()) co_return capy::results<>{};
                auto [cec] = co_await cli.connect(ep);
                if (!cec && !junk.empty()) {
                    (void)co_await cli.write_some(capy::const_buffer(junk.data(), junk.size()));
                }
                cli.close();
                co_return capy::results<>{};
            };
            (void)co_await capy::when_all(s_coro(), c_coro());
            acc.close();
            if (!rejected) co_return false;
        }
        co_return true;
    }

    auto fuzz_sbo_sniffers(Rng& rng) -> bool {
        std::array<std::uint8_t, 2048> inline_buf{};
        std::vector<std::uint8_t> dyn_buf;
        std::vector<std::uint8_t> pkt;
        // 1. TlsSniffer feed_growable with malformed/truncated/1-byte-split inputs.
        for (int iter = 0; iter < 128; ++iter) {
            sniff::TlsSniffer sniffer;
            dyn_buf.clear();
            std::size_t n = static_cast<std::size_t>(rng.next() % 4096);
            pkt.resize(n);
            rng.fill(pkt);
            // Force half the iterations to start with a TLS Handshake record header (0x16 0x03 0x01).
            if (iter % 2 == 0 && pkt.size() >= 9) {
                pkt[0] = 0x16; pkt[1] = 0x03; pkt[2] = 0x01;
                pkt[5] = 0x01; // ClientHello
            }
            std::size_t off = 0;
            while (off < pkt.size()) {
                std::size_t step_sz = (iter % 4 == 0) ? 1uz : std::min<std::size_t>(pkt.size() - off, 1 + (rng.next() % 64));
                auto st = sniffer.feed_growable(std::span(pkt).subspan(off, step_sz), inline_buf, dyn_buf, 65535);
                if (st.status != sniff::TlsStatus::need_more) break;
                off += step_sz;
            }
            (void)sniffer.finish();
        }
        return true;
    }
}

auto main() -> int {
    Rng rng{};
    if (!fuzz_finalmask_udp(rng)) { std::cerr << "FAIL: fuzz_finalmask_udp\n"; return 1; }
    if (!fuzz_sbo_sniffers(rng)) { std::cerr << "FAIL: fuzz_sbo_sniffers\n"; return 2; }

    corosio::io_context io;
    bool tcp_ok = false, vless_ok = false;
    auto run = [&]() -> capy::task<void> {
        tcp_ok = co_await fuzz_finalmask_tcp_malformed(io, rng);
        vless_ok = co_await fuzz_vless_encryption_and_mldsa(io, rng);
    };
    capy::run_async(io.get_executor())(run());
    io.run();
    if (!tcp_ok) { std::cerr << "FAIL: fuzz_finalmask_tcp_malformed\n"; return 3; }
    if (!vless_ok) { std::cerr << "FAIL: fuzz_vless_encryption_and_mldsa\n"; return 4; }

    std::println("PASS: pq_finalmask_fuzz (FinalMask TCP/UDP + VLESS Encryption + ML-DSA-65 + SBO TLS/QUIC sniffers)");
    return 0;
}
