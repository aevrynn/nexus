import std;
import capy;
import config;
import corosio;
import net.datagram_driver;
import net.finalmask_config;
import net.stream_transform;
import net.unified_stream;
import config.kdl_common;
import relay.stream_transform;
import net.finalmask_udp;

namespace {
    namespace fm = net::finalmask;

    auto transform(std::string_view text) -> std::expected<net::StreamTransformProfile, std::string> {
        auto options = config::kdl::OptionBlock::parse(text);
        if (!options) return std::unexpected(std::move(options.error()));
        return relay::stream_transform::load({"module:finalmask", std::move(*options)});
    }

    auto read_exact_sock(corosio::tcp_socket& sock, std::size_t n) -> capy::task<std::optional<std::vector<std::uint8_t>>> {
        std::vector<std::uint8_t> out(n);
        std::size_t off = 0;
        while (off < n) {
            auto [ec, got] = co_await sock.read_some(capy::mutable_buffer(out.data() + off, n - off));
            if (ec || got == 0) co_return std::nullopt;
            off += got;
        }
        co_return out;
    }

    auto read_exact_mask(auto& stream, std::size_t n) -> capy::task<std::optional<std::vector<std::uint8_t>>> {
        std::vector<std::uint8_t> out(n);
        std::size_t off = 0;
        while (off < n) {
            auto r = co_await stream.read(std::span(out).subspan(off));
            if (!r || *r == 0) co_return std::nullopt;
            off += *r;
        }
        co_return out;
    }

    // 1. Verify TCP tlshello record fragmentation splits one TLS record into valid sub-records.
    auto test_tcp_tlshello_fragment(corosio::io_context& io) -> capy::task<bool> {
        corosio::tcp_acceptor acceptor(io);
        if (acceptor.open() || acceptor.bind({corosio::ipv4_address::loopback(), 0}) || acceptor.listen()) co_return false;
        auto ep = acceptor.local_endpoint();
        corosio::tcp_socket srv(io), cli(io);

        // Construct synthetic TLS 1.3 ClientHello record (5B header + 96B body).
        std::vector<std::uint8_t> body(96);
        for (std::size_t i = 0; i < body.size(); ++i) body[i] = static_cast<std::uint8_t>(i ^ 0x5au);
        std::vector<std::uint8_t> tls_rec;
        tls_rec.reserve(5 + body.size());
        tls_rec.push_back(0x16); tls_rec.push_back(0x03); tls_rec.push_back(0x01);
        tls_rec.push_back(0x00); tls_rec.push_back(static_cast<std::uint8_t>(body.size()));
        tls_rec.insert(tls_rec.end(), body.begin(), body.end());

        bool srv_ok = false, cli_ok = false;
        auto server_coro = [&]() -> capy::task<capy::results<>> {
            auto [aec] = co_await acceptor.accept(srv);
            if (aec) co_return capy::results<>{};
            std::vector<std::uint8_t> reassembled;
            std::size_t record_count = 0;
            while (reassembled.size() < body.size()) {
                auto hdr = co_await read_exact_sock(srv, 5);
                if (!hdr || (*hdr)[0] != 0x16 || (*hdr)[1] != 0x03 || (*hdr)[2] != 0x01) co_return capy::results<>{};
                std::size_t sub_len = (std::size_t{(*hdr)[3]} << 8) | (*hdr)[4];
                if (sub_len == 0 || sub_len > body.size()) co_return capy::results<>{};
                auto chunk = co_await read_exact_sock(srv, sub_len);
                if (!chunk) co_return capy::results<>{};
                reassembled.insert(reassembled.end(), chunk->begin(), chunk->end());
                ++record_count;
            }
            srv_ok = (record_count >= 4 && reassembled == body);
            co_return capy::results<>{};
        };

        auto client_coro = [&]() -> capy::task<capy::results<>> {
            if (cli.open()) co_return capy::results<>{};
            auto [cec] = co_await cli.connect(ep);
            if (cec) co_return capy::results<>{};
            auto profile = transform(R"(fragment packets="tlshello" length="10-20")");
            if (!profile) co_return capy::results<>{};
            net::UnifiedStreamSocket socket;
            socket.bind(cli);
            net::StreamTransform masked(socket, *profile);
            cli_ok = co_await masked.send(tls_rec);
            co_return capy::results<>{};
        };

        (void)co_await capy::when_all(server_coro(), client_coro());
        srv.close(); cli.close(); acceptor.close();
        co_return srv_ok && cli_ok;
    }

    // 2. Verify stacked TCP headers (HTTP + raw inner prefix) + byte fragmentation round-trip.
    auto test_tcp_header_chain(corosio::io_context& io) -> capy::task<bool> {
        corosio::tcp_acceptor acceptor(io);
        if (acceptor.open() || acceptor.bind({corosio::ipv4_address::loopback(), 0}) || acceptor.listen()) co_return false;
        auto ep = acceptor.local_endpoint();
        corosio::tcp_socket srv(io), cli(io);

        auto client_profile = transform(R"(
header type="raw" prefix-hex="deadbeef" strip-bytes=4
header type="http" host="cdn.example.com" path="/stream"
fragment packets="1" length="12-24"
)");
        auto server_profile = transform(R"(
header type="raw" prefix-hex="deadbeef" strip-bytes=4
header type="http" role="response"
)");
        if (!client_profile || !server_profile) co_return false;

        constexpr std::string_view kReq = "finalmask-tcp-request-payload-0123456789";
        constexpr std::string_view kResp = "finalmask-tcp-response-payload-9876543210";
        bool srv_ok = false, cli_ok = false;

        auto server_coro = [&]() -> capy::task<capy::results<>> {
            auto [aec] = co_await acceptor.accept(srv);
            if (aec) co_return capy::results<>{};
            net::UnifiedStreamSocket socket;
            socket.bind(srv);
            net::StreamTransform masked(socket, *server_profile);
            auto got = co_await read_exact_mask(masked, kReq.size());
            if (!got || !std::ranges::equal(*got, std::as_bytes(std::span(kReq)) | std::views::transform([](std::byte b) { return std::to_integer<std::uint8_t>(b); })))
                co_return capy::results<>{};
            auto resp_bytes = std::span(reinterpret_cast<std::uint8_t const*>(kResp.data()), kResp.size());
            srv_ok = co_await masked.send(resp_bytes);
            co_return capy::results<>{};
        };

        auto client_coro = [&]() -> capy::task<capy::results<>> {
            if (cli.open()) co_return capy::results<>{};
            auto [cec] = co_await cli.connect(ep);
            if (cec) co_return capy::results<>{};
            net::UnifiedStreamSocket socket;
            socket.bind(cli);
            net::StreamTransform masked(socket, *client_profile);
            auto req_bytes = std::span(reinterpret_cast<std::uint8_t const*>(kReq.data()), kReq.size());
            if (!co_await masked.send(req_bytes)) co_return capy::results<>{};
            auto got = co_await read_exact_mask(masked, kResp.size());
            cli_ok = got.has_value() && std::string_view(reinterpret_cast<char const*>(got->data()), got->size()) == kResp;
            co_return capy::results<>{};
        };

        (void)co_await capy::when_all(server_coro(), client_coro());
        srv.close(); cli.close(); acceptor.close();
        co_return srv_ok && cli_ok;
    }

    struct MockPort {
        using Failure = int;
        std::vector<std::uint8_t> to_send;
        std::vector<std::uint8_t> last_received;
        std::uint64_t tx_acked = 0;
        bool has_outbound = false;
        corosio::endpoint peer{corosio::ipv4_address::loopback(), 443};

        auto request_stop() noexcept -> void {}
        auto stop() noexcept -> void {}
        auto drain() noexcept -> void {}
        auto next_expiry() const noexcept -> net::DatagramDeadline { return std::nullopt; }
        auto expire(net::DatagramClock::time_point) -> std::expected<void, Failure> { return {}; }
        auto transmitted(std::uint64_t token, net::DatagramClock::time_point) -> std::expected<void, Failure> {
            tx_acked = token;
            return {};
        }
        auto receive(corosio::endpoint const&, std::span<std::uint8_t const> packet, net::DatagramClock::time_point)
            -> std::expected<void, Failure> {
            last_received.assign(packet.begin(), packet.end());
            return {};
        }
        auto output(std::span<std::uint8_t> out, net::DatagramClock::time_point)
            -> std::expected<std::optional<net::DatagramOutput>, Failure> {
            if (!has_outbound || to_send.size() > out.size()) return std::optional<net::DatagramOutput>{};
            std::copy(to_send.begin(), to_send.end(), out.begin());
            has_outbound = false;
            return net::DatagramOutput{peer, to_send.size(), 42};
        }
    };
}

auto main() -> int {
    // 1. Verify all 6 Xray-core UDP header codecs individually.
    constexpr std::array<std::pair<fm::UdpHeaderKind, std::size_t>, 5> kFixedHeaders{{
        {fm::UdpHeaderKind::dtls, 13},
        {fm::UdpHeaderKind::srtp, 4},
        {fm::UdpHeaderKind::utp, 4},
        {fm::UdpHeaderKind::wechat_video, 13},
        {fm::UdpHeaderKind::wireguard, 4},
    }};
    std::vector<std::uint8_t> payload(64);
    for (std::size_t i = 0; i < payload.size(); ++i) payload[i] = static_cast<std::uint8_t>(i * 7 + 3);

    for (auto [kind, expected_sz] : kFixedHeaders) {
        fm::UdpMaskEntry e{fm::UdpMaskKind::header, {kind, {}}, {}, {}};
        auto pipe = fm::UdpMaskPipeline::create(std::span(&e, 1));
        if (!pipe || pipe->overhead_bytes() != expected_sz) return 1;
        std::vector<std::uint8_t> wire, decoded;
        if (!pipe->encode(payload, wire) || wire.size() != payload.size() + expected_sz) return 2;
        if (kind == fm::UdpHeaderKind::dtls && (wire[0] != 23 || wire[1] != 254 || wire[2] != 253)) return 3;
        if (kind == fm::UdpHeaderKind::wechat_video && (wire[0] != 0xa1 || wire[1] != 0x08)) return 4;
        if (kind == fm::UdpHeaderKind::wireguard && (wire[0] != 0x04 || wire[1] != 0 || wire[2] != 0 || wire[3] != 0)) return 5;
        if (!pipe->decode(wire, decoded) || decoded != payload) return 6;
        // Truncated wire must be rejected cleanly.
        if (pipe->decode(std::span(wire).first(expected_sz - 1), decoded)) return 7;
    }

    // DNS header codec.
    {
        fm::UdpMaskEntry dns_e{fm::UdpMaskKind::header, {fm::UdpHeaderKind::dns, "www.bing.com"}, {}, {}};
        auto pipe = fm::UdpMaskPipeline::create(std::span(&dns_e, 1));
        // 12B DNS header + \x03www\x04bing\x03com\x00 (14B) + 4B QTYPE/QCLASS = 30B
        if (!pipe || pipe->overhead_bytes() != 30) return 8;
        std::vector<std::uint8_t> wire, decoded;
        if (!pipe->encode(payload, wire) || wire.size() != payload.size() + 30) return 9;
        if (wire[2] != 0x01 || wire[5] != 0x01 || wire[12] != 3 || wire[13] != 'w') return 10;
        if (!pipe->decode(wire, decoded) || decoded != payload) return 11;
        // Default DNS header domain aligns with Xray-core ("www.baidu.com" => 12 + 15 + 4 = 31B).
        fm::UdpMaskEntry dns_def{fm::UdpMaskKind::header, {fm::UdpHeaderKind::dns, {}}, {}, {}};
        auto def_pipe = fm::UdpMaskPipeline::create(std::span(&dns_def, 1));
        if (!def_pipe || def_pipe->overhead_bytes() != 31) return 11;
    }
    {
        fm::UdpNoiseConfig noise_cfg;
        noise_cfg.items.push_back({.fixed = {0xaa, 0xbb, 0xcc, 0xdd}});
        noise_cfg.items.push_back({.rand_len = {16, 24}, .byte_min = 'a', .byte_max = 'z'});
        noise_cfg.reset_seconds = {60, 60};

        std::vector<fm::UdpMaskEntry> chain{
            {fm::UdpMaskKind::salamander, {}, {"super-secret-psk", {}}, {}},
            {fm::UdpMaskKind::noise, {}, {}, noise_cfg},
            {fm::UdpMaskKind::header, {fm::UdpHeaderKind::dtls, {}}, {}, {}},
            {fm::UdpMaskKind::header, {fm::UdpHeaderKind::wireguard, {}}, {}, {}},
        };
        auto pipe = fm::UdpMaskPipeline::create(chain);
        if (!pipe || pipe->overhead_bytes() != 8 + 13 + 4) return 12;

        std::vector<std::uint8_t> wire1, wire2, dec1, dec2;
        if (!pipe->encode(payload, wire1) || !pipe->encode(payload, wire2)) return 13;
        // Outermost bytes must be WireGuard (0x04, 0, 0, 0), followed by DTLS (23, 254, 253).
        if (wire1[0] != 0x04 || wire1[4] != 23 || wire1[5] != 254 || wire1[6] != 253) return 14;
        // Unique Salamander salts must produce distinct ciphertexts for identical plaintext.
        if (wire1 == wire2) return 15;
        if (!pipe->decode(wire1, dec1) || dec1 != payload) return 16;
        if (!pipe->decode(wire2, dec2) || dec2 != payload) return 17;

        // Verify FinalMaskDatagramPort<MockPort> round-trip + noise-BEFORE-packet emission (Xray-core parity).
        MockPort mock;
        mock.to_send = payload;
        mock.has_outbound = true;
        fm::FinalMaskDatagramPort<MockPort> port(mock, *pipe);
        std::array<std::uint8_t, 512> buf{};
        auto now = net::DatagramClock::now();
        // First two sends must emit the 2 noise packets BEFORE the real packet, wrapped in outer DTLS + WireGuard!
        auto n1 = port.output(buf, now);
        auto n2 = port.output(buf, now);
        if (!n1 || !*n1 || (*n1)->size != 4 + 13 + 4 || buf[0] != 0x04) return 18;
        if (!n2 || !*n2 || (*n2)->size < 16 + 13 + 4 || (*n2)->size > 24 + 13 + 4) return 19;
        // Third send emits the real encoded packet with original token 42.
        auto sent = port.output(buf, now);
        if (!sent || !*sent || (*sent)->size != payload.size() + 25 || (*sent)->token != 42) return 20;
        if (!port.transmitted((*sent)->token, now) || mock.tx_acked != 42) return 21;
        if (!port.receive(mock.peer, std::span(buf).first((*sent)->size), now) || mock.last_received != payload) return 22;
        // Short salamander PSK must fail cleanly.
        fm::UdpMaskEntry bad_sal{fm::UdpMaskKind::salamander, {}, {"abc", {}}, {}};
        if (fm::UdpMaskPipeline::create(std::span(&bad_sal, 1))) return 23;
    }

    // 3. Verify KDL parsing of `finalmask { tcp { ... }; udp { ... }; }`.
    {
        std::string_view kdl = R"(
inbounds { inbound "in" type="socks5" { listen host="127.0.0.1" port=1080; authentication "none"; } }
outbounds {
    outbound "direct" type="direct"
    outbound "vless-fm" type="vless" {
        server host="127.0.0.1" port=1443
        authentication { uuid-file "/tmp/alice.uuid" }
        tls { server-name "example.com"; ca-file "/tmp/ca.pem"; verify #true; }
        finalmask {
            tcp {
                header type="http" host="cdn.example.com" path="/ws"
                fragment packets="tlshello" length="10-30" interval-ms="1-5" max-split=8
            }
            udp {
                salamander password="my-salamander-password"
                header type="dtls"
                header type="dns" domain="www.bing.com"
                noise reset-s="10-20" {
                    packet rand="32-64" byte-range="32-126" delay-ms="1-3"
                    packet hex="deadbeef"
                }
            }
        }
    }
}
routing { final "vless-fm" }
)";
        auto parsed = config::parse_kdl(kdl);
        if (!parsed || parsed->tcp_proxy_outbounds.size() != 1 || !parsed->tcp_proxy_outbounds[0].config.finalmask) return 24;
        auto const& f = *parsed->tcp_proxy_outbounds[0].config.finalmask;
        if (f.tcp.options.nodes().size() != 2 || f.udp.options.nodes().size() != 4) return 25;
    }

    // 4. Real loopback TCP tests (tlshello record split + stacked header/fragment chain).
    corosio::io_context io;
    bool tcp_ok = false;
    auto run_tcp = [&]() -> capy::task<void> {
        tcp_ok = co_await test_tcp_tlshello_fragment(io) && co_await test_tcp_header_chain(io);
    };
    capy::run_async(io.get_executor())(run_tcp());
    io.run();
    if (!tcp_ok) return 26;

    std::println("FinalMask (TCP fragment/tlshello/header + UDP dtls/srtp/utp/wechat-video/wireguard/dns/salamander/noise + KDL) passed");
    return 0;
}
