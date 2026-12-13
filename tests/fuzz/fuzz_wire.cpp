// Coverage-guided libFuzzer + ASan/UBSan harness for public wire protocol decoders:
// DNS wire, Hysteria 2 framing, TUIC v5 wire, Shadowsocks 2022 header, OpenVPN wire, Tailscale DERP.
import std;
import dns.message;
import hysteria2.wire;
import openvpn.wire;
import shadowsocks.header;
import tailscale.derp;
import tailscale.derp_messages;
import tuic.wire;

namespace {
    auto fuzz_hysteria2(std::span<std::uint8_t const> payload) noexcept -> void {
        std::size_t step = payload.empty() ? 1 : (1 + (payload[0] % 23));
        {
            hysteria2::TcpHeaderDecoder<hysteria2::TcpHeaderKind::request> p;
            for (std::size_t pos = 0; pos < payload.size();) {
                auto chunk = payload.subspan(pos, std::min(step, payload.size() - pos));
                auto r = p.feed(chunk);
                pos += std::max<std::size_t>(r.consumed, 1);
                if (r.status != hysteria2::WireStatus::incomplete) break;
            }
            (void)p.finish();
        }
        {
            hysteria2::TcpHeaderDecoder<hysteria2::TcpHeaderKind::response> p;
            for (std::size_t pos = 0; pos < payload.size();) {
                auto chunk = payload.subspan(pos, std::min(step, payload.size() - pos));
                auto r = p.feed(chunk);
                pos += std::max<std::size_t>(r.consumed, 1);
                if (r.status != hysteria2::WireStatus::incomplete) break;
            }
            (void)p.finish();
        }
    }

    auto fuzz_tuic(std::span<std::uint8_t const> payload) -> void {
        (void)tuic::decode_address(payload);
        (void)tuic::decode_authenticate(payload);
        (void)tuic::decode_connect(payload);
        (void)tuic::decode_dissociate(payload);
        std::string_view text(reinterpret_cast<char const*>(payload.data()), payload.size());
        (void)tuic::parse_uuid(text);
    }

    auto fuzz_ss2022(std::span<std::uint8_t const> payload) -> void {
        (void)shadowsocks::parse_request_header(payload);
        std::array<std::uint8_t, 16> salt{};
        (void)shadowsocks::parse_fixed_header(payload, false, 1700000000ull);
        (void)shadowsocks::parse_fixed_header(payload, true, 1700000000ull, salt);
    }

    auto fuzz_openvpn(std::span<std::uint8_t const> payload) -> void {
        (void)openvpn::decode_control_packet(payload);
        (void)openvpn::decode_tcp_frame(payload);
        (void)openvpn::decode_key_method2_client(payload);
        (void)openvpn::decode_key_method2_server(payload);
    }

    auto fuzz_derp(std::span<std::uint8_t const> payload) noexcept -> void {
        (void)tailscale::derp::parse_header(payload);
        if (payload.empty()) return;
        auto type = static_cast<tailscale::derp::Type>(payload[0]);
        tailscale::derp::Frame frame{type, payload.subspan(1)};
        (void)tailscale::derp::parse_server_key(frame);
        (void)tailscale::derp::parse_sealed_info(frame.payload);
        (void)tailscale::derp::parse_client_info(frame);
        (void)tailscale::derp::parse_server_info(frame);
        (void)tailscale::derp::parse_packet(frame);
        (void)tailscale::derp::parse_forwarded_packet(frame);
        (void)tailscale::derp::parse_peer_gone(frame);
    }
}

extern "C" int LLVMFuzzerTestOneInput(std::uint8_t const* data, std::size_t size) {
    if (size < 2 || size > 65536) return 0;
    auto sel = data[0];
    auto payload = std::span<std::uint8_t const>(data + 1, size - 1);
    switch (sel % 6) {
        case 0: {
            (void)dns::parse_query(payload);
            dns::Question const expected{"example.com", 1, 1};
            std::uint16_t const id = payload.size() >= 2
                ? static_cast<std::uint16_t>((std::uint16_t{payload[0]} << 8) | payload[1])
                : 0x1234;
            (void)dns::parse_response(payload, id, expected);
            break;
        }
        case 1: fuzz_hysteria2(payload); break;
        case 2: fuzz_tuic(payload); break;
        case 3: fuzz_ss2022(payload); break;
        case 4: fuzz_openvpn(payload); break;
        case 5: fuzz_derp(payload); break;
    }
    return 0;
}

#ifndef NEXUS_LIBFUZZER
auto main(int argc, char** argv) -> int {
    std::array<std::uint8_t, 6> const smoke{0, 0x12, 0x34, 0x01, 0x00, 0x00};
    for (std::uint8_t s = 0; s < 6; ++s) {
        auto copy = smoke;
        copy[0] = s;
        LLVMFuzzerTestOneInput(copy.data(), copy.size());
    }
    for (int i = 1; i < argc; ++i) {
        std::ifstream fh(argv[i], std::ios::binary);
        if (!fh) continue;
        std::vector<std::uint8_t> bytes((std::istreambuf_iterator<char>(fh)), {});
        LLVMFuzzerTestOneInput(bytes.data(), bytes.size());
    }
    return 0;
}
#endif
