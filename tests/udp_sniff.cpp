import std;
import rules;
import sniff.route_udp;

namespace {
    using Bytes = std::vector<std::uint8_t>;
    using enum rules::Protocol;

    void require(bool ok, std::string_view label) {
        if (!ok) {
            std::cerr << "FAIL: " << label << '\n';
            std::exit(1);
        }
    }

    auto relay(std::uint8_t type, Bytes const& payload) -> Bytes {
        Bytes packet{0, 0, 0x7a, type, 1, 2, 3, 0};
        packet.append_range(payload);
        return packet;
    }
}

int main() {
    sniff::UdpSniffer all{};
    require(!all.inspect({}), "empty UDP");
    for (auto [type, size] : {std::pair{1, 148}, {2, 92}, {3, 64}, {1, 1348}, {2, 1196}}) {
        Bytes packet(size);
        packet[0] = static_cast<std::uint8_t>(type);
        require(all.inspect(packet) == wireguard && all.inspect(relay(0x12, packet)) == wireguard, "WireGuard handshake");
        require(!all.inspect(std::span(packet).first(size - 1)), "truncated handshake");
        packet[3] = 0x80;
        require((all.inspect(packet) == wireguard) == (size > 1000), "retry bit limited to hybrid");
        packet[1] = 1;
        require(!all.inspect(packet), "invalid handshake flags");
    }
    Bytes transport(32);
    transport[0] = 4;
    require(!all.inspect(transport), "raw transport is ambiguous");
    auto wg = relay(0x12, transport);
    require(all.inspect(wg) == wireguard, "relayed transport");
    require(!all.inspect(std::span(wg).first(39)), "short transport");
    wg[1] = 0x80;
    require(!all.inspect(wg), "OAM on WireGuard");

    Bytes disco{'T', 'S', 0xf0, 0x9f, 0x92, 0xac};
    disco.resize(62);
    require(all.inspect(disco) == tailscale_disco && !all.inspect(std::span(disco).first(61)), "Disco size");
    auto ts = relay(0x11, disco);
    require(all.inspect(ts) == tailscale_disco, "relayed Disco");
    ts[1] = 0x80;
    require(all.inspect(ts) == tailscale_disco, "Disco OAM");
    ts[7] = 1;
    require(!all.inspect(ts) && !all.inspect(relay(0x12, disco)), "invalid relay header");
    auto mask = rules::parse_protocol_list("wireguard,tailscale-disco");
    require(mask && sniff::UdpSniffer{*mask}.inspect(disco) == tailscale_disco, "Disco enabled");
    rules::ProgramInput input{};
    sniff::apply_udp_protocol(input, tailscale_disco);
    require(input.protocol == tailscale_disco && input.client == "tailscale" &&
            input.domain_absent[static_cast<std::size_t>(rules::DomainSource::sniffed)], "Disco client metadata");
    auto wg_only = rules::protocol_mask(wireguard);
    require(!sniff::UdpSniffer{wg_only}.inspect(disco), "sniffer selection");
    auto matcher = rules::Matcher::compile(rules::RuleSet{{{"protocol", "tailscale-disco"}}});
    require(matcher && matcher->match({.ip = "192.0.2.1", .port = 443, .network = rules::Network::udp,
                                      .protocol = tailscale_disco}).value() == 0, "Disco protocol rule");
    disco[5] ^= 1;
    require(!all.inspect(disco), "invalid Disco magic");
}
