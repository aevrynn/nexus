import std;
import config;
import rules;
import sniff.tcp;
import sniff.extra;

namespace {
    auto require(bool ok, std::string_view msg) -> void {
        if (!ok) { std::cerr << "FAIL: " << msg << '\n'; std::exit(1); }
    }
}

int main() {
    // 1. Extra TCP & UDP protocol sniffers.
    {
        sniff::TcpSniffer bt_sniffer;
        std::vector<std::uint8_t> partial{0x13, 'B', 'i', 't'};
        auto s1 = bt_sniffer.feed(partial);
        require(s1.status == sniff::TcpStatus::need_more, "bt partial");
        std::vector<std::uint8_t> rest{'T', 'o', 'r', 'r', 'e', 'n', 't', ' ', 'p', 'r', 'o', 't', 'o', 'c', 'o', 'l'};
        auto s2 = bt_sniffer.feed(rest);
        require(s2.status == sniff::TcpStatus::matched && s2.protocol == sniff::TcpProtocol::bittorrent, "bt match");

        sniff::TcpSniffer rdp_sniffer;
        std::vector<std::uint8_t> rdp{0x03, 0x00, 0x00, 0x13, 0x0e, 0xe0, 0x00, 0x00, 0x00, 0x00, 0x00, 'C', 'o', 'o', 'k', 'i', 'e', ':', ' '};
        auto sr = rdp_sniffer.feed(rdp);
        require(sr.status == sniff::TcpStatus::matched && sr.protocol == sniff::TcpProtocol::rdp, "rdp match");

        sniff::TcpSniffer http_sniffer;
        std::string_view req = "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n";
        auto sh = http_sniffer.feed(std::span<std::uint8_t const>(reinterpret_cast<std::uint8_t const*>(req.data()), req.size()));
        require(sh.status == sniff::TcpStatus::matched && sh.protocol == sniff::TcpProtocol::http, "http match");

        std::array<std::uint8_t, 20> dtls{0x16, 0xfe, 0xfd, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x05, 1, 2, 3, 4, 5};
        require(sniff::inspect_dtls_udp(dtls), "dtls udp");
        dtls[1] = 0xaa;
        require(!sniff::inspect_dtls_udp(dtls), "non-dtls udp");

        std::array<std::uint8_t, 48> ntp{};
        ntp[0] = 0x23;
        require(sniff::inspect_ntp_udp(ntp), "ntp udp");
        require(!sniff::inspect_ntp_udp(std::span(ntp).first(32)), "short ntp rejected");

        std::array<std::uint8_t, 16> utrk{0x00, 0x00, 0x04, 0x17, 0x27, 0x10, 0x19, 0x80, 0, 0, 0, 0, 1, 2, 3, 4};
        require(sniff::inspect_bittorrent_udp(utrk), "bt udp tracker");
        std::string_view dht = "d1:ad2:id20:01234567890123456789e1:q4:ping1:t2:aa1:y1:qe";
        require(sniff::inspect_bittorrent_udp(std::span<std::uint8_t const>(reinterpret_cast<std::uint8_t const*>(dht.data()), dht.size())), "bt dht");
    }

    // 2. ip-is-cgnat / source-ip-is-cgnat & new protocols.
    {
        rules::RuleSet set{};
        set.rules.push_back({"ip-is-cgnat", "true", {}});
        set.rules.push_back({"source-ip-is-cgnat", "true", {}});
        set.rules.push_back({"protocol", "bittorrent", {}});
        set.rules.push_back({"protocol", "dtls", {}});
        set.rules.push_back({"protocol", "rdp", {}});
        set.rules.push_back({"protocol", "ntp", {}});
        auto matcher = rules::Matcher::compile(set);
        require(matcher.has_value(), "matcher compile");

        require(matcher->match({.ip = "100.64.0.1", .port = 80, .network = rules::Network::tcp}).value() == std::optional<std::size_t>{0}, "cgnat low");
        require(matcher->match({.ip = "100.127.255.254", .port = 80, .network = rules::Network::tcp}).value() == std::optional<std::size_t>{0}, "cgnat high");
        require(!matcher->match({.ip = "100.63.255.255", .port = 80, .network = rules::Network::tcp}).value().has_value(), "non-cgnat low");
        require(!matcher->match({.ip = "100.128.0.0", .port = 80, .network = rules::Network::tcp}).value().has_value(), "non-cgnat high");
        require(matcher->match({.ip = "8.8.8.8", .port = 443, .network = rules::Network::udp, .source_ip = "100.100.1.2"}).value() == std::optional<std::size_t>{1}, "src cgnat");
        require(matcher->match({.ip = "8.8.8.8", .port = 6881, .network = rules::Network::tcp, .protocol = rules::Protocol::bittorrent}).value() == std::optional<std::size_t>{2}, "proto bt");
        require(matcher->match({.ip = "8.8.8.8", .port = 4433, .network = rules::Network::udp, .protocol = rules::Protocol::dtls}).value() == std::optional<std::size_t>{3}, "proto dtls");
        require(matcher->match({.ip = "8.8.8.8", .port = 3389, .network = rules::Network::tcp, .protocol = rules::Protocol::rdp}).value() == std::optional<std::size_t>{4}, "proto rdp");
        require(matcher->match({.ip = "8.8.8.8", .port = 123, .network = rules::Network::udp, .protocol = rules::Protocol::ntp}).value() == std::optional<std::size_t>{5}, "proto ntp");
    }

    // 3. Config parsing and RouteProgram options: override-address, override-port, tls-fragment-fallback-delay-ms.
    {
        std::string kdl = R"kdl(
inbounds {
    inbound "socks" type="socks5" {
        listen host="127.0.0.1" port=1080
        authentication "none"
    }
}
outbounds { outbound "direct" type="direct"; }
routing {
    rules sniff-timeout-ms=500 unknown="skip" udp=#true {
        - action="sniff"
        - action="route-options" tls-record-fragment=#true tls-fragment-min=8 tls-fragment-max=32 tls-fragment-fallback-delay-ms=45 override-port=8443 {
            protocol "rdp"
        }
        - action="route" to="direct" override-address="198.51.100.2" {
            ip-is-cgnat #true
        }
    }
    final "direct"
}
)kdl";
        auto cfg = config::parse_kdl(kdl);
        require(cfg.has_value(), cfg ? "" : cfg.error());
        require(cfg->ordered_tcp && cfg->ordered_tcp->rules.size() == 3, "ordered_tcp rules");
        require(cfg->ordered_tcp->rules[1].tls_fragment_fallback_delay_ms == 45, "fallback delay");
        require(cfg->ordered_tcp->rules[1].override_port == 8443, "override port");
        require(cfg->ordered_tcp->rules[2].override_address == std::optional<std::string>("198.51.100.2"), "override addr");
        require(cfg->ordered_tcp->sniff_max_packets == 16 && cfg->ordered_tcp->sniff_max_bytes == 65535, "sing-box aligned default sniff caps");
    }

    // 4. Configurable sniff-max-packets and sniff-max-bytes (including 0 = unbounded).
    {
        auto parse_with = [](std::string_view props) {
            std::string doc = "inbounds { inbound \"socks\" type=\"socks5\" { listen host=\"127.0.0.1\" port=1080; authentication \"none\"; }; }\noutbounds { outbound \"direct\" type=\"direct\"; }\nrouting { rules ";
            doc += props;
            doc += " { - action=\"sniff\"; }; final \"direct\"; }\n";
            return config::parse_kdl(doc);
        };
        auto def = parse_with("");
        require(def.has_value() && def->ordered_tcp && def->ordered_tcp->sniff_timeout_ms == 300 &&
                def->ordered_tcp->sniff_max_packets == 16 && def->ordered_tcp->sniff_max_bytes == 65535 &&
                def->ordered_tcp->sniff_max_flows == 0 && !def->ordered_tcp->sniff_skip_ports.has_value(), "ergonomic defaults");
        auto unb = parse_with("sniff-max-packets=0 sniff-max-bytes=0 sniff-max-flows=0 sniff-skip-ports=\"none\"");
        require(unb.has_value() && unb->ordered_tcp && unb->ordered_tcp->sniff_max_packets == 0 &&
                unb->ordered_tcp->sniff_max_bytes == 0 && unb->ordered_tcp->sniff_max_flows == 0 &&
                unb->ordered_tcp->sniff_skip_ports.has_value() && unb->ordered_tcp->sniff_skip_ports->empty(), "unbounded sniff caps");
        auto custom = parse_with("sniff-max-packets=32 sniff-max-bytes=131072 sniff-max-flows=64 sniff-skip-ports=\"25,110,143,587\"");
        require(custom.has_value() && custom->ordered_tcp && custom->ordered_tcp->sniff_max_packets == 32 &&
                custom->ordered_tcp->sniff_max_bytes == 131072 && custom->ordered_tcp->sniff_max_flows == 64 &&
                custom->ordered_tcp->sniff_skip_ports && custom->ordered_tcp->sniff_skip_ports->size() == 4, "custom sniff caps");
        require(!parse_with("sniff-skip-ports=\"0\"").has_value(), "reject invalid skip port 0");
    }

    // 5. Owning SBO TcpSniffer dynamic growth (>16 KiB HTTP header & unbounded 0 mode).
    {
        std::string big_http = "GET / HTTP/1.1\r\nHost: big.example\r\nX-Pad: ";
        big_http.append(24000, 'a');
        big_http += "\r\n\r\n";
        auto bytes = std::span<std::uint8_t const>(reinterpret_cast<std::uint8_t const*>(big_http.data()), big_http.size());
        sniff::TcpSniffer def_sn; // default 65535
        auto r1 = def_sn.feed(bytes);
        require(r1.status == sniff::TcpStatus::matched && r1.protocol == sniff::TcpProtocol::http &&
                r1.domain == std::optional<std::string_view>("big.example"), "default 65535 TcpSniffer handles >16 KiB HTTP");
        std::string huge_http = "GET / HTTP/1.1\r\nHost: huge.example\r\nX-Pad: ";
        huge_http.append(72000, 'b');
        huge_http += "\r\n\r\n";
        auto huge_bytes = std::span<std::uint8_t const>(reinterpret_cast<std::uint8_t const*>(huge_http.data()), huge_http.size());
        sniff::TcpSniffer cap_sn; // default 65535 rejects >65535
        require(cap_sn.feed(huge_bytes).status == sniff::TcpStatus::too_large, "default 65535 caps >65535 HTTP");
        sniff::TcpSniffer unb_sn(0); // 0 = unbounded
        auto r2 = unb_sn.feed(huge_bytes);
        require(r2.status == sniff::TcpStatus::matched && r2.domain == std::optional<std::string_view>("huge.example"),
                "unbounded TcpSniffer(0) handles >65535 HTTP");
    }

    std::cout << "BATCH 167 SNIFF AND ROUTE ACTIONS UNIT TESTS PASSED\n";
    return 0;
}
