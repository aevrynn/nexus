// Deterministic untrusted-input corpus & mutation fuzz regression suite covering:
// KDL 2.0 config, provider URI/Clash/sing-box/SIP008/OVPN converters, X.509 SPKI DER,
// HTTP/1.1 header/request framing, DNS wire queries/responses, and SBO TLS sniffer.
import std;
import config;
import crypto.spki;
import dns.message;
import http.connect;
import http.header;
import provider;
import sniff.tls;

namespace {
    struct Rng {
        std::uint64_t s = 0xd1b54a32d192ed03ull;
        auto next() noexcept -> std::uint64_t {
            std::uint64_t z = (s += 0x9e3779b97f4a7c15ull);
            z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ull;
            z = (z ^ (z >> 27)) * 0x94d049bb133111ebull;
            return z ^ (z >> 31);
        }
        auto mutate(std::string base) -> std::string {
            if (base.empty()) {
                base.resize(1 + static_cast<std::size_t>(next() % 64));
                for (char& c : base) c = static_cast<char>(next() & 0xff);
                return base;
            }
            auto ops = 1u + static_cast<unsigned>(next() % 4);
            for (unsigned i = 0; i < ops && !base.empty(); ++i) {
                auto kind = next() % 4;
                auto pos = static_cast<std::size_t>(next() % base.size());
                if (kind == 0) base[pos] ^= static_cast<char>(1u << (next() % 8));
                else if (kind == 1) base.resize(pos);
                else if (kind == 2) base.insert(pos, 1, static_cast<char>(next() & 0xff));
                else base[pos] = static_cast<char>(next() & 0xff);
            }
            return base;
        }
        auto fill(std::span<std::uint8_t> out) noexcept -> void {
            for (auto& b : out) b = static_cast<std::uint8_t>(next());
        }
    };

    auto fuzz_kdl_config(Rng& rng) -> bool {
        constexpr std::string_view kValid = R"kdl(schema-version 1
role "client"
inbounds {
    inbound "local" type="socks5" {
        listen host="127.0.0.1" port=1080
        authentication "none"
    }
}
outbounds {
    outbound "direct" type="direct"
}
routing {
    final "direct"
}
)kdl";
        if (auto r = config::parse_kdl(kValid); !r) {
            std::cerr << "kValid rejected: " << r.error() << "\n";
            return false;
        }

        std::string deep(400, '{');
        deep += std::string(400, '}');
        std::array<std::string_view, 9> const seeds{
            "",
            "schema-version 99999999999999999999999999999999",
            "schema-version 1\ninbound \"a\" { type \"socks5\"; listen \"[::1]:99999\"; }",
            "schema-version 1\ninbound \"unclosed { \"quote",
            "schema-version 1\n/* unterminated comment",
            std::string_view("schema-version 1\0inbound \"x\" {}", 31),
            "schema-version 1\noutbound \"a\" { type \"direct\"; }\noutbound \"a\" { type \"direct\"; }",
            "schema-version 1\nrouting { rules { rule { domain-regex \"(((((a\"; outbound \"direct\"; } } }",
            deep,
        };
        for (auto s : seeds) {
            if (config::parse_kdl(s).has_value()) return false;
        }
        for (int i = 0; i < 256; ++i) {
            auto m = rng.mutate(std::string(i % 2 == 0 ? kValid : seeds[i % seeds.size()]));
            (void)config::parse_kdl(m);
        }
        return true;
    }

    auto fuzz_provider_converters(Rng& rng) -> bool {
        std::array<std::string_view, 12> const bad_uris{
            "",
            "vless://not-a-uuid@example.com:443",
            "vless://11111111-1111-1111-1111-111111111111@[::1:443?security=reality",
            "trojan://pass@host:99999#frag",
            "ss://!!!invalid_base64!!!@127.0.0.1:8388",
            "hy2://pw@127.0.0.1:0?sni=a",
            "tuic://bad-uuid:pw@127.0.0.1:443",
            "wg://badkey@127.0.0.1:51820",
            "http://user:pass@host:port",
            "vless://11111111-1111-1111-1111-111111111111@host:443?pbk=$$$&sid=zzzz",
            std::string_view("vless://11111111-1111-1111-1111-111111111111@host:443\0extra", 58),
            "ss://2022-blake3-aes-128-gcm:short@127.0.0.1:8388",
        };
        for (auto u : bad_uris) (void)provider::parse_share_uri(u);

        // External file references in untrusted .ovpn MUST be rejected when allow_external_files=false.
        constexpr std::string_view kOvpnTraversal =
            "client\ndev tun\nproto udp\nremote 198.51.100.1 1194\nca /etc/passwd\ncert /etc/shadow\nkey /etc/hosts\n";
        auto trav = provider::parse_subscription(kOvpnTraversal, provider::ProviderFormat::ovpn, false);
        if (trav.has_value() && !trav->proxies.empty()) return false;

        std::array<std::string_view, 7> const sub_seeds{
            "proxies:\n  - {name: [unclosed\n",
            "{\"outbounds\":[{\"type\":\"vless\",\"server\":12345}]}",
            "{\"version\":1,\"servers\":[{\"server_port\":\"nan\"}]}",
            "client\n<ca>\nUNTERMINATED",
            "!!!not-base64-at-all!!!",
            std::string_view("proxies:\n  - name: a\0b\n", 23),
            kOvpnTraversal,
        };
        constexpr std::array<provider::ProviderFormat, 7> kFmts{
            provider::ProviderFormat::auto_detect, provider::ProviderFormat::uri_list,
            provider::ProviderFormat::base64_uri, provider::ProviderFormat::clash_yaml,
            provider::ProviderFormat::singbox_json, provider::ProviderFormat::sip008_json,
            provider::ProviderFormat::ovpn,
        };
        for (auto fmt : kFmts) {
            for (auto seed : sub_seeds) (void)provider::parse_subscription(seed, fmt, false);
        }
        for (int i = 0; i < 256; ++i) {
            auto m = rng.mutate(std::string(sub_seeds[i % sub_seeds.size()]));
            (void)provider::parse_subscription(m, kFmts[i % kFmts.size()], false);
            (void)provider::parse_share_uri(m);
        }
        return true;
    }

    auto fuzz_spki_der(Rng& rng) -> bool {
        // Empty, truncated ASN.1 SEQUENCE, oversized length, trailing bytes, unknown OID.
        std::vector<std::vector<std::uint8_t>> const malformed{
            {},
            {0x30},
            {0x30, 0x82, 0xff, 0xff, 0x00},
            {0x30, 0x03, 0x02, 0x01, 0x00, 0x99}, // trailing garbage
            {0x30, 0x05, 0x06, 0x03, 0x2a, 0x86, 0x48}, // OID only
            std::vector<std::uint8_t>(1024, 0x30),
        };
        for (auto const& der : malformed) {
            if (crypto::validate_spki_der_scheme(der).has_value()) return false;
        }
        std::vector<std::uint8_t> buf;
        for (int i = 0; i < 256; ++i) {
            buf.resize(static_cast<std::size_t>(rng.next() % 512));
            rng.fill(buf);
            (void)crypto::validate_spki_der_scheme(buf);
        }
        return true;
    }

    auto fuzz_http_headers(Rng& rng) -> bool {
        // Default 8192 first-line cap regression check + CRLF / obs-fold / smuggling vectors.
        if (http::inspect_header(std::string(8193, 'A') + "\r\n\r\n").status != http::HeaderStatus::malformed)
            return false;
        if (http::inspect_header(std::string(8192, 'A') + "\r\n\r\n").status != http::HeaderStatus::complete)
            return false;
        if (http::inspect_header(std::string(16385, 'A') + "\r\n\r\n").status != http::HeaderStatus::too_large)
            return false;

        std::array<std::string_view, 7> const smuggle{
            "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com\r\nContent-Length: 5\r\n\r\n",
            "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: chunked\r\n\r\n",
            "GET http://example.com/ HTTP/1.1\r\nHost: a\r\n obs-fold: b\r\n\r\n",
            "GET http://example.com/ HTTP/1.1\r\nBad Header: x\r\n\r\n",
            std::string_view("GET http://example.com/ HTTP/1.1\r\nX-Nul: a\0b\r\n\r\n", 48),
            "CONNECT [::1:443 HTTP/1.1\r\nHost: [::1]\r\n\r\n",
            "GET http://example.com/ HTTP/1.1\r\nX-Ctl: \x01\r\n\r\n",
        };
        for (auto s : smuggle) {
            auto hv = http::inspect_header(s);
            if (hv.status == http::HeaderStatus::complete) {
                http::HeaderFieldCursor cur(hv.field_lines);
                while (cur.next().status == http::HeaderFieldStatus::field) {}
            }
            (void)http::parse_connect(s);
            (void)http::parse_forward_request(s);
        }
        for (int i = 0; i < 256; ++i) {
            auto m = rng.mutate(std::string(smuggle[i % smuggle.size()]));
            auto hv = http::inspect_header(m);
            if (hv.status == http::HeaderStatus::complete) {
                http::HeaderFieldCursor cur(hv.field_lines);
                while (cur.next().status == http::HeaderFieldStatus::field) {}
            }
            (void)http::parse_connect(m);
            (void)http::parse_forward_request(m);
        }
        return true;
    }

    auto fuzz_dns_and_tls_sniffer(Rng& rng) -> bool {
        // Classic self-referential DNS compression pointer loop (0xC0 0x0C at offset 12).
        std::array<std::uint8_t, 18> const ptr_loop{
            0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01,
        };
        if (dns::parse_query(ptr_loop).has_value()) return false;
        dns::Question const expected{"example.com", 1, 1};
        if (dns::parse_response(ptr_loop, 0x1234, expected).has_value()) return false;

        std::vector<std::uint8_t> buf;
        std::array<std::uint8_t, 2048> inline_scratch{};
        std::vector<std::uint8_t> dyn_scratch;
        for (int i = 0; i < 256; ++i) {
            buf.resize(static_cast<std::size_t>(rng.next() % 512));
            rng.fill(buf);
            (void)dns::parse_query(buf);
            (void)dns::parse_response(buf, 0x1234, expected);
            (void)sniff::inspect_client_hello_body(buf);

            sniff::TlsSniffer sniffer;
            dyn_scratch.clear();
            std::size_t pos = 0;
            while (pos < buf.size()) {
                std::size_t step = 1 + static_cast<std::size_t>(rng.next() % 19);
                auto chunk = std::span(buf).subspan(pos, std::min(step, buf.size() - pos));
                auto res = sniffer.feed_growable(chunk, inline_scratch, dyn_scratch, 16384);
                pos += chunk.size();
                if (res.status != sniff::TlsStatus::need_more) break;
            }
        }
        return true;
    }
}

auto main() -> int {
    Rng rng;
    if (!fuzz_kdl_config(rng)) { std::cerr << "FAIL: fuzz_kdl_config\n"; return 1; }
    if (!fuzz_provider_converters(rng)) { std::cerr << "FAIL: fuzz_provider_converters\n"; return 2; }
    if (!fuzz_spki_der(rng)) { std::cerr << "FAIL: fuzz_spki_der\n"; return 3; }
    if (!fuzz_http_headers(rng)) { std::cerr << "FAIL: fuzz_http_headers\n"; return 4; }
    if (!fuzz_dns_and_tls_sniffer(rng)) { std::cerr << "FAIL: fuzz_dns_and_tls_sniffer\n"; return 5; }
    std::println("PASS: parser_corpus_fuzz_unit (KDL 2.0 + Provider + SPKI DER + HTTP/1.1 + DNS + TLS SBO Sniffer)");
    return 0;
}
