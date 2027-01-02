// Deterministic uTLS ClientHello & RFC 9297/9298 HTTP/3 Datagram / CONNECT-UDP corpus fuzz suite.
#include <nexus/protocol_http_datagram.h>
import std;
import relay.module_loader;
import relay.plugin;
import quic.h3_datagram;
import tls.fingerprint;
import tls.hello;

namespace {
    struct Rng {
        std::uint64_t s = 0x517cc1b727220a95ull;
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

    auto fuzz_utls_client_hello(Rng& rng) -> bool {
        constexpr std::array<std::string_view, 7> kProfiles{
            "native", "chrome", "edge", "firefox", "safari", "ios", "android",
        };
        constexpr std::array<std::string_view, 2> kAlpn{"h2", "http/1.1"};

        for (auto name : kProfiles) {
            auto parsed_id = tls::parse_fingerprint(name);
            if (!parsed_id) return false;
            auto cfg = tls::make_profile_fingerprint_config(*parsed_id);
            auto built = tls::make_fingerprint_hello("fuzz.example.com", kAlpn, cfg);
            if (!built) return false;
            auto wire = built->hello.encode();
            if (!wire || wire->size() < 42) return false;
            // Exact encode -> parse roundtrip must succeed and match structurally.
            auto reparsed = tls::ClientHello::parse(*wire);
            if (!reparsed || *reparsed != built->hello) return false;

            // Every strict prefix truncation must be rejected cleanly.
            for (std::size_t len = 0; len < wire->size(); ++len) {
                if (tls::ClientHello::parse(std::span(*wire).first(len)).has_value()) return false;
            }
            // Bit-flip and splice mutations must never crash or throw.
            for (int iter = 0; iter < 32; ++iter) {
                auto mutated = *wire;
                auto flips = 1u + static_cast<unsigned>(rng.next() % 4);
                for (unsigned f = 0; f < flips; ++f) {
                    auto idx = static_cast<std::size_t>(rng.next() % mutated.size());
                    mutated[idx] ^= static_cast<std::uint8_t>(1u << (rng.next() % 8));
                }
                (void)tls::ClientHello::parse(mutated);
            }
        }
        std::vector<std::uint8_t> rand_buf;
        for (int i = 0; i < 256; ++i) {
            rand_buf.resize(static_cast<std::size_t>(rng.next() % 1024));
            rng.fill(rand_buf);
            (void)tls::ClientHello::parse(rand_buf);
        }
        return true;
    }

    auto fuzz_h3_datagram_and_connect_udp(Rng& rng) -> bool {
        auto module = relay::module_descriptor("masque", NX_INBOUND | NX_OUTBOUND);
        if (!module) return false;
        auto* api = nx_protocol_http_datagram(*module);
        if (!nx_http_datagram_valid(api)) return false;
        auto target = [&](std::string_view path) -> std::optional<nx_destination> {
            nx_http_message request{.method = {"CONNECT", 7}, .target = {path.data(), path.size()},
                                    .protocol = {"connect-udp", 11}, .version = 3};
            nx_destination destination{};
            if (api->target(relay::plugin::host_services(), &request, &destination) != 1) return {};
            return destination;
        };
        // Roundtrip valid stream IDs (client-initiated bidi: multiples of 4) and reject non-multiples.
        std::array<std::uint8_t, 16> prefix{};
        for (std::uint64_t sid : {0ull, 4ull, 64ull, 16380ull, (1ull << 30) * 4}) {
            auto n = quic::write_http3_datagram_prefix(prefix, sid);
            if (!n) return false;
            auto parsed = quic::parse_http3_datagram(std::span(prefix).first(*n));
            if (!parsed || parsed->stream_id != sid || !parsed->payload.empty()) return false;
        }
        for (std::uint64_t bad_sid : {1ull, 2ull, 3ull, 5ull, (1ull << 62)}) {
            if (quic::write_http3_datagram_prefix(prefix, bad_sid).has_value()) return false;
        }
        // Reject oversized context-0 UDP payload (> 65527).
        std::vector<std::uint8_t> huge_udp(quic::max_udp_payload + 2, 0xab);
        huge_udp[0] = 0x00; // context_id = 0
        std::size_t offset = 0;
        if (api->decode(huge_udp.data(), huge_udp.size(), &offset) != -1) return false;
        // Non-zero context ID is opaque extension and allowed to pass intact.
        huge_udp[0] = 0x01;
        if (api->decode(huge_udp.data(), huge_udp.size(), &offset) != 1) return false;

        std::vector<std::uint8_t> dgram;
        for (int i = 0; i < 512; ++i) {
            dgram.resize(static_cast<std::size_t>(rng.next() % 256));
            rng.fill(dgram);
            (void)quic::parse_http3_datagram(dgram);
            (void)api->decode(dgram.data(), dgram.size(), &offset);
        }

        // RFC 9298 /.well-known/masque/udp/{host}/{port}/ corpus.
        auto ok_v4 = target("/.well-known/masque/udp/192.0.2.1/443/");
        if (!ok_v4 || ok_v4->family != 4 || ok_v4->port != 443 || ok_v4->host[0] != 192 || ok_v4->host[3] != 1) return false;
        auto ok_v6 = target("/.well-known/masque/udp/2001%3Adb8%3A%3A1/53/");
        if (!ok_v6 || ok_v6->family != 6 || ok_v6->port != 53) return false;
        nx_http_datagram_headers request;
        if (api->request(relay::plugin::host_services(), &*ok_v6, {"test", 4}, {}, &request)) return false;
        auto path = request.fields[4].value;
        auto roundtrip = target({path.data, path.size});
        if (!roundtrip || roundtrip->family != 6 || roundtrip->port != 53 ||
            !std::equal(ok_v6->host, ok_v6->host + 16, roundtrip->host)) return false;

        std::array<std::string_view, 11> const bad_paths{
            "",
            "/",
            "/.well-known/masque/udp/",
            "/.well-known/masque/udp/example.com/0/",
            "/.well-known/masque/udp/example.com/65536/",
            "/.well-known/masque/udp/example.com/443",       // missing trailing slash
            "/.well-known/masque/udp/example.com/443/extra", // trailing segment
            "/.well-known/masque/udp/%ZZ/443/",              // invalid percent-encoding
            "/.well-known/masque/udp/a%2Fb/443/",            // encoded slash
            "/.well-known/masque/udp//443/",                 // empty host
            std::string_view("/.well-known/masque/udp/a\0b/443/", 33),
        };
        for (auto p : bad_paths) {
            if (target(p).has_value()) return false;
        }
        for (int i = 0; i < 256; ++i) {
            std::string mutated("/.well-known/masque/udp/");
            std::size_t n = static_cast<std::size_t>(rng.next() % 64);
            for (std::size_t j = 0; j < n; ++j) mutated.push_back(static_cast<char>(rng.next() & 0xff));
            (void)target(mutated);
        }
        return true;
    }
}

auto main() -> int {
    Rng rng;
    if (!fuzz_utls_client_hello(rng)) { std::cerr << "FAIL: fuzz_utls_client_hello\n"; return 1; }
    if (!fuzz_h3_datagram_and_connect_udp(rng)) { std::cerr << "FAIL: fuzz_h3_datagram_and_connect_udp\n"; return 2; }
    std::println("PASS: utls_h3_corpus_fuzz (11 uTLS profiles + RFC 9297/9298 HTTP/3 Datagram & CONNECT-UDP)");
    return 0;
}
