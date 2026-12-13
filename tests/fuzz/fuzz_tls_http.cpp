// Coverage-guided libFuzzer + ASan/UBSan harness for TLS sniffer, X.509 SPKI DER,
// HTTP/1.1 header/CONNECT/forward parser, and HTTP protocol sniffer.
import std;
import crypto.spki;
import http.connect;
import http.header;
import http.sniff;
import sniff.tls;

extern "C" int LLVMFuzzerTestOneInput(std::uint8_t const* data, std::size_t size) {
    if (size < 2 || size > 65536) return 0;
    auto sel = data[0];
    auto payload = std::span<std::uint8_t const>(data + 1, size - 1);
    std::string_view text(reinterpret_cast<char const*>(payload.data()), payload.size());

    switch (sel % 5) {
        case 0:
            (void)sniff::inspect_client_hello_body(payload);
            break;
        case 1: {
            std::array<std::uint8_t, 2048> inline_scratch{};
            std::vector<std::uint8_t> dyn_scratch;
            sniff::TlsSniffer sniffer;
            std::size_t step = 1 + (payload[0] % 31);
            for (std::size_t pos = 0; pos < payload.size();) {
                auto chunk = payload.subspan(pos, std::min(step, payload.size() - pos));
                auto r = sniffer.feed_growable(chunk, inline_scratch, dyn_scratch, 32768);
                pos += chunk.size();
                if (r.status != sniff::TlsStatus::need_more) break;
            }
            (void)sniffer.finish();
            break;
        }
        case 2:
            (void)crypto::validate_spki_der_scheme(payload);
            break;
        case 3: {
            auto hv = http::inspect_header(text);
            if (hv.status == http::HeaderStatus::complete) {
                http::HeaderFieldCursor cur(hv.field_lines);
                while (cur.next().status == http::HeaderFieldStatus::field) {}
            }
            (void)http::parse_connect(text);
            (void)http::parse_forward_request(text);
            break;
        }
        case 4: {
            http::HttpSniffer sniffer;
            (void)sniffer.inspect(text);
            break;
        }
    }
    return 0;
}

#ifndef NEXUS_LIBFUZZER
auto main(int argc, char** argv) -> int {
    std::string_view const smoke = "\x03GET / HTTP/1.1\r\nHost: example.com\r\n\r\n";
    for (std::uint8_t s = 0; s < 5; ++s) {
        std::vector<std::uint8_t> copy(smoke.begin(), smoke.end());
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
