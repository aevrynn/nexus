import std;
import sniff.tls;
import quic.http3_client;
import quic.transport_options;
import dns.fakeip_registry;
import dns.fakeip_request;
import net.datagram_frame;
import rules;

auto main() -> int {
    // 1. Verify net-core TLS sniffer + generic QUIC/HTTP3 options.
    sniff::TlsSniffer sniffer{};
    std::array<std::uint8_t, 6> not_tls{0x47, 0x45, 0x54, 0x20, 0x2f, 0x20};
    std::array<std::uint8_t, 256> scratch{};
    if (sniffer.feed(not_tls, scratch).status != sniff::TlsStatus::not_tls) return 1;

    quic::TransportOptions opts{};
    opts.handshake_timeout = std::chrono::milliseconds(3000);
    if (!opts.valid()) return 2;

    // 2. Translate an address in a consumer with no protocol dependencies.
    dns::FakeIpRegistry registry(16);
    net::ProxyAddress req{net::ProxyAddressFamily::ipv4, {93, 184, 216, 34}, 4, 443};
    auto translated = dns::translate_fakeip_request(registry, req, 1, std::chrono::steady_clock::now());
    if (!translated || translated->target != nullptr || translated->request != req) return 3;

    // 3. Verify policy rule engine compiles and works standalone.
    if (!rules::valid_domain("example.com") || rules::valid_domain("invalid domain")) return 4;

    std::println("net-core + dns + policy standalone consumer ok");
    return 0;
}
