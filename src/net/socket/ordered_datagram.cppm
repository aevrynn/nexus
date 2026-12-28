export module net.ordered_datagram;
import std;
export import functional;
import net.datagram_frame;
import net.udp_socket;
import sniff.udp_quic;
import capy;
import rules;

export namespace net::stream_datagrams {
    // Resolve adaptive choices after sniffing. An explicit timeout anywhere
    // in the matching rule chain wins, with the last explicit value taking precedence.
    struct RouteIdleTimeout {
        std::uint32_t milliseconds = 0;
        bool adaptive = false;

        auto apply(rules::ProgramAction const& action) noexcept -> void {
            if (action.udp_timeout_ms) milliseconds = action.udp_timeout_ms;
            adaptive |= action.udp_adaptive_timeout;
        }
        [[nodiscard]] auto resolve(std::optional<rules::Protocol> protocol, std::uint16_t port) const noexcept -> std::uint32_t {
            if (milliseconds || !adaptive) return milliseconds;
            return rules::adaptive_udp_timeout_ms(protocol, port, 0);
        }
    };

    struct OrderedSelection {
        std::size_t outbound;
        std::vector<UdpEndpoint> candidates;
        std::optional<std::size_t> rule{};
        std::optional<std::vector<std::uint8_t>> dns_reply;
        std::optional<std::string> resolved_domain{};
        std::uint16_t resolved_port = 0;
        bool replaced_address = false;
        std::uint32_t idle_timeout_ms = 0; // Zero selects the listener's fallback for this packet.
    };
    using OrderedSniffer=functional::move_only_function<capy::task<sniff::QuicProbeResult>(
        std::chrono::steady_clock::time_point,std::uint32_t,std::uint32_t) const>;
    using OrderedRouter=functional::move_only_function<capy::task<std::optional<OrderedSelection>>(
        ProxyAddress const&,std::span<std::uint8_t const>,std::chrono::steady_clock::time_point received,
        std::chrono::steady_clock::time_point& deadline,OrderedSniffer const&) const>;
}
