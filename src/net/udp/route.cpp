module udp.route;
import std;

namespace udp {
    auto RoutedBridge4::prepare_parsed(packet::Udp4View const& parsed, std::uint64_t now)
        -> std::expected<SendTicket, RoutedError> {
        auto const& address = parsed.destination;
        if (!parsed.destination_port || std::ranges::all_of(address, [](auto b) { return b == 0; }))
            return std::unexpected(RoutedError{RouteError::invalid_target});
        auto result = bridge_.prepare_parsed(parsed, now);
        if (!result) return std::unexpected(RoutedError{result.error()});
        return std::move(*result);
    }
    auto RoutedBridge4::prepare(std::span<std::uint8_t const> input, std::uint64_t now)
        -> std::expected<OutboundDatagram, RoutedError> {
        auto parsed = packet::parse_udp4(input);
        if (!parsed) return std::unexpected(RoutedError{RouteError::invalid_packet});
        packet::Bytes payload(parsed->payload.begin(), parsed->payload.end());
        auto send = prepare_parsed(*parsed, now);
        if (!send) return std::unexpected(send.error());
        return OutboundDatagram{send->flow, send->token, {parsed->destination, parsed->destination_port}, std::move(payload)};
    }
    auto RoutedBridge6::prepare_parsed(packet::Udp6View const& parsed, std::uint64_t now)
        -> std::expected<SendTicket, RoutedError> {
        auto const& a = parsed.destination;
        bool mapped = std::ranges::all_of(std::span(a).first<10>(), [](auto b) { return b == 0; }) &&
                      a[10] == 0xff && a[11] == 0xff;
        if (!parsed.destination_port || std::ranges::all_of(a, [](auto b) { return b == 0; }) ||
            (mapped && std::ranges::all_of(std::span(a).last<4>(), [](auto b) { return b == 0; })))
            return std::unexpected(RoutedError{RouteError::invalid_target});
        auto result = bridge_.prepare_parsed(parsed, now);
        if (!result) return std::unexpected(RoutedError{result.error()});
        return std::move(*result);
    }
    auto RoutedBridge6::prepare(std::span<std::uint8_t const> input, std::uint64_t now)
        -> std::expected<OutboundDatagram6, RoutedError> {
        auto parsed = packet::parse_udp6(input);
        if (!parsed) return std::unexpected(RoutedError{RouteError::invalid_packet});
        packet::Bytes payload(parsed->payload.begin(), parsed->payload.end());
        auto send = prepare_parsed(*parsed, now);
        if (!send) return std::unexpected(send.error());
        return OutboundDatagram6{send->flow, send->token, {parsed->destination, parsed->destination_port}, std::move(payload)};
    }
}
