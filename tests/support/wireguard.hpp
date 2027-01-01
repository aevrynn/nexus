#pragma once

namespace wg_test {
    using namespace wireguard;
    using PrivateKey = wireguard::crypto::X25519Private;

    [[nodiscard]] inline auto services() noexcept -> wireguard::crypto::Services const& {
        return *relay::plugin::key_services();
    }

    [[nodiscard]] inline auto key(unsigned first) -> PrivateKey {
        SecretKey bytes;
        std::iota(bytes.writable().begin(), bytes.writable().end(), static_cast<std::uint8_t>(first));
        return PrivateKey(services(), std::move(bytes));
    }

    [[nodiscard]] inline auto public_key(unsigned first) -> Key {
        auto result = key(first).public_key();
        if (!result) std::terminate();
        return *result;
    }

    [[nodiscard]] inline auto enqueue(Endpoint& endpoint, Bytes packet, Clock::time_point now)
        -> std::expected<void, EndpointFailure> {
        auto parsed = parse_inner_packet(packet);
        if (!parsed || parsed->packet.size() != packet.size())
            return std::unexpected(EndpointFailure{EndpointError::invalid_packet, {}});
        return endpoint.enqueue(*parsed, now);
    }

    // Build a remote peer's staged wire buffer, including deliberately
    // malformed plaintext used to exercise authenticated input rejection.
    [[nodiscard]] inline auto seal(Session& session, Bytes input, Clock::time_point now)
        -> std::expected<std::vector<std::uint8_t>, Error> {
        std::vector<std::uint8_t> wire(Session::wire_size(input.size(), endpoint_max_inner_mtu));
        std::ranges::copy(input, wire.begin() + transport_header_size);
        auto sealed = session.seal_staged(wire, now);
        if (!sealed) return std::unexpected(sealed.error());
        return wire;
    }
}
