#pragma once

namespace wg_test {
    // A real caller-owned socket supplies the two nonblocking operations.
    // Only sends selected by the test can fail before reaching the kernel.
    struct Datagram {
        EndpointAddress source;
        std::size_t size;
        bool valid;
    };
    using Received = std::expected<std::optional<Datagram>, std::error_code>;
    using Sent = std::expected<void, std::error_code>;

    template<class Intercept = void>
    struct Socket {
        net::UdpSocket& udp;
        auto allows(this Socket const&, EndpointAddress const&) noexcept -> bool { return true; }
        auto send(this Socket& self, EndpointAddress target, Bytes wire) -> Sent {
            if constexpr (!std::same_as<Intercept, void>) {
                if (auto error = Intercept::before_send(wire)) return std::unexpected(*error);
            }
            return self.udp.send({target.family, target.address, target.port}, wire);
        }
        auto send_relay(this Socket&, PeerHandle, Bytes) -> Sent {
            return std::unexpected(std::make_error_code(std::errc::operation_not_supported));
        }
        auto receive(this Socket& self, std::span<std::uint8_t> bytes) -> Received {
            auto result = self.udp.receive(bytes);
            if (!result) return std::unexpected(result.error());
            if (!*result) return std::nullopt;
            auto const& packet = **result;
            auto const& src = packet.source;
            return Datagram{{src.family, src.address, src.port}, packet.size, packet.valid};
        }
    };

    template<class Port, class Policy>
    [[nodiscard]] auto create_port(PortOptions options, Policy policy) -> std::unique_ptr<Port> {
        SecretKey secret;
        std::iota(secret.writable().begin(), secret.writable().end(), std::uint8_t{0});
        auto result = Port::create(services(), std::move(secret), options, policy);
        return result ? std::move(*result) : nullptr;
    }

    [[nodiscard]] inline auto release_socket(net::UdpSocket& socket) -> bool {
        if (socket.native_handle() < 0 || !socket.local_endpoint()) return false;
        socket.close();
        return socket.native_handle() == -1 && !socket.local_endpoint();
    }
}
