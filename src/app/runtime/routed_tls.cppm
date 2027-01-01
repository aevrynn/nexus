// Routed DNS and HTTP share the relay session once dialing has completed.
export module cli.routed_tls;
import std;
import capy;
import relay;
import net.stream_relay;
import tls.corosio_application;
import tls.corosio_application_io;
import tls.application_io;
import tls.corosio_client;
import tls.byte_stream;

export namespace cli {
    struct RoutedStream {
        relay::Session& session;

        RoutedStream(relay::Session& owner) noexcept : session(owner) {}
        auto read(std::span<std::uint8_t> bytes) { return session.tunnel->read(bytes); }
        auto send(std::span<std::uint8_t const> bytes) { return session.tunnel->send(bytes); }
        auto close_output() { return session.tunnel->close_output(); }
        auto cancel() noexcept -> void { session.close(); }
    };
}

using RoutedSocket = net::ByteStreamAdapter<cli::RoutedStream>;
template auto tls::detail::ClientConnection<RoutedSocket>::start()
    -> capy::task<std::expected<void, tls::detail::AsyncHandshakeError>>;
template auto tls::detail::ApplicationConnection<RoutedSocket>::send_all(
    std::span<std::uint8_t const>, tls::detail::ApplicationDeadline)
    -> capy::task<std::expected<void, tls::detail::AsyncApplicationError>>;
template auto tls::detail::ApplicationInput::read_into(
    RoutedSocket&, tls::ApplicationIo&, std::span<std::uint8_t>, tls::detail::ApplicationDeadline,
    tls::detail::ReadTimeoutPolicy) -> capy::task<std::expected<tls::detail::AsyncReadIntoResult, tls::detail::AsyncApplicationError>>;
template class tls::detail::ApplicationStreamReader<RoutedSocket>;
template class tls::detail::ByteStream<RoutedSocket>;
