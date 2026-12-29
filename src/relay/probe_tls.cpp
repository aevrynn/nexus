// TLS-capable outbound HTTPS and HTTP/2 PING probe implementation.
module relay;
import :probe_wire;
import std;
import net.stream_relay;
import capy;
import net.socket_stream;
import tls.byte_stream;
import tls.client_handshake_io;
import tls.corosio_client;
import tls.profiles;

namespace relay {
    namespace probe_detail {
        template<class TlsSocket>
        auto exchange_tls(
            Session const& session,
            TlsSocket& socket,
            OutboundProbe& probe) -> capy::task<std::optional<std::uint32_t>> {
            using std::chrono::duration_cast;
            using std::chrono::milliseconds;
            using std::chrono::seconds;
            auto const& plan = *probe.plan;
            std::array<std::string_view, 1> alpn{plan.mode == OutboundProbeMode::h2_ping ? "h2" : "http/1.1"};
            auto profile = tls::ClientProfile::load(
                plan.tls_server_name, plan.tls_ca_file, 0x001d, false, alpn);
            if (!profile) co_return std::nullopt;
            auto start = duration_cast<milliseconds>(Clock::now().time_since_epoch()).count();
            auto end = duration_cast<milliseconds>(probe.deadline.time_since_epoch()).count();
            auto verified = duration_cast<seconds>(std::chrono::system_clock::now().time_since_epoch()).count();
            if (start < 0 || end <= start) co_return std::nullopt;
            auto handshake = profile->handshake(
                static_cast<std::uint64_t>(start), static_cast<std::uint64_t>(end), verified);
            if (!handshake) co_return std::nullopt;
            tls::detail::ClientConnection<TlsSocket> client(socket, std::move(*handshake));
            auto authenticated = co_await client.start();
            if (!authenticated || session.closed) co_return std::nullopt;
            auto* application = client.application();
            if (!application) co_return std::nullopt;
            tls::detail::ByteStream<TlsSocket> stream(*application);
            auto write_all = [&](std::span<std::uint8_t const> bytes) -> capy::task<bool> {
                co_return co_await stream.send(bytes);
            };
            auto read_some = [&](std::span<std::uint8_t> out) -> capy::task<std::optional<std::size_t>> {
                auto r = co_await stream.read(out);
                co_return r ? std::optional<std::size_t>{*r} : std::nullopt;
            };
            co_return co_await exchange(session, probe, write_all, read_some);
        }
    }

    auto Server::probe_tls(Session& session, OutboundProbe& probe) -> capy::task<std::optional<std::uint32_t>> {
        if (session.tunnel) {
            probe_detail::ProxyLowerStream lower{session.tunnel};
            net::ByteStreamAdapter<probe_detail::ProxyLowerStream> adapter(lower);
            co_return co_await probe_detail::exchange_tls(session, adapter, probe);
        }
        co_return co_await probe_detail::exchange_tls(session, session.target, probe);
    }
}
