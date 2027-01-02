// Internal session admission, relay, and datagram association declarations.
module relay:session_internal;
import std;
import capy;
import corosio;
import rules;
import net.datagram_frame;
import relay.plugin;
import :types;
import :session_interface;

namespace relay::session_detail {
    enum class ConnectReply { none, plugin, http };

    struct HandshakeReader {
        Session& session;
        std::array<std::uint8_t, 1024> buf{};
        std::size_t pos = 0;
        std::size_t end = 0;
        bool nonblock_hint = true;

        [[nodiscard]] auto avail() const noexcept -> std::size_t { return end - pos; }
        [[nodiscard]] auto tail() const noexcept -> std::span<std::uint8_t const> {
            return std::span(buf).subspan(pos, end - pos);
        }
        auto fill_some() -> capy::task<bool>;
        auto read_exact(std::span<std::uint8_t> dst) -> capy::task<bool>;
        auto read_byte(std::uint8_t& out) -> capy::task<bool>;
    };

    auto read_proxy_request(plugin::ProxyRequest const&, HandshakeReader&,
        std::optional<Credentials> const&) -> capy::task<std::optional<plugin::RouteTarget>>;
    auto read_exact(io::tcp_socket& socket, std::span<std::uint8_t> buffer, Session& session) -> capy::task<bool>;
    auto write_all(io::tcp_socket& socket, std::span<std::uint8_t const> buffer,
        Session& session, std::optional<bool> payload_direction = {}) -> capy::task<bool>;
    auto reply(plugin::ProxyRequest const&, Session&, std::uint8_t code, io::endpoint endpoint = {}) -> capy::task<bool>;

    auto relay_direct(Session& session, bool upstream) -> capy::task<bool>;

    struct PrincipalClientStream {
        Session& session;
        auto read(std::span<std::uint8_t> bytes) -> capy::task<std::expected<std::size_t, std::string>> {
            auto [error, n] = co_await session.client.read_some(capy::mutable_buffer(bytes.data(), bytes.size()));
            if (error == capy::cond::eof) co_return 0;
            if (error) co_return std::unexpected(error.message());
            co_return n;
        }
        auto send(std::span<std::uint8_t const> bytes) { return write_all(session.client, bytes, session); }
        auto close_output() -> capy::task<bool> {
            co_return !session.client.shutdown(io::shutdown_send);
        }
    };

    auto relay_pair(Session& session) -> capy::task<>;
    auto ordered_connect(Session& session, io::io_context& context, net::ProxyAddress const& request,
        std::span<std::uint8_t const> prefix, ConnectReply response, bool redirect_dns = false,
        bool dns_hijack_only = false, TcpSetupObserver const* observer = nullptr,
        plugin::ProxyRequest const* request_api = nullptr) -> capy::task<>;
    auto udp_associate(Session& session, io::io_context& context, rules::RouteProgram const& policy,
        net::ProxyAddress const& hint, plugin::ProxyRequest const&, TrafficProtocol) -> capy::task<>;
    auto http_handshake(Session& session, io::io_context& context, rules::RouteProgram const& policy,
        std::uint8_t first, std::optional<Credentials> const& credentials,
        std::span<std::uint8_t const> initial_tail = {}) -> capy::task<>;
}
