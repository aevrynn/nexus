// Shared Snell outbound/inbound transport, obfs, credential, and dial helpers.
module relay:snell_common;
import std;
import proxy.v4;
import config;
import crypto;
import rulefile;
import snell.record;
import snell.users;
import snell.owner;
import snell.replay;
import snell.packet;
import snell.http_obfs;
import snell.tls_obfs;
import snell.credential_file;
import snell.v6_profile;
import snell.v6_client;
import snell.v6_server;
import net.datagram_frame;
import net.tcp_connect;
import net.tcp_fast_open_stream;
import net.unified_stream;
import rules;
import sniff.tcp;
import sniff.route_tcp;
import socks5;
import capy;
import corosio;
import :types;
import :tunnel_facade;
import :route_interface;
import :session_interface;
import :internal_decls;

namespace relay::snell_detail {
    using namespace std::chrono_literals;

    enum class SnellMode : std::uint8_t { physical, layered, fast_open };

    struct SnellLower {
        pro::proxy<TunnelFacade>& lower;
        auto read(std::span<std::uint8_t> data) { return lower->read(data); }
        auto send(std::span<std::uint8_t const> data) { return lower->send(data); }
        auto close_output() { return lower->close_output(); }
        auto cancel() noexcept -> void { if (lower) lower->cancel(); }
    };

    struct SnellDialTarget {
        std::string host;
        std::uint16_t port = 0;
        std::optional<std::size_t> bootstrap;
    };

    // Unified v4/v5 obfuscation adapter supporting none, http, and tls modes.
    template<class Socket>
    class SnellObfsSocket {
        Socket& socket_;
        std::optional<snell::HttpObfs<Socket>> http_;
        std::optional<snell::TlsObfs<Socket>> tls_;
    public:
        SnellObfsSocket(Socket& socket, snell::ObfsMode mode, bool server,
                        std::string_view host = {}, std::string_view uri = {})
            : socket_(socket) {
            if (mode == snell::ObfsMode::http) http_.emplace(socket, true, server, host, uri);
            else if (mode == snell::ObfsMode::tls) tls_.emplace(socket, true, server, host);
        }
        SnellObfsSocket(SnellObfsSocket const&) = delete;
        auto operator=(SnellObfsSocket const&) -> SnellObfsSocket& = delete;

        auto cancel() noexcept -> void {
            if (http_) http_->cancel();
            else if (tls_) tls_->cancel();
            else socket_.cancel();
        }
        auto read_some(capy::mutable_buffer out) -> capy::task<capy::results<std::size_t>> {
            if (http_) co_return co_await http_->read_some(out);
            if (tls_) co_return co_await tls_->read_some(out);
            co_return co_await socket_.read_some(out);
        }
        auto write_some(capy::const_buffer in) -> capy::task<capy::results<std::size_t>> {
            if (http_) co_return co_await http_->write_some(in);
            if (tls_) co_return co_await tls_->write_some(in);
            co_return co_await socket_.write_some(in);
        }
    };

    [[nodiscard]] inline auto effective_obfs(config::SnellObfsMode mode) noexcept -> snell::ObfsMode {
        if (mode == config::SnellObfsMode::tls) return snell::ObfsMode::tls;
        if (mode == config::SnellObfsMode::http) return snell::ObfsMode::http;
        return snell::ObfsMode::none;
    }

    [[nodiscard]] inline auto to_v6_mode(config::SnellV6Mode mode) noexcept -> snell::v6::Mode {
        switch (mode) {
        case config::SnellV6Mode::default_shaped: return snell::v6::Mode::default_shaped;
        case config::SnellV6Mode::unshaped: return snell::v6::Mode::unshaped;
        case config::SnellV6Mode::unsafe_raw: return snell::v6::Mode::unsafe_raw;
        }
        return snell::v6::Mode::default_shaped;
    }

    [[nodiscard]] inline auto credential_error_message(snell::CredentialError err) noexcept -> std::string_view {
        switch (err) {
        case snell::CredentialError::missing_psk: return "Snell credential missing PSK";
        case snell::CredentialError::invalid_psk_length: return "Snell v6 PSK must be 12..255 bytes";
        case snell::CredentialError::userkey_too_long: return "Snell userkey exceeds 255 bytes";
        case snell::CredentialError::no_users: return "Snell users table is empty";
        case snell::CredentialError::empty_userkey: return "Snell userkey must not be empty";
        case snell::CredentialError::duplicate_userkey: return "duplicate Snell userkey";
        }
        return "invalid Snell credential";
    }

    struct CleanseString {
        std::string& s;
        ~CleanseString() { crypto::cleanse(std::span(reinterpret_cast<std::uint8_t*>(s.data()), s.size())); }
    };

    struct CleanseUsers {
        std::vector<snell::SnellUser>& list;
        ~CleanseUsers() { for (auto& u : list) crypto::cleanse(u.userkey); }
    };

    [[nodiscard]] inline auto read_secret_bytes(std::string_view path, std::string_view label)
        -> std::expected<snell::Bytes, std::string> {
        auto raw = rulefile::read_password_file(path);
        if (!raw) return std::unexpected(std::string(label) + ": " + raw.error());
        CleanseString guard{*raw};
        return snell::Bytes(raw->begin(), raw->end());
    }

    [[nodiscard]] inline auto load_users(std::span<config::SnellInboundUser const> entries)
        -> std::expected<std::vector<snell::SnellUser>, std::string> {
        if (entries.empty()) return std::unexpected("invalid Snell users list");
        std::vector<snell::SnellUser> out;
        out.reserve(entries.size());
        bool committed = false;
        struct Guard {
            std::vector<snell::SnellUser>& list;
            bool& done;
            ~Guard() { if (!done) for (auto& u : list) crypto::cleanse(u.userkey); }
        } guard{out, committed};
        for (auto const& u : entries) {
            auto key = read_secret_bytes(u.user_file, "Snell user key file");
            if (!key) return std::unexpected(key.error());
            out.push_back({u.name, std::move(*key)});
        }
        committed = true;
        return out;
    }

    [[nodiscard]] inline auto load_v6_client_credential(
        std::string_view psk_file, snell::v6::Mode mode, std::optional<std::string_view> user_file)
        -> std::expected<snell::v6::ClientCredential, std::string> {
        auto psk = read_secret_bytes(psk_file, "Snell PSK file");
        if (!psk) return std::unexpected(psk.error());
        std::optional<snell::Bytes> user;
        if (user_file) {
            auto u = read_secret_bytes(*user_file, "Snell user key file");
            if (!u) { crypto::cleanse(*psk); return std::unexpected(u.error()); }
            user.emplace(std::move(*u));
        }
        auto cred = snell::v6::ClientCredential::create(std::move(*psk), mode, std::move(user));
        if (!cred) return std::unexpected(std::string(credential_error_message(cred.error())));
        return std::move(*cred);
    }

    [[nodiscard]] inline auto load_v5_server_credential(config::SnellInbound const& cfg)
        -> std::expected<snell::Credential, std::string> {
        if (cfg.user_file && !cfg.users.empty())
            return std::unexpected("Snell inbound cannot combine user-file and users");
        if (!cfg.users.empty()) {
            auto psk = read_secret_bytes(cfg.psk_file, "Snell PSK file");
            if (!psk) return std::unexpected(psk.error());
            auto users = load_users(cfg.users);
            if (!users) { crypto::cleanse(*psk); return std::unexpected(users.error()); }
            auto cred = snell::Credential::create_multi(std::move(*psk), std::move(*users));
            if (!cred) return std::unexpected(std::string(credential_error_message(cred.error())));
            return std::move(*cred);
        }
        std::optional<std::string_view> user;
        if (cfg.user_file) user = *cfg.user_file;
        return snell::load_credential(cfg.psk_file, user);
    }

    [[nodiscard]] inline auto load_v6_server_credential(config::SnellInbound const& cfg)
        -> std::expected<snell::v6::ServerCredential, std::string> {
        if (cfg.user_file && !cfg.users.empty())
            return std::unexpected("Snell inbound cannot combine user-file and users");
        auto mode = to_v6_mode(cfg.mode);
        auto psk = read_secret_bytes(cfg.psk_file, "Snell PSK file");
        if (!psk) return std::unexpected(psk.error());
        if (!cfg.users.empty()) {
            auto users = load_users(cfg.users);
            if (!users) { crypto::cleanse(*psk); return std::unexpected(users.error()); }
            auto cred = snell::v6::ServerCredential::create_multi(std::move(*psk), mode, std::move(*users));
            if (!cred) return std::unexpected(std::string(credential_error_message(cred.error())));
            return std::move(*cred);
        }
        std::optional<snell::Bytes> user;
        if (cfg.user_file) {
            auto u = read_secret_bytes(*cfg.user_file, "Snell user key file");
            if (!u) { crypto::cleanse(*psk); return std::unexpected(u.error()); }
            user.emplace(std::move(*u));
        }
        auto cred = snell::v6::ServerCredential::create(std::move(*psk), mode, std::move(user));
        if (!cred) return std::unexpected(std::string(credential_error_message(cred.error())));
        return std::move(*cred);
    }

    // Shared lower-connection helper across v4/v6 direct tunnels and pooled nodes.
    inline auto bind_snell_socket(
        SnellMode mode, Session& state, corosio::io_context& ctx, SnellDialTarget const& target,
        TcpSocketOptions const& options, TunnelFactory const* detour, DnsSlot& dns,
        std::unique_ptr<LowerConnector>& lower, std::unique_ptr<SnellLower>& lower_stream,
        std::unique_ptr<corosio::tcp_socket>& tcp, std::unique_ptr<net::FastOpenStream>& fast,
        net::UnifiedStreamSocket& socket, Clock::time_point deadline) -> capy::task<TunnelConnectResult> {
        if (mode == SnellMode::layered) {
            if (!detour) co_return TunnelConnectResult::failed;
            lower = std::unique_ptr<LowerConnector>(
                new LowerConnector{{}, &ctx, detour, target.host, target.port, target.bootstrap});
            LowerConnector::Candidates candidates;
            auto result = co_await lower->connect(state, deadline, candidates);
            if (state.closed) co_return TunnelConnectResult::failed;
            if (result != TunnelConnectResult::connected) co_return result;
            lower_stream = std::make_unique<SnellLower>(SnellLower{lower->tunnel});
            socket.bind(*lower_stream);
            co_return TunnelConnectResult::connected;
        }
        auto resolved = target.bootstrap
            ? co_await resolve_bootstrap_owned(state, ctx, dns, *target.bootstrap, target.host, target.port, deadline)
            : co_await resolve_local_owned(state, ctx, dns, target.host, target.port, deadline);
        if (state.closed) co_return TunnelConnectResult::failed;
        if (!resolved || resolved->empty() || resolved->size() > 64)
            co_return Clock::now() >= deadline ? TunnelConnectResult::timeout : TunnelConnectResult::retryable;
        if (mode == SnellMode::fast_open) {
            fast = std::make_unique<net::FastOpenStream>(ctx, std::move(*resolved), deadline, options);
            socket.bind(*fast);
            co_return TunnelConnectResult::connected;
        }
        tcp = std::make_unique<corosio::tcp_socket>(ctx);
        for (auto endpoint : *resolved) {
            if (state.closed) co_return TunnelConnectResult::failed;
            if (!valid_destination(endpoint)) continue;
            if (Clock::now() >= deadline) co_return TunnelConnectResult::timeout;
            if (net::prepare_tcp_socket(*tcp, endpoint, options, deadline)) co_return TunnelConnectResult::failed;
            auto [error] = co_await corosio::timeout(tcp->connect(endpoint), deadline);
            if (state.closed) co_return TunnelConnectResult::failed;
            if (error) {
                tcp->close();
                if (capy::is_timeout(error) || Clock::now() >= deadline) co_return TunnelConnectResult::timeout;
                continue;
            }
            socket.bind(*tcp);
            co_return TunnelConnectResult::connected;
        }
        co_return TunnelConnectResult::retryable;
    }

    inline auto snell_target_request(std::string_view host, std::uint16_t port) -> std::optional<socks5::Request> {
        if (host.empty() || host.size() > 255 || !port ||
            !std::ranges::all_of(host, [](unsigned char c) { return c > 32 && c < 127 && c != '%'; }))
            return {};
        socks5::Request result;
        result.status = socks5::Status::accepted;
        result.port = port;
        auto text = host.find(':') != host.npos
            ? "[" + std::string(host) + "]:" + std::to_string(port)
            : std::string(host) + ":" + std::to_string(port);
        auto [ec, endpoint] = corosio::make_endpoint(text);
        auto ip = endpoint.address();
        if (!ec && ip.is_v4()) {
            auto b = ip.to_v4().to_bytes();
            result.address_type = 1; result.address_length = b.size();
            std::ranges::copy(b, result.address.begin());
        } else if (!ec) {
            auto b = ip.to_v6().to_bytes();
            result.address_type = 4; result.address_length = b.size();
            std::ranges::copy(b, result.address.begin());
        } else {
            if (host.find(':') != host.npos || host.find('[') != host.npos || host.find(']') != host.npos) return {};
            result.address_type = 3; result.address_length = host.size();
            std::ranges::copy(host, result.address.begin());
        }
        return result;
    }

    inline auto snell_drain_after_error(Session& session) -> capy::task<> {
        (void)session.client.shutdown(corosio::shutdown_send);
        auto drain_dl = std::min(session.handshake_deadline, Clock::now() + 200ms);
        std::array<std::uint8_t, 2048> junk{};
        for (std::size_t drained = 0; drained < 16384 && !session.closed && Clock::now() < drain_dl;) {
            auto [ec, n] = co_await corosio::timeout(
                session.client.read_some(capy::mutable_buffer(junk.data(), junk.size())), drain_dl);
            if (ec || !n) break;
            drained += n;
        }
    }

    struct SnellDialOutcome {
        bool ok = false;
        std::uint8_t error_code = 1;
        bool reject_drop = false;
    };

    inline auto snell_dial_target(
        Session& session, corosio::io_context& context, rules::RouteProgram const& policy,
        socks5::Request const& destination, snell::Bytes& early, Clock::time_point deadline)
        -> capy::task<SnellDialOutcome> {
        session.begin_traffic(TrafficProtocol::snell, destination.port);
        // Reserve reply + drain headroom in session.handshake_deadline so a dial timeout
        // triggers corosio::timeout instead of closing the client before sending 0x02.
        session.handshake_deadline = std::max(session.handshake_deadline, deadline + 3s);
        if (session.ordered_tcp) {
            OrderedTcpRequest route;
            if (!route.prepare(session, destination)) co_return {false, 1, false};
            auto const& ordered = *session.ordered_tcp;
            sniff::TcpSniffer sniffer(ordered.sniff_max_bytes);
            rules::ProgramCursor cursor;
            if (!early.empty())
                (void)sniffer.feed(std::span<std::uint8_t const>(early.data(), std::min(early.size(), sniffer.remaining())));
            auto no_read = +[](void*, sniff::TcpSniffer& sn, Clock::time_point) -> capy::task<sniff::TcpReadResult> {
                co_return {sniff::TcpReadStop::eof, sn.finish(), {}};
            };
            auto res = co_await execute_ordered_tcp(
                session, context, ordered.program, cursor, route.input, sniffer,
                route.candidates, route.endpoints, ordered.fallback,
                std::min(deadline, Clock::now() + ordered.sniff_timeout), deadline, ordered.unknown_policy,
                nullptr, no_read, early.empty() ? std::nullopt : std::optional<std::span<std::uint8_t const>>(early));
            if (session.closed || res.stop != sniff::RouteTcpStop::terminal || res.code)
                co_return {false, static_cast<std::uint8_t>(res.code ? res.code : 1), res.reject_drop};
            if (res.first_sent) early.clear();
            co_return {true, 0, false};
        }
        auto dialed = co_await dial(session, context, policy, destination, deadline);
        if (dialed || session.closed) co_return {false, dialed ? dialed : std::uint8_t{1}, false};
        co_return {true, 0, false};
    }

    inline auto snell_packet_to_frame(snell::Packet const& packet, bool allow_domain)
        -> std::expected<snell::Bytes, std::string> {
        if (!allow_domain && packet.address.kind == snell::AddressKind::domain)
            return std::unexpected("invalid Snell packet source");
        if (packet.address.kind == snell::AddressKind::domain &&
            !std::ranges::all_of(packet.address.value, [](std::uint8_t c) {
                return c > 32 && c < 127 && c != '%' && c != ':' && c != '[' && c != ']';
            }))
            return std::unexpected("invalid Snell domain");
        net::ProxyAddress a;
        a.family = packet.address.kind == snell::AddressKind::ipv4 ? net::ProxyAddressFamily::ipv4
            : packet.address.kind == snell::AddressKind::ipv6 ? net::ProxyAddressFamily::ipv6
            : net::ProxyAddressFamily::domain;
        if (packet.address.value.size() > a.bytes.size())
            return std::unexpected("invalid Snell destination");
        a.length = static_cast<std::uint8_t>(packet.address.value.size());
        a.port = packet.address.port;
        std::ranges::copy(packet.address.value, a.bytes.begin());
        auto frame = net::encode_datagram({}, a, packet.payload);
        if (!frame) return std::unexpected("invalid Snell packet");
        return std::move(*frame);
    }

    inline auto snell_frame_to_packet(
        net::DatagramDecoder& input, std::span<std::uint8_t const> wire, bool allow_domain)
        -> std::optional<snell::Packet> {
        auto fed = input.feed(wire);
        if (fed.status != net::DatagramStatus::accepted || fed.consumed != wire.size()) return {};
        auto p = input.packet();
        if (!p) return {};
        auto const& a = p->destination;
        if (!allow_domain && a.family == net::ProxyAddressFamily::domain) {
            (void)input.consume();
            return {};
        }
        auto kind = a.family == net::ProxyAddressFamily::ipv4 ? snell::AddressKind::ipv4
            : a.family == net::ProxyAddressFamily::ipv6 ? snell::AddressKind::ipv6
            : snell::AddressKind::domain;
        snell::Packet packet{{kind, snell::Bytes(a.bytes.begin(), a.bytes.begin() + a.length), a.port},
                             snell::Bytes(p->payload.begin(), p->payload.end())};
        (void)input.consume();
        return packet;
    }

    auto make_snell_v6_factory(config::SnellOutbound const& cfg) -> std::expected<TunnelFactory, std::string>;
    auto make_snell_v6_inbound_factory(config::SnellInbound const& cfg, std::shared_ptr<SnellReplayRegistry> registry)
        -> std::expected<InboundFactory, std::string>;
}
