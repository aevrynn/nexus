export module masque.client_session;
import std;
import functional;
import crypto;
import http.header;
import masque.capsule;
import masque.connect_ip;
import masque.session;
import masque.http3;
import masque.datagram;
import masque.ip_control;
import masque.ip_receiver;
import masque.udp_session;
export import masque.client_profile;
export import masque.client_hooks;
import masque.client_http;
import quic.ech_config;
import quic.native_memory;
import quic.cid_registry;
import quic.datagram_port;
import quic.datagram_session;
import net.datagram_driver;
import net.udp_connect;
import quic.transport_options;
import platform.socket_options;
import ngtcp2;
import nghttp3;
import capy;
import corosio;

export namespace masque {
    template<class Socket = corosio::udp_socket>
    class Client {
        friend struct detail::ClientHttpOps;
        using Clock = std::chrono::steady_clock;
        using Registry = quic::CidRegistry<1, 8>;
        static constexpr std::size_t stream_window = detail::client_stream_window;
        using Hooks = detail::ClientHooks;

    public:
        using MasqueSession = Session<ClientProfile::Tls, Hooks>;
        using QuicSession = quic::DatagramSession<ClientProfile::Tls, MasqueSession>;

    private:
        struct Bundle {
            std::unique_ptr<ClientProfile::Tls> tls;
            Hooks hooks;
            quic::NativeMemory<> memory;
            MasqueSession app;
            QuicSession session;
            Bundle(std::unique_ptr<ClientProfile::Tls> t, Registry& reg, quic::SessionHandle owner,
                   capy::async_event& ev, corosio::endpoint const& local, ClientProfile const& p)
                : tls(std::move(t)), hooks(reg, owner, ev), memory(p.transport().native_bytes),
                  app(*tls, hooks, false, memory.http3()), session(*tls, app, local) {}
        };
        struct Factory {
            using Session = Client::QuicSession;
            std::unique_ptr<Bundle> bundle;
            bool joined = false;
            int failure = 0;
            auto admit(ngtcp2::ngtcp2_pkt_hd const&, corosio::endpoint const&, Clock::time_point) const noexcept -> bool { return false; }
            auto create(quic::SessionHandle, Registry&, std::span<std::uint8_t const>, ngtcp2::ngtcp2_pkt_hd const&,
                        corosio::endpoint const&, Clock::time_point) noexcept -> std::expected<Session*, int> {
                return std::unexpected(ngtcp2::err_callback_failure);
            }
            auto application_drained(quic::SessionHandle, Session const&) const noexcept -> bool { return joined; }
            auto failed(quic::SessionHandle, int err) noexcept -> void { failure = err; }
            auto destroy(quic::SessionHandle, Session&) noexcept -> void { bundle.reset(); }
        };

    public:
        using Port = quic::DatagramPort<Factory, 1, 8, 8, true>;
        using Driver = net::DatagramDriver<Port, Socket>;

    private:
        corosio::io_context& context_;
        ClientProfile const& profile_;
        Socket socket_;
        corosio::endpoint local_{}, peer_{};
        Factory factory_;
        Port port_{factory_};
        Driver driver_{socket_, port_};
        std::optional<quic::SessionHandle> owner_;
        bool started_ = false;

        static auto is_sensitive_header(std::string_view k) noexcept -> bool {
            auto ci = [](std::string_view a, std::string_view b) noexcept {
                if (a.size() != b.size()) return false;
                for (std::size_t i = 0; i < a.size(); ++i) {
                    char ca = a[i]; if (ca >= 'A' && ca <= 'Z') ca = static_cast<char>(ca - 'A' + 'a');
                    if (ca != b[i]) return false;
                }
                return true;
            };
            return ci(k, "authorization") || ci(k, "proxy-authorization") || ci(k, "cookie") || ci(k, "set-cookie");
        }
        static auto field(std::string_view k, std::string_view v) noexcept -> nghttp3::nghttp3_nv {
            return {reinterpret_cast<std::uint8_t const*>(k.data()), reinterpret_cast<std::uint8_t const*>(v.data()),
                    k.size(), v.size(), static_cast<std::uint8_t>(is_sensitive_header(k) ? nghttp3::nv_flag_never_index : nghttp3::nv_flag_none)};
        }

    public:
        Client(corosio::io_context& ctx, ClientProfile const& p) : context_(ctx), profile_(p), socket_(ctx) {}
        Client(Client const&) = delete;
        auto operator=(Client const&) -> Client& = delete;
        auto socket() noexcept -> Socket& { return socket_; }
        [[nodiscard]] auto peer_endpoint() const noexcept -> corosio::endpoint { return peer_; }
        [[nodiscard]] auto can_active_migrate() const noexcept -> bool {
            if constexpr (requires { socket_.is_layered(); }) if (socket_.is_layered()) return false;
            return started_ && driver_.running() && factory_.bundle && !factory_.bundle->app.stopping() &&
                   !factory_.bundle->hooks.conn_closed && !factory_.bundle->hooks.http_goaway &&
                   factory_.bundle->session.can_active_migrate();
        }
        auto migrate(platform::SocketBinding const* binding = nullptr,
                     platform::SocketDeadline deadline = platform::SocketDeadline::max()) -> std::expected<void, std::string> {
            return detail::ClientHttpOps::migrate(*this, binding, deadline);
        }

        auto start(corosio::endpoint peer, platform::SocketBinding const* binding = nullptr,
                   quic::EchConfig const* ech = nullptr, std::chrono::nanoseconds keep_alive = {},
                   platform::SocketDeadline deadline = platform::SocketDeadline::max(),std::error_code* socket_error=nullptr)
            -> std::expected<void, std::string> {
            if (started_) return std::unexpected("MASQUE client already started");
            if constexpr (std::same_as<Socket,corosio::udp_socket>) {
                if (auto error=net::prepare_udp_socket(socket_,peer,binding,deadline)) {
                    if (socket_error) *socket_error=error;
                    return std::unexpected(error.message());
                }
            } else if constexpr (requires { socket_.is_layered(); }) {
                if (!socket_.is_layered()) {
                    if (auto error=socket_.prepare_physical(peer,binding,deadline)) {
                        if (socket_error) *socket_error=error;
                        return std::unexpected(error.message());
                    }
                } else if (binding) {
                    return std::unexpected("socket binding belongs to the lower datagram transport");
                }
            } else if (binding) {
                return std::unexpected("socket binding belongs to the lower datagram transport");
            }
            local_ = socket_.local_endpoint();
            auto reserved = port_.registry().reserve();
            if (!reserved) { socket_.close(); return std::unexpected("MASQUE capacity exhausted"); }
            struct Reservation {
                Client& owner;
                quic::SessionHandle id;
                bool committed = false;
                ~Reservation() {
                    if (committed) return;
                    owner.factory_.bundle.reset();
                    (void)owner.port_.registry().release(id);
                    owner.socket_.close();
                }
            } reservation{*this,*reserved};
            std::array<std::uint8_t, 8> src_bytes{};
            std::array<std::uint8_t, 16> dst_bytes{};
            if (!crypto::random_bytes(src_bytes) || !crypto::random_bytes(dst_bytes) ||
                !port_.registry().insert(*reserved, src_bytes))
                return std::unexpected("cannot create MASQUE QUIC CIDs");
            auto tls=profile_.tls_client(peer,ech);
            if (!tls) return std::unexpected(tls.error());
            auto settings = quic::TransportProfile<4, stream_window>::settings(profile_.transport());
            auto params = quic::TransportProfile<4, stream_window>::parameters(profile_.transport());
            if (!settings || !params) return std::unexpected("invalid MASQUE QUIC options");
            if (deadline!=Clock::time_point::max()) {
                auto now=Clock::now();
                if (now>=deadline) return std::unexpected("MASQUE connection deadline expired");
                auto remaining=std::chrono::duration_cast<std::chrono::nanoseconds>(deadline-now).count();
                settings->handshake_timeout=std::min(settings->handshake_timeout,static_cast<std::uint64_t>(remaining));
            }
            factory_.bundle = std::make_unique<Bundle>(std::move(*tls), port_.registry(), *reserved, driver_.changed(), local_, profile_);
            ngtcp2::ngtcp2_cid src{}, dst{};
            ngtcp2::ngtcp2_cid_init(&src, src_bytes.data(), src_bytes.size());
            ngtcp2::ngtcp2_cid_init(&dst, dst_bytes.data(), dst_bytes.size());
            auto err = factory_.bundle->session.start(false, dst, src, peer, *settings, *params, factory_.bundle->memory.transport(), Clock::now());
            if (err || !port_.attach(*reserved, factory_.bundle->session))
                return std::unexpected("cannot start MASQUE QUIC connection");
            if (keep_alive.count() > 0)
                ngtcp2_abi::ngtcp2_conn_set_keep_alive_timeout(factory_.bundle->session.transport().native(),
                    static_cast<std::uint64_t>(keep_alive.count()));
            peer_ = peer;
            owner_ = *reserved;
            started_ = true;
            reservation.committed = true;
            driver_.notify();
            return {};
        }

        auto run() -> capy::task<capy::results<>> { return driver_.run(); }

    public:
        auto wait_http_ready(Clock::time_point deadline, std::stop_token external = {}) -> capy::task<bool> {
            return detail::ClientHttpOps::wait_http_ready(*this, deadline, external);
        }
        [[nodiscard]] auto retryable_http_handshake(Clock::time_point deadline) const noexcept -> bool {
            return detail::ClientHttpOps::retryable_http_handshake(*this, deadline);
        }
        [[nodiscard]] auto reusable_http() const noexcept -> bool {
            return detail::ClientHttpOps::reusable_http(*this);
        }
        [[nodiscard]] auto can_submit_http() const noexcept -> bool {
            return detail::ClientHttpOps::can_submit_http(*this);
        }
        auto get_response(std::string_view path, std::size_t limit, Clock::time_point deadline,
            std::span<http::HeaderField const> headers, bool allow_not_modified, bool allow_redirect = false,
            std::optional<HttpBodySink> sink = {}, std::optional<HttpHeaderSink> observe = {})
            -> capy::task<std::optional<HttpResponse>> {
            return detail::ClientHttpOps::get_response(*this, path, limit, deadline, headers, allow_not_modified, allow_redirect, sink, observe);
        }
        auto get(std::string_view path, std::size_t limit, Clock::time_point deadline)
            -> capy::task<std::optional<std::string>> {
            return detail::ClientHttpOps::get(*this, path, limit, deadline);
        }
        auto post(std::string_view path, HttpPost body, std::size_t limit, Clock::time_point deadline,
            std::stop_token stop = {}) -> capy::task<std::expected<HttpResponse, HttpError>> {
            return detail::ClientHttpOps::post(*this, path, body, limit, deadline, stop);
        }

        static auto encode_udp_path(std::string_view target_host, std::uint16_t target_port) -> std::optional<std::string> {
            if (target_host.empty() || target_host.size() > 255 || target_host == "." || target_host == "..") return std::nullopt;
            static constexpr char kHex[] = "0123456789ABCDEF";
            std::string encoded_host; encoded_host.reserve(target_host.size() * 3);
            for (unsigned char c : target_host) {
                bool const unreserved = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '.' || c == '_' || c == '~';
                if (unreserved) encoded_host.push_back(static_cast<char>(c));
                else if (c == ':') { encoded_host.push_back('%'); encoded_host.push_back(kHex[(c >> 4) & 0x0fu]); encoded_host.push_back(kHex[c & 0x0fu]); }
                else return std::nullopt;
            }
            return std::format("/.well-known/masque/udp/{}/{}/", encoded_host, target_port);
        }

        auto wait_can_open(Clock::time_point deadline) -> capy::task<bool> {
            auto stop = co_await capy::this_coro::stop_token;
            while (!stop.stop_requested() && factory_.bundle && !factory_.bundle->app.stopping()) {
                if (factory_.bundle->hooks.http_goaway || factory_.bundle->hooks.conn_closed) co_return false;
                if (factory_.bundle->app.can_open()) co_return true;
                driver_.changed().clear();
                if (stop.stop_requested()) co_return false;
                auto [err] = co_await corosio::timeout(driver_.changed().wait(), deadline);
                if (err || !driver_.running()) co_return false;
            }
            co_return false;
        }

        auto request_stop() noexcept -> void {
            if (factory_.bundle) {
                factory_.bundle->hooks.ready = false;
                factory_.bundle->hooks.rx_dgrams.clear();
                factory_.bundle->hooks.tx_dgrams.clear();
                for (auto& s : factory_.bundle->hooks.udp_streams)
                    if (s) { s->ready = false; s->rx_dgrams.clear(); s->event.set(); }
            }
            driver_.changed().set();
            driver_.finish();
        }

        [[nodiscard]] auto reusable_udp() const noexcept -> bool {
            return factory_.bundle && !factory_.bundle->app.stopping() && driver_.running() &&
                !factory_.bundle->hooks.conn_closed && !factory_.bundle->hooks.http_goaway &&
                factory_.bundle->hooks.stream < 0 && !factory_.bundle->hooks.ip_mode;
        }
        [[nodiscard]] auto can_open_udp_stream() const noexcept -> bool {
            return reusable_udp() && factory_.bundle->app.can_open() && factory_.bundle->hooks.has_free_udp_slot();
        }
        [[nodiscard]] auto udp_stream_count() const noexcept -> std::size_t {
            return factory_.bundle ? factory_.bundle->hooks.udp_stream_count() : 0;
        }
        auto wait_udp_ready(Clock::time_point deadline) -> capy::task<bool> { return wait_can_open(deadline); }

        auto open_udp_stream(std::string_view target_host, std::uint16_t target_port, Clock::time_point deadline)
            -> capy::task<std::expected<std::int64_t, UdpOpenError>> {
            return detail::ClientHttpOps::open_udp_stream(*this, target_host, target_port, deadline);
        }
        auto send_udp_stream(std::int64_t id, std::span<std::uint8_t const> payload) -> bool {
            return detail::ClientHttpOps::send_udp_stream(*this, id, payload);
        }
        auto receive_udp_stream(std::int64_t id, Clock::time_point deadline) -> capy::task<std::optional<std::vector<std::uint8_t>>> {
            return detail::ClientHttpOps::receive_udp_stream(*this, id, deadline);
        }
        auto cancel_udp_stream(std::int64_t id) noexcept -> void {
            if (!factory_.bundle) return;
            factory_.bundle->hooks.cancel_udp(id);
            try { if (!factory_.bundle->app.stopping() && factory_.bundle->app.flush_pending()) request_stop(); }
            catch (...) { request_stop(); }
            driver_.notify();
        }
        auto close_udp_stream(std::int64_t id) noexcept -> void {
            if (!factory_.bundle) return;
            auto* h3 = factory_.bundle->app.h3().active() ? factory_.bundle->app.h3().native() : nullptr;
            factory_.bundle->hooks.release_udp(id, h3);
            try { if (!factory_.bundle->app.stopping() && factory_.bundle->app.flush_pending()) request_stop(); }
            catch (...) { request_stop(); }
            driver_.notify();
        }

        auto connect_udp(std::string_view target_host, std::uint16_t target_port, Clock::time_point deadline) -> capy::task<bool> {
            auto path = encode_udp_path(target_host, target_port);
            if (!path || !co_await wait_can_open(deadline)) co_return false;
            std::int64_t id = -1;
            if (ngtcp2::ngtcp2_conn_open_bidi_stream(factory_.bundle->session.transport().native(), &id, nullptr))
                co_return false;
            factory_.bundle->hooks.stream = id;
            std::array req{
                field(":method", "CONNECT"), field(":protocol", "connect-udp"), field(":scheme", "https"),
                field(":authority", profile_.authority()), field(":path", *path),
                field("proxy-authorization", profile_.authorization()), field("capsule-protocol", "?1")
            };
            if (factory_.bundle->app.h3().request(id, req, true)) co_return false;
            driver_.notify();
            while (factory_.bundle && !factory_.bundle->app.stopping()) {
                if (factory_.bundle->hooks.ready) co_return true;
                if (factory_.bundle->hooks.rejected || factory_.bundle->hooks.conn_closed) co_return false;
                driver_.changed().clear();
                auto [err] = co_await corosio::timeout(driver_.changed().wait(), deadline);
                if (err || !driver_.running()) co_return false;
            }
            co_return false;
        }

        auto connect_ip(std::string_view path, Clock::time_point deadline, std::size_t budget = 1350,
            std::string_view protocol="connect-ip",std::span<std::pair<std::string,std::string> const> headers={}) -> capy::task<bool> {
            if (!co_await wait_can_open(deadline)) co_return false;
            std::int64_t id = -1;
            if (ngtcp2::ngtcp2_conn_open_bidi_stream(factory_.bundle->session.transport().native(), &id, nullptr))
                co_return false;
            factory_.bundle->hooks.stream = id;
            factory_.bundle->hooks.ip_mode = true;
            factory_.bundle->hooks.max_budget = budget;
            std::array req{
                field(":method", "CONNECT"),
                field(":protocol",protocol),
                field(":scheme", "https"),
                field(":authority", profile_.authority()),
                field(":path", path.empty() ? std::string_view{"/.well-known/masque/ip/*/*/"} : path),
                field("proxy-authorization", profile_.authorization()),
                field("capsule-protocol", "?1")
            };
            std::vector<nghttp3::nghttp3_nv> extended;
            std::span<nghttp3::nghttp3_nv const> fields=req;
            if (!headers.empty()) {
                extended.reserve(req.size()+headers.size());
                extended.append_range(req);
                for (auto const& [name,value]:headers) {
                    auto header=field(name,value);
                    header.flags=nghttp3::nv_flag_never_index;
                    extended.push_back(header);
                }
                fields=extended;
            }
            if (factory_.bundle->app.h3().request(id, fields, true)) co_return false;
            driver_.notify();
            while (factory_.bundle && !factory_.bundle->app.stopping()) {
                if (factory_.bundle->hooks.ready) co_return true;
                if (factory_.bundle->hooks.rejected || factory_.bundle->hooks.conn_closed) co_return false;
                driver_.changed().clear();
                auto [err] = co_await corosio::timeout(driver_.changed().wait(), deadline);
                if (err || !driver_.running()) co_return false;
            }
            co_return false;
        }

        auto assigned_addresses() const noexcept -> std::span<AddressEntry const> {
            if (!factory_.bundle) return {};
            auto const& sink = factory_.bundle->hooks.ip_sink;
            return std::span(sink.addresses).first(sink.address_count);
        }
        auto advertised_routes() const noexcept -> std::span<RouteEntry const> {
            if (!factory_.bundle) return {};
            auto const& sink = factory_.bundle->hooks.ip_sink;
            return std::span(sink.routes_list).first(sink.route_count);
        }
        auto address_epoch() const noexcept -> std::uint64_t {
            return factory_.bundle ? factory_.bundle->hooks.ip_sink.epoch : 0;
        }
        auto route_epoch() const noexcept -> std::uint64_t {
            return factory_.bundle ? factory_.bundle->hooks.ip_sink.route_epoch : 0;
        }
        auto discard_ip_datagrams(bool include_received = false) noexcept -> void {
            if (!factory_.bundle || !factory_.bundle->hooks.ip_mode) return;
            auto& hooks = factory_.bundle->hooks;
            hooks.tx_dgrams.clear();
            if (include_received) hooks.rx_dgrams.clear();
            if (hooks.tx_cap_packet && !hooks.tx_cap_submitted) hooks.tx_capsule.clear();
        }
        auto try_receive() noexcept -> std::optional<std::vector<std::uint8_t>> {
            if (!factory_.bundle || factory_.bundle->hooks.rx_dgrams.empty()) return std::nullopt;
            auto pkt = std::move(factory_.bundle->hooks.rx_dgrams.front());
            factory_.bundle->hooks.rx_dgrams.pop_front();
            return pkt;
        }
        auto rx_event() noexcept -> capy::async_event& { return driver_.changed(); }
        [[nodiscard]] auto connect_status() const noexcept -> std::uint16_t {
            return factory_.bundle ? factory_.bundle->hooks.connect_status : 0;
        }
        auto ready() const noexcept -> bool {
            return factory_.bundle && factory_.bundle->hooks.ready && !factory_.bundle->app.stopping() && driver_.running();
        }

    private:
        auto queue_ip_capsule(std::uint64_t kind, std::span<std::uint8_t const> payload) -> bool {
            auto& bundle = *factory_.bundle;
            auto& hooks = bundle.hooks;
            if (!hooks.tx_capsule.empty()) return false;
            bool packet = kind == datagram_capsule_type;
            std::array<std::uint8_t, 16> prefix{};
            auto length = write_capsule_prefix(prefix, kind, payload.size() + packet);
            if (!length) return false;
            hooks.tx_capsule.reserve(*length + packet + payload.size());
            hooks.tx_capsule.insert(hooks.tx_capsule.end(), prefix.begin(), prefix.begin() + *length);
            if (packet) hooks.tx_capsule.push_back(0);
            hooks.tx_capsule.insert(hooks.tx_capsule.end(), payload.begin(), payload.end());
            hooks.tx_cap_packet = packet;
            if (bundle.app.h3().resume(hooks.stream)) {
                hooks.tx_capsule.clear();
                return false;
            }
            driver_.notify();
            return true;
        }

    public:
        // Request IDs are unique for this CONNECT-IP stream.
        auto request_addresses(bool ipv4, bool ipv6) -> bool {
            if (!ready() || !factory_.bundle->hooks.ip_mode || (!ipv4 && !ipv6)) return false;
            auto& hooks = factory_.bundle->hooks;
            if (hooks.requested_addresses) return false;
            std::array<std::uint8_t, 28> body{};
            std::size_t size = 0;
            for (auto version : {std::uint8_t{4}, std::uint8_t{6}}) {
                if (version == 4 ? !ipv4 : !ipv6) continue;
                auto n = write_address_entry(std::span(body).subspan(size), {version, version, static_cast<std::uint8_t>(version == 4 ? 32 : 128), {}}, true);
                if (!n) return false;
                size += *n;
            }
            hooks.requested_addresses = queue_ip_capsule(address_request_capsule, std::span(body).first(size));
            if (hooks.requested_addresses) {
                hooks.ip_sink.requested_v4 = ipv4;
                hooks.ip_sink.requested_v6 = ipv6;
            }
            return hooks.requested_addresses;
        }

        auto send(std::span<std::uint8_t const> payload) -> bool {
            if (!factory_.bundle || !factory_.bundle->hooks.ready || factory_.bundle->app.stopping())
                return false;
            auto& bundle = *factory_.bundle;
            auto& hooks = bundle.hooks;
            if (hooks.ip_mode) {
                if (payload.size() >= hooks.max_budget) return false;
                if (!bundle.app.datagram_fits(hooks.stream, payload.size() + 1))
                    return queue_ip_capsule(datagram_capsule_type, payload);
            } else if (!bundle.app.datagram_eligible(hooks.stream, payload.size() + 1)) {
                if (!hooks.udp_capsule_negotiated || !hooks.udp_tx_capsules.push_datagram(payload)) return false;
                if (bundle.app.h3().resume(hooks.stream)) { hooks.udp_tx_capsules.rollback_unsent(); return false; }
                driver_.notify();
                return true;
            }
            if (hooks.tx_dgrams.size() >= 64) return false;
            std::vector<std::uint8_t> framed;
            framed.reserve(1 + payload.size());
            framed.push_back(0);
            framed.insert(framed.end(), payload.begin(), payload.end());
            hooks.tx_dgrams.push_back({static_cast<std::uint64_t>(hooks.stream), std::move(framed)});
            driver_.notify();
            return true;
        }

        auto receive(Clock::time_point deadline) -> capy::task<std::optional<std::vector<std::uint8_t>>> {
            while (factory_.bundle && !factory_.bundle->app.stopping()) {
                if (!factory_.bundle->hooks.rx_dgrams.empty()) {
                    auto pkt = std::move(factory_.bundle->hooks.rx_dgrams.front());
                    factory_.bundle->hooks.rx_dgrams.pop_front();
                    co_return pkt;
                }
                if (!factory_.bundle->hooks.ready) co_return std::nullopt;
                driver_.changed().clear();
                auto [err] = co_await corosio::timeout(driver_.changed().wait(), deadline);
                if (err || !driver_.running()) co_return std::nullopt;
            }
            co_return std::nullopt;
        }

        auto finish() noexcept -> void {
            factory_.joined = true;
            port_.request_stop();
            driver_.finish();
            port_.stop();
            socket_.close();
            if (owner_) (void)port_.registry().release(*owner_);
            owner_.reset();
            factory_.bundle.reset();
        }
    };
}
