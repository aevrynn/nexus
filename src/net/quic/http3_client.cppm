export module quic.http3_client;
import std;
import capy;
import corosio;
import crypto;
import http.header;
import net.datagram_driver;
import net.operation_token;
import net.udp_connect;
import nghttp3;
import ngtcp2;
import platform.socket_options;
import quic.cid_registry;
import quic.datagram_port;
import quic.datagram_session;
import quic.ech_config;
import quic.http3_session;
import quic.native_memory;
export import quic.http3_client_hooks;
export import quic.http3_client_profile;
export import quic.transport_options;

export namespace quic {
    // Pure, zero-virtual asynchronous HTTP/3 client (RFC 9114) over any
    // corosio UDP socket or routed datagram socket.
    template<class Socket = corosio::udp_socket>
    class Http3Client {
        using Clock = std::chrono::steady_clock;
        using Registry = detail::Http3ClientRegistry;
        using Hooks = detail::Http3ClientHooks;
        static constexpr std::size_t stream_window = detail::http3_client_stream_window;

    public:
        using AppSession = Http3Session<Http3ClientProfile::Tls, Hooks>;
        using QuicSession = DatagramSession<Http3ClientProfile::Tls, AppSession>;

    private:
        struct Bundle {
            std::unique_ptr<Http3ClientProfile::Tls> tls;
            Hooks hooks;
            NativeMemory<> memory;
            AppSession app;
            QuicSession session;

            Bundle(std::unique_ptr<Http3ClientProfile::Tls> t, Registry& reg, SessionHandle owner,
                capy::async_event& ev, corosio::endpoint const& local, Http3ClientProfile const& p)
                : tls(std::move(t)), hooks(reg, owner, ev), memory(p.transport().native_bytes),
                  app(*tls, hooks, memory.http3()), session(*tls, app, local) {}
        };

        struct Factory {
            using Session = Http3Client::QuicSession;
            std::unique_ptr<Bundle> bundle;
            bool joined = false;
            int failure = 0;

            auto admit(ngtcp2::ngtcp2_pkt_hd const&, corosio::endpoint const&, Clock::time_point) const noexcept -> bool {
                return false;
            }
            auto create(SessionHandle, Registry&, std::span<std::uint8_t const>, ngtcp2::ngtcp2_pkt_hd const&,
                corosio::endpoint const&, Clock::time_point) noexcept -> std::expected<Session*, int> {
                return std::unexpected(ngtcp2::err_callback_failure);
            }
            auto application_drained(SessionHandle, Session const&) const noexcept -> bool { return joined; }
            auto failed(SessionHandle, int err) noexcept -> void { failure = err; }
            auto destroy(SessionHandle, Session&) noexcept -> void { bundle.reset(); }
        };

    public:
        using Port = DatagramPort<Factory, 1, 8, 8, true>;
        using Driver = net::DatagramDriver<Port, Socket>;

    private:
        Http3ClientProfile const& profile_;
        Socket socket_;
        corosio::endpoint local_;
        Factory factory_;
        Port port_{factory_};
        Driver driver_{socket_, port_};
        std::optional<SessionHandle> owner_;
        bool started_ = false;

        static auto is_sensitive_header(std::string_view k) noexcept -> bool {
            auto ci = [](std::string_view a, std::string_view b) noexcept {
                if (a.size() != b.size()) return false;
                for (std::size_t i = 0; i < a.size(); ++i) {
                    char ca = a[i];
                    if (ca >= 'A' && ca <= 'Z') ca = static_cast<char>(ca - 'A' + 'a');
                    if (ca != b[i]) return false;
                }
                return true;
            };
            return ci(k, "authorization") || ci(k, "proxy-authorization") || ci(k, "cookie") || ci(k, "set-cookie");
        }

        static auto field(std::string_view k, std::string_view v) noexcept -> nghttp3::nghttp3_nv {
            return {reinterpret_cast<std::uint8_t const*>(k.data()), reinterpret_cast<std::uint8_t const*>(v.data()),
                    k.size(), v.size(),
                    static_cast<std::uint8_t>(is_sensitive_header(k) ? nghttp3::nv_flag_never_index : nghttp3::nv_flag_none)};
        }

        auto release_response(Bundle& bundle, std::optional<Hooks::Response>& entry) noexcept -> void {
            auto& response = *entry;
            bundle.app.discard_body(std::exchange(response.uncredited, 0));
            if (response.closed) entry.reset();
            else {
                response.returned = true;
                if (!response.complete && !response.reset_sent) {
                    response.rejected = true;
                    response.reset = true;
                    if (bundle.app.flush_pending()) request_stop();
                }
            }
            driver_.notify();
        }

    public:
        Http3Client(corosio::io_context& ctx, Http3ClientProfile const& profile)
            : profile_(profile), socket_(ctx) {}
        Http3Client(Http3Client const&) = delete;
        auto operator=(Http3Client const&) -> Http3Client& = delete;

        auto socket() noexcept -> Socket& { return socket_; }

        // Only direct protected sockets need a suspension before the QUIC
        // handshake. Both paths commit the same socket exactly once.
        auto start_protected(corosio::endpoint peer, platform::SocketBinding const& binding,
            EchConfig const* ech, platform::SocketDeadline deadline, std::error_code& socket_error,
            std::stop_token external = {}) -> capy::task<std::expected<void, std::string>>
            requires std::same_as<Socket, corosio::udp_socket> {
            if (started_) co_return std::unexpected("HTTP/3 client already started");
            if (binding.protect_path.empty()) co_return std::unexpected("HTTP/3 protection path is missing");
            auto stop = co_await capy::this_coro::stop_token;
            if (external.stop_possible() && stop.stop_possible() && stop != external) {
                std::stop_source linked;
                std::stop_callback parent(stop, [&]() noexcept { linked.request_stop(); });
                std::stop_callback other(external, [&]() noexcept { linked.request_stop(); });
                socket_error = co_await capy::run(linked.get_token())(
                    net::prepare_protected_udp(socket_, peer, binding, deadline));
            } else {
                socket_error = co_await capy::run(external.stop_possible() ? external : stop)(
                    net::prepare_protected_udp(socket_, peer, binding, deadline));
            }
            if (socket_error) co_return std::unexpected(socket_error.message());
            if (stop.stop_requested() || external.stop_requested()) {
                socket_.close();
                socket_error = std::make_error_code(std::errc::operation_canceled);
                co_return std::unexpected(socket_error.message());
            }
            co_return start_prepared(peer, ech, {}, deadline);
        }

        auto start(corosio::endpoint peer, platform::SocketBinding const* binding = nullptr,
            EchConfig const* ech = nullptr, std::chrono::nanoseconds keep_alive = {},
            platform::SocketDeadline deadline = platform::SocketDeadline::max(),
            std::error_code* socket_error = nullptr) -> std::expected<void, std::string> {
            if (started_) return std::unexpected("HTTP/3 client already started");
            auto prepared = net::prepare_datagram_client(socket_, peer, binding, deadline, socket_error);
            if (!prepared) return prepared;
            return start_prepared(peer, ech, keep_alive, deadline);
        }

    private:
        auto start_prepared(corosio::endpoint peer, EchConfig const* ech, std::chrono::nanoseconds keep_alive,
            platform::SocketDeadline deadline) -> std::expected<void, std::string> {
            local_ = socket_.local_endpoint();
            auto reserved = port_.registry().reserve();
            if (!reserved) {
                socket_.close();
                return std::unexpected("HTTP/3 capacity exhausted");
            }
            struct Reservation {
                Http3Client& owner;
                SessionHandle id;
                bool committed = false;
                ~Reservation() {
                    if (committed) return;
                    owner.factory_.bundle.reset();
                    (void)owner.port_.registry().release(id);
                    owner.socket_.close();
                }
            } reservation{*this, *reserved};
            std::array<std::uint8_t, 8> src_bytes{};
            std::array<std::uint8_t, 16> dst_bytes{};
            if (!crypto::random_bytes(src_bytes) || !crypto::random_bytes(dst_bytes) ||
                !port_.registry().insert(*reserved, src_bytes))
                return std::unexpected("cannot create HTTP/3 QUIC CIDs");
            auto tls = profile_.tls_client(peer, ech);
            if (!tls) return std::unexpected(tls.error());
            auto settings = TransportProfile<4, stream_window>::settings(profile_.transport());
            auto params = TransportProfile<4, stream_window>::parameters(profile_.transport());
            if (!settings || !params) return std::unexpected("invalid HTTP/3 QUIC options");
            if (deadline != Clock::time_point::max()) {
                auto now = Clock::now();
                if (now >= deadline) return std::unexpected("HTTP/3 connection deadline expired");
                auto remaining = std::chrono::duration_cast<std::chrono::nanoseconds>(deadline - now).count();
                settings->handshake_timeout = std::min(settings->handshake_timeout, static_cast<std::uint64_t>(remaining));
            }
            factory_.bundle = std::make_unique<Bundle>(
                std::move(*tls), port_.registry(), *reserved, driver_.changed(), local_, profile_);
            ngtcp2::ngtcp2_cid src{}, dst{};
            ngtcp2::ngtcp2_cid_init(&src, src_bytes.data(), src_bytes.size());
            ngtcp2::ngtcp2_cid_init(&dst, dst_bytes.data(), dst_bytes.size());
            auto err = factory_.bundle->session.start(
                false, dst, src, peer, *settings, *params, factory_.bundle->memory.transport(), Clock::now());
            if (err || !port_.attach(*reserved, factory_.bundle->session))
                return std::unexpected("cannot start HTTP/3 QUIC connection");
            if (keep_alive.count() > 0)
                ngtcp2_abi::ngtcp2_conn_set_keep_alive_timeout(
                    factory_.bundle->session.transport().native(), static_cast<std::uint64_t>(keep_alive.count()));
            owner_ = *reserved;
            started_ = true;
            reservation.committed = true;
            driver_.notify();
            return {};
        }

    public:
        auto run() -> capy::task<capy::results<>> { return driver_.run(); }

        auto wait_ready(Clock::time_point deadline, std::stop_token external = {}) -> capy::task<bool> {
            auto stop = co_await capy::this_coro::stop_token;
            std::stop_source linked;
            std::stop_callback link_stop(stop, [&linked]() noexcept { linked.request_stop(); });
            std::stop_callback link_external(external, [&linked]() noexcept { linked.request_stop(); });
            while (!linked.stop_requested() && factory_.bundle && !factory_.bundle->app.stopping() &&
                   !factory_.bundle->app.can_request()) {
                driver_.changed().clear();
                if (linked.stop_requested()) co_return false;
                auto [error] = co_await net::OperationToken(
                    corosio::timeout(driver_.changed().wait(), deadline), linked);
                if (error || !driver_.running()) co_return false;
            }
            co_return !linked.stop_requested() && factory_.bundle && factory_.bundle->app.can_request() &&
                Clock::now() < deadline;
        }

        [[nodiscard]] auto retryable_handshake(Clock::time_point deadline) const noexcept -> bool {
            if (factory_.failure) return factory_.failure == ngtcp2::err_handshake_timeout;
            auto const& failure = driver_.failure();
            if (!failure) return Clock::now() >= deadline;
            auto* socket = std::get_if<net::DatagramFailure>(&*failure);
            return socket && (socket->system == std::errc::network_unreachable ||
                socket->system == std::errc::host_unreachable || socket->system == std::errc::connection_refused);
        }

        [[nodiscard]] auto reusable() const noexcept -> bool {
            return factory_.bundle && factory_.bundle->app.can_request() &&
                !factory_.bundle->hooks.conn_closed && !factory_.bundle->hooks.http_goaway;
        }

        [[nodiscard]] auto can_submit() const noexcept -> bool {
            return reusable() && std::ranges::any_of(factory_.bundle->hooks.responses, [](auto const& entry) {
                return !entry;
            });
        }

        auto exchange(std::string_view path, std::size_t limit, Clock::time_point deadline,
            std::optional<Http3Post> post, std::span<http::HeaderField const> headers = {},
            bool allow_not_modified = false, bool allow_redirect = false,
            std::optional<Http3BodySink> sink = {}, std::optional<Http3HeaderSink> observe = {},
            std::stop_token external = {}) -> capy::task<std::expected<Http3Response, Http3Error>> {
            if (!co_await wait_ready(deadline, external)) co_return std::unexpected(Http3Error::transport);
            auto& bundle = *factory_.bundle;
            auto& hooks = bundle.hooks;
            auto stop = co_await capy::this_coro::stop_token;
            std::stop_source linked;
            std::stop_callback link_stop(stop, [&linked]() noexcept { linked.request_stop(); });
            std::stop_callback link_external(external, [&linked]() noexcept { linked.request_stop(); });
            std::optional<Hooks::Response>* entry = nullptr;
            for (;;) {
                if (linked.stop_requested() || Clock::now() >= deadline || !reusable())
                    co_return std::unexpected(Http3Error::transport);
                auto it = std::ranges::find_if(hooks.responses, [](auto const& candidate) { return !candidate; });
                if (it == hooks.responses.end()) co_return std::unexpected(Http3Error::transport);
                std::int64_t id = -1;
                auto error = ngtcp2::ngtcp2_conn_open_bidi_stream(bundle.session.transport().native(), &id, nullptr);
                if (!error) {
                    it->emplace(id, limit);
                    entry = &*it;
                    break;
                }
                if (error != ngtcp2::err_stream_id_blocked) co_return std::unexpected(Http3Error::transport);
                driver_.changed().clear();
                if (linked.stop_requested()) co_return std::unexpected(Http3Error::transport);
                auto [wait_error] = co_await net::OperationToken(
                    corosio::timeout(driver_.changed().wait(), deadline), linked);
                if (wait_error || !driver_.running()) co_return std::unexpected(Http3Error::transport);
            }
            struct Release {
                Http3Client& client;
                Bundle& bundle;
                std::optional<Hooks::Response>& entry;
                ~Release() { client.release_response(bundle, entry); }
            } release{*this, bundle, *entry};
            auto& response = **entry;
            response.allow_not_modified = allow_not_modified;
            response.allow_redirect = allow_redirect;
            response.streaming = sink.has_value();
            std::array fields{field(":method", post ? "POST" : "GET"), field(":scheme", "https"),
                field(":authority", profile_.authority()), field(":path", path),
                field("accept-encoding", "identity"), field("accept", {}),
                field("content-type", {}), field("content-length", {})};
            std::string length;
            auto count = std::size_t{5};
            if (post) {
                length = std::to_string(post->bytes.size());
                fields[5] = field("accept", post->media_type);
                fields[6] = field("content-type", post->media_type);
                fields[7] = field("content-length", length);
                count = fields.size();
                response.request.emplace(post->bytes.begin(), post->bytes.end());
            }
            auto request_fields = std::span<nghttp3::nghttp3_nv const>(fields).first(count);
            std::vector<nghttp3::nghttp3_nv> extended;
            if (!headers.empty()) {
                extended.reserve(count + headers.size());
                extended.assign(request_fields.begin(), request_fields.end());
                for (auto const& header : headers) {
                    auto value = field(header.name, header.value);
                    value.flags = nghttp3::nv_flag_never_index;
                    extended.push_back(value);
                }
                request_fields = extended;
            }
            if (bundle.app.h3().request(response.id, request_fields, post.has_value()))
                co_return std::unexpected(Http3Error::transport);
            driver_.notify();
            for (;;) {
                if (linked.stop_requested()) break;
                if (observe && response.headers && !response.rejected) {
                    for (auto const& [name, value] : response.result.fields)
                        if (!name.starts_with(':')) (*observe)(name, value);
                    observe.reset();
                }
                if (sink && !response.result.body.empty() && !response.rejected) {
                    auto chunk = std::exchange(response.result.body, std::string{});
                    if (!co_await (*sink)(chunk, deadline) || linked.stop_requested() || Clock::now() >= deadline)
                        break;
                    if (response.complete || response.closed || response.rejected)
                        bundle.app.discard_body(chunk.size());
                    else if (!bundle.app.consume_body(response.id, chunk.size())) break;
                    response.uncredited -= chunk.size();
                    driver_.notify();
                    continue;
                }
                if (response.complete && !response.rejected) co_return std::move(response.result);
                if (response.rejected || hooks.conn_closed || bundle.app.stopping() || Clock::now() >= deadline)
                    break;
                driver_.changed().clear();
                if (linked.stop_requested()) break;
                auto [error] = co_await net::OperationToken(
                    corosio::timeout(driver_.changed().wait(), deadline), linked);
                if (error || !driver_.running()) {
                    if (response.complete && !response.rejected && !linked.stop_requested() && Clock::now() < deadline)
                        continue;
                    break;
                }
            }
            co_return std::unexpected(response.rejected ? Http3Error::response : Http3Error::transport);
        }

        auto get_response(std::string_view path, std::size_t limit, Clock::time_point deadline,
            std::span<http::HeaderField const> headers, bool allow_not_modified, bool allow_redirect = false,
            std::optional<Http3BodySink> sink = {}, std::optional<Http3HeaderSink> observe = {})
            -> capy::task<std::optional<Http3Response>> {
            auto result = co_await exchange(
                path, limit, deadline, {}, headers, allow_not_modified, allow_redirect, sink, observe);
            if (!result) co_return std::nullopt;
            co_return std::move(*result);
        }

        auto get(std::string_view path, std::size_t limit, Clock::time_point deadline)
            -> capy::task<std::optional<std::string>> {
            auto response = co_await get_response(path, limit, deadline, {}, false);
            if (!response) co_return std::nullopt;
            co_return std::move(response->body);
        }

        auto post(std::string_view path, Http3Post body, std::size_t limit, Clock::time_point deadline,
            std::stop_token stop = {}) -> capy::task<std::expected<Http3Response, Http3Error>> {
            return exchange(path, limit, deadline, body, {}, false, false, {}, {}, stop);
        }

        auto request_stop() noexcept -> void {
            driver_.changed().set();
            driver_.finish();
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

template class quic::Http3Client<corosio::udp_socket>;
