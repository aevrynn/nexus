// MASQUE HTTP/3 request/response client operations module.
export module masque.client_http;
import std;
import capy;
import corosio;
import http.header;
import net.datagram_driver;
import net.operation_token;
import net.udp_connect;
import nghttp3;
import ngtcp2;
import platform.socket_options;
export import masque.client_hooks;

export namespace masque::detail {
    struct ClientHttpOps {
        using Clock = std::chrono::steady_clock;

        template<class Client>
        static auto wait_http_ready(Client& client, Clock::time_point deadline, std::stop_token external = {})
            -> capy::task<bool> {
            auto stop = co_await capy::this_coro::stop_token;
            std::stop_source linked;
            std::stop_callback link_stop(stop, [&linked]() noexcept { linked.request_stop(); });
            std::stop_callback link_external(external, [&linked]() noexcept { linked.request_stop(); });
            while (!linked.stop_requested() && client.factory_.bundle && !client.factory_.bundle->app.stopping() &&
                   !client.factory_.bundle->app.can_request()) {
                client.driver_.changed().clear();
                if (linked.stop_requested()) co_return false;
                auto [error] = co_await net::OperationToken(
                    corosio::timeout(client.driver_.changed().wait(), deadline), linked);
                if (error || !client.driver_.running()) co_return false;
            }
            co_return !linked.stop_requested() && client.factory_.bundle && client.factory_.bundle->app.can_request() &&
                Clock::now() < deadline;
        }

        template<class Client>
        [[nodiscard]] static auto retryable_http_handshake(Client const& client, Clock::time_point deadline) noexcept -> bool {
            if (client.factory_.failure) return client.factory_.failure == ngtcp2::err_handshake_timeout;
            auto const& failure = client.driver_.failure();
            if (!failure) return Clock::now() >= deadline;
            auto* socket = std::get_if<net::DatagramFailure>(&*failure);
            return socket && (socket->system == std::errc::network_unreachable ||
                socket->system == std::errc::host_unreachable || socket->system == std::errc::connection_refused);
        }

        template<class Client>
        [[nodiscard]] static auto reusable_http(Client const& client) noexcept -> bool {
            return client.factory_.bundle && client.factory_.bundle->app.can_request() &&
                !client.factory_.bundle->hooks.conn_closed && !client.factory_.bundle->hooks.http_goaway;
        }

        template<class Client>
        [[nodiscard]] static auto can_submit_http(Client const& client) noexcept -> bool {
            return reusable_http(client) && client.factory_.bundle->hooks.stream < 0 &&
                client.factory_.bundle->hooks.udp_stream_count() == 0 &&
                std::ranges::any_of(client.factory_.bundle->hooks.responses, [](auto const& entry) {
                    return !entry;
                });
        }

        template<class Client, class Bundle>
        static auto release_http(Client& client, Bundle& bundle, std::optional<typename ClientHooks::Response>& entry) noexcept -> void {
            auto& response = *entry;
            bundle.app.discard_body(std::exchange(response.uncredited, 0));
            if (response.closed) entry.reset();
            else {
                response.returned = true;
                if (!response.complete && !response.reset_sent) {
                    response.rejected = true;
                    response.reset = true;
                    if (bundle.app.flush_pending()) client.request_stop();
                }
            }
            client.driver_.notify();
        }

        template<class Client>
        static auto exchange_http(Client& client, std::string_view path, std::size_t limit, Clock::time_point deadline,
            std::optional<HttpPost> post, std::span<http::HeaderField const> headers = {}, bool allow_not_modified = false,
            bool allow_redirect = false, std::optional<HttpBodySink> sink = {}, std::optional<HttpHeaderSink> observe = {},
            std::stop_token external = {}) -> capy::task<std::expected<HttpResponse, HttpError>> {
            using Bundle = typename Client::Bundle;
            if (!co_await wait_http_ready(client, deadline, external)) co_return std::unexpected(HttpError::transport);
            auto& bundle = *client.factory_.bundle;
            auto& hooks = bundle.hooks;
            auto stop = co_await capy::this_coro::stop_token;
            std::stop_source linked;
            std::stop_callback link_stop(stop, [&linked]() noexcept { linked.request_stop(); });
            std::stop_callback link_external(external, [&linked]() noexcept { linked.request_stop(); });
            std::optional<typename ClientHooks::Response>* entry = nullptr;
            for (;;) {
                if (linked.stop_requested() || Clock::now() >= deadline ||
                    !reusable_http(client) || hooks.stream >= 0 || hooks.udp_stream_count() != 0)
                    co_return std::unexpected(HttpError::transport);
                auto it = std::ranges::find_if(hooks.responses, [](auto const& candidate) { return !candidate; });
                if (it == hooks.responses.end()) co_return std::unexpected(HttpError::transport);
                std::int64_t id = -1;
                auto error = ngtcp2::ngtcp2_conn_open_bidi_stream(bundle.session.transport().native(), &id, nullptr);
                if (!error) {
                    it->emplace(id, limit);
                    entry = &*it;
                    break;
                }
                if (error != ngtcp2::err_stream_id_blocked) co_return std::unexpected(HttpError::transport);
                client.driver_.changed().clear();
                if (linked.stop_requested()) co_return std::unexpected(HttpError::transport);
                auto [wait_error] = co_await net::OperationToken(
                    corosio::timeout(client.driver_.changed().wait(), deadline), linked);
                if (wait_error || !client.driver_.running()) co_return std::unexpected(HttpError::transport);
            }
            struct Release {
                Client& client;
                Bundle& bundle;
                std::optional<typename ClientHooks::Response>& entry;
                ~Release() { release_http(client, bundle, entry); }
            } release{client, bundle, *entry};
            auto& response = **entry;
            response.allow_not_modified = allow_not_modified;
            response.allow_redirect = allow_redirect;
            response.streaming = sink.has_value();
            std::array fields{Client::field(":method", post ? "POST" : "GET"), Client::field(":scheme", "https"),
                Client::field(":authority", client.profile_.authority()), Client::field(":path", path),
                Client::field("accept-encoding", "identity"), Client::field("accept", {}),
                Client::field("content-type", {}), Client::field("content-length", {})};
            std::string length;
            auto count = std::size_t{5};
            if (post) {
                length = std::to_string(post->bytes.size());
                fields[5] = Client::field("accept", post->media_type);
                fields[6] = Client::field("content-type", post->media_type);
                fields[7] = Client::field("content-length", length);
                count = fields.size();
                response.request.emplace(post->bytes.begin(), post->bytes.end());
            }
            auto request_fields = std::span<nghttp3::nghttp3_nv const>(fields).first(count);
            std::vector<nghttp3::nghttp3_nv> extended;
            if (!headers.empty()) {
                extended.reserve(count + headers.size());
                extended.assign(request_fields.begin(), request_fields.end());
                for (auto const& header : headers) {
                    auto value = Client::field(header.name, header.value);
                    value.flags = nghttp3::nv_flag_never_index;
                    extended.push_back(value);
                }
                request_fields = extended;
            }
            if (bundle.app.h3().request(response.id, request_fields, post.has_value()))
                co_return std::unexpected(HttpError::transport);
            client.driver_.notify();
            while (!linked.stop_requested() && !response.rejected && !hooks.conn_closed &&
                   !bundle.app.stopping() && Clock::now() < deadline) {
                if (observe && response.headers) {
                    for (auto const& [name, value] : response.result.fields)
                        if (!name.starts_with(':')) (*observe)(name, value);
                    observe.reset();
                }
                if (sink && !response.result.body.empty()) {
                    // The driver may append to the receive buffer while the sink waits.
                    // The bytes occupy QUIC receive credit until the sink accepts them.
                    auto chunk = std::exchange(response.result.body, std::string{});
                    if (!co_await (*sink)(chunk, deadline) || linked.stop_requested() || Clock::now() >= deadline)
                        break;
                    if (response.complete || response.closed || response.rejected)
                        bundle.app.discard_body(chunk.size());
                    else if (!bundle.app.consume_body(response.id, chunk.size())) break;
                    response.uncredited -= chunk.size();
                    client.driver_.notify();
                    continue;
                }
                if (response.complete) co_return std::move(response.result);
                client.driver_.changed().clear();
                if (linked.stop_requested()) break;
                auto [error] = co_await net::OperationToken(
                    corosio::timeout(client.driver_.changed().wait(), deadline), linked);
                if (error || !client.driver_.running()) break;
            }
            co_return std::unexpected(response.rejected ? HttpError::response : HttpError::transport);
        }

        template<class Client>
        static auto get_response(Client& client, std::string_view path, std::size_t limit, Clock::time_point deadline,
            std::span<http::HeaderField const> headers, bool allow_not_modified, bool allow_redirect = false,
            std::optional<HttpBodySink> sink = {}, std::optional<HttpHeaderSink> observe = {})
            -> capy::task<std::optional<HttpResponse>> {
            auto result = co_await exchange_http(client, path, limit, deadline, {}, headers, allow_not_modified, allow_redirect, sink, observe);
            if (!result) co_return std::nullopt;
            co_return std::move(*result);
        }

        template<class Client>
        static auto get(Client& client, std::string_view path, std::size_t limit, Clock::time_point deadline)
            -> capy::task<std::optional<std::string>> {
            auto response = co_await get_response(client, path, limit, deadline, {}, false);
            if (!response) co_return std::nullopt;
            co_return std::move(response->body);
        }

        template<class Client>
        static auto post(Client& client, std::string_view path, HttpPost body, std::size_t limit, Clock::time_point deadline,
            std::stop_token stop = {}) -> capy::task<std::expected<HttpResponse, HttpError>> {
            return exchange_http(client, path, limit, deadline, body, {}, false, false, {}, {}, stop);
        }

        template<class Client>
        static auto open_udp_stream(Client& client, std::string_view target_host, std::uint16_t target_port,
            Clock::time_point deadline) -> capy::task<std::expected<std::int64_t, UdpOpenError>> {
            auto path = Client::encode_udp_path(target_host, target_port);
            if (!path) co_return std::unexpected(UdpOpenError::refused);
            if (!co_await client.wait_can_open(deadline) || !client.reusable_udp())
                co_return std::unexpected(UdpOpenError::transport);
            auto stop = co_await capy::this_coro::stop_token;
            std::int64_t id = -1;
            for (;;) {
                if (stop.stop_requested() || !client.reusable_udp() ||
                    !client.factory_.bundle->hooks.has_free_udp_slot() || Clock::now() >= deadline)
                    co_return std::unexpected(UdpOpenError::transport);
                auto rc = ngtcp2::ngtcp2_conn_open_bidi_stream(client.factory_.bundle->session.transport().native(), &id, nullptr);
                if (!rc) break;
                if (rc != ngtcp2::err_stream_id_blocked) co_return std::unexpected(UdpOpenError::transport);
                client.driver_.changed().clear();
                if (stop.stop_requested()) co_return std::unexpected(UdpOpenError::transport);
                auto [err] = co_await corosio::timeout(client.driver_.changed().wait(), deadline);
                if (err || !client.driver_.running()) co_return std::unexpected(UdpOpenError::transport);
            }
            struct OpenGuard {
                Client& self; std::int64_t sid; bool in_h3 = false, has_waiter = false, committed = false;
                ~OpenGuard() {
                    if (committed || !self.factory_.bundle) return;
                    if (has_waiter) if (auto* cur = self.factory_.bundle->hooks.find_udp(sid); cur && cur->waiters) --cur->waiters;
                    if (in_h3) { self.close_udp_stream(sid); return; }
                    if (auto* cur = self.factory_.bundle->hooks.find_udp(sid)) { cur->canceled = true; cur->released = true; }
                    auto* native = self.factory_.bundle->session.transport().native();
                    int rc = native
                        ? ngtcp2::ngtcp2_conn_shutdown_stream(native, 0, sid, nghttp3::h3_request_cancelled)
                        : ngtcp2::err_callback_failure;
                    if (rc) { self.request_stop(); return; }
                    if (auto* cur = self.factory_.bundle->hooks.find_udp(sid)) {
                        auto* h3 = self.factory_.bundle->app.h3().active() ? self.factory_.bundle->app.h3().native() : nullptr;
                        self.factory_.bundle->hooks.reclaim_udp_slot(*cur, h3);
                    }
                    self.driver_.notify();
                }
            } guard{client, id};
            auto* u = client.factory_.bundle->hooks.open_udp_slot(id);
            if (!u) co_return std::unexpected(UdpOpenError::transport);
            std::array req{Client::field(":method", "CONNECT"), Client::field(":protocol", "connect-udp"),
                Client::field(":scheme", "https"), Client::field(":authority", client.profile_.authority()),
                Client::field(":path", *path), Client::field("proxy-authorization", client.profile_.authorization()),
                Client::field("capsule-protocol", "?1")};
            if (client.factory_.bundle->app.h3().request(id, req, true, u)) co_return std::unexpected(UdpOpenError::transport);
            guard.in_h3 = true;
            ++u->waiters;
            guard.has_waiter = true;
            client.driver_.notify();
            bool refused = false;
            while (!stop.stop_requested() && client.factory_.bundle && !client.factory_.bundle->app.stopping()) {
                auto& hooks = client.factory_.bundle->hooks;
                auto* cur = hooks.find_udp(id);
                if (!cur || cur->canceled || cur->rejected || cur->peer_fin || cur->closed || hooks.conn_closed) {
                    refused = cur && cur->refused && !cur->canceled && (!hooks.goaway_id || id < *hooks.goaway_id);
                    break;
                }
                if (cur->ready) {
                    if (cur->waiters) --cur->waiters;
                    guard.has_waiter = false; guard.committed = true;
                    co_return id;
                }
                cur->event.clear();
                if (stop.stop_requested()) break;
                if (cur->ready) {
                    if (cur->waiters) --cur->waiters;
                    guard.has_waiter = false; guard.committed = true;
                    co_return id;
                }
                if (cur->canceled || cur->rejected || cur->peer_fin || cur->closed || hooks.conn_closed) {
                    refused = cur->refused && !cur->canceled && (!hooks.goaway_id || id < *hooks.goaway_id);
                    break;
                }
                auto [err] = co_await corosio::timeout(cur->event.wait(), deadline);
                if (err || !client.driver_.running()) break;
            }
            co_return std::unexpected(refused ? UdpOpenError::refused : UdpOpenError::transport);
        }

        template<class Client>
        static auto send_udp_stream(Client& client, std::int64_t id, std::span<std::uint8_t const> payload) -> bool {
            if (!client.factory_.bundle || client.factory_.bundle->app.stopping()) return false;
            auto& bundle = *client.factory_.bundle;
            auto& hooks = bundle.hooks;
            auto* u = hooks.find_udp(id);
            if (!u || !u->ready || u->canceled || u->released) return false;
            if (!bundle.app.datagram_eligible(static_cast<std::uint64_t>(id), payload.size() + 1)) {
                if (!u->capsule_negotiated || !u->tx_capsules.push_datagram(payload)) return false;
                if (bundle.app.h3().resume(id)) { u->tx_capsules.rollback_unsent(); return false; }
                client.driver_.notify();
                return true;
            }
            if (hooks.tx_dgrams.size() >= 64) return false;
            std::vector<std::uint8_t> framed;
            framed.reserve(1 + payload.size());
            framed.push_back(0);
            framed.insert(framed.end(), payload.begin(), payload.end());
            hooks.tx_dgrams.push_back({static_cast<std::uint64_t>(id), std::move(framed)});
            client.driver_.notify();
            return true;
        }

        template<class Client>
        static auto receive_udp_stream(Client& client, std::int64_t id, Clock::time_point deadline)
            -> capy::task<std::optional<std::vector<std::uint8_t>>> {
            if (!client.factory_.bundle) co_return std::nullopt;
            auto* init = client.factory_.bundle->hooks.find_udp(id);
            if (!init || init->released) co_return std::nullopt;
            struct WaitGuard {
                Client& self; std::int64_t sid;
                ~WaitGuard() {
                    if (!self.factory_.bundle) return;
                    if (auto* cur = self.factory_.bundle->hooks.find_udp(sid)) {
                        if (cur->waiters) --cur->waiters;
                        auto* h3 = self.factory_.bundle->app.h3().active() ? self.factory_.bundle->app.h3().native() : nullptr;
                        self.factory_.bundle->hooks.reclaim_udp_slot(*cur, h3);
                    }
                }
            } guard{client, id};
            ++init->waiters;
            while (client.factory_.bundle && !client.factory_.bundle->app.stopping()) {
                auto* cur = client.factory_.bundle->hooks.find_udp(id);
                if (!cur || cur->canceled || cur->released) co_return std::nullopt;
                if (!cur->rx_dgrams.empty()) { auto pkt = std::move(cur->rx_dgrams.front()); cur->rx_dgrams.pop_front(); co_return pkt; }
                if (!cur->ready || cur->closed || client.factory_.bundle->hooks.conn_closed) co_return std::nullopt;
                cur->event.clear();
                if (!cur->rx_dgrams.empty()) { auto pkt = std::move(cur->rx_dgrams.front()); cur->rx_dgrams.pop_front(); co_return pkt; }
                if (cur->canceled || cur->released || !cur->ready || cur->closed || client.factory_.bundle->hooks.conn_closed) co_return std::nullopt;
                auto [err] = co_await corosio::timeout(cur->event.wait(), deadline);
                if (err || !client.driver_.running()) co_return std::nullopt;
            }
            co_return std::nullopt;
        }

        template<class Client>
        static auto migrate(Client& client, platform::SocketBinding const* binding,
                            platform::SocketDeadline deadline) -> std::expected<void, std::string> {
            if (!client.can_active_migrate()) return std::unexpected("MASQUE connection cannot actively migrate");
            auto commit = [&](corosio::endpoint const& nl) -> std::expected<void, std::string> {
                if (auto r = client.factory_.bundle->session.migrate_immediate(nl, client.peer_, Clock::now()); !r)
                    return std::unexpected("ngtcp2 migration rejected");
                client.local_ = nl;
                return {};
            };
            using Sock = std::remove_cvref_t<decltype(client.socket_)>;
            if constexpr (std::same_as<Sock, corosio::udp_socket>) {
                corosio::udp_socket fresh(client.context_);
                if (auto err = net::prepare_udp_socket(fresh, client.peer_, binding, deadline)) return std::unexpected(err.message());
                if (auto r = commit(fresh.local_endpoint()); !r) { fresh.close(); return r; }
                client.socket_ = std::move(fresh);
            } else if constexpr (requires { client.socket_.prepare_fresh_physical(client.peer_, binding, deadline); }) {
                auto fresh = client.socket_.prepare_fresh_physical(client.peer_, binding, deadline);
                if (!fresh) return std::unexpected(fresh.error().message());
                if (auto r = commit(fresh->local_endpoint()); !r) { fresh->close(); return r; }
                client.socket_.commit_physical(std::move(*fresh));
            } else { return std::unexpected("MASQUE socket does not support physical migration"); }
            client.driver_.notify_rebind();
            return {};
        }
    };
}
