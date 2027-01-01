module;
#include "../../../include/nexus/protocol_quic_tunnel.h"
export module relay.http3_datagrams.client;
import std;
import crypto;
import net.operation_token;
import relay.http3_datagrams.session;
export import relay.http3_datagrams.profile;
export import relay.http3_datagrams.binding;
export import relay.http3_datagrams.network;
import relay.http3_datagrams.streams;
import quic.http3_client_profile;
import quic.ech_config;
import quic.native_memory;
import quic.cid_registry;
import quic.datagram_port;
import quic.datagram_session;
import net.datagram_driver;
import net.udp_connect;
import net.udp_rebind;
import quic.transport_options;
import platform.socket_options;
import ngtcp2;
import nghttp3;
import capy;
import corosio;

export namespace relay::http3_datagrams {
    enum class UdpOpenError { transport, refused };
    enum class UdpWrite { sent, blocked, failed };
    enum class IpWrite { sent, denied, blocked, failed };
    template<class Socket = corosio::udp_socket>
    class Client {
        using Clock = std::chrono::steady_clock;
        using Cids = quic::CidRegistry<1, 8>;
        static constexpr std::size_t stream_window = 16384;
        using Hooks = Session<ClientProfile::Tls>;

    public:
        using Application = Hooks::Application;
        using QuicSession = quic::DatagramSession<ClientProfile::Tls, Application>;

    private:
        struct Bundle {
            std::unique_ptr<ClientProfile::Tls> tls;
            Cids& registry;
            quic::SessionHandle owner;
            quic::NativeMemory<> memory;
            Hooks hooks;
            Application& app;
            QuicSession session;

            static auto add(void* raw, Bytes cid) noexcept -> bool {
                auto& item = *static_cast<Bundle*>(raw);
                return item.registry.insert(item.owner, cid).has_value();
            }
            static auto remove(void* raw, Bytes cid) noexcept -> void {
                auto& item = *static_cast<Bundle*>(raw);
                (void)item.registry.remove(item.owner, cid);
            }
            Bundle(std::unique_ptr<ClientProfile::Tls> t, Cids& reg, quic::SessionHandle id,
                   capy::async_event& ev, corosio::endpoint const& local, ClientProfile const& p)
                : tls(std::move(t)), registry(reg), owner(id), memory(p.transport().native_bytes),
                  hooks(*tls, p.binding, memory.http3(), {this, add, remove},
                        {&ev, [](void* raw) noexcept { static_cast<capy::async_event*>(raw)->set(); }}, false),
                  app(hooks.application), session(*tls, app, local) {
                hooks.transport = &session.transport();
            }
        };
        struct Factory {
            using Session = Client::QuicSession;
            std::unique_ptr<Bundle> bundle;
            bool joined = false;
            int failure = 0;
            auto admit(ngtcp2::ngtcp2_pkt_hd const&, corosio::endpoint const&, Clock::time_point) const noexcept -> bool { return false; }
            auto create(quic::SessionHandle, Cids&, std::span<std::uint8_t const>, ngtcp2::ngtcp2_pkt_hd const&,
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
        net::UdpRebind rebind_;
        std::optional<quic::SessionHandle> owner_;
        bool started_ = false;

    public:
        Client(corosio::io_context& ctx, ClientProfile const& p) : context_(ctx), profile_(p), socket_(ctx) {}
        Client(Client const&) = delete;
        auto operator=(Client const&) -> Client& = delete;
        auto socket() noexcept -> Socket& { return socket_; }
        [[nodiscard]] auto peer_endpoint() const noexcept -> corosio::endpoint { return peer_; }
        [[nodiscard]] auto can_active_migrate() const noexcept -> bool {
            if constexpr (requires { socket_.is_layered(); }) if (socket_.is_layered()) return false;
            return started_ && driver_.running() && factory_.bundle && !factory_.bundle->app.stopping() &&
                   !factory_.bundle->hooks.stopped && !factory_.bundle->hooks.goaway &&
                   factory_.bundle->session.can_active_migrate();
        }
        auto migrate(platform::SocketBinding const* binding = nullptr,
                     platform::SocketDeadline deadline = platform::SocketDeadline::max()) -> std::expected<void, std::string> {
            if (!can_active_migrate()) return std::unexpected("HTTP/3 connection cannot actively migrate");
            return rebind_.migrate(context_, socket_, driver_, local_, peer_, binding, deadline,
                [this](corosio::endpoint const& next) {
                    return can_active_migrate() && factory_.bundle->session.migrate_immediate(next, peer_, std::chrono::steady_clock::now());
                });
        }
        auto start(corosio::endpoint peer, platform::SocketBinding const* binding = nullptr,
                   quic::EchConfig const* ech = nullptr, std::chrono::nanoseconds keep_alive = {},
                   platform::SocketDeadline deadline = platform::SocketDeadline::max(),std::error_code* socket_error=nullptr)
            -> std::expected<void, std::string> {
            if (started_) return std::unexpected("HTTP/3 client already started");
            auto prepared = net::prepare_datagram_client(socket_, peer, binding, deadline, socket_error);
            if (!prepared) return prepared;
            return start_prepared(peer, ech, deadline, keep_alive);
        }

        auto start_protected(corosio::endpoint peer, platform::SocketBinding const& binding,
                             quic::EchConfig const* ech, platform::SocketDeadline deadline,
                             std::error_code& error, std::chrono::nanoseconds keep_alive) -> capy::task<std::expected<void, std::string>>
            requires requires { net::prepare_protected_udp(socket_, peer, binding, deadline); } {
            if (started_) co_return std::unexpected("HTTP/3 client already started");
            error = co_await net::prepare_protected_udp(socket_, peer, binding, deadline);
            if (error) co_return std::unexpected(error.message());
            co_return start_prepared(peer, ech, deadline, keep_alive);
        }

    private:
        auto start_prepared(corosio::endpoint peer, quic::EchConfig const* ech,
                            platform::SocketDeadline deadline, std::chrono::nanoseconds keep_alive) -> std::expected<void, std::string> {
            local_ = socket_.local_endpoint();
            auto reserved = port_.registry().reserve();
            if (!reserved) { socket_.close(); return std::unexpected("HTTP/3 capacity exhausted"); }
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
                return std::unexpected("cannot create HTTP/3 QUIC CIDs");
            auto tls=profile_.http.tls_client(peer,ech);
            if (!tls) return std::unexpected(tls.error());
            auto settings = quic::TransportProfile<4, stream_window>::settings(profile_.transport());
            auto params = quic::TransportProfile<4, stream_window>::parameters(profile_.transport());
            if (!settings || !params) return std::unexpected("invalid HTTP/3 QUIC options");
            params->initial_max_streams_bidi = profile_.binding.settings.max_streams;
            if (deadline!=Clock::time_point::max()) {
                auto now=Clock::now();
                if (now>=deadline) return std::unexpected("HTTP/3 connection deadline expired");
                auto remaining=std::chrono::duration_cast<std::chrono::nanoseconds>(deadline-now).count();
                settings->handshake_timeout=std::min(settings->handshake_timeout,static_cast<std::uint64_t>(remaining));
            }
            factory_.bundle = std::make_unique<Bundle>(std::move(*tls), port_.registry(), *reserved, driver_.changed(), local_, profile_);
            if (!factory_.bundle->hooks.connection) return std::unexpected("HTTP/3 application rejected connection");
            ngtcp2::ngtcp2_cid src{}, dst{};
            ngtcp2::ngtcp2_cid_init(&src, src_bytes.data(), src_bytes.size());
            ngtcp2::ngtcp2_cid_init(&dst, dst_bytes.data(), dst_bytes.size());
            auto err = factory_.bundle->session.start(false, dst, src, peer, *settings, *params, factory_.bundle->memory.transport(), Clock::now());
            if (err || !port_.attach(*reserved, factory_.bundle->session))
                return std::unexpected("cannot start HTTP/3 QUIC connection");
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

    public:
        auto run() -> capy::task<capy::results<>> { return driver_.run(); }

        auto wait_http_ready(this Client& client, Clock::time_point deadline, std::stop_token external = {})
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

        [[nodiscard]] auto retryable_http_handshake(this Client const& client, Clock::time_point deadline) noexcept -> bool {
            if (client.factory_.failure) return client.factory_.failure == ngtcp2::err_handshake_timeout;
            auto const& failure = client.driver_.failure();
            if (!failure) return Clock::now() >= deadline;
            auto* socket = std::get_if<net::DatagramFailure>(&*failure);
            return socket && (socket->system == std::errc::network_unreachable ||
                socket->system == std::errc::host_unreachable || socket->system == std::errc::connection_refused);
        }

        auto wait_can_open(Clock::time_point deadline) -> capy::task<bool> {
            auto stop = co_await capy::this_coro::stop_token;
            while (!stop.stop_requested() && factory_.bundle && !factory_.bundle->app.stopping()) {
                if (factory_.bundle->hooks.goaway || factory_.bundle->hooks.stopped) co_return false;
                if (factory_.bundle->app.can_open()) co_return true;
                driver_.changed().clear();
                if (stop.stop_requested()) co_return false;
                auto [err] = co_await corosio::timeout(driver_.changed().wait(), deadline);
                if (err || !driver_.running()) co_return false;
            }
            co_return false;
        }

        auto request_stop(this Client& self) noexcept -> void {
            self.rebind_.cancel();
            if (self.factory_.bundle) self.factory_.bundle->hooks.stopping();
            self.driver_.changed().set();
            self.driver_.finish();
        }

        [[nodiscard]] auto reusable_udp(this Client const& self) noexcept -> bool {
            auto* item = self.factory_.bundle.get();
            return item && !item->app.stopping() && self.driver_.running() &&
                   !item->hooks.stopped && !item->hooks.goaway && item->hooks.ip_stream < 0;
        }
        [[nodiscard]] auto can_open_udp_stream(this Client const& self) noexcept -> bool {
            return self.reusable_udp() && self.factory_.bundle->app.can_open() &&
                   self.factory_.bundle->hooks.streams.available();
        }

        struct Waiter {
            Streams& owner;
            Stream& stream;
            Waiter(Streams& owner, Stream& stream) : owner(owner), stream(stream) { ++stream.waiting; }
            ~Waiter() { --stream.waiting; owner.reclaim(stream); }
        };

        [[nodiscard]] auto open(this Client& self, nx_destination const* destination, Clock::time_point deadline)
            -> capy::task<std::expected<std::int64_t, UdpOpenError>> {
            if (!co_await self.wait_can_open(deadline)) co_return std::unexpected(UdpOpenError::transport);
            auto stop = co_await capy::this_coro::stop_token;
            auto& item = *self.factory_.bundle;
            auto& hooks = item.hooks;
            std::int64_t id = -1;
            nx_quic_flow flow{};
            std::uint32_t flags = 0;
            while (!stop.stop_requested() && self.reusable_udp() && Clock::now() < deadline) {
                auto rc = destination
                    ? hooks.binding.tunnel->open_outbound(hooks.connection, destination, &id, &flow, &flags, now_ns())
                    : hooks.binding.ip->open(hooks.connection, &id);
                if (rc == NX_QUIC_OK) break;
                if (rc != NX_QUIC_BLOCKED || !hooks.streams.available()) {
                    if (auto* record = hooks.streams.find(id)) {
                        record->released = true;
                        hooks.streams.abort(*record, nghttp3::h3_request_cancelled);
                        self.flush();
                    }
                    co_return std::unexpected(rc == NX_QUIC_DENIED ? UdpOpenError::refused : UdpOpenError::transport);
                }
                self.driver_.changed().clear();
                auto [ec] = co_await corosio::timeout(self.driver_.changed().wait(), deadline);
                if (ec) co_return std::unexpected(UdpOpenError::transport);
            }
            auto* stream = hooks.streams.find(id);
            if (!stream) co_return std::unexpected(UdpOpenError::transport);
            stream->flow = flow;
            self.driver_.notify();
            Waiter waiter(hooks.streams, *stream);
            while (!stop.stop_requested() && !hooks.stopped && !stream->closed && !stream->canceled &&
                   stream->result == NX_QUIC_BLOCKED && Clock::now() < deadline) {
                stream->event.clear();
                auto [ec] = co_await corosio::timeout(stream->event.wait(), deadline);
                if (ec || !self.driver_.running()) break;
            }
            if (!stop.stop_requested() && !hooks.stopped && stream->ready()) co_return id;
            auto refused = stream->result == NX_QUIC_DENIED;
            self.close_udp_stream(id);
            co_return std::unexpected(refused ? UdpOpenError::refused : UdpOpenError::transport);
        }

        auto open_udp_stream(this Client& self, std::uint8_t family, Bytes host, std::uint16_t port, Clock::time_point deadline)
            -> capy::task<std::expected<std::int64_t, UdpOpenError>> {
            if (host.empty() || host.size() > 255 || !port) co_return std::unexpected(UdpOpenError::refused);
            nx_destination destination{.network = NX_UDP, .family = family,
                .length = static_cast<std::uint8_t>(host.size()), .port = port};
            std::ranges::copy(host, destination.host);
            co_return co_await self.open(&destination, deadline);
        }
        auto connect_ip(this Client& self, Clock::time_point deadline) -> capy::task<bool> {
            auto id = co_await self.open(nullptr, deadline);
            co_return id && self.ready();
        }
        auto send_udp_stream(this Client& self, std::int64_t id, Bytes payload) -> UdpWrite {
            auto* item = self.factory_.bundle.get();
            if (!item || item->hooks.stopped) return UdpWrite::failed;
            auto* stream = item->hooks.streams.find(id);
            if (!stream || !stream->ready() || !stream->tx || stream->released) return UdpWrite::failed;
            auto& hooks = item->hooks;
            auto result = hooks.binding.tunnel->send(hooks.connection, stream->flow, nullptr,
                {payload.data(), payload.size()}, now_ns());
            if (result == NX_QUIC_BLOCKED) return stream->blocked ? UdpWrite::blocked : UdpWrite::failed;
            if (result != NX_QUIC_OK) return UdpWrite::failed;
            self.driver_.notify();
            return UdpWrite::sent;
        }
        auto wait_udp_writable(this Client& self, std::int64_t id, Clock::time_point deadline) -> capy::task<bool> {
            auto* item = self.factory_.bundle.get();
            if (!item) co_return false;
            auto* stream = item->hooks.streams.find(id);
            if (!stream) co_return false;
            Waiter waiter(item->hooks.streams, *stream);
            while (!item->hooks.stopped && stream->ready() && stream->tx && !stream->released) {
                if (!stream->blocked) co_return true;
                stream->writable.clear();
                auto [ec] = co_await corosio::timeout(stream->writable.wait(), deadline);
                if (ec || !self.driver_.running()) break;
            }
            co_return false;
        }
        auto receive_udp_stream(this Client& self, std::int64_t id, Clock::time_point deadline)
            -> capy::task<std::optional<Packet>> {
            auto* item = self.factory_.bundle.get();
            if (!item) co_return std::nullopt;
            auto* stream = item->hooks.streams.find(id);
            if (!stream || stream->released) co_return std::nullopt;
            Waiter waiter(item->hooks.streams, *stream);
            while (!item->hooks.stopped && !stream->canceled && !stream->released) {
                if (!stream->received.empty()) {
                    auto packet = std::move(stream->received.front());
                    stream->received.pop_front();
                    co_return packet;
                }
                if (!stream->ready() || !stream->rx) break;
                stream->event.clear();
                auto [ec] = co_await corosio::timeout(stream->event.wait(), deadline);
                if (ec || !self.driver_.running()) break;
            }
            co_return std::nullopt;
        }
        auto flush(this Client& self) noexcept -> void {
            auto& app = self.factory_.bundle->app;
            if (!app.stopping() && app.flush_pending()) self.request_stop();
            self.driver_.notify();
        }
        auto cancel_udp_stream(this Client& self, std::int64_t id) noexcept -> void {
            if (!self.factory_.bundle) return;
            auto& hooks = self.factory_.bundle->hooks;
            auto* stream = hooks.streams.find(id);
            if (!stream || stream->closed || stream->canceled) return;
            if (stream->flow.generation) hooks.binding.tunnel->close_udp(hooks.connection, stream->flow);
            else hooks.streams.abort(*stream, nghttp3::h3_request_cancelled);
            self.flush();
        }
        auto close_udp_stream(this Client& self, std::int64_t id) noexcept -> void {
            if (!self.factory_.bundle) return;
            self.cancel_udp_stream(id);
            auto& slots = self.factory_.bundle->hooks.streams;
            if (auto* stream = slots.find(id)) {
                stream->released = true;
                slots.reclaim(*stream);
            }
        }
        auto rx_event(this Client& self) noexcept -> capy::async_event& { return self.driver_.changed(); }
        [[nodiscard]] auto connect_status(this Client const& self) noexcept -> std::uint16_t {
            return self.factory_.bundle ? self.factory_.bundle->hooks.response_status : 0;
        }
        [[nodiscard]] auto link(this Client& self) noexcept -> PacketPort* {
            auto* item = self.factory_.bundle.get();
            if (!item || item->hooks.stopped || item->hooks.ip_stream < 0) return nullptr;
            auto* stream = item->hooks.streams.find(item->hooks.ip_stream);
            return stream && stream->ready() ? stream->port.get() : nullptr;
        }
        [[nodiscard]] auto ready(this Client& self) noexcept -> bool {
            auto* port = self.link();
            return port && !port->failed && self.driver_.running();
        }
        [[nodiscard]] auto network(this Client& self) noexcept -> Network const* {
            auto* port = self.link();
            return port ? &port->network : nullptr;
        }
        auto try_receive(this Client& self) noexcept -> std::optional<Packet> {
            auto* port = self.link();
            return port ? port->receive() : std::nullopt;
        }
        template<std::size_t Limit>
        auto submit_ip(this Client& self, std::span<Bytes const> packets) -> int {
            auto* port = self.link();
            if (!port || packets.empty() || packets.size() > Limit) return NX_QUIC_ERROR;
            auto& hooks = self.factory_.bundle->hooks;
            std::array<nx_ip_packet, Limit> batch;
            for (std::size_t i = 0; i < packets.size(); ++i) {
                auto bytes = packets[i];
                if (bytes.empty()) return NX_QUIC_DENIED;
                batch[i] = {bytes.data(), bytes.size(), static_cast<std::uint8_t>(bytes.front() >> 4)};
            }
            auto rc = hooks.binding.ip->send_ip(hooks.connection, hooks.ip_stream,
                                                port->generation(), port->network.revision, batch.data(), packets.size());
            if (rc == NX_QUIC_DENIED) return rc;
            if (rc < 0 || static_cast<std::size_t>(rc) > packets.size()) {
                self.request_stop();
                return NX_QUIC_ERROR;
            }
            if (rc) self.driver_.notify();
            return rc;
        }
        template<std::size_t Limit>
        auto send_many(this Client& self, std::span<Bytes const> packets) -> std::size_t {
            auto rc = self.template submit_ip<Limit>(packets);
            return rc > 0 ? static_cast<std::size_t>(rc) : 0;
        }
        auto try_send(this Client& self, Bytes bytes) -> IpWrite {
            switch (self.template submit_ip<1>({&bytes, 1})) {
            case NX_QUIC_DENIED: return IpWrite::denied;
            case 0: return IpWrite::blocked;
            case 1: return IpWrite::sent;
            default: return IpWrite::failed;
            }
        }
        auto send(this Client& self, Bytes bytes) -> bool {
            return self.try_send(bytes) == IpWrite::sent;
        }
        auto finish(this Client& self) noexcept -> void {
            self.rebind_.cancel();
            self.factory_.joined = true;
            self.port_.request_stop();
            self.driver_.finish();
            self.port_.stop();
            self.socket_.close();
            if (self.owner_) (void)self.port_.registry().release(*self.owner_);
            self.owner_.reset();
            self.factory_.bundle.reset();
        }
    };
}
