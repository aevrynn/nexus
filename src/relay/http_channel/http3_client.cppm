module relay:http_channel_http3_client;
import std;
import :http_h3_stream_io;
import :http_buffers;
import crypto;
import http2.client_types;
import quic.transport_options;
import quic.http3_client_profile;
import quic.h3_datagram_session;
import net.datagram_driver;
import net.udp_connect;
import net.udp_rebind;
import platform.socket_options;
import quic.cid_registry;
import quic.datagram_port;
import quic.datagram_session;
import quic.ech_config;
import quic.native_memory;
import tls.fingerprint;
import tls.profiles;
import http.channel.client;
import http.channel.wire;
import nghttp3;
import ngtcp2;
import capy;
import corosio;
import :types;
import :session_interface;
import :quic_ech;
import :tls_dial;
import :tls_auth_client;
import :http_channel_http1;
import :http_channel_http3_streams;
import :http_channel_http3_channel;
import :http_channel_http1_dial;

namespace relay::http_channel {
    class Http3Carrier {
        static constexpr std::size_t capacity = 3 * 256;
        using Registry = quic::CidRegistry<1, 8>;
        using Tls = quic::Http3ClientProfile::Tls;
        using Application = quic::Http3DatagramSession<Tls, Http3Streams<Registry, false, capacity>, false>;
        using Native = quic::DatagramSession<Tls, Application>;
        struct Bundle {
            std::unique_ptr<Tls> tls;
            Http3Streams<Registry, false, capacity> hooks;
            quic::NativeMemory<> memory;
            Application app;
            Native session;
            Bundle(std::unique_ptr<Tls> identity, Registry& registry, quic::SessionHandle owner, capy::async_event& event,
                   corosio::endpoint const& local, std::size_t memory_bytes)
                : tls(std::move(identity)), hooks(registry, owner, event), memory(memory_bytes), app(*tls, hooks, false, memory.http3()),
                  session(*tls, app, local) {}
        };
        struct Factory {
            using Session = Native;
            auto admit(q::ngtcp2_pkt_hd const&, corosio::endpoint const&, Clock::time_point) const noexcept -> bool { return false; }
            auto create(quic::SessionHandle, Registry&, std::span<std::uint8_t const>, q::ngtcp2_pkt_hd const&,
                        corosio::endpoint const&, Clock::time_point) noexcept -> std::expected<Session*, int> {
                return std::unexpected(q::err_invalid_argument);
            }
            auto application_drained(quic::SessionHandle, Session const&) const noexcept -> bool { return true; }
            auto failed(quic::SessionHandle, int) noexcept -> void {}
            auto destroy(quic::SessionHandle, Session&) noexcept -> void {}
        };
        using Port = quic::DatagramPort<Factory, 1, 8, 8, true>;
        using Driver = net::DatagramDriver<Port>;
        CarrierDns dns_;
        tls_dial::Resolver resolver_;
        Peer const& peer_cfg_;
        std::optional<std::size_t> bootstrap_;
        DnsSlot ech_dns_;
        platform::SocketBinding binding_;
        quic::Http3ClientProfile profile_;
        corosio::io_context& context_;
        corosio::udp_socket socket_;
        corosio::endpoint local_;
        std::optional<corosio::endpoint> peer_;
        std::unique_ptr<Bundle> bundle_;
        Factory factory_;
        Port port_{factory_};
        Driver driver_{socket_, port_};
        net::UdpRebind rebind_;
        std::optional<Http3Channel<Bundle, Driver>> channel_;
        capy::async_event ready_;
        std::shared_ptr<std::atomic<std::size_t>> tasks_;
        bool connecting_ = true, stopped_ = false, canceled_ = false;
        std::uint16_t last_status_ = 0;

        static auto finish(std::shared_ptr<Http3Carrier> carrier) -> capy::task<> {
            auto deadline = Clock::now() + std::chrono::milliseconds(250);
            while (!carrier->canceled_ && carrier->driver_.running() && !carrier->port_.quiescent() && !carrier->port_.shutdown_failure()) {
                auto& changed = carrier->driver_.changed();
                changed.clear();
                if (carrier->canceled_ || !carrier->driver_.running()) break;
                auto [error] = co_await corosio::timeout(changed.wait(), deadline);
                if (error) break;
            }
            carrier->driver_.finish();
        }
        static auto options() noexcept -> quic::TransportOptions {
            quic::TransportOptions result;
            result.enable_datagrams = false;
            return result;
        }
        auto start(corosio::endpoint peer, Clock::time_point deadline, quic::EchConfig const* ech) -> bool {
            local_ = socket_.local_endpoint();
            auto owner = port_.registry().reserve();
            if (!owner) return false;
            struct Unattached {
                Port& port;
                quic::SessionHandle owner;
                bool active = true;
                ~Unattached() { if (active) port.registry().release(owner); }
            } release{port_, *owner};
            auto tls = profile_.tls_client(peer, ech);
            auto settings = quic::TransportProfile<16, http_stream::kH3Window>::settings(profile_.transport());
            auto params = quic::TransportProfile<16, http_stream::kH3Window>::parameters(profile_.transport());
            if (!tls || !settings || !params) return false;
            std::array<std::uint8_t, 8> src_bytes;
            std::array<std::uint8_t, 16> dst_bytes;
            if (!crypto::random_bytes(src_bytes) || !crypto::random_bytes(dst_bytes) ||
                !port_.registry().insert(*owner, src_bytes)) return false;
            auto now = Clock::now();
            if (now >= deadline) return false;
            auto timeout = std::chrono::duration_cast<std::chrono::nanoseconds>(deadline - now).count();
            settings->handshake_timeout = std::min(settings->handshake_timeout, static_cast<std::uint64_t>(timeout));
            bundle_ = std::make_unique<Bundle>(std::move(*tls), port_.registry(), *owner, driver_.changed(), local_, profile_.transport().native_bytes);
            q::ngtcp2_cid source{}, destination{};
            q::ngtcp2_cid_init(&source, src_bytes.data(), src_bytes.size());
            q::ngtcp2_cid_init(&destination, dst_bytes.data(), dst_bytes.size());
            if (bundle_->session.start(false, destination, source, peer, *settings, *params, bundle_->memory.transport(), now) ||
                !port_.attach(*owner, bundle_->session)) return false;
            release.active = false;
            channel_.emplace(*bundle_, driver_);
            peer_ = peer;
            return true;
        }
    public:
        using Ticket = std::int64_t;
        Http3Carrier(Session& session, corosio::io_context& context, Peer const& peer,
            std::optional<std::size_t> bootstrap, TcpSocketOptions const& options_)
            : dns_(session, context), resolver_{dns_.session, context, peer.host, peer.port, bootstrap}, peer_cfg_(peer), bootstrap_(bootstrap),
              binding_(options_.binding),
              profile_(quic::Http3ClientProfile::create(peer.tls->profile(), peer.endpoint.authority, options(), peer.tls->regular()->fingerprint(), peer.h3_tickets)),
              context_(context), socket_(context) {}
        [[nodiscard]] auto can_active_migrate() const noexcept -> bool {
            return !stopped_ && !connecting_ && driver_.running() && peer_ && bundle_ &&
                   bundle_->app.can_request() && !bundle_->hooks.dead && !bundle_->hooks.goaway &&
                   bundle_->session.can_active_migrate();
        }
        auto migrate(platform::SocketBinding const* binding = nullptr,
                     platform::SocketDeadline deadline = platform::SocketDeadline::max()) -> std::expected<void, std::string> {
            if (!can_active_migrate()) return std::unexpected("HTTP/3 channel connection cannot actively migrate");
            auto effective = binding ? *binding : binding_;
            if (effective.network) {
                auto paths = (*effective.network)(peer_->is_v6());
                effective.network = {};
                if (!paths.indices.empty()) effective.interface_index = paths.indices.front();
            }
            return rebind_.migrate(context_, socket_, driver_, local_, *peer_, &effective, deadline,
                [this](corosio::endpoint const& next) {
                    return can_active_migrate() && bundle_->session.migrate_immediate(next, *peer_, std::chrono::steady_clock::now());
                });
        }
        auto set_task_counter(std::shared_ptr<std::atomic<std::size_t>> counter) noexcept -> void {
            tasks_ = std::move(counter);
        }
        auto connect(std::shared_ptr<Http3Carrier> owner, corosio::io_context& context, Clock::time_point until)
            -> capy::task<bool> {
            struct Signal {
                Http3Carrier& carrier;
                ~Signal() { carrier.connecting_ = false; carrier.ready_.set(); }
            } signal{*this};
            auto ech = co_await peer_cfg_.ech.resolve(dns_.session, context, ech_dns_, bootstrap_, peer_cfg_.port, until, quic_ech::Transport::quic);
            if (stopped_ || !ech) { cancel(); co_return false; }
            auto endpoints = co_await resolver_(until);
            if (stopped_ || !endpoints || endpoints->empty()) co_return false;
            auto peer = std::ranges::find_if(*endpoints, [](auto const& endpoint) { return valid_destination(endpoint); });
            if (peer == endpoints->end()) { cancel(); co_return false; }
            auto error = binding_.protect_path.empty()
                ? net::prepare_udp_socket(socket_, *peer, &binding_, until)
                : co_await net::prepare_protected_udp(socket_, *peer, binding_, until);
            if (error || stopped_ || !start(*peer, until, *ech ? &**ech : nullptr)) {
                cancel();
                co_return false;
            }
            auto run = [](std::shared_ptr<Http3Carrier> carrier) -> capy::task<> {
                (void)co_await carrier->driver_.run();
                carrier->cancel();
            };
            auto counter = tasks_;
            if (counter) counter->fetch_add(1, std::memory_order_relaxed);
            try {
                capy::run_async(context.get_executor(),
                    [owner, counter]() noexcept { if (counter) counter->fetch_sub(1, std::memory_order_release); },
                    [owner, counter](std::exception_ptr) noexcept { owner->cancel(); if (counter) counter->fetch_sub(1, std::memory_order_release); })(run(owner));
            } catch (...) {
                if (counter) counter->fetch_sub(1, std::memory_order_release);
                cancel();
                throw;
            }
            driver_.notify();
            while (!bundle_->app.can_request()) {
                if (stopped_ || !co_await channel_->wait(until)) { cancel(); co_return false; }
            }
            co_return !stopped_;
        }
        auto wait_ready(Clock::time_point until) -> capy::task<bool> {
            if (connecting_ && !stopped_) {
                auto [error] = co_await corosio::timeout(ready_.wait(), until);
                if (error) co_return false;
            }
            co_return !failed();
        }
        auto failed() const noexcept -> bool {
            return stopped_ || (!connecting_ && (!bundle_ || !bundle_->app.can_request() || bundle_->hooks.goaway));
        }
        auto last_http_status() const noexcept -> std::uint16_t { return last_status_; }
        auto record_peer(Session& session) const noexcept -> void { if (peer_) session.record_physical_peer(*peer_); }
        auto cancel() noexcept -> void {
            rebind_.cancel();
            stopped_ = true;
            if (std::exchange(canceled_, true)) return;
            ech_dns_.cancel();
            resolver_.cancel();
            ready_.set();
            driver_.finish();
        }
        auto retire(std::shared_ptr<Http3Carrier> owner) noexcept -> void {
            if (canceled_ || !driver_.running() || !bundle_ || bundle_->app.stopping()) {
                cancel();
                return;
            }
            rebind_.cancel();
            port_.begin_shutdown();
            driver_.notify();
            stopped_ = true;
            auto counter = tasks_;
            if (counter) counter->fetch_add(1, std::memory_order_relaxed);
            try {
                capy::run_async(context_.get_executor(),
                    [owner, counter]() noexcept { if (counter) counter->fetch_sub(1, std::memory_order_release); },
                    [owner, counter](std::exception_ptr) noexcept { owner->driver_.finish(); if (counter) counter->fetch_sub(1, std::memory_order_release); })(finish(owner));
            } catch (...) {
                if (counter) counter->fetch_sub(1, std::memory_order_release);
                driver_.finish();
            }
        }
        auto open(http::channel::Request const& request, http2::BodyView body, Clock::time_point until)
            -> capy::task<std::optional<Ticket>> {
            auto headers = request.fields();
            http_stream::Storage<h3::nghttp3_nv, 8> scratch(headers.size());
            auto fields = std::span(scratch.data(), headers.size());
            std::ranges::transform(headers, fields.begin(), [](auto const& field) {
                return http_stream::h3_nv(http::channel::view(field.name), http::channel::view(field.value));
            });
            std::int64_t id = -1;
            for (;;) {
                if (failed() || bundle_->hooks.streams.size() == capacity) co_return std::nullopt;
                auto rc = q::ngtcp2_conn_open_bidi_stream(bundle_->session.transport().native(), &id, nullptr);
                if (!rc) break;
                if (rc != q::err_stream_id_blocked || !co_await channel_->wait(until)) co_return std::nullopt;
            }
            try {
                auto* stream = bundle_->hooks.open(id);
                if (!stream) {
                    http_stream::abort_h3_native_stream(*bundle_, driver_, id);
                    co_return std::nullopt;
                }
                stream->output.assign(body.bytes);
                stream->fin_requested = body.end_stream;
            } catch (...) {
                bundle_->hooks.streams.erase(id);
                http_stream::abort_h3_native_stream(*bundle_, driver_, id);
                throw;
            }
            if (bundle_->app.h3().request(id, fields, !body.bytes.empty() || !body.end_stream)) {
                if (bundle_->app.h3().terminal_error()) bundle_->app.request_stop();
                release(id);
                co_return std::nullopt;
            }
            driver_.notify();
            co_return id;
        }
        auto read(Ticket stream, std::span<std::uint8_t> output, Deadline until) -> capy::task<std::expected<std::size_t, IoError>> {
            for (;;) {
                auto* state = channel_->state(stream);
                if (!state || state->failed || state->retired || stopped_) co_return std::unexpected(IoError::io);
                if (state->complete) {
                    if (state->status_code != 200) {
                        last_status_ = state->status_code;
                        co_return std::unexpected(IoError::protocol);
                    }
                    co_return co_await channel_->read(stream, output, until);
                }
                if (!co_await channel_->wait(until)) co_return std::unexpected(IoError::timeout);
            }
        }
        auto transmit(Ticket stream, http2::BodyView body, Deadline until) -> capy::task<bool> {
            auto rejected = [&] {
                auto* state = channel_->state(stream);
                if (state && state->complete && state->status_code != 200) {
                    last_status_ = state->status_code;
                    return true;
                }
                return false;
            };
            if (rejected()) { release(stream); co_return false; }
            if (!channel_->body(stream, body.bytes, body.end_stream)) { (void)rejected(); co_return false; }
            if (!co_await channel_->wait_sent(stream, body.end_stream, until)) {
                if (rejected()) release(stream);
                co_return false;
            }
            co_return true;
        }
        auto release(Ticket stream) noexcept -> void { channel_->release(stream); }
    };
}
