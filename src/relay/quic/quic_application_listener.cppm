module;
#include "../../../include/nexus/protocol_quic_profile.h"
export module relay.quic_application_listener;
import std;
import relay;
import relay.session_quota;
import relay.quic_application;
import relay.quic_application_routes;
import relay.quic_application_wire;
import quic.cid_registry;
import quic.datagram_port;
import quic.datagram_session;
import quic.native_memory;
import quic.retry_admission;
import quic.retry_token;
import quic.tls_server;
import quic.optional_client_resumption;
import quic.transport_options;
import net.datagram_driver;
import platform.socket_options;
import platform.udp_batch;
import tls.ech_server;
import tls.server_credential;
import ngtcp2;
import capy;
import corosio;

export namespace relay::quic_app {
    struct ServerProfile {
        std::unique_ptr<Binding> binding;
        TrafficLabels labels;
        std::optional<tls::ServerCredential> credential;
        std::shared_ptr<tls::AtomicServerCredential> current;
        std::shared_ptr<tls::EchServerKeys const> ech;
#ifdef NEXUS_QUIC_SERVER_RESUMPTION
        using Tickets = quic::EarlyDataTicketStore<256>;
        using Tls = quic::EarlyDataTlsServer<Tickets>;
        Tickets tickets;
#else
        using Tls = quic::TlsServer;
#endif
        [[nodiscard]] auto handshake(this ServerProfile& self) -> std::unique_ptr<Tls> {
#ifdef NEXUS_QUIC_SERVER_RESUMPTION
            bool early = self.binding->has(NX_QUIC_ZERO_RTT);
            auto owner = self.current
                ? Tls::create(self.current, self.binding->alpn(), self.tickets, early, {}, self.ech)
                : Tls::create(*self.credential, self.binding->alpn(), self.tickets, early, {}, self.ech);
            if (!owner) return {};
            return std::move(*owner);
#else
            if (self.current) {
                auto credential = self.current->clone_current();
                if (!credential) return {};
                return std::make_unique<Tls>(std::move(*credential), self.binding->alpn(), self.ech);
            }
            return std::make_unique<Tls>(*self.credential, self.binding->alpn(), self.ech);
#endif
        }
    };

    [[nodiscard]] inline auto connection_slot_available(nx_quic_settings const& settings,
        std::size_t active, std::size_t unauthenticated) noexcept -> bool {
        return (!settings.unauthenticated_limit || unauthenticated < settings.unauthenticated_limit) &&
               (!settings.max_sessions || active < settings.max_sessions);
    }

    class Listener {
        using Tls = ServerProfile::Tls;
        using Registry = quic::CidRegistry<0, quic::server_cid_slots>;
        using App = Application<Tls, Registry>;
        using NativeSession = quic::DatagramSession<Tls, App>;

        // Peer outlives the session, its final close callback and all
        // stream tasks. No operation is left using TLS or native memory
        // when this bundle returns to the CID free list.
        struct Bundle {
            Peer peer;
            std::unique_ptr<Tls> tls;
            quic::NativeMemory<> memory;
            App app;
            NativeSession session;
            quic::SessionHandle owner;
            std::size_t position{};
            Bundle* previous{};
            Bundle* next{};
            bool scheduled{}, has_tasks{};
            Bundle(Listener& listener, Registry& registry, quic::SessionHandle owner,
                   corosio::endpoint source, SessionQuota::Lease quota, std::unique_ptr<Tls> handshake)
                : peer(listener.server_, listener.binding_, listener.profile_.labels, std::move(quota), source, listener.reference(owner),
                       listener.unauthenticated_),
                  tls(std::move(handshake)), memory(listener.binding_.transport.native_bytes),
                  app(*tls, registry, owner, listener.binding_, peer.routes(), memory.http3(),
                      listener.worker_, listener.stamp_),
                  session(*tls, app, listener.local_), owner(owner) {}
        };

        struct Factory {
            using Session = NativeSession;
            using ControlFailure = quic::RetryFailure;
            Listener& listener;
            quic::RetryAdmission<64> retry;
            std::optional<quic::RetryClaims> permit;
            std::optional<ControlFailure> error;
            std::vector<std::unique_ptr<Bundle>> slots;
            std::vector<Bundle*> active;

            Bundle* first{};
            Bundle* last{};
            std::size_t queued{}, busy{};

            explicit Factory(Listener& listener) noexcept : listener(listener) {}

            // The queue never owns a connection. Destroy unlinks a pending
            // entry before its CID slot can be reused by a new generation.
            auto schedule(quic::SessionHandle id) noexcept -> void {
                auto* item = id.slot < slots.size() ? slots[id.slot].get() : nullptr;
                if (!item || item->owner != id || std::exchange(item->scheduled, true)) return;
                item->previous = last;
                if (last) last->next = item;
                else first = item;
                last = item;
                ++queued;
                listener.wake_.set();
            }
            auto unlink(Bundle& item) noexcept -> void {
                if (!std::exchange(item.scheduled, false)) return;
                if (item.previous) item.previous->next = item.next;
                else first = item.next;
                if (item.next) item.next->previous = item.previous;
                else last = item.previous;
                item.previous = item.next = nullptr;
                --queued;
            }
            auto dispatch() -> void {
                auto budget = queued;
                while (budget && first) {
                    --budget;
                    auto& item = *first;
                    unlink(item);
                    item.peer.dispatch();
                    if (item.has_tasks) --busy;
                    item.has_tasks = !item.peer.drained();
                    if (item.has_tasks) ++busy;
                }
            }
            auto admit(ngtcp2::ngtcp2_pkt_hd const& initial, corosio::endpoint const& peer,
                       Clock::time_point now, std::size_t bytes) noexcept -> bool {
                permit.reset();
                auto const& settings = listener.binding_.settings;
                if (bytes < 1200 || initial.version != 1 || initial.type != ngtcp2::NGTCP2_PKT_INITIAL ||
                    initial.dcid.datalen < 8 || initial.dcid.datalen > 20 || initial.scid.datalen > 20 || !peer.port())
                    return false;
                auto count = listener.unauthenticated_;
                if (!connection_slot_available(settings, listener.port_.size(), count)) return false;
                auto load = settings.unauthenticated_limit ? count : listener.port_.size();
                if (!initial.tokenlen && (settings.retry == NX_QUIC_RETRY_OFF ||
                    (settings.retry == NX_QUIC_RETRY_AUTO && load < settings.retry_threshold && !retry.pending())))
                    return true;
                auto result = retry.inspect(initial, peer, now, bytes);
                if (!result) { error = result.error(); return false; }
                permit = *result;
                return permit.has_value() || (settings.retry == NX_QUIC_RETRY_OFF && initial.tokenlen);
            }
            auto control_failure() const noexcept -> std::optional<ControlFailure> { return error; }
            auto control_output(std::span<Byte> bytes, Clock::time_point now) noexcept
                -> std::expected<std::optional<net::DatagramOutput>, ControlFailure> {
                if (error) return std::unexpected(*error);
                return retry.output(bytes, now);
            }
            auto control_transmitted(std::uint64_t token, Clock::time_point now) noexcept {
                return retry.transmitted(token, now);
            }
            auto control_next_expiry() const noexcept { return retry.next_expiry(); }
            auto control_expire(Clock::time_point now) noexcept { return retry.expire(now); }
            auto control_request_stop() noexcept -> void { retry.request_stop(); }
            auto control_stop() noexcept -> void { permit.reset(); retry.stop(); }
            auto control_drained() const noexcept -> bool { return retry.drained(); }

            auto create(quic::SessionHandle owner, Registry& registry, Bytes source,
                        ngtcp2::ngtcp2_pkt_hd const& initial, corosio::endpoint const& peer,
                        Clock::time_point now) noexcept -> std::expected<Session*, int> {
                namespace n = ::ngtcp2;
                auto verified = std::exchange(permit, {});
                if (verified && !std::ranges::equal(verified->retry.bytes(), std::span(initial.dcid.data).first(initial.dcid.datalen)))
                    return std::unexpected(n::err_callback_failure);
                auto& binding = listener.binding_;
                if (!verified && binding.settings.retry == NX_QUIC_RETRY_ALWAYS)
                    return std::unexpected(n::err_callback_failure);
                auto lease = listener.server_.acquire_session();
                if (!lease) return static_cast<Session*>(nullptr);
                auto parameters = binding.parameters();
                auto settings = Profile::settings(binding.transport, binding.overhead);
                if (!parameters || !settings) return std::unexpected(n::err_invalid_argument);
                if (verified) {
                    n::ngtcp2_cid_init(&parameters->original_dcid, verified->original.data.data(), verified->original.size);
                    parameters->retry_scid = initial.dcid;
                    parameters->retry_scid_present = 1;
                    settings->token = initial.token;
                    settings->tokenlen = initial.tokenlen;
                    settings->token_type = n::NGTCP2_TOKEN_TYPE_RETRY;
                } else parameters->original_dcid = initial.dcid;
                parameters->original_dcid_present = 1;
                n::ngtcp2_cid cid{};
                n::ngtcp2_cid_init(&cid, source.data(), source.size());
                try {
                    if (slots.size() <= owner.slot) slots.resize(std::size_t{owner.slot} + 1);
                    auto& slot = slots[owner.slot];
                    if (slot) return std::unexpected(n::err_callback_failure);
                    auto tls = listener.profile_.handshake();
                    if (!tls) return std::unexpected(n::err_callback_failure);
                    auto bundle = std::make_unique<Bundle>(listener, registry, owner, peer, std::move(*lease), std::move(tls));
                    if (!bundle->app.configured()) return std::unexpected(n::err_callback_failure);
                    auto rc = bundle->session.start(true, initial.scid, cid, peer, *settings, *parameters,
                                                    bundle->memory.transport(), now);
                    if (rc) return std::unexpected(rc);
                    bundle->peer.attach(bundle->app);
                    bundle->position = active.size();
                    active.push_back(bundle.get());
                    slot = std::move(bundle);
                    listener.wake_.set();
                    return &slot->session;
                } catch (std::bad_alloc const&) { return std::unexpected(n::err_nomem); }
                catch (...) { return std::unexpected(n::err_callback_failure); }
            }
            auto application_drained(quic::SessionHandle owner, Session const&) const noexcept -> bool {
                return slots[owner.slot]->peer.drained();
            }
            auto failed(quic::SessionHandle, int) noexcept -> void { listener.wake_.set(); }
            auto destroy(quic::SessionHandle owner, Session&) noexcept -> void {
                auto& slot = slots[owner.slot];
                unlink(*slot);
                if (slot->has_tasks) --busy;
                auto index = slot->position;
                active[index] = active.back();
                active[index]->position = index;
                active.pop_back();
                slot.reset();
                listener.wake_.set();
            }
        };

        using Port = quic::DatagramPort<Factory, 0, quic::server_cid_slots, 8, true>;
        using Driver = net::DatagramDriver<Wire<Port>>;
        Server& server_;
        ServerProfile& profile_;
        Binding const& binding_;
        capy::async_event& wake_;
        corosio::udp_socket socket_;
        corosio::endpoint local_;
        Factory factory_{*this};
        Port port_{factory_};
        Wire<Port> wire_{port_, binding_};
        Driver driver_{socket_, wire_};
        std::size_t unauthenticated_{};
        std::uint8_t worker_{};
        bool stamp_{}, prepared_{}, launched_{}, stopped_{}, finished_{};
        std::exception_ptr failure_;
        auto reference(quic::SessionHandle id) noexcept -> DriverRef {
            return {
                this,
                [](void* p, quic::SessionHandle owner, bool dispatch) noexcept {
                    auto& listener = *static_cast<Listener*>(p);
                    listener.port_.mark_writable(owner);
                    listener.driver_.notify();
                    if (dispatch) listener.factory_.schedule(owner);
                },
                driver_.changed(), id
            };
        }
        auto finished(std::exception_ptr exception = {}) noexcept -> void {
            failure_ = std::move(exception);
            finished_ = true;
            port_.request_stop();
            port_.stop();
            port_.drain();
            wake_.set();
        }
    public:
        Listener(Server& server, ServerProfile& profile, capy::async_event& wake)
            : server_(server), profile_(profile), binding_(*profile.binding), wake_(wake),
              socket_(server.executor_context()) {}
        Listener(Listener const&) = delete;
        auto operator=(Listener const&) -> Listener& = delete;
        ~Listener() { stop(); port_.drain(); if (!drained()) std::terminate(); }

        auto prepare(corosio::endpoint local, unsigned index, unsigned count)
            -> std::expected<std::uint16_t, std::string> {
            if (!count || index >= count || count > 256) return std::unexpected("invalid QUIC worker index or count");
            auto const& options = binding_.transport;
            bool limited = options.retry_burst || (options.retry_rate_per_second && *options.retry_rate_per_second);
            auto limit = limited ? quic::RetryRateLimit{options.retry_burst.value_or(64),
                options.retry_rate_per_second.value_or(500), false} : quic::RetryRateLimit{0, 0, true};
            if (!factory_.retry.configure_rate_limit(limit)) return std::unexpected("invalid QUIC Retry rate");
            if (!factory_.retry.initialize()) return std::unexpected("cannot initialize QUIC Retry");
            if (auto result = wire_.initialize(0); !result) return std::unexpected(result.error());
            if (auto ec = socket_.open(local.address().family())) return std::unexpected(ec.message());
            if (local.address().is_v6())
                if (auto ec = socket_.set_option(corosio::socket_option::v6_only(true))) return std::unexpected(ec.message());
            if (count > 1)
                if (auto ec = socket_.set_option(corosio::socket_option::reuse_port(true))) return std::unexpected(ec.message());
            if (auto ec = socket_.bind(local)) return std::unexpected(ec.message());
            if (count > 1 && !binding_.settings.prefix && binding_.masks.empty()) {
                auto err = platform::attach_quic_reuseport_cid_bpf(static_cast<int>(socket_.native_handle()), count);
                if (!err) {
                    worker_ = static_cast<std::uint8_t>(index);
                    stamp_ = true;
                    factory_.retry.set_cid_worker(worker_, count);
                    port_.set_cid_worker(worker_, count);
                } else if (err != std::errc::operation_not_supported) return std::unexpected(err.message());
            }
            platform::tune_udp_buffers_native(platform::to_socket_handle(socket_.native_handle()));
            port_.enable_writable_tracking();
            local_ = socket_.local_endpoint();
            prepared_ = true;
            return local_.port();
        }

        auto start() -> void {
            if (!prepared_ || stopped_ || launched_) return;
            capy::run_async(server_.executor_context().get_executor(),
                [this](auto) noexcept { finished(); },
                [this](std::exception_ptr failure) noexcept { finished(std::move(failure)); })(driver_.run());
            launched_ = true;
        }
        auto dispatch() -> void {
            factory_.dispatch();
            port_.maintain();
        }
        auto maintain(Clock::time_point now) noexcept -> void {
            for (auto* bundle : factory_.active) bundle->peer.maintain(now);
        }
        auto begin_shutdown() noexcept -> void {
            for (auto* bundle : factory_.active) bundle->peer.stop();
            port_.begin_shutdown();
            driver_.notify();
        }
        auto stop() noexcept -> void {
            if (std::exchange(stopped_, true)) return;
            for (auto* bundle : factory_.active) bundle->peer.stop();
            driver_.finish();
            if (!launched_) { port_.request_stop(); port_.stop(); socket_.close(); }
            wake_.set();
        }
        auto drain() noexcept -> void { port_.maintain(); }
        auto sessions() const noexcept -> bool { return !factory_.active.empty(); }
        auto tasks() const noexcept -> bool { return factory_.busy || factory_.queued; }
        auto quiescent() const noexcept -> bool { return port_.quiescent() || driver_.failure().has_value(); }
        auto drained() const noexcept -> bool { return (!launched_ || finished_) && port_.drained(); }
        auto close_failed() const noexcept -> bool { return port_.shutdown_unsent() || port_.shutdown_failure().has_value(); }
        auto failed() const noexcept -> bool { return failure_ || driver_.failure() || factory_.error || (finished_ && !stopped_); }
    };
}
