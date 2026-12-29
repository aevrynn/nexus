export module tuic.server;
import std;
import crypto;
import tuic.wire;
import tuic.stream_input;
import tuic.application;
import tuic.transport_options;
import quic.cid_registry;
import quic.datagram_port;
import quic.datagram_session;
import quic.transport_memory;
import quic.retry_admission;
import quic.retry_token;
import quic.tls_server;
import quic.optional_client_resumption;
import tls.ech_server;
import tls.server_credential;
import net.datagram_driver;
import net.finalmask_udp;
import platform.socket_options;
import platform.udp_batch;
import ngtcp2;
import capy;
import corosio;

export namespace tuic {
    // Multi-session QUIC listener for TUIC v5. Mirrors Masque/Hysteria2 listener
    // architecture: Retry admission + CID registry + typed per-session Application.
    template<class Hooks, std::size_t Sessions = 32, std::size_t Streams = 64, std::size_t Window = 32768>
    class Listener {
        using Clock = std::chrono::steady_clock;
        using Registry = quic::CidRegistry<Sessions, quic::server_cid_slots>;

        struct SessionHooks {
            Listener& listener;
            Registry& registry;
            quic::SessionHandle owner;
            Hooks& app_hooks;

            auto changed() noexcept -> void { listener.port_.mark_writable(owner); listener.notify(); }
            auto admit_authenticated(std::size_t user) noexcept -> bool
                requires requires {app_hooks.admit_authenticated(owner,user);} {
                return app_hooks.admit_authenticated(owner,user);
            }
            auto authenticated(std::size_t user) -> void {
                listener.note_session_authenticated(owner);
                app_hooks.authenticated(owner, user);
            }
            auto stamp_connection_id(std::span<std::uint8_t> cid) noexcept -> void {
                if (listener.worker_count_ > 1 && !cid.empty()) cid[0] = listener.worker_index_;
            }
            auto connect_stream(StreamHandle stream, TargetAddress const& target) -> void {
                app_hooks.connect_stream(owner, stream, target);
            }
            auto udp_packet(IncomingUdpPacket pkt) -> void {
                app_hooks.udp_packet(owner, std::move(pkt));
            }
            auto udp_packet_view(PacketView const& packet, bool over_stream) -> void
                requires requires { app_hooks.udp_packet_view(owner, packet, over_stream); } {
                app_hooks.udp_packet_view(owner, packet, over_stream);
            }
            auto udp_dissociate(std::uint16_t assoc_id) -> void {
                app_hooks.udp_dissociate(owner, assoc_id);
            }
            auto transport_closed() noexcept -> void { app_hooks.transport_closed(owner); }
            auto add_connection_id(ngtcp2::ngtcp2_cid const& id, ngtcp2::ngtcp2_stateless_reset_token const&) noexcept -> int {
                return registry.insert(owner, {id.data, id.datalen}) ? 0 : ngtcp2::err_callback_failure;
            }
            auto remove_connection_id(ngtcp2::ngtcp2_cid const& id) noexcept -> int {
                (void)registry.remove(owner, {id.data, id.datalen});
                return 0;
            }
        };

    public:
#ifdef NEXUS_QUIC_RESUMPTION
        using TicketStore = quic::EarlyDataTicketStore<256>;
        using ServerTls = quic::EarlyDataTlsServer<TicketStore>;
#else
        using ServerTls = quic::TlsServer;
#endif
        using App = Application<ServerTls, SessionHooks, Streams, Window>;
        using NativeSession = quic::DatagramSession<ServerTls, App>;

    private:
        struct Bundle {
#ifdef NEXUS_QUIC_RESUMPTION
            std::unique_ptr<ServerTls> tls;
#else
            quic::TlsServer tls;
#endif
            SessionHooks hooks;
            quic::NativeTransportMemory<> memory;
            App app;
            NativeSession session;
            corosio::endpoint initial_peer;
            bool unauth_counted = false;
#ifdef NEXUS_QUIC_RESUMPTION
            Bundle(Listener& parent,Registry& reg,quic::SessionHandle id,corosio::endpoint peer,std::unique_ptr<ServerTls> server_tls)
                : tls(std::move(server_tls)), hooks{parent, reg, id, parent.hooks_},
                  memory(parent.options_.native_bytes), app(*tls, hooks, parent.users_, &parent.user_index_),
                  session(*tls,app,parent.local_),initial_peer(peer) {
                app.set_issue_tickets(parent.options_.zero_rtt_handshake);
            }
#else
            Bundle(Listener& parent,Registry& reg,quic::SessionHandle id,corosio::endpoint peer,std::optional<tls::ServerCredential>&& dynamic_credential)
                : tls(std::move(dynamic_credential), parent.credential_, "h3", parent.ech_keys_), hooks{parent, reg, id, parent.hooks_},
                  memory(parent.options_.native_bytes), app(tls, hooks, parent.users_, &parent.user_index_),
                  session(tls,app,parent.local_),initial_peer(peer) {}
#endif
        };

        struct Factory {
            using Session = NativeSession;
            using ControlFailure = quic::RetryFailure;
            static constexpr bool kDynamicSessions = (Sessions == 0);
            static constexpr std::size_t kMaxUnauthenticatedSessions =
                kDynamicSessions ? std::size_t{32}
                : std::clamp<std::size_t>(Sessions / 4, std::min<std::size_t>(Sessions, std::size_t{4}), std::size_t{32});
            static constexpr std::size_t kAutoRetryThreshold = std::min<std::size_t>(kMaxUnauthenticatedSessions, std::size_t{4});
            using BundleStorage = std::conditional_t<kDynamicSessions, std::vector<std::unique_ptr<Bundle>>, std::array<std::unique_ptr<Bundle>, Sessions ? Sessions : 1>>;
            Listener& listener;
            quic::RetryAdmission<64> retry;
            std::optional<quic::RetryClaims> permit;
            bool direct_admit = false;
            std::optional<ControlFailure> error;
            BundleStorage bundles{};

            explicit Factory(Listener& owner) noexcept : listener(owner) {}

            auto admit(ngtcp2::ngtcp2_pkt_hd const& initial, corosio::endpoint const& peer,
                       Clock::time_point now, std::size_t bytes) noexcept -> bool {
                permit.reset();
                direct_admit = false;
                if (bytes < 1200 || initial.version != 1 || initial.type != ngtcp2::NGTCP2_PKT_INITIAL ||
                    initial.dcid.datalen < 8 || initial.dcid.datalen > 20 || initial.scid.datalen > 20 || !peer.port())
                    return false;
                if (listener.unauth_sessions_ >= kMaxUnauthenticatedSessions) return false;
                if (initial.tokenlen == 0 && listener.unauth_sessions_ < kAutoRetryThreshold && !retry.pending()) {
                    direct_admit = true;
                    return true;
                }
                auto res = retry.inspect(initial, peer, now, bytes);
                if (!res) { if (!error) error = res.error(); return false; }
                permit = *res;
                return permit.has_value();
            }
            auto control_failure() const noexcept { return error; }
            auto control_output(std::span<std::uint8_t> out, Clock::time_point now) noexcept
                -> std::expected<std::optional<net::DatagramOutput>, ControlFailure> {
                if (error) return std::unexpected(*error);
                return retry.output(out, now);
            }
            auto control_transmitted(std::uint64_t tok, Clock::time_point now) noexcept { return retry.transmitted(tok, now); }
            auto control_next_expiry() const noexcept { return retry.next_expiry(); }
            auto control_expire(Clock::time_point now) noexcept { return retry.expire(now); }
            auto control_request_stop() noexcept -> void { retry.request_stop(); }
            auto control_stop() noexcept -> void { permit.reset(); direct_admit = false; retry.stop(); }
            auto control_drained() const noexcept -> bool { return retry.drained(); }

            auto create(quic::SessionHandle owner, Registry& reg, std::span<std::uint8_t const> source,
                        ngtcp2::ngtcp2_pkt_hd const& initial, corosio::endpoint const& peer,
                        Clock::time_point now) noexcept -> std::expected<Session*, int> {
                namespace n = ::ngtcp2;
                try {
                    bool const use_direct = std::exchange(direct_admit, false);
                    std::optional<quic::RetryClaims> verified;
                    if (!use_direct) {
                        if (!permit || !std::ranges::equal(permit->retry.bytes(), std::span(initial.dcid.data).first(initial.dcid.datalen)))
                            return std::unexpected(n::err_callback_failure);
                        verified = *permit;
                        permit.reset();
                    }
                    if constexpr (kDynamicSessions) {
                        if (owner.slot >= bundles.size()) bundles.resize(owner.slot + 1);
                    }
                    auto& entry = bundles[owner.slot];
                    if (entry || listener.unauth_sessions_ >= kMaxUnauthenticatedSessions) return std::unexpected(n::err_callback_failure);
#ifdef NEXUS_QUIC_RESUMPTION
                    auto server_tls = listener.atomic_credential_
                        ? ServerTls::create(listener.atomic_credential_, "h3", *listener.ticket_store_,
                            listener.options_.zero_rtt_handshake, {}, listener.ech_keys_)
                        : (listener.credential_
                            ? ServerTls::create(*listener.credential_, "h3", *listener.ticket_store_,
                                listener.options_.zero_rtt_handshake, {}, listener.ech_keys_)
                            : std::unexpected(tls::PskError::invalid_input));
                    if (!server_tls) return std::unexpected(n::err_callback_failure);
                    entry = std::make_unique<Bundle>(listener, reg, owner, peer, std::move(*server_tls));
#else
                    std::optional<tls::ServerCredential> dyn_cred;
                    if (listener.atomic_credential_) {
                        auto cur = listener.atomic_credential_->clone_current();
                        if (!cur) return std::unexpected(n::err_callback_failure);
                        dyn_cred.emplace(std::move(*cur));
                    } else if (!listener.credential_) return std::unexpected(n::err_callback_failure);
                    entry = std::make_unique<Bundle>(listener, reg, owner, peer, std::move(dyn_cred));
#endif
                    n::ngtcp2_settings settings{};
                    n::ngtcp2_transport_params params{};
                    apply_tuic_quic_config(listener.options_, App::initial_max_streams, Window, settings, params, true);
                    auto const now_ns = static_cast<std::uint64_t>(
                        std::chrono::duration_cast<std::chrono::nanoseconds>(now.time_since_epoch()).count());
                    entry->app.set_auth_timeout(listener.options_.auth_timeout, now_ns, listener.options_.handshake_timeout);
                    if (verified) {
                        n::ngtcp2_cid_init(&params.original_dcid, verified->original.data.data(), verified->original.size);
                        params.original_dcid_present = 1;
                        params.retry_scid = initial.dcid;
                        params.retry_scid_present = 1;
                        settings.token = initial.token;
                        settings.tokenlen = initial.tokenlen;
                        settings.token_type = n::NGTCP2_TOKEN_TYPE_RETRY;
                    } else {
                        params.original_dcid = initial.dcid;
                        params.original_dcid_present = 1;
                    }
                    n::ngtcp2_cid cid{};
                    n::ngtcp2_cid_init(&cid, source.data(), source.size());
                    auto code = entry->session.start(true, initial.scid, cid, peer, settings, params, entry->memory.transport(), now);
                    if (code) {
                        entry->session.stop();
                        entry->session.drain();
                        entry.reset();
                        return std::unexpected(code);
                    }
                    entry->unauth_counted = true;
                    ++listener.unauth_sessions_;
                    listener.signal_wake();
                    return &entry->session;
                } catch (...) {
                    if (owner.slot < bundles.size()) bundles[owner.slot].reset();
                    return std::unexpected(n::err_nomem);
                }
            }
            auto application_drained(quic::SessionHandle owner, Session const&) const noexcept -> bool {
                return listener.hooks_.session_drained(owner);
            }
            auto failed(quic::SessionHandle, int) noexcept -> void { listener.signal_wake(); }
            auto destroy(quic::SessionHandle owner, Session&) noexcept -> void {
                if (owner.slot < bundles.size()) {
                    if (auto& b = bundles[owner.slot]; b && std::exchange(b->unauth_counted, false) && listener.unauth_sessions_ > 0)
                        --listener.unauth_sessions_;
                    listener.hooks_.session_destroyed(owner);
                    bundles[owner.slot].reset();
                } else {
                    listener.hooks_.session_destroyed(owner);
                }
                listener.signal_wake();
            }
        };

    public:
        using Port = quic::DatagramPort<Factory, Sessions, quic::server_cid_slots, 8, false>;
        using MaskedPort = net::finalmask::FinalMaskDatagramPort<Port>;
        using Driver = net::DatagramDriver<MaskedPort, corosio::udp_socket>;

    private:
        corosio::udp_socket socket_;
        corosio::endpoint local_;
        tls::ServerCredential const* credential_ = nullptr;
        std::shared_ptr<tls::AtomicServerCredential> atomic_credential_{};
        std::shared_ptr<tls::EchServerKeys const> ech_keys_{};
        std::span<UserCredential const> users_;
        detail::UserIndex user_index_;
        ClientTransportOptions options_;
#ifdef NEXUS_QUIC_RESUMPTION
        std::shared_ptr<TicketStore> ticket_store_;
#endif
        Hooks& hooks_;
        Factory factory_{*this};
        Port port_{factory_};
        net::finalmask::UdpMaskPipeline udp_mask_;
        MaskedPort masked_port_{port_, udp_mask_};
        Driver driver_{socket_, masked_port_};
        capy::async_event* wake_ = nullptr;
        std::uint8_t worker_index_ = 0;
        std::uint16_t worker_count_ = 1;
        std::size_t unauth_sessions_ = 0;
        bool run_started_ = false, run_finished_ = false, stop_requested_ = false;
        auto signal_wake() noexcept -> void { if (wake_) wake_->set(); }
        auto note_session_authenticated(quic::SessionHandle h) noexcept -> void {
            if (h.slot < factory_.bundles.size())
                if (auto& b = factory_.bundles[h.slot]; b && b->hooks.owner == h && std::exchange(b->unauth_counted, false) && unauth_sessions_ > 0)
                    --unauth_sessions_;
        }

    public:
        Listener(corosio::io_context& ctx, tls::ServerCredential const* cred,
                 std::shared_ptr<tls::AtomicServerCredential> atomic_cred,
                 std::span<UserCredential const> users, ClientTransportOptions opts, Hooks& hooks,
                 std::shared_ptr<tls::EchServerKeys const> ech_keys = {}
#ifdef NEXUS_QUIC_RESUMPTION
                 , std::shared_ptr<TicketStore> shared_tickets = {}
#endif
                 )
            : socket_(ctx), credential_(cred), atomic_credential_(std::move(atomic_cred)),
              ech_keys_(std::move(ech_keys)), users_(users), user_index_(users), options_(opts),
#ifdef NEXUS_QUIC_RESUMPTION
              ticket_store_(shared_tickets ? std::move(shared_tickets) : std::make_shared<TicketStore>()),
#endif
              hooks_(hooks) {}
        Listener(corosio::io_context& ctx, tls::ServerCredential const& cred,
                 std::span<UserCredential const> users, ClientTransportOptions opts, Hooks& hooks,
                 std::shared_ptr<tls::EchServerKeys const> ech_keys = {}
#ifdef NEXUS_QUIC_RESUMPTION
                 , std::shared_ptr<TicketStore> shared_tickets = {}
#endif
                 )
            : Listener(ctx, &cred, {}, users, opts, hooks, std::move(ech_keys)
#ifdef NEXUS_QUIC_RESUMPTION
                       , std::move(shared_tickets)
#endif
                       ) {}
        Listener(corosio::io_context& ctx, std::shared_ptr<tls::AtomicServerCredential> atomic_cred,
                 std::span<UserCredential const> users, ClientTransportOptions opts, Hooks& hooks,
                 std::shared_ptr<tls::EchServerKeys const> ech_keys = {}
#ifdef NEXUS_QUIC_RESUMPTION
                 , std::shared_ptr<TicketStore> shared_tickets = {}
#endif
                 )
            : Listener(ctx, nullptr, std::move(atomic_cred), users, opts, hooks, std::move(ech_keys)
#ifdef NEXUS_QUIC_RESUMPTION
                       , std::move(shared_tickets)
#endif
                       ) {}

        auto prepare(corosio::endpoint local, bool reuse = false, unsigned worker_index = 0, unsigned worker_count = 1)
            -> std::expected<corosio::endpoint, std::error_code> {
            if (!worker_count || worker_count > 256 || worker_index >= worker_count || (worker_count > 1 && !reuse))
                return std::unexpected(std::make_error_code(std::errc::invalid_argument));
            if (!options_.finalmask_udp.empty()) {
                if (worker_count > 1) return std::unexpected(std::make_error_code(std::errc::operation_not_supported));
                auto mask = net::finalmask::UdpMaskPipeline::create(options_.finalmask_udp);
                if (!mask) return std::unexpected(std::make_error_code(std::errc::invalid_argument));
                udp_mask_ = std::move(*mask);
            }
            if (!factory_.retry.configure_rate_limit(quic::RetryRateLimit{0, 0, true}))
                return std::unexpected(std::make_error_code(std::errc::invalid_argument));
            if (!factory_.retry.initialize()) return std::unexpected(std::make_error_code(std::errc::io_error));
            worker_index_ = static_cast<std::uint8_t>(worker_index);
            worker_count_ = static_cast<std::uint16_t>(worker_count);
            factory_.retry.set_cid_worker(worker_index_, worker_count_);
            port_.set_cid_worker(worker_index_, worker_count_);
            port_.enable_writable_tracking();
            if (auto err = socket_.open(local.address().family())) return std::unexpected(err);
            if (local.address().is_v6())
                if (auto err = socket_.set_option(corosio::socket_option::v6_only(true))) { socket_.close(); return std::unexpected(err); }
            if (reuse)
                if (auto err = socket_.set_option(corosio::socket_option::reuse_port(true))) { socket_.close(); return std::unexpected(err); }
            if (auto err = socket_.bind(local)) { socket_.close(); return std::unexpected(err); }
            if (worker_count > 1) {
                if (auto err = platform::attach_quic_reuseport_cid_bpf(static_cast<int>(socket_.native_handle()), worker_count)) {
                    socket_.close();
                    return std::unexpected(err);
                }
            }
            platform::tune_udp_buffers_native(static_cast<std::uintptr_t>(socket_.native_handle()));
            local_ = socket_.local_endpoint();
            return local_;
        }

        auto app(quic::SessionHandle h) noexcept -> App* {
            if (h.slot >= factory_.bundles.size() || !factory_.bundles[h.slot]) return nullptr;
            auto& b = *factory_.bundles[h.slot];
            return b.hooks.owner == h ? &b.app : nullptr;
        }
#ifdef NEXUS_QUIC_RESUMPTION
        auto clear_tickets() noexcept -> void { ticket_store_->clear(); }
        [[nodiscard]] auto ticket_count() const noexcept -> std::size_t { return ticket_store_->size(); }
#endif

        auto initial_peer(quic::SessionHandle h) const noexcept -> std::optional<corosio::endpoint> {
            if (h.slot>=factory_.bundles.size()) return {};
            auto const& bundle=factory_.bundles[h.slot];
            if (!bundle || bundle->hooks.owner!=h) return {};
            return bundle->initial_peer;
        }

        auto set_wake(capy::async_event* ev) noexcept -> void { wake_ = ev; }
        auto sessions() const noexcept -> std::size_t { return port_.size(); }
        auto unauthenticated_sessions() const noexcept -> std::size_t { return unauth_sessions_; }
        auto failed() const noexcept -> bool { return driver_.failure().has_value() || factory_.control_failure().has_value(); }
        auto changed() noexcept -> capy::async_event& { return driver_.changed(); }
        auto notify() noexcept -> void { driver_.notify(); }
        auto running() const noexcept -> bool { return driver_.running(); }
        auto driver_drained() const noexcept -> bool { return !run_started_ || run_finished_ || driver_.drained(); }
        auto drained() const noexcept -> bool { return port_.drained(); }
        auto maintain() noexcept -> void { port_.maintain(); }
        auto start() -> void { driver_.notify(); }
        auto run() -> capy::task<capy::results<>> {
            if (run_started_)
                co_return capy::results<>{std::make_error_code(std::errc::operation_not_permitted)};
            struct Finish {
                Listener& self;
                ~Finish() noexcept {
                    if (!self.driver_.drained()) {
                        self.port_.request_stop();
                        self.port_.stop();
                        self.socket_.close();
                    }
                    self.run_finished_ = true;
                    self.signal_wake();
                }
            } done{*this};
            if (stop_requested_) co_return capy::results<>{};
            run_started_ = true;
            co_return co_await driver_.run();
        }
        auto stop() noexcept -> void {
            stop_requested_ = true;
            driver_.finish();
            if (!run_started_) {
                port_.request_stop();
                port_.stop();
                socket_.close();
            }
            notify();
        }
    };
}
