export module naive.h3_client;
import std;
import naive.padding;
export import naive.h3_connect;
import quic.http3_client_profile;
import quic.h3_datagram_session;
import quic.h3_datagram;
import quic.cid_registry;
import quic.native_memory;
import quic.datagram_port;
import quic.datagram_session;
import quic.ech_config;
import net.datagram_driver;
import net.udp_connect;
import platform.socket_options;
import quic.transport_options;
import crypto;
import ngtcp2;
import nghttp3;
import capy;
import corosio;

export namespace naive {
    template<class Connector>
    class OwnedH3ConnectClient {
    public:
        using Registry = quic::CidRegistry<1, 8>;
        using Tls = quic::Http3ClientProfile::Tls;
        using Hooks = H3ConnectHooks<Registry, false, kH3StreamCapacity, true>;
        using App = quic::Http3DatagramSession<Tls, Hooks, true>;
        using QuicSession = quic::DatagramSession<Tls, App>;

        struct Bundle {
            std::unique_ptr<Tls> tls;
            Hooks hooks;
            quic::NativeMemory<> memory;
            App app;
            QuicSession session;

            Bundle(std::unique_ptr<Tls> t, Registry& reg, quic::SessionHandle id, capy::async_event& ev,
                   corosio::endpoint const& local, std::size_t native_bytes, bool enable_datagrams)
                : tls(std::move(t)), hooks(reg, id, ev), memory(native_bytes),
                  app(*tls, hooks, false, memory.http3(), enable_datagrams), session(*tls, app, local) {}
        };

    private:
        struct Factory {
            using Session = QuicSession;
            std::unique_ptr<Bundle> bundle;
            bool joined = false;
            int failure = 0;
            auto admit(q::ngtcp2_pkt_hd const&, corosio::endpoint const&, H3Clock::time_point) const noexcept -> bool {
                return false;
            }
            auto create(quic::SessionHandle, Registry&, std::span<std::uint8_t const>, q::ngtcp2_pkt_hd const&,
                        corosio::endpoint const&, H3Clock::time_point) noexcept -> std::expected<Session*, int> {
                return std::unexpected(q::err_callback_failure);
            }
            auto application_drained(quic::SessionHandle, Session const&) const noexcept -> bool { return joined; }
            auto failed(quic::SessionHandle, int err) noexcept -> void { failure = err; }
            auto destroy(quic::SessionHandle, Session&) noexcept -> void { bundle.reset(); }
        };

    public:
        using Socket = typename Connector::Socket;
        using Port = quic::DatagramPort<Factory, 1, 8, 8, true>;
        using Driver = net::DatagramDriver<Port, Socket>;
        using StreamHandle = H3StreamHandle<Bundle, Driver>;

    private:
        corosio::io_context& context_;
        Connector connector_;
        quic::Http3ClientProfile const& profile_;
        bool enable_datagrams_ = false;
        Socket socket_;
        corosio::endpoint local_{}, peer_{};
        Factory factory_;
        Port port_{factory_};
        Driver driver_{socket_, port_};
        bool starting_ = false, running_ = false, stopped_ = false, canceled_ = false;
        std::uint16_t leased_ = 0;
        unsigned active_calls_ = 0;
        std::unique_ptr<OwnedH3ConnectClient> retired_self_;
        void (*on_retired_)(void*) noexcept = nullptr;
        void* on_retired_ctx_ = nullptr;

        auto clear() noexcept -> void {
            if (active_calls_ > 1 || starting_ || running_ || leased_ || !canceled_) return;
            driver_.finish();
            factory_.joined = true;
            port_.request_stop();
            port_.stop();
            port_.drain();
            factory_.bundle.reset();
        }
        struct Call {
            OwnedH3ConnectClient& owner;
            explicit Call(OwnedH3ConnectClient& v) noexcept : owner(v) { ++owner.active_calls_; }
            ~Call() { owner.clear(); --owner.active_calls_; }
        };
        struct RootGuard {
            OwnedH3ConnectClient* owner;
            explicit RootGuard(OwnedH3ConnectClient& v) noexcept : owner(&v) {}
            RootGuard(RootGuard const&) = delete;
            RootGuard(RootGuard&& o) noexcept : owner(std::exchange(o.owner, nullptr)) {}
            ~RootGuard() {
                if (owner) {
                    std::unique_ptr<OwnedH3ConnectClient> retired;
                    void (*on_done)(void*) noexcept = nullptr;
                    void* done_ctx = nullptr;
                    {
                        Call call(*owner);
                        owner->stop();
                        owner->running_ = false;
                        owner->driver_.changed().set();
                        retired = std::move(owner->retired_self_);
                        on_done = std::exchange(owner->on_retired_, nullptr);
                        done_ctx = std::exchange(owner->on_retired_ctx_, nullptr);
                    }
                    if (retired) { retired->clear(); retired.reset(); }
                    if (on_done) on_done(done_ctx);
                }
            }
        };
        static auto root(RootGuard guard) -> capy::task<> {
            (void)co_await guard.owner->driver_.run();
        }

        auto check_response_headers(Hooks::Stream const& stream, bool expect_padding) const noexcept
            -> std::optional<bool> {
            std::string_view status;
            bool saw_reply_type = false;
            bool reply_type_ok = false;
            bool has_padding_hdr = false;
            for (auto const& h : stream.headers) {
                if (h.name == ":status") status = h.value;
                else if (header_ci_equal(h.name, "padding-type-reply")) {
                    saw_reply_type = true;
                    reply_type_ok = parse_padding_type_reply(h.value);
                } else if (header_ci_equal(h.name, "padding") && !h.value.empty()) {
                    has_padding_hdr = true;
                }
            }
            if (status != "200") return std::nullopt;
            if (!expect_padding) return false;
            return saw_reply_type ? reply_type_ok : has_padding_hdr;
        }

    public:
        template<class... Args>
        OwnedH3ConnectClient(quic::Http3ClientProfile const& profile, bool enable_datagrams, corosio::io_context& ctx, Args&&... args)
            : context_(ctx), connector_(ctx, std::forward<Args>(args)...), profile_(profile), enable_datagrams_(enable_datagrams), socket_(ctx) {}

        ~OwnedH3ConnectClient() {
            if (starting_ || running_ || leased_ || active_calls_) std::terminate();
            stop();
            clear();
        }
        OwnedH3ConnectClient(OwnedH3ConnectClient const&) = delete;
        auto operator=(OwnedH3ConnectClient const&) -> OwnedH3ConnectClient& = delete;

        auto acquired() noexcept -> void { ++leased_; }
        auto released() noexcept -> void { Call call(*this); --leased_; }
        auto cancel() noexcept -> void { stop(); }
        static auto retire(std::unique_ptr<OwnedH3ConnectClient> conn, void (*on_done)(void*) noexcept,
                           void* done_ctx) noexcept -> void {
            if (!conn) { if (on_done) on_done(done_ctx); return; }
            conn->stop();
            if (!conn->running_) {
                conn->clear();
                conn.reset();
                if (on_done) on_done(done_ctx);
                return;
            }
            conn->on_retired_ = on_done;
            conn->on_retired_ctx_ = done_ctx;
            auto* raw = conn.get();
            raw->retired_self_ = std::move(conn);
        }
        auto stop() noexcept -> void {
            Call call(*this);
            stopped_ = canceled_ = true;
            connector_.cancel();
            if (factory_.bundle) {
                factory_.bundle->hooks.stopping();
                factory_.bundle->app.request_stop();
            }
            driver_.finish();
            driver_.changed().set();
        }
        [[nodiscard]] auto peer_endpoint() const noexcept -> corosio::endpoint { return peer_; }
        [[nodiscard]] auto can_active_migrate() const noexcept -> bool {
            if constexpr (requires { socket_.is_layered(); }) if (socket_.is_layered()) return false;
            return usable() && !starting_ && running_ && factory_.bundle->session.can_active_migrate();
        }
        auto migrate(platform::SocketBinding const* binding = nullptr,
                     platform::SocketDeadline deadline = platform::SocketDeadline::max()) -> std::expected<void, std::string> {
            if (!can_active_migrate()) return std::unexpected("Naive H3 connection cannot actively migrate");
            auto commit = [&](corosio::endpoint const& nl) -> std::expected<void, std::string> {
                if (auto r = factory_.bundle->session.migrate_immediate(nl, peer_, H3Clock::now()); !r)
                    return std::unexpected("ngtcp2 migration rejected");
                local_ = nl;
                return {};
            };
            if constexpr (std::same_as<Socket, corosio::udp_socket>) {
                corosio::udp_socket fresh(context_);
                if (auto err = net::prepare_udp_socket(fresh, peer_, binding, deadline)) return std::unexpected(err.message());
                if (auto r = commit(fresh.local_endpoint()); !r) { fresh.close(); return r; }
                socket_ = std::move(fresh);
            } else if constexpr (requires { socket_.prepare_fresh_physical(peer_, binding, deadline); }) {
                auto fresh = socket_.prepare_fresh_physical(peer_, binding, deadline);
                if (!fresh) return std::unexpected(fresh.error().message());
                if (auto r = commit(fresh->local_endpoint()); !r) { fresh->close(); return r; }
                socket_.commit_physical(std::move(*fresh));
            } else { return std::unexpected("Naive H3 socket does not support physical migration"); }
            driver_.notify_rebind();
            return {};
        }
        auto usable() const noexcept -> bool {
            return !canceled_ && !stopped_ && driver_.running() && factory_.bundle &&
                   factory_.bundle->app.can_request() && !factory_.bundle->hooks.dead &&
                   !factory_.bundle->hooks.goaway;
        }
        auto leased_count() const noexcept -> std::uint16_t { return leased_; }
        auto available() const noexcept -> bool {
            return usable() && leased_ < kH3StreamCapacity;
        }
        auto drained() const noexcept -> bool {
            return !starting_ && !running_ && !leased_ && !active_calls_ && !port_.size();
        }

        enum class StartResult { connected, failed, timeout };

        auto start(corosio::io_context& ctx, H3Clock::time_point deadline) -> capy::task<StartResult> {
            if (H3Clock::now() >= deadline) co_return StartResult::timeout;
            if (starting_ || running_ || canceled_) co_return StartResult::failed;
            starting_ = true;
            auto abort_start = [&]() noexcept -> void {
                stop();
                starting_ = false;
                clear();
            };
            auto peer = co_await connector_.prepare(socket_, deadline);
            if (!peer || canceled_) {
                abort_start();
                co_return H3Clock::now() >= deadline ? StartResult::timeout : StartResult::failed;
            }
            peer_ = *peer;
            local_ = socket_.local_endpoint();
            auto reserved = port_.registry().reserve();
            if (!reserved) {
                abort_start();
                co_return StartResult::failed;
            }
            std::array<std::uint8_t, 8> src_bytes{};
            std::array<std::uint8_t, 16> dst_bytes{};
            quic::EchConfig const* ech_cfg = nullptr;
            if constexpr (requires { connector_.resolved_ech(); }) ech_cfg = connector_.resolved_ech();
            auto tls = profile_.tls_client(*peer, ech_cfg);
            auto settings = quic::TransportProfile<kH3StreamCapacity, kH3Window>::settings(profile_.transport());
            auto params = quic::TransportProfile<kH3StreamCapacity, kH3Window>::parameters(profile_.transport());
            if (!crypto::random_bytes(src_bytes) || !crypto::random_bytes(dst_bytes) ||
                !port_.registry().insert(*reserved, src_bytes) || !tls || !settings || !params) {
                (void)port_.registry().release(*reserved);
                abort_start();
                co_return StartResult::failed;
            }
            auto now = H3Clock::now();
            if (now >= deadline) {
                (void)port_.registry().release(*reserved);
                abort_start();
                co_return StartResult::timeout;
            }
            auto remaining = std::chrono::duration_cast<std::chrono::nanoseconds>(deadline - now).count();
            settings->handshake_timeout = std::min(settings->handshake_timeout, static_cast<std::uint64_t>(remaining));
            factory_.bundle = std::make_unique<Bundle>(
                std::move(*tls), port_.registry(), *reserved, driver_.changed(), local_, profile_.transport().native_bytes, enable_datagrams_);
            q::ngtcp2_cid src{}, dst{};
            q::ngtcp2_cid_init(&src, src_bytes.data(), src_bytes.size());
            q::ngtcp2_cid_init(&dst, dst_bytes.data(), dst_bytes.size());
            if (factory_.bundle->session.start(false, dst, src, *peer, *settings, *params,
                    factory_.bundle->memory.transport(), now) ||
                !port_.attach(*reserved, factory_.bundle->session)) {
                (void)port_.registry().release(*reserved);
                abort_start();
                co_return StartResult::failed;
            }
            running_ = true;
            bool launch_failed = false;
            try {
                capy::run_async(ctx.get_executor(), []() noexcept {}, [](std::exception_ptr) noexcept {})(
                    root(RootGuard(*this)));
            } catch (...) {
                running_ = false;
                launch_failed = true;
            }
            if (launch_failed) {
                abort_start();
                co_return StartResult::failed;
            }
            driver_.notify();
            for (;;) {
                if (factory_.bundle && factory_.bundle->app.can_request() &&
                    (!enable_datagrams_ || factory_.bundle->app.can_open())) {
                    starting_ = false;
                    co_return StartResult::connected;
                }
                if (canceled_ || !driver_.running()) break;
                driver_.changed().clear();
                auto [err] = co_await corosio::timeout(driver_.changed().wait(), deadline);
                if (err) break;
            }
            abort_start();
            co_return H3Clock::now() >= deadline ? StartResult::timeout : StartResult::failed;
        }

    private:
        auto open_stream_handle(bool datagram_stream, H3Clock::time_point deadline)
            -> capy::task<std::unique_ptr<StreamHandle>> {
            std::int64_t id = -1;
            for (;;) {
                if (!usable() || (datagram_stream && (!enable_datagrams_ || !factory_.bundle->app.can_open())))
                    co_return nullptr;
                if (factory_.bundle->hooks.streams.size() < kH3StreamCapacity) {
                    auto rc = q::ngtcp2_conn_open_bidi_stream(factory_.bundle->session.transport().native(), &id, nullptr);
                    if (!rc) break;
                    if (rc != q::err_stream_id_blocked) co_return nullptr;
                } else if (std::ranges::none_of(factory_.bundle->hooks.streams, [](auto const& kv) { return kv.second.retired; })) {
                    co_return nullptr;
                }
                driver_.changed().clear();
                auto [err] = co_await corosio::timeout(driver_.changed().wait(), deadline);
                if (err) co_return nullptr;
            }
            try {
                if (!factory_.bundle->hooks.open(id, datagram_stream)) {
                    if (factory_.bundle->session.transport().active())
                        (void)q::ngtcp2_conn_shutdown_stream(factory_.bundle->session.transport().native(), 0, id, h3::h3_request_cancelled);
                    driver_.notify();
                    co_return nullptr;
                }
                co_return std::make_unique<StreamHandle>(*factory_.bundle, driver_, id, false);
            } catch (...) {
                factory_.bundle->hooks.streams.erase(id);
                if (factory_.bundle->session.transport().active())
                    (void)q::ngtcp2_conn_shutdown_stream(factory_.bundle->session.transport().native(), 0, id, h3::h3_request_cancelled);
                driver_.notify();
                throw;
            }
        }

    public:
        auto open_connect(std::string_view authority, std::string_view auth_header,
                          std::span<std::pair<std::string, std::string> const> extra_headers,
                          bool request_padding, H3Clock::time_point deadline)
            -> capy::task<std::optional<std::unique_ptr<StreamHandle>>> {
            auto handle = co_await open_stream_handle(false, deadline);
            if (!handle) co_return std::nullopt;
            auto id = handle->id();
            std::string pad_val;
            std::vector<h3::nghttp3_nv> fields;
            fields.reserve(4 + extra_headers.size());
            fields.push_back(h3_nv(":method", "CONNECT"));
            fields.push_back(h3_nv(":authority", authority));
            if (!auth_header.empty()) fields.push_back(h3_nv("proxy-authorization", auth_header));
            if (request_padding) {
                pad_val = generate_padding_header();
                fields.push_back(h3_nv("padding", pad_val));
                fields.push_back(h3_nv("padding-type-request", "1, 0"));
            }
            for (auto const& [k, v] : extra_headers) fields.push_back(h3_nv(k, v));
            if (factory_.bundle->app.h3().request(id, fields, true)) {
                if (factory_.bundle->app.h3().terminal_error()) factory_.bundle->app.request_stop();
                co_return std::nullopt;
            }
            driver_.notify();
            while (usable()) {
                auto* cur = factory_.bundle->hooks.find(id);
                if (!cur || cur->failed || cur->retired) co_return std::nullopt;
                if (cur->complete) {
                    auto pad = check_response_headers(*cur, request_padding);
                    if (!pad) co_return std::nullopt;
                    handle->arm_padding(*pad);
                    co_return std::move(handle);
                }
                if (cur->closed) co_return std::nullopt;
                driver_.changed().clear();
                auto [err] = co_await corosio::timeout(driver_.changed().wait(), deadline);
                if (err) break;
            }
            co_return std::nullopt;
        }

        auto open_connect_udp(std::string_view proxy_authority, std::string_view target_host,
                              std::uint16_t target_port, std::string_view auth_header,
                              H3Clock::time_point deadline)
            -> capy::task<std::optional<std::unique_ptr<StreamHandle>>> {
            auto path = build_connect_udp_path(target_host, target_port);
            if (!path) co_return std::nullopt;
            auto handle = co_await open_stream_handle(true, deadline);
            if (!handle) co_return std::nullopt;
            auto id = handle->id();
            std::vector<h3::nghttp3_nv> fields{
                h3_nv(":method", "CONNECT"),
                h3_nv(":protocol", "connect-udp"),
                h3_nv(":scheme", "https"),
                h3_nv(":authority", proxy_authority),
                h3_nv(":path", *path),
                h3_nv("capsule-protocol", "?1"),
            };
            if (!auth_header.empty()) fields.push_back(h3_nv("proxy-authorization", auth_header));
            if (factory_.bundle->app.h3().request(id, fields, true)) {
                if (factory_.bundle->app.h3().terminal_error()) factory_.bundle->app.request_stop();
                co_return std::nullopt;
            }
            driver_.notify();
            while (usable()) {
                auto* cur = factory_.bundle->hooks.find(id);
                if (!cur || cur->failed || cur->retired) co_return std::nullopt;
                if (cur->complete) {
                    if (!check_response_headers(*cur, false)) co_return std::nullopt;
                    co_return std::move(handle);
                }
                if (cur->closed) co_return std::nullopt;
                driver_.changed().clear();
                auto [err] = co_await corosio::timeout(driver_.changed().wait(), deadline);
                if (err) break;
            }
            co_return std::nullopt;
        }
    };
}
