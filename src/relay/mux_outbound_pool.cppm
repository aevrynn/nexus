// Shared zero-overhead outbound sing-mux (smux / h2mux) carrier pool and tunnel decorator.
module relay:mux_outbound_pool;
import std;
import proxy.v4;
import config;
import capy;
import corosio;
import net.datagram_frame;
import net.operation_token;
import net.stream_relay;
import mux.sing_wire;
import :types;
import :tunnel_facade;
import :relay_pool;
import :session_interface;
import :internal_decls;

namespace relay::mux_pool_detail {
    struct LowerAdapter {
        pro::proxy<TunnelFacade> lower;
        auto read(std::span<std::uint8_t> dst) { return lower->read(dst); }
        auto send(std::span<std::uint8_t const> src) { return lower->send(src); }
        auto close_output() { return lower->close_output(); }
        auto cancel() noexcept -> void { if (lower) lower->cancel(); }
    };

    using PaddedLower = mux::sing::PaddingStream<LowerAdapter>;

    inline auto timed_bool(capy::task<bool> op) -> capy::task<capy::results<bool>> {
        bool const ok = co_await std::move(op);
        auto const stop = co_await capy::this_coro::stop_token;
        co_return capy::results<bool>{!ok && stop.stop_requested()
            ? std::make_error_code(std::errc::operation_canceled) : std::error_code{}, ok};
    }

    template<class Proto>
    auto timed_open(Proto& proto, std::optional<std::uint32_t>& sid) -> capy::task<capy::results<>> {
        if (auto r = co_await proto.open_stream()) sid = *r;
        auto const stop = co_await capy::this_coro::stop_token;
        co_return capy::results<>{!sid && stop.stop_requested()
            ? std::make_error_code(std::errc::operation_canceled) : std::error_code{}};
    }

    inline auto make_proxy_addr(io::endpoint const& ep, std::string_view domain) -> net::ProxyAddress {
        net::ProxyAddress out{};
        out.port = ep.port();
        if (!domain.empty()) {
            out.family = net::ProxyAddressFamily::domain;
            out.length = static_cast<std::uint8_t>(std::min<std::size_t>(domain.size(), 255));
            std::copy_n(domain.begin(), out.length, out.bytes.begin());
        } else if (ep.address().is_v4()) {
            out.family = net::ProxyAddressFamily::ipv4;
            out.length = 4;
            std::ranges::copy(ep.address().to_v4().to_bytes(), out.bytes.begin());
        } else {
            out.family = net::ProxyAddressFamily::ipv6;
            out.length = 16;
            std::ranges::copy(ep.address().to_v6().to_bytes(), out.bytes.begin());
        }
        return out;
    }

    template<class Traits>
    struct Carrier {
        using Proto = typename Traits::Proto;
        Session state;
        LowerAdapter raw;
        PaddedLower lower;
        Proto proto;
        bool starting = false, running = false, canceled = false, draining = false;
        Clock::time_point idle_since{};

        struct ReaderGuard {
            std::shared_ptr<Carrier> owner;
            explicit ReaderGuard(std::shared_ptr<Carrier> o) noexcept : owner(std::move(o)) {}
            ReaderGuard(ReaderGuard const&) = delete;
            ReaderGuard(ReaderGuard&& o) noexcept : owner(std::move(o.owner)) {}
            ~ReaderGuard() { if (owner) { owner->running = false; owner->cancel(); } }
        };
        static auto reader(ReaderGuard guard) -> capy::task<> {
            (void)co_await guard.owner->proto.run();
        }

        Carrier(OutboundContext const& env, config::MultiplexConfig const& cfg, bool direct)
            : state(env.context), lower(raw, cfg.padding), proto(Traits::make_proto(lower, cfg)) {
            state.dns = env.resolve_dns();
            state.local_dns = env.resolve_local_dns();
            state.route_snapshot = env.resolve_route_snapshot();
            state.tunnel_factories = env.factories;
            state.direct_tcp_options = direct ? env.direct_options : nullptr;
            state.direct_connect_timeout_ms = 10000;
        }
        auto cancel() noexcept -> void {
            if (canceled) return;
            canceled = true;
            proto.cancel();
            lower.cancel();
            state.close();
        }
        auto usable() const noexcept -> bool { return !draining && !canceled && proto.usable(); }
        auto drained() const noexcept -> bool { return !starting && !running && proto.drained(); }
        auto start_run(std::shared_ptr<Carrier> const& self, corosio::io_context& ctx) -> void {
            running = true;
            try {
                capy::run_async(ctx.get_executor(), [] {}, [self](std::exception_ptr) noexcept { self->cancel(); })(
                    reader(ReaderGuard{self}));
            } catch (...) { running = false; cancel(); throw; }
        }
    };

    template<class Traits>
    struct Worker {
        using CarrierT = Carrier<Traits>;
        OutboundContext env;
        TunnelFactory const& inner;
        config::MultiplexConfig cfg;
        TunnelFactory const* detour = nullptr;
        bool direct = false;
        capy::async_mutex starting_;
        PoolReaper reaper_;
        std::vector<std::shared_ptr<CarrierT>> carriers;
        bool stopped = false;

        Worker(OutboundContext e, TunnelFactory const& in, config::MultiplexConfig c, TunnelFactory const* d, bool dir)
            : env(std::move(e)), inner(in), cfg(c), detour(d), direct(dir) {}
        ~Worker() { stop(); }

        auto make_lower(Session& session, bool local) const -> pro::proxy<TunnelFacade> {
            return detour ? inner.through(session, env.context, *detour, local)
                          : inner.create(session, env.context, local, direct ? env.direct_options : nullptr);
        }

        auto reap(Clock::time_point now, bool reset = false) noexcept -> void {
            bool const force = now == Clock::time_point::max();
            std::erase_if(carriers, [&](auto const& c) noexcept {
                if (reset) c->draining = true;
                if (!c->running || c->canceled) return c->drained();
                if (c->proto.active_streams() > 0) c->idle_since = {};
                else if (force || !c->usable()) c->cancel();
                else if (c->idle_since == Clock::time_point{}) c->idle_since = now;
                else if (now - c->idle_since >= std::chrono::seconds(120)) c->cancel();
                return c->drained();
            });
        }
        auto size() const noexcept -> std::size_t { return carriers.size(); }
        auto start_reaper() -> void { reaper_.start(env.context,*this); }
        auto stop() noexcept -> void {
            stopped = true;
            reaper_.stop();
            for (auto& c : carriers) c->cancel();
        }
        auto quiesced() const noexcept -> bool { return std::ranges::all_of(carriers, [](auto const& c) { return c->drained(); }); }
        auto drained() const noexcept -> bool { return !reaper_.active() && quiesced(); }

        enum class Action { reuse, create, full };
        struct Selection { Action action; std::size_t slot; };

        auto select_carrier(CarrierT const* exclude) const noexcept -> Selection {
            std::size_t active = 0;
            auto vacant = carriers.size();
            auto best = carriers.size();
            std::size_t best_streams = std::numeric_limits<std::size_t>::max();
            for (std::size_t i = 0; i < carriers.size(); ++i) {
                auto const& c = carriers[i];
                // Starting carriers hold starting_. A cold burst must wait for
                // the handshake and recheck, even with max_connections == 1.
                if (!c->running) {
                    if (c->drained()) vacant = i;
                    continue;
                }
                // A full carrier counts. A retiring one can only finish old streams.
                if (!c->usable()) continue;
                ++active;
                if (c.get() == exclude) continue;
                auto const n = c->proto.active_streams();
                if (n >= best_streams || (cfg.max_streams && n >= cfg.max_streams)) continue;
                if constexpr (requires { c->proto.at_stream_limit(); }) {
                    if (c->proto.at_stream_limit()) continue;
                }
                if (!n && cfg.min_streams) return {Action::reuse, i};
                best_streams = n;
                best = i;
            }
            bool const full = active >= cfg.max_connections;
            if (best < carriers.size() && (full || best_streams < cfg.min_streams)) return {Action::reuse, best};
            return {full ? Action::full : Action::create, vacant};
        }
        auto acquire(std::stop_source& stop, Clock::time_point deadline, bool& was_reused, CarrierT const* exclude)
            -> capy::task<std::expected<std::shared_ptr<CarrierT>, TunnelConnectResult>> {
            was_reused = false;
            if (stopped || stop.stop_requested()) co_return std::unexpected(TunnelConnectResult::failed);
            auto choice = select_carrier(exclude);
            capy::async_mutex::lock_guard lock;
            if (choice.action == Action::create) {
                // On this worker an uncontended scoped_lock completes inline.
                // Only a wait can invalidate the selection and its vacant slot.
                auto const waiting = starting_.is_locked();
                auto [ec, guard] = waiting
                    ? co_await net::OperationToken(corosio::timeout(starting_.scoped_lock(), deadline), stop)
                    : co_await starting_.scoped_lock();
                if (ec || stopped || stop.stop_requested() || Clock::now() >= deadline)
                    co_return std::unexpected(Clock::now() >= deadline ? TunnelConnectResult::timeout : TunnelConnectResult::failed);
                lock = std::move(guard);
                if (waiting) choice = select_carrier(exclude);
            }
            if (choice.action == Action::reuse) {
                auto const& existing = carriers[choice.slot];
                existing->idle_since = {};
                was_reused = true;
                co_return existing;
            }
            if (choice.action == Action::full) co_return std::unexpected(TunnelConnectResult::failed);
            auto carrier = std::make_shared<CarrierT>(env, cfg, direct);
            carrier->starting = true;
            struct StartGuard { CarrierT& c; bool committed = false; ~StartGuard() noexcept { c.starting = false; if (!committed) c.cancel(); } } start_guard{*carrier};
            if (choice.slot < carriers.size()) carriers[choice.slot] = carrier;
            else {
                carriers.push_back(carrier);
                reaper_.added(carriers.size());
            }
            carrier->raw.lower = make_lower(carrier->state, false);
            if (!carrier->raw.lower) co_return std::unexpected(TunnelConnectResult::failed);
            std::stop_callback cb(stop.get_token(), [carrier]() noexcept { carrier->cancel(); });
            auto connected = co_await carrier->raw.lower->connect_domain(mux::sing::magic_domain, mux::sing::magic_port, deadline);
            if (connected != TunnelConnectResult::connected || carrier->draining || stopped || stop.stop_requested())
                co_return std::unexpected(connected == TunnelConnectResult::connected ? TunnelConnectResult::failed : connected);
            auto sreq = mux::sing::encode_session_request({mux::sing::version_1, Traits::proto_id, cfg.padding});
            auto [ec, sent] = co_await corosio::timeout(timed_bool(carrier->raw.send(sreq)), deadline);
            if (ec || !sent || carrier->draining || stopped || stop.stop_requested())
                co_return std::unexpected(capy::is_timeout(ec) || Clock::now() >= deadline ? TunnelConnectResult::timeout : TunnelConnectResult::failed);
            carrier->starting = false; carrier->start_run(carrier, env.context); start_guard.committed = true;
            co_return carrier;
        }
    };

    template<class Traits>
    struct Profile {
        using WorkerT = Worker<Traits>;
        TunnelFactory inner;
        config::MultiplexConfig cfg;
        WorkerEpoch workers_epoch{};
        std::mutex mutex;
        std::vector<std::unique_ptr<WorkerT>> workers;
        Profile(TunnelFactory&& in, config::MultiplexConfig c) : inner(std::move(in)), cfg(c) {}
        auto find_locked(corosio::io_context& ctx) noexcept -> WorkerT* {
            for (auto const& w : workers) if (w && &w->env.context == &ctx) return w.get();
            return nullptr;
        }
        auto find(corosio::io_context& ctx) noexcept -> WorkerT* {
            return cached_worker_ptr<WorkerT>(workers_epoch, mutex, &ctx, 0, [&]() noexcept { return find_locked(ctx); });
        }
    };

    template<class Traits>
    class Tunnel {
        using CarrierT = Carrier<Traits>;
        using WorkerT = Worker<Traits>;
        using StreamT = typename Traits::Proto::StreamHandle;

        Session& session_;
        WorkerT& worker_;
        bool relay_local_;
        std::stop_source stop_;
        std::shared_ptr<CarrierT> carrier_;
        StreamT stream_;
        mutable pro::proxy<TunnelFacade> fallback_;
        bool ready_ = false, resp_checked_ = false;

        auto response_error(std::span<std::uint8_t const> first) -> capy::task<std::string> {
            // Only errors carry a varint length and a message (up to 4096 bytes).
            std::array<std::uint8_t, 1 + 5 + 4096> storage;
            std::ranges::copy(first, storage.begin());
            auto used = first.size();
            for (;;) {
                auto decoded = mux::sing::decode_stream_response(std::span(storage).first(used));
                if (!decoded) co_return std::move(decoded.error());
                if (*decoded) {
                    auto& msg = (*decoded)->first.message;
                    co_return msg.empty() ? std::format("remote {} error", Traits::label) : std::move(msg);
                }
                auto tail = std::span(storage).subspan(used);
                if (tail.empty()) co_return std::format("oversized {} response", Traits::label);
                auto n = co_await stream_.read(tail);
                if (!n || !*n || *n > tail.size()) co_return std::format("{} response EOF", Traits::label);
                used += *n;
            }
        }

        auto open_stream(bool udp, bool paddr, net::ProxyAddress dest, Clock::time_point deadline)
            -> capy::task<TunnelConnectResult> {
            if (ready_ || stop_.stop_requested() || session_.closed || worker_.stopped)
                co_return TunnelConnectResult::failed;
            auto sreq = mux::sing::encode_stream_request({udp, paddr, dest});
            if (!sreq) { cancel(); co_return TunnelConnectResult::failed; }
            for (int attempt = 0; attempt < 2; ++attempt) {
                bool reused = false;
                // Retain the previous owner while waiting so a replacement
                // cannot inherit an excluded address during the retry.
                auto acquired = co_await worker_.acquire(stop_, deadline, reused, attempt ? carrier_.get() : nullptr);
                if (!acquired || session_.closed || stop_.stop_requested())
                    co_return !acquired ? acquired.error() : TunnelConnectResult::failed;
                carrier_ = std::move(*acquired);
                std::optional<std::uint32_t> sid;
                auto [ec] = co_await corosio::timeout(timed_open(carrier_->proto, sid), deadline);
                if (!ec && sid && !session_.closed && !stop_.stop_requested()) {
                    stream_ = StreamT(carrier_->proto, *sid);
                    auto [send_ec, sent] = co_await corosio::timeout(timed_bool(stream_.send(*sreq)), deadline);
                    if (!send_ec && sent && !session_.closed && !stop_.stop_requested()) {
                        ready_ = true; co_return TunnelConnectResult::connected;
                    }
                    stream_.cancel(); stream_ = {};
                    ec = send_ec;
                } else if (sid) carrier_->proto.release_stream(*sid);
                if (attempt == 0 && reused && !session_.closed && !stop_.stop_requested() && Clock::now() < deadline) {
                    if (!carrier_->usable() && !carrier_->proto.active_streams()) carrier_->cancel();
                    continue;
                }
                cancel();
                co_return capy::is_timeout(ec) || Clock::now() >= deadline ? TunnelConnectResult::timeout : TunnelConnectResult::failed;
            }
            co_return TunnelConnectResult::failed;
        }
    public:
        Tunnel(Session& session, WorkerT& worker, bool local)
            : session_(session), worker_(worker), relay_local_(local) {}
        ~Tunnel() { cancel(); }

        auto cancel() noexcept -> void {
            stop_.request_stop();
            if (fallback_) fallback_->cancel();
            stream_.cancel();
            if (ready_ && relay_local_) session_.client.cancel();
        }
        auto connect_until(io::endpoint ep, Clock::time_point dl) -> capy::task<TunnelConnectResult> {
            return open_stream(false, false, make_proxy_addr(ep, {}), dl);
        }
        auto connect_domain(std::string_view domain, std::uint16_t port, Clock::time_point dl) -> capy::task<TunnelConnectResult> {
            return open_stream(false, false, make_proxy_addr(io::endpoint(io::ipv4_address{}, port), domain), dl);
        }
        auto ensure_fallback() const noexcept -> bool {
            if (fallback_) return true;
            if (worker_.stopped) return false;
            try { fallback_ = worker_.make_lower(session_, relay_local_); }
            catch (...) { return false; }
            return static_cast<bool>(fallback_);
        }
        auto packet_transport() const noexcept -> net::PacketTransport {
            if (worker_.cfg.only_tcp) {
                if (ensure_fallback()) return fallback_->packet_transport();
                return {};
            }
            return {net::PacketTransportKind::framed, {net::AddressWire::socks, false, false}, false};
        }
        auto connect_packets(net::ProxyAddress const& peer, Clock::time_point dl) -> capy::task<TunnelConnectResult> {
            if (worker_.cfg.only_tcp) {
                if (!ensure_fallback()) co_return TunnelConnectResult::failed;
                co_return co_await fallback_->connect_packets(peer, dl);
            }
            co_return co_await open_stream(true, true, mux::sing::magic_proxy_address(), dl);
        }
        auto connect_packets(Clock::time_point dl) -> capy::task<TunnelConnectResult> {
            co_return co_await connect_packets(net::ProxyAddress{}, dl);
        }
        auto send(std::span<std::uint8_t const> bytes) -> capy::task<bool> {
            if (fallback_) co_return co_await fallback_->send(bytes);
            if (!ready_ || stop_.stop_requested()) co_return false;
            auto ok = co_await stream_.send(bytes);
            if (ok) session_.touched = Clock::now();
            else cancel();
            co_return ok;
        }
        auto read(std::span<std::uint8_t> bytes) -> capy::task<std::expected<std::size_t, std::string>> {
            if (fallback_) co_return co_await fallback_->read(bytes);
            if (!ready_ || stop_.stop_requested()) co_return std::unexpected(std::format("{} tunnel closed", Traits::label));
            if (bytes.empty()) co_return 0;
            if (!resp_checked_) {
                // A successful response has a one-byte header. Bound the first
                // read by the caller's space, leaving excess in the stream queue.
                auto prefix = bytes.first(std::min<std::size_t>(512, bytes.size()));
                auto n = co_await stream_.read(prefix);
                if (!n || !*n || *n > prefix.size()) {
                    cancel();
                    co_return std::unexpected(std::format("{} response EOF", Traits::label));
                }
                if (prefix[0] != mux::sing::status_success) {
                    auto error = co_await response_error(prefix.first(*n));
                    cancel();
                    co_return std::unexpected(std::move(error));
                }
                resp_checked_ = true;
                if (*n > 1) {
                    std::memmove(bytes.data(), bytes.data()+1, *n-1);
                    session_.touched = Clock::now();
                    co_return *n-1;
                }
            }
            auto r = co_await stream_.read(bytes);
            if (!r) { cancel(); co_return std::unexpected(r.error()); }
            if (*r) session_.touched = Clock::now();
            co_return *r;
        }
        auto close_output() -> capy::task<bool> {
            if (fallback_) co_return co_await fallback_->close_output();
            if (!ready_ || stop_.stop_requested()) co_return false;
            co_return co_await stream_.close_output();
        }
        auto upload() -> capy::task<bool> {
            if (fallback_) return fallback_->upload();
            if (!ready_ || stop_.stop_requested()) return Session::unavailable_transfer();
            return net::stream_relay::upload(session_.byte_relay(*this, relay_local_));
        }
        auto download() -> capy::task<bool> {
            if (fallback_) return fallback_->download();
            if (!ready_ || stop_.stop_requested()) return Session::unavailable_transfer();
            return net::stream_relay::download(session_.byte_relay(*this, relay_local_));
        }
    };

    template<class Traits>
    auto make_pool_factory(TunnelFactory inner, config::MultiplexConfig cfg)
        -> std::expected<TunnelFactory, std::string> {
        using ProfileT = Profile<Traits>;
        using WorkerT = Worker<Traits>;
        using TunnelT = Tunnel<Traits>;

        // The factory hooks share one owner. Its embedded inner factory
        // outlives the worker entries, including their detour and UDP setup.
        auto profile = std::make_shared<ProfileT>(std::move(inner), cfg);
        auto make_tunnel = [profile](Session& session, io::io_context& context, bool local) {
            auto* w = profile->find(context);
            return w ? pro::make_proxy<TunnelFacade, TunnelT>(session, *w, local) : pro::proxy<TunnelFacade>{};
        };
        TunnelFactory out{
            [make_tunnel](Session& session, io::io_context& context, bool local, TcpSocketOptions const*) {
                return make_tunnel(session, context, local);
            },
            profile->inner.timeout_ms,
            [make_tunnel](Session& session, io::io_context& context, TunnelFactory const&, bool local) {
                return make_tunnel(session, context, local);
            },
            profile->inner.detour, profile->inner.requires_direct_socket};
        out.plugin_profile = profile->inner.plugin_profile;
        out.self_detour = profile->inner.self_detour;
        out.detour_direct = profile->inner.detour_direct;
        out.packet_dual_family = !cfg.only_tcp || profile->inner.packet_dual_family;
        out.packet_fixed_peer = cfg.only_tcp && profile->inner.packet_fixed_peer;
        out.pinned_egress = profile->inner.pinned_egress;
        out.start_context = [profile](OutboundContext const& env, TunnelFactory const* d, bool dir) -> bool {
            if (profile->inner.start_context && !profile->inner.start_context(env, d, dir)) return false;
            std::lock_guard lock(profile->mutex);
            if (profile->find_locked(env.context)) return false;
            auto w = std::make_unique<WorkerT>(env, profile->inner, profile->cfg, d, dir);
            start_profile_worker(profile->workers, std::move(w), [](auto& worker) { worker.start_reaper(); });
            profile->workers_epoch.bump();
            return true;
        };
        out.stop_context = [profile](io::io_context& ctx) noexcept {
            WorkerT* w = nullptr;
            { std::lock_guard lock(profile->mutex); w = profile->find_locked(ctx); if (w) profile->workers_epoch.bump(); }
            if (w) w->stop();
            if (profile->inner.stop_context) profile->inner.stop_context(ctx);
        };
        out.reap_context = [profile](io::io_context& ctx, ReclaimReason reason) noexcept {
            if (auto* w = profile->find(ctx)) w->reap(Clock::time_point::max(), reason == ReclaimReason::network);
            if (profile->inner.reap_context) profile->inner.reap_context(ctx, reason);
        };
        out.quiesced_context = [profile](io::io_context& ctx) noexcept -> bool {
            auto* w = profile->find(ctx);
            bool ok = !w || w->drained();
            if (profile->inner.quiesced_context) ok = ok && profile->inner.quiesced_context(ctx);
            return ok;
        };
        out.finish_context = [profile](io::io_context& ctx) noexcept {
            { std::lock_guard lock(profile->mutex);
              for (auto& w : profile->workers) if (w && &w->env.context == &ctx) { w.reset(); profile->workers_epoch.bump(); break; } }
            if (profile->inner.finish_context) profile->inner.finish_context(ctx);
        };
        return std::expected<TunnelFactory, std::string>(std::move(out));
    }
}
