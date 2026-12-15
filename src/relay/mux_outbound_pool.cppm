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

namespace relay {
    [[nodiscard]] auto network_change_reap_active() noexcept -> bool;
}

namespace relay::mux_pool_detail {
    struct LowerAdapter {
        pro::proxy<TunnelFacade> lower;
        auto read(std::span<std::uint8_t> dst) { return lower->read(dst); }
        auto send(std::span<std::uint8_t const> src) { return lower->send(src); }
        auto close_output() { return lower->close_output(); }
        auto cancel() noexcept -> void { if (lower) lower->cancel(); }
    };

    struct PaddedLower {
        LowerAdapter raw;
        mux::sing::PaddingStream<LowerAdapter> padded{raw};
        bool use_padding = false;
        explicit PaddedLower(bool pad) noexcept : use_padding(pad) {}
        auto read(std::span<std::uint8_t> dst) -> capy::task<std::expected<std::size_t, std::string>> {
            co_return co_await (use_padding ? padded.read(dst) : raw.read(dst));
        }
        auto send(std::span<std::uint8_t const> src) -> capy::task<bool> {
            co_return co_await (use_padding ? padded.send(src) : raw.send(src));
        }
        auto close_output() -> capy::task<bool> { co_return co_await raw.close_output(); }
        auto cancel() noexcept -> void { raw.cancel(); }
    };

    inline auto timed_bool(capy::task<bool> op) -> capy::task<capy::results<bool>> {
        bool const ok = co_await std::move(op);
        auto const stop = co_await capy::this_coro::stop_token;
        co_return capy::results<bool>{!ok && stop.stop_requested()
            ? std::make_error_code(std::errc::operation_canceled) : std::error_code{}, ok};
    }

    template<class Proto, class StreamId>
    auto timed_open(Proto& proto, std::optional<StreamId>& sid) -> capy::task<capy::results<>> {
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
        PaddedLower lower;
        Proto proto;
        bool starting = false, running = false, canceled = false;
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
            : state(env.context), lower(cfg.padding), proto(Traits::make_proto(lower, cfg)) {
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
        auto usable() const noexcept -> bool { return !canceled && proto.usable(); }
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
        capy::async_event stop_ev_;
        std::vector<std::shared_ptr<CarrierT>> carriers;
        bool stopped = false, reaper_active_ = false;

        Worker(OutboundContext e, TunnelFactory const& in, config::MultiplexConfig c, TunnelFactory const* d, bool dir)
            : env(std::move(e)), inner(in), cfg(c), detour(d), direct(dir) {}
        ~Worker() { stop(); }

        auto reap(Clock::time_point now) noexcept -> void {
            bool const force = (now == Clock::time_point::max()) || network_change_reap_active();
            for (auto& c : carriers) {
                if (!c || c->starting || !c->running || !c->usable()) continue;
                if (c->proto.active_streams() > 0) c->idle_since = {};
                else if (force) c->cancel();
                else if (c->idle_since == Clock::time_point{}) c->idle_since = now;
                else if (now - c->idle_since >= std::chrono::seconds(120)) c->cancel();
            }
            std::erase_if(carriers, [](auto const& c) { return !c || (!c->usable() && c->drained()); });
        }
        auto reap_loop() -> capy::task<> {
            struct Done { bool& flag; ~Done() { flag = false; } } done{reaper_active_};
            while (!stopped) {
                stop_ev_.clear();
                if (stopped) break;
                auto [ec] = co_await corosio::timeout(stop_ev_.wait(), Clock::now() + std::chrono::seconds(10));
                if (stopped || ec != capy::cond::timeout) break;
                reap(Clock::now());
            }
        }
        auto start_reaper() -> void {
            if (stopped || reaper_active_) return;
            reaper_active_ = true;
            capy::run_async(env.context.get_executor(), [] {}, [this](std::exception_ptr) noexcept {
                reaper_active_ = false;
            })(reap_loop());
        }
        auto stop() noexcept -> void {
            stopped = true;
            stop_ev_.set();
            for (auto& c : carriers) c->cancel();
        }
        auto quiesced() const noexcept -> bool {
            return std::ranges::all_of(carriers, [](auto const& c) { return c->drained(); });
        }
        auto drained() const noexcept -> bool { return !reaper_active_ && quiesced(); }

        auto pick_existing(bool below_min, CarrierT const* exclude = nullptr) const noexcept -> std::shared_ptr<CarrierT> {
            std::shared_ptr<CarrierT> best;
            std::size_t best_streams = std::numeric_limits<std::size_t>::max();
            for (auto const& c : carriers) {
                if (!c || c.get() == exclude || c->starting || !c->running || !Traits::can_open_more(*c)) continue;
                auto n = c->proto.active_streams();
                if ((cfg.max_streams > 0 && n >= cfg.max_streams) || (below_min && n >= cfg.min_streams)) continue;
                if (n < best_streams) { best_streams = n; best = c; }
            }
            return best;
        }
        auto active_carrier_count() const noexcept -> std::size_t {
            std::size_t count = 0;
            for (auto const& c : carriers) if (c && !c->canceled && (c->starting || c->running)) ++count;
            return count;
        }
        auto acquire(std::stop_source& stop, Clock::time_point deadline, bool* was_reused = nullptr, CarrierT const* exclude = nullptr)
            -> capy::task<std::expected<std::shared_ptr<CarrierT>, TunnelConnectResult>> {
            if (was_reused) *was_reused = false;
            if (stopped || stop.stop_requested()) co_return std::unexpected(TunnelConnectResult::failed);
            std::erase_if(carriers, [](auto const& c) { return !c || (!c->usable() && c->drained()); });
            if (auto c = pick_existing(true, exclude)) { if (was_reused) *was_reused = true; co_return c; }
            if (active_carrier_count() >= cfg.max_connections) {
                if (auto c = pick_existing(false, exclude)) { if (was_reused) *was_reused = true; co_return c; }
                co_return std::unexpected(TunnelConnectResult::failed);
            }
            auto [lock_err, lock] = co_await net::OperationToken(corosio::timeout(starting_.scoped_lock(), deadline), stop);
            if (lock_err || stopped || stop.stop_requested() || Clock::now() >= deadline)
                co_return std::unexpected(Clock::now() >= deadline ? TunnelConnectResult::timeout : TunnelConnectResult::failed);
            if (auto c = pick_existing(true, exclude)) { if (was_reused) *was_reused = true; co_return c; }
            if (active_carrier_count() >= cfg.max_connections) {
                if (auto c = pick_existing(false, exclude)) { if (was_reused) *was_reused = true; co_return c; }
                co_return std::unexpected(TunnelConnectResult::failed);
            }
            auto carrier = std::make_shared<CarrierT>(env, cfg, direct);
            carrier->starting = true;
            struct StartGuard { CarrierT& c; bool committed = false; ~StartGuard() noexcept { c.starting = false; if (!committed) c.cancel(); } } start_guard{*carrier};
            carriers.push_back(carrier);
            carrier->lower.raw.lower = detour ? inner.through(carrier->state, env.context, *detour, false)
                : inner.create(carrier->state, env.context, false, direct ? env.direct_options : nullptr);
            if (!carrier->lower.raw.lower) co_return std::unexpected(TunnelConnectResult::failed);
            std::stop_callback cb(stop.get_token(), [carrier]() noexcept { carrier->cancel(); });
            auto connected = co_await carrier->lower.raw.lower->connect_domain(mux::sing::magic_domain, mux::sing::magic_port, deadline);
            if (connected != TunnelConnectResult::connected || stopped || stop.stop_requested())
                co_return std::unexpected(connected == TunnelConnectResult::connected ? TunnelConnectResult::failed : connected);
            auto sreq = mux::sing::encode_session_request({mux::sing::version_1, Traits::proto_id, cfg.padding});
            auto [ec, sent] = co_await corosio::timeout(timed_bool(carrier->lower.raw.send(sreq)), deadline);
            if (ec || !sent || stopped || stop.stop_requested())
                co_return std::unexpected(capy::is_timeout(ec) || Clock::now() >= deadline ? TunnelConnectResult::timeout : TunnelConnectResult::failed);
            carrier->starting = false; carrier->start_run(carrier, env.context); start_guard.committed = true;
            co_return carrier;
        }
    };

    template<class Traits>
    struct Profile {
        using WorkerT = Worker<Traits>;
        std::shared_ptr<TunnelFactory> inner;
        config::MultiplexConfig cfg;
        WorkerEpoch workers_epoch{};
        std::mutex mutex;
        std::vector<std::unique_ptr<WorkerT>> workers;
        Profile(std::shared_ptr<TunnelFactory> in, config::MultiplexConfig c) : inner(std::move(in)), cfg(c) {}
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
        using ProfileT = Profile<Traits>;
        using StreamT = typename Traits::Stream;
        using StreamId = typename Traits::StreamId;

        Session& session_;
        io::io_context& context_;
        ProfileT& profile_;
        WorkerT* worker_;
        bool relay_local_;
        std::stop_source stop_;
        std::shared_ptr<CarrierT> carrier_;
        StreamT stream_;
        mutable pro::proxy<TunnelFacade> fallback_;
        bool ready_ = false, resp_checked_ = false;
        std::vector<std::uint8_t> resp_accum_, early_rx_;
        std::size_t early_pos_ = 0;

        auto open_stream(bool udp, bool paddr, net::ProxyAddress dest, Clock::time_point deadline)
            -> capy::task<TunnelConnectResult> {
            if (ready_ || stop_.stop_requested() || session_.closed || !worker_ || worker_->stopped)
                co_return TunnelConnectResult::failed;
            auto sreq = mux::sing::encode_stream_request({udp, paddr, dest});
            if (!sreq) { cancel(); co_return TunnelConnectResult::failed; }
            CarrierT const* exclude = nullptr;
            for (int attempt = 0; attempt < 2; ++attempt) {
                bool reused = false;
                auto acquired = co_await worker_->acquire(stop_, deadline, &reused, exclude);
                if (!acquired || session_.closed || stop_.stop_requested())
                    co_return !acquired ? acquired.error() : TunnelConnectResult::failed;
                carrier_ = std::move(*acquired);
                std::optional<StreamId> sid;
                auto [open_ec] = co_await corosio::timeout(timed_open(carrier_->proto, sid), deadline);
                if (!open_ec && sid && !session_.closed && !stop_.stop_requested()) {
                    stream_ = StreamT(carrier_->proto, *sid);
                    auto [send_ec, sent] = co_await corosio::timeout(timed_bool(stream_.send(*sreq)), deadline);
                    if (!send_ec && sent && !session_.closed && !stop_.stop_requested()) {
                        ready_ = true; co_return TunnelConnectResult::connected;
                    }
                    stream_.cancel(); stream_ = {};
                    if (attempt == 0 && reused && !session_.closed && !stop_.stop_requested() && Clock::now() < deadline) {
                        if (!carrier_->usable()) carrier_->cancel();
                        exclude = carrier_.get(); carrier_.reset(); continue;
                    }
                    cancel();
                    co_return capy::is_timeout(send_ec) || Clock::now() >= deadline ? TunnelConnectResult::timeout : TunnelConnectResult::failed;
                }
                if (sid) carrier_->proto.release_stream(*sid);
                if (attempt == 0 && reused && !session_.closed && !stop_.stop_requested() && Clock::now() < deadline) {
                    if (!carrier_->usable()) carrier_->cancel();
                    exclude = carrier_.get(); carrier_.reset(); continue;
                }
                cancel();
                co_return capy::is_timeout(open_ec) || Clock::now() >= deadline ? TunnelConnectResult::timeout : TunnelConnectResult::failed;
            }
            co_return TunnelConnectResult::failed;
        }
    public:
        Tunnel(Session& s, io::io_context& ctx, ProfileT& p, WorkerT* w, bool rl)
            : session_(s), context_(ctx), profile_(p), worker_(w), relay_local_(rl) {}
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
            if (!worker_ || worker_->stopped) return false;
            try {
                fallback_ = worker_->detour
                    ? profile_.inner->through(session_, context_, *worker_->detour, relay_local_)
                    : profile_.inner->create(session_, context_, relay_local_,
                        worker_->direct ? worker_->env.direct_options : nullptr);
            } catch (...) { return false; }
            return static_cast<bool>(fallback_);
        }
        auto packet_transport() const noexcept -> net::PacketTransport {
            if (profile_.cfg.only_tcp) {
                if (ensure_fallback()) return fallback_->packet_transport();
                return {};
            }
            return {net::PacketTransportKind::framed, {net::AddressWire::socks, false, false}, false};
        }
        auto connect_packets(net::ProxyAddress const& peer, Clock::time_point dl) -> capy::task<TunnelConnectResult> {
            if (profile_.cfg.only_tcp) {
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
            if (early_pos_ < early_rx_.size()) {
                auto n = std::min(bytes.size(), early_rx_.size() - early_pos_);
                std::copy_n(early_rx_.data() + early_pos_, n, bytes.begin());
                early_pos_ += n;
                if (early_pos_ == early_rx_.size()) { early_rx_.clear(); early_pos_ = 0; }
                session_.touched = Clock::now();
                co_return n;
            }
            while (!resp_checked_) {
                std::array<std::uint8_t, 512> tmp{};
                auto r = co_await stream_.read(tmp);
                if (!r || *r == 0) { cancel(); co_return std::unexpected(std::format("{} response EOF", Traits::label)); }
                resp_accum_.insert(resp_accum_.end(), tmp.begin(), tmp.begin() + *r);
                auto decoded = mux::sing::decode_stream_response(resp_accum_);
                if (!decoded) { cancel(); co_return std::unexpected(decoded.error()); }
                if (!*decoded) {
                    if (resp_accum_.size() > 4096) {
                        cancel();
                        co_return std::unexpected(std::format("oversized {} response", Traits::label));
                    }
                    continue;
                }
                if ((*decoded)->first.status != mux::sing::status_success) {
                    auto msg = (*decoded)->first.message;
                    cancel();
                    co_return std::unexpected(msg.empty() ? std::format("remote {} error", Traits::label) : std::move(msg));
                }
                resp_checked_ = true;
                auto consumed = (*decoded)->second;
                if (consumed < resp_accum_.size()) {
                    auto avail = resp_accum_.size() - consumed;
                    auto n = std::min(bytes.size(), avail);
                    std::copy_n(resp_accum_.data() + consumed, n, bytes.begin());
                    if (n < avail) early_rx_.assign(resp_accum_.begin() + consumed + n, resp_accum_.end());
                    resp_accum_.clear();
                    session_.touched = Clock::now();
                    co_return n;
                }
                resp_accum_.clear();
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
            if (fallback_) co_return co_await fallback_->upload();
            if (!ready_ || stop_.stop_requested()) co_return false;
            co_return co_await net::stream_relay::upload(net::ByteRelayAdapter{
                session_.client, *this, [this] { session_.touched = Clock::now(); }, relay_local_, session_.traffic_delivery()});
        }
        auto download() -> capy::task<bool> {
            if (fallback_) co_return co_await fallback_->download();
            if (!ready_ || stop_.stop_requested()) co_return false;
            co_return co_await net::stream_relay::download(net::ByteRelayAdapter{
                session_.client, *this, [this] { session_.touched = Clock::now(); }, relay_local_, session_.traffic_delivery()});
        }
    };

    template<class Traits>
    auto make_pool_factory(TunnelFactory inner, config::MultiplexConfig cfg)
        -> std::expected<TunnelFactory, std::string> {
        using ProfileT = Profile<Traits>;
        using WorkerT = Worker<Traits>;
        using TunnelT = Tunnel<Traits>;

        auto profile = std::make_shared<ProfileT>(std::make_shared<TunnelFactory>(std::move(inner)), cfg);
        auto detour = profile->inner->detour;
        bool detour_direct = profile->inner->detour_direct;
        auto timeout_ms = profile->inner->timeout_ms;
        bool requires_direct = profile->inner->requires_direct_socket;
        bool dual_family = profile->inner->packet_dual_family;
        bool fixed_peer = profile->inner->packet_fixed_peer;

        TunnelFactory out{
            [profile](Session& session, io::io_context& context, bool local, TcpSocketOptions const*) -> pro::proxy<TunnelFacade> {
                auto* w = profile->find(context);
                return w ? pro::make_proxy<TunnelFacade, TunnelT>(session, context, *profile, w, local) : pro::proxy<TunnelFacade>{};
            },
            timeout_ms,
            [profile](Session& session, io::io_context& context, TunnelFactory const&, bool local) -> pro::proxy<TunnelFacade> {
                auto* w = profile->find(context);
                return w ? pro::make_proxy<TunnelFacade, TunnelT>(session, context, *profile, w, local) : pro::proxy<TunnelFacade>{};
            },
            detour, requires_direct, detour_direct};
        out.packet_dual_family = cfg.only_tcp ? dual_family : true;
        out.packet_fixed_peer = cfg.only_tcp ? fixed_peer : false;
        out.pinned_egress = profile->inner->pinned_egress;
        out.start_context = [profile](OutboundContext const& env, TunnelFactory const* d, bool dir) -> bool {
            if (profile->inner->start_context && !profile->inner->start_context(env, d, dir)) return false;
            std::lock_guard lock(profile->mutex);
            for (auto const& w : profile->workers) if (w && &w->env.context == &env.context) return false;
            auto slot = std::ranges::find_if(profile->workers, [](auto const& w) { return !w; });
            bool append = slot == profile->workers.end();
            if (append) profile->workers.reserve(profile->workers.size() + 1);
            auto w = std::make_unique<WorkerT>(env, *profile->inner, profile->cfg, d, dir);
            w->start_reaper();
            if (!append) *slot = std::move(w); else profile->workers.push_back(std::move(w));
            profile->workers_epoch.bump();
            return true;
        };
        out.stop_context = [profile](io::io_context& ctx) noexcept {
            WorkerT* w = nullptr;
            { std::lock_guard lock(profile->mutex); w = profile->find_locked(ctx); if (w) profile->workers_epoch.bump(); }
            if (w) w->stop();
            if (profile->inner->stop_context) profile->inner->stop_context(ctx);
        };
        out.reap_context = [profile](io::io_context& ctx) noexcept {
            if (auto* w = profile->find(ctx)) w->reap(Clock::time_point::max());
            if (profile->inner->reap_context) profile->inner->reap_context(ctx);
        };
        out.quiesced_context = [profile](io::io_context& ctx) noexcept -> bool {
            auto* w = profile->find(ctx);
            bool ok = !w || w->drained();
            if (profile->inner->quiesced_context) ok = ok && profile->inner->quiesced_context(ctx);
            return ok;
        };
        out.finish_context = [profile](io::io_context& ctx) noexcept {
            { std::lock_guard lock(profile->mutex);
              for (auto& w : profile->workers) if (w && &w->env.context == &ctx) { w.reset(); profile->workers_epoch.bump(); break; } }
            if (profile->inner->finish_context) profile->inner->finish_context(ctx);
        };
        return std::expected<TunnelFactory, std::string>(std::move(out));
    }
}
