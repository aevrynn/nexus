// Shared Snell v4/v6 outbound relay, direct/pooled tunnel, worker cache, and factory builder.
module relay:snell_outbound_core;
import std;
import utility;
import proxy.v4;
import config;
import snell.record;
import snell.async_record;
import snell.client_start;
import snell.client_pool;
import snell.packet;
import net.datagram_frame;
import net.stream_relay;
import :stream_dial;
import net.unified_stream;
import capy;
import corosio;
import :snell_common;
import :relay_pool;

namespace relay::snell_detail {
    template<class Traits> struct SnellOutboundWorker;

    template<class Traits>
    struct SnellProfileBase {
        using Worker = SnellOutboundWorker<Traits>;
        SnellDialTarget target;
        typename Traits::Owner owner;
        std::uint32_t timeout;
        TcpSocketOptions options;
        WorkerEpoch workers_epoch{};
        std::mutex mutex;
        std::vector<std::unique_ptr<Worker>> physical;
        std::vector<std::unique_ptr<Worker>> layered;
        std::vector<std::unique_ptr<Worker>> fast;

        SnellProfileBase(std::string_view h, std::uint16_t p, typename Traits::Credential&& cred,
                         std::optional<std::size_t> b, std::uint32_t t, TcpSocketOptions const& o)
            : target{std::string(h), p, b}, owner(std::move(cred)), timeout(t), options(o) {}
    };

    template<class Traits> class SnellPooledTunnelCore;

    template<class Result>
    struct StreamOperation {
        Session& session;
        std::optional<capy::task<Result>> task;
        auto await_ready() const noexcept -> bool { return !task || task->await_ready(); }
        template<class Context> auto await_suspend(std::coroutine_handle<> next, Context const* ctx) {
            return task->await_suspend(next, ctx);
        }
        auto await_resume() -> Result {
            if (!task) {
                if constexpr (std::same_as<Result, bool>) return false;
                else return std::unexpected(snell::IoError::state);
            }
            auto result = task->await_resume();
            if constexpr (std::same_as<Result, bool>) {
                if (result) session.touched = Clock::now();
            } else if (result && *result) session.touched = Clock::now();
            return result;
        }
    };

    // Stream storage stays with the transport or its pool lease. Both paths use
    // the same transfer loops, reply deadline and activity accounting.
    template<class Traits>
    class SnellStreamIO {
        Session& session_;
        typename Traits::Stream* stream_ = nullptr;
        SnellPooledTunnelCore<Traits>* pooled_;
        std::uint32_t timeout_;
        bool local_, upload_started_ = false, download_started_ = false;

        auto write(std::span<std::uint8_t const> bytes) {
            StreamOperation<bool> op{session_, {}};
            if (stream_) op.task.emplace(stream_->send(bytes, Clock::now() + 300s));
            return op;
        }
        auto receive(std::span<std::uint8_t> bytes) {
            StreamOperation<std::expected<std::size_t, snell::IoError>> op{session_, {}};
            if (stream_) {
                auto timeout = stream_->reply_pending() ? std::chrono::milliseconds(timeout_) : 300s;
                op.task.emplace(stream_->read(bytes, Clock::now() + timeout));
            }
            return op;
        }
        using Adapter = decltype(std::declval<Session&>().byte_relay(std::declval<SnellStreamIO&>(), false));
        struct Transfer : Adapter {
            // Claim a direction on first execution, so discarding an unstarted
            // task cannot block the next attempt.
            auto start_upload() const -> bool {
                return this->stream.stream_ && !std::exchange(this->stream.upload_started_, true);
            }
            auto start_download() const -> bool {
                return this->stream.stream_ && !std::exchange(this->stream.download_started_, true);
            }
            auto send_upload(std::span<std::uint8_t const> data) const { return this->stream.write(data); }
            auto receive(std::span<std::uint8_t> data) const { return this->stream.receive(data); }
        };
    public:
        SnellStreamIO(Session& session, bool local, std::uint32_t timeout, SnellPooledTunnelCore<Traits>* pooled = nullptr)
            : session_(session), pooled_(pooled), timeout_(timeout ? timeout : 10000u), local_(local) {}
        auto bind(typename Traits::Stream* stream) noexcept -> void { stream_ = stream; }
        auto cancel() noexcept -> void {
            if (pooled_) pooled_->cancel();
            else if (stream_) stream_->cancel();
        }
        auto send(std::span<std::uint8_t const> data) -> capy::task<bool> {
            co_return co_await write(data);
        }
        auto read(std::span<std::uint8_t> data) -> capy::task<std::expected<std::size_t, std::string>> {
            auto* stream = stream_;
            if (!stream) co_return std::unexpected(std::string(Traits::kLabel) + (pooled_ ? " stream closed" : " stream not started"));
            auto value = co_await receive(data);
            if (!value) {
                auto const& remote = stream->reply_error();
                if (auto* error = remote ? std::get_if<snell::RemoteError>(&*remote) : nullptr)
                    co_return std::unexpected("Snell remote error " + std::to_string(error->code) + ": " + error->message);
                co_return std::unexpected(std::string(Traits::kLabel) + " stream read failed");
            }
            co_return *value;
        }
        auto close_output() -> capy::task<bool> {
            return stream_ ? stream_->close_output(Clock::now() + 300s) : Session::unavailable_transfer();
        }
        auto upload() -> capy::task<bool> {
            return net::stream_relay::upload(Transfer{session_.byte_relay(*this, local_)});
        }
        auto download() -> capy::task<bool> {
            return net::stream_relay::download(Transfer{session_.byte_relay(*this, local_)});
        }
    };

    template<class Traits>
    class SnellDirectTunnelCore {
        using Socket = net::UnifiedStreamSocket;
        using Profile = typename Traits::Profile;
        StreamCarrier mode_;
        Session& session_;
        corosio::io_context& context_;
        Profile const& profile_;
        TcpSocketOptions const& options_;
        TunnelFactory const* detour_;
        StreamDial dial_;
        Socket socket_;
        typename Traits::DirectTransport transport_;
        SnellStreamIO<Traits> relay_;
        using Datagrams = typename Traits::PacketState;
        std::variant<std::monostate, typename Traits::Stream, Datagrams> channel_;
        bool stopped_ = false, starting_ = false, connected_ = false;

        auto send_packet(Datagrams& packets, std::span<std::uint8_t const> data) -> capy::task<bool> {
            auto packet = snell_frame_to_packet(data, true);
            if (!packet) { packets.cancel(); co_return false; }
            auto sent = co_await packets.send(*packet, Clock::now() + 300s);
            if (sent) session_.touched = Clock::now();
            co_return bool(sent);
        }
        auto read_packet(Datagrams& packets, std::span<std::uint8_t> data)
            -> capy::task<std::expected<std::size_t, std::string>> {
            if (data.empty()) co_return std::unexpected(std::string("empty ") + Traits::kLabel + " packet output buffer");
            if (packets.output.pending()) {
                session_.touched = Clock::now();
                co_return packets.output.drain(data);
            }
            auto packet = co_await packets.receive(Clock::now() + 300s);
            if (!packet) co_return std::unexpected(std::string(Traits::kLabel) + " packet read failed");
            auto result = packets.output.deliver(*packet, data);
            if (!result) packets.cancel();
            else session_.touched = Clock::now();
            co_return result;
        }
    public:
        SnellDirectTunnelCore(StreamCarrier mode, Session& s, corosio::io_context& c, Profile const& p, bool local,
                              TcpSocketOptions const& options, TunnelFactory const* detour = nullptr)
            : mode_(mode), session_(s), context_(c), profile_(p), options_(options), detour_(detour),
              transport_(socket_, p), relay_(s, local, p.timeout) {}
        auto cancel() noexcept -> void {
            if (std::exchange(stopped_, true)) return;
            if (!connected_) dial_.cancel();
            else if (auto* packets = std::get_if<Datagrams>(&channel_)) packets->cancel();
            else relay_.cancel();
        }
        auto connect_until(corosio::endpoint target, Clock::time_point deadline) -> capy::task<TunnelConnectResult> { return start(target, deadline, false); }
        auto connect_domain(std::string_view domain, std::uint16_t port, Clock::time_point deadline) {
            return start(corosio::endpoint(corosio::ipv4_address{}, port), deadline, false, domain);
        }
        auto start(corosio::endpoint target, Clock::time_point deadline, bool packets, std::string_view domain = {})
            -> capy::task<TunnelConnectResult> {
            if (starting_ || connected_ || stopped_ || session_.closed ||
                (!packets && domain.empty() && !valid_destination(target))) co_return TunnelConnectResult::failed;
            if (Clock::now() >= deadline) co_return TunnelConnectResult::timeout;
            starting_ = true;
            utility::scope_exit guard{[this]() noexcept { starting_ = false; if (!connected_) cancel(); }};
            auto const& peer = profile_.target;
            auto bound = co_await dial_.connect(session_, context_, mode_, peer.host, peer.port, peer.bootstrap,
                                                options_, detour_, deadline, &socket_);
            if (stopped_ || session_.closed) co_return TunnelConnectResult::failed;
            if (bound != TunnelConnectResult::connected) co_return bound;
            auto& socket = transport_.socket();
            if (packets) {
                auto connected = co_await profile_.owner.connect(socket, snell::Request{6, {}, 0}, {}, deadline);
                if (stopped_ || session_.closed) { socket.cancel(); co_return TunnelConnectResult::failed; }
                if (!connected) {
                    auto* error = std::get_if<snell::IoError>(&connected.error());
                    co_return (error && *error == snell::IoError::timeout) || Clock::now() >= deadline
                        ? TunnelConnectResult::timeout : TunnelConnectResult::failed;
                }
                if (!connected->early.empty()) {
                    socket.cancel();
                    co_return Clock::now() >= deadline ? TunnelConnectResult::timeout : TunnelConnectResult::failed;
                }
                channel_.template emplace<Datagrams>(socket, std::move(*connected));
            } else {
                if (Clock::now() >= deadline) co_return TunnelConnectResult::timeout;
                snell::Request request{5, domain.empty() ? target.address().to_string() : std::string(domain), target.port()};
                auto writer = co_await profile_.owner.start(socket, std::move(request), {}, deadline);
                if (stopped_ || session_.closed) { socket.cancel(); co_return TunnelConnectResult::failed; }
                if (!writer) co_return writer.error() == snell::IoError::timeout || Clock::now() >= deadline
                    ? TunnelConnectResult::timeout : TunnelConnectResult::failed;
                relay_.bind(&channel_.template emplace<typename Traits::Stream>(socket, profile_.owner, std::move(*writer)));
            }
            connected_ = true;
            co_return TunnelConnectResult::connected;
        }
        auto send(std::span<std::uint8_t const> b) {
            if (auto* packets = std::get_if<Datagrams>(&channel_)) return send_packet(*packets, b);
            return relay_.send(b);
        }
        auto read(std::span<std::uint8_t> b) {
            if (auto* packets = std::get_if<Datagrams>(&channel_)) return read_packet(*packets, b);
            return relay_.read(b);
        }
        auto close_output() { return relay_.close_output(); }
        auto upload() { return relay_.upload(); }
        auto download() { return relay_.download(); }
        auto packet_transport() const noexcept -> net::PacketTransport { return {net::PacketTransportKind::framed, {}, false}; }
        auto connect_packets(Clock::time_point deadline) -> capy::task<TunnelConnectResult> { return start({}, deadline, true); }
    };

    template<class Traits>
    class SnellNodeCore {
        using Socket = net::UnifiedStreamSocket;
        using Profile = typename Traits::Profile;
        using Stream = typename Traits::Stream;
        using Reuse = typename Traits::Reuse;
        StreamCarrier mode_;
        Session state_;
        corosio::io_context& context_;
        Profile const& profile_;
        TcpSocketOptions const& options_;
        TunnelFactory const* detour_;
        StreamDial dial_;
        Socket socket_;
        typename Traits::DirectTransport transport_;
        // The physical connection provides stable storage for one logical
        // stream or its authenticated reuse token, never both.
        typename Stream::Channel channel_;
        bool stopping_ = false;
    public:
        SnellNodeCore(StreamCarrier mode, OutboundContext const& env, Profile const& profile,
                      TcpSocketOptions const& options, TunnelFactory const* detour)
            : mode_(mode), state_(env.context), context_(env.context), profile_(profile), options_(options), detour_(detour), transport_(socket_, profile) {
            state_.dns = env.resolve_dns(); state_.local_dns = env.resolve_local_dns();
            state_.tunnel_factories = env.factories; state_.direct_tcp_options = env.direct_options;
        }
        ~SnellNodeCore() { cancel(); }
        [[nodiscard]] auto stopping() const noexcept -> bool { return stopping_; }
        [[nodiscard]] auto reusable() const noexcept -> bool { return !stopping_ && std::holds_alternative<Reuse>(channel_); }
        auto cancel() noexcept -> void {
            if (stopping_) return;
            stopping_ = true;
            if (auto* live = stream()) live->cancel();
            else {
                channel_.template emplace<std::monostate>();
                dial_.cancel();
            }
            state_.close();
        }
        auto start(corosio::endpoint target, Clock::time_point deadline, std::string_view domain = {})
            -> capy::task<TunnelConnectResult> {
            if (stopping_ || stream() || (domain.empty() && !valid_destination(target))) co_return TunnelConnectResult::failed;
            if (Clock::now() >= deadline) co_return TunnelConnectResult::timeout;
            if (!reusable()) {
                auto const& peer = profile_.target;
                auto bound = co_await dial_.connect(state_, context_, mode_, peer.host, peer.port, peer.bootstrap,
                                                    options_, detour_, deadline, &socket_);
                if (stopping_ || state_.closed) co_return TunnelConnectResult::failed;
                if (bound != TunnelConnectResult::connected) co_return bound;
            }
            snell::Request request{5, domain.empty() ? target.address().to_string() : std::string(domain), target.port()};
            auto& sock = transport_.socket();
            if (auto* token = std::get_if<Reuse>(&channel_)) {
                auto resumed = co_await Traits::resume_start(sock, profile_, std::move(*token), std::move(request), deadline);
                if (stopping_ || state_.closed) co_return TunnelConnectResult::failed;
                if (Clock::now() >= deadline) co_return TunnelConnectResult::timeout;
                if (!resumed) co_return resumed.error() == snell::IoError::timeout ? TunnelConnectResult::timeout : TunnelConnectResult::failed;
                if (!Stream::resume(channel_, sock, profile_.owner, std::move(*resumed)))
                    co_return TunnelConnectResult::failed;
            } else {
                auto writer = co_await profile_.owner.start(sock, std::move(request), {}, deadline);
                if (stopping_ || state_.closed) co_return TunnelConnectResult::failed;
                if (Clock::now() >= deadline) co_return TunnelConnectResult::timeout;
                if (!writer) co_return writer.error() == snell::IoError::timeout ? TunnelConnectResult::timeout : TunnelConnectResult::failed;
                channel_.template emplace<Stream>(sock, profile_.owner, std::move(*writer));
            }
            co_return TunnelConnectResult::connected;
        }
        auto finish() -> bool {
            auto* live = stream();
            if (stopping_ || !live) return false;
            auto completed = live->finish();
            if (!completed) return false;
            channel_.template emplace<Reuse>(std::move(*completed));
            return true;
        }
        auto stream() noexcept -> Stream* { return std::get_if<Stream>(&channel_); }
    };

    template<class Traits>
    struct SnellOutboundWorker {
        using Profile = typename Traits::Profile;
        using Node = SnellNodeCore<Traits>;
        StreamCarrier mode;
        OutboundContext env;
        Profile const& profile;
        TcpSocketOptions const& options;
        TunnelFactory const* detour;
        snell::ClientPool<Node> pool;
        SnellOutboundWorker(StreamCarrier m, OutboundContext const& e, Profile const& p, TcpSocketOptions const& o, TunnelFactory const* d,
                            StreamPolicy policy)
            : mode(m), env(e), profile(p), options(o), detour(d),
              pool(e.context, policy.idle_limit, std::chrono::milliseconds(policy.idle_ms)) {}
        auto create() -> std::shared_ptr<Node> { return std::make_shared<Node>(mode, env, profile, options, detour); }
    };

    template<class Profile>
    auto snell_slots(Profile& profile, StreamCarrier mode) noexcept -> auto& {
        if (mode == StreamCarrier::layered) return profile.layered;
        if (mode == StreamCarrier::fast_open) return profile.fast;
        return profile.physical;
    }

    template<class Traits>
    auto snell_find(typename Traits::Profile& profile, StreamCarrier mode, corosio::io_context& context) noexcept
        -> SnellOutboundWorker<Traits>* {
        for (auto const& worker : snell_slots(profile, mode))
            if (worker && &worker->env.context == &context) return worker.get();
        return nullptr;
    }

    template<class Traits>
    auto snell_find_cached(typename Traits::Profile& profile, StreamCarrier mode, corosio::io_context& context) noexcept
        -> SnellOutboundWorker<Traits>* {
        return cached_worker_ptr<SnellOutboundWorker<Traits>, StreamCarrier>(
            profile.workers_epoch, profile.mutex, &context, mode,
            [&]() noexcept { return snell_find<Traits>(profile, mode, context); });
    }

    template<class Traits>
    auto snell_initialize(typename Traits::Profile& profile, StreamCarrier mode, OutboundContext const& env,
                          TunnelFactory const* detour, bool direct, StreamPolicy policy) -> bool {
        std::lock_guard lock(profile.mutex);
        if (snell_find<Traits>(profile, mode, env.context) || (direct && !env.direct_options)) return false;
        auto& slots = snell_slots(profile, mode);
        auto worker = std::make_unique<SnellOutboundWorker<Traits>>(
            mode, env, profile, direct ? *env.direct_options : profile.options, detour, policy);
        start_profile_worker(slots, std::move(worker), [](auto& item) { item.pool.start(); });
        profile.workers_epoch.bump();
        return true;
    }

    template<class Traits>
    auto snell_stop(typename Traits::Profile& profile, corosio::io_context& context) noexcept -> void {
        for (auto mode : {StreamCarrier::physical, StreamCarrier::layered, StreamCarrier::fast_open}) {
            SnellOutboundWorker<Traits>* worker = nullptr;
            { std::lock_guard lock(profile.mutex); worker = snell_find<Traits>(profile, mode, context); if (worker) profile.workers_epoch.bump(); }
            if (worker) worker->pool.stop();
        }
    }

    template<class Traits>
    auto snell_finish(typename Traits::Profile& profile, corosio::io_context& context) noexcept -> void {
        std::lock_guard lock(profile.mutex);
        for (auto mode : {StreamCarrier::physical, StreamCarrier::layered, StreamCarrier::fast_open})
            for (auto& worker : snell_slots(profile, mode))
                if (worker && &worker->env.context == &context) {
                    if (!worker->pool.drained()) std::terminate();
                    worker.reset(); profile.workers_epoch.bump(); break;
                }
    }

    template<class Traits>
    class SnellPooledTunnelCore {
        using Worker = SnellOutboundWorker<Traits>;
        using Node = SnellNodeCore<Traits>;
        using Pool = snell::ClientPool<Node>;
        Session& session_;
        Worker& worker_;
        bool local_, starting_ = false, ready_ = false, stopped_ = false;
        std::optional<typename Pool::Lease> lease_;
        std::unique_ptr<SnellDirectTunnelCore<Traits>> packet_tunnel_;
        SnellStreamIO<Traits> relay_;
    public:
        SnellPooledTunnelCore(Session& session, Worker& worker, bool local)
            : session_(session), worker_(worker), local_(local), relay_(session, local, worker.profile.timeout, this) {}
        ~SnellPooledTunnelCore() { cancel(); }
        auto cancel() noexcept -> void {
            if (std::exchange(stopped_, true)) return;
            relay_.bind(nullptr);
            if (packet_tunnel_) return packet_tunnel_->cancel();
            if (lease_) { auto node = lease_->hold(); if (!node->finish()) node->cancel(); }
        }
        auto connect_domain(std::string_view d, std::uint16_t p, Clock::time_point dl) {
            return connect_until(corosio::endpoint(corosio::ipv4_address{}, p), dl, d);
        }
        auto connect_until(corosio::endpoint endpoint, Clock::time_point deadline, std::string_view domain = {})
            -> capy::task<TunnelConnectResult> {
            if (starting_ || ready_ || packet_tunnel_ || stopped_ || session_.closed) co_return TunnelConnectResult::failed;
            if (Clock::now() >= deadline) co_return TunnelConnectResult::timeout;
            starting_ = true;
            utility::scope_exit guard{[this]() noexcept { starting_ = false; if (!ready_) cancel(); }};
            // The moved-from lease need not live in the coroutine frame.
            if (auto lease = worker_.pool.take([this] { return worker_.create(); })) {
                lease_.emplace(std::move(*lease));
            } else co_return TunnelConnectResult::failed;
            auto result = co_await lease_->node().start(endpoint, deadline, domain);
            if (stopped_ || session_.closed || lease_->node().stopping()) co_return TunnelConnectResult::failed;
            ready_ = result == TunnelConnectResult::connected;
            if (ready_) relay_.bind(lease_->node().stream());
            co_return result;
        }
        auto connect_packets(Clock::time_point deadline) -> capy::task<TunnelConnectResult> {
            if (starting_ || ready_ || packet_tunnel_ || stopped_ || session_.closed) co_return TunnelConnectResult::failed;
            starting_ = true;
            utility::scope_exit guard{[this]() noexcept { starting_ = false; if (!ready_) cancel(); }};
            packet_tunnel_ = std::make_unique<SnellDirectTunnelCore<Traits>>(
                worker_.mode, session_, worker_.env.context, worker_.profile, local_, worker_.options, worker_.detour);
            auto result = co_await packet_tunnel_->connect_packets(deadline);
            if (stopped_ || session_.closed) co_return TunnelConnectResult::failed;
            ready_ = result == TunnelConnectResult::connected;
            co_return result;
        }
        auto send(std::span<std::uint8_t const> data) {
            return packet_tunnel_ ? packet_tunnel_->send(data) : relay_.send(data);
        }
        auto read(std::span<std::uint8_t> data) {
            return packet_tunnel_ ? packet_tunnel_->read(data) : relay_.read(data);
        }
        // A task can be obtained before cancellation but started after the
        // lease's stream has been retired. Resolve its pointer at first resume.
        auto close_output() -> capy::task<bool> { co_return co_await relay_.close_output(); }
        auto upload() { return relay_.upload(); }
        auto download() { return relay_.download(); }
        auto packet_transport() const noexcept -> net::PacketTransport { return {net::PacketTransportKind::framed, {}, false}; }
    };

    inline auto snell_carrier(bool fast_open, TcpSocketOptions const* inherited, bool layered) noexcept -> StreamCarrier {
        static_assert(std::to_underlying(StreamCarrier::physical) == carrier(false, false) &&
                      std::to_underlying(StreamCarrier::fast_open) == carrier(false, true) &&
                      std::to_underlying(StreamCarrier::layered) == carrier(true, false));
        auto fast = inherited ? inherited->tcp_fast_open.value_or(false) : fast_open;
        return static_cast<StreamCarrier>(carrier(layered, fast));
    }

    template<class Traits>
    auto build_snell_outbound_factory(Options const& cfg, StreamPolicy policy, TcpSocketOptions const& tcp, std::unique_ptr<typename Traits::Profile> profile) -> TunnelFactory {
        bool const fast_open = cfg.fast_open;
        bool const reuse = policy.idle_limit != 0;
        auto* borrowed = profile.get();
        TunnelFactory factory{[profile = std::move(profile), fast_open, reuse](
            Session& s, corosio::io_context& c, bool local, TcpSocketOptions const* inherited) -> pro::proxy<TunnelFacade> {
            auto mode = snell_carrier(fast_open, inherited, false);
            if (reuse) {
                auto w = snell_find_cached<Traits>(*profile, mode, c);
                return w ? pro::make_proxy<TunnelFacade, SnellPooledTunnelCore<Traits>>(s, *w, local) : pro::proxy<TunnelFacade>{};
            }
            return pro::make_proxy<TunnelFacade, SnellDirectTunnelCore<Traits>>(mode, s, c, *profile, local, inherited ? *inherited : profile->options);
        }, cfg.timeout_ms, [borrowed, reuse](
            Session& s, corosio::io_context& c, TunnelFactory const& detour, bool local) -> pro::proxy<TunnelFacade> {
            if (reuse) {
                auto w = snell_find_cached<Traits>(*borrowed, StreamCarrier::layered, c);
                return w ? pro::make_proxy<TunnelFacade, SnellPooledTunnelCore<Traits>>(s, *w, local) : pro::proxy<TunnelFacade>{};
            }
            return pro::make_proxy<TunnelFacade, SnellDirectTunnelCore<Traits>>(StreamCarrier::layered, s, c, *borrowed, local, borrowed->options, &detour);
        }, std::nullopt, tcp.configured() || fast_open};
        factory.pinned_egress = PinnedEgress::from(tcp.binding);
        if (reuse) {
            factory.start_context = [borrowed, fast_open, policy](OutboundContext const& env, TunnelFactory const* detour, bool direct) {
                auto mode = snell_carrier(fast_open, direct ? env.direct_options : nullptr, detour != nullptr);
                return snell_initialize<Traits>(*borrowed, mode, env, detour, direct, policy);
            };
            factory.stop_context = [borrowed](corosio::io_context& c) noexcept { snell_stop<Traits>(*borrowed, c); };
            factory.reap_context = [borrowed](corosio::io_context& c, ReclaimReason reason) noexcept {
                for (auto m : {StreamCarrier::physical, StreamCarrier::layered, StreamCarrier::fast_open}) {
                    SnellOutboundWorker<Traits>* w = nullptr;
                    { std::lock_guard lock(borrowed->mutex); w = snell_find<Traits>(*borrowed, m, c); }
                    if (!w) continue;
                    if (reason == ReclaimReason::network) w->pool.reset_network();
                    else w->pool.reap(Clock::time_point::max());
                }
            };
            factory.quiesced_context = [borrowed](corosio::io_context& c) noexcept {
                std::lock_guard lock(borrowed->mutex);
                return std::ranges::none_of(std::array{StreamCarrier::physical, StreamCarrier::layered, StreamCarrier::fast_open},
                    [&](auto m) { auto* w = snell_find<Traits>(*borrowed, m, c); return w && !w->pool.drained(); });
            };
            factory.finish_context = [borrowed](corosio::io_context& c) noexcept { snell_finish<Traits>(*borrowed, c); };
        }
        return factory;
    }
}
