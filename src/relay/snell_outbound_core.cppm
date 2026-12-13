// Shared Snell v4/v6 outbound relay, direct/pooled tunnel, worker cache, and factory builder.
module relay:snell_outbound_core;
import std;
import proxy.v4;
import config;
import snell.record;
import snell.async_record;
import snell.client_start;
import snell.client_pool;
import snell.packet;
import net.datagram_frame;
import net.stream_relay;
import net.tcp_fast_open_stream;
import net.unified_stream;
import capy;
import corosio;
import :snell_common;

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

        SnellProfileBase(std::string_view h, std::uint16_t p, typename Traits::Credential cred,
                         std::optional<std::size_t> b, std::uint32_t t, TcpSocketOptions o)
            : target{std::string(h), p, b}, owner(std::move(cred)), timeout(t), options(std::move(o)) {}
        ~SnellProfileBase() = default;
    };

    template<class Traits>
    class SnellRelayCore {
        using Socket = typename Traits::TransportSocket;
        using Profile = typename Traits::Profile;
        using Stream = typename Traits::Stream;
        using PacketState = typename Traits::PacketState;
        Session& session_;
        Socket& socket_;
        Profile const& profile_;
        bool local_;
        std::optional<Stream> stream_;
        PacketState packets_;
        net::DatagramDecoder packet_input_{net::DatagramFraming{}};
        std::vector<std::uint8_t> packet_output_;
        std::size_t packet_offset_ = 0;
        bool upload_started_ = false, download_started_ = false;
    public:
        SnellRelayCore(Session& session, Socket& socket, Profile const& profile, bool local)
            : session_(session), socket_(socket), profile_(profile), local_(local) {}
        auto cancel() noexcept -> void {
            if (stream_) stream_->cancel();
            else if (packets_.active()) packets_.cancel();
            else socket_.cancel();
        }
        auto start(corosio::endpoint destination, Clock::time_point deadline, std::string_view domain = {})
            -> capy::task<TunnelConnectResult> {
            if ((domain.empty() && !valid_destination(destination)) || Clock::now() >= deadline)
                co_return Clock::now() >= deadline ? TunnelConnectResult::timeout : TunnelConnectResult::failed;
            snell::Request request{5, {}, domain.empty() ? destination.address().to_string() : std::string(domain), destination.port()};
            auto writer = co_await profile_.owner.start(socket_, std::move(request), {}, deadline);
            if (session_.closed) { socket_.cancel(); co_return TunnelConnectResult::failed; }
            if (!writer) co_return writer.error() == snell::IoError::timeout ? TunnelConnectResult::timeout : TunnelConnectResult::failed;
            stream_.emplace(socket_, profile_.owner, std::move(*writer));
            co_return TunnelConnectResult::connected;
        }
        auto start_packets(Clock::time_point deadline) -> capy::task<TunnelConnectResult> {
            co_return co_await packets_.start(socket_, profile_, session_, deadline);
        }
        auto send(std::span<std::uint8_t const> data) -> capy::task<bool> {
            if (packets_.active()) {
                auto packet = snell_frame_to_packet(packet_input_, data, true);
                if (!packet) { cancel(); co_return false; }
                auto sent = co_await packets_.send(*packet, Clock::now() + 300s);
                if (sent) session_.touched = Clock::now();
                co_return sent;
            }
            if (!stream_) co_return false;
            auto ok = co_await stream_->send(data, Clock::now() + 300s);
            if (ok) session_.touched = Clock::now();
            co_return ok;
        }
        auto read(std::span<std::uint8_t> data) -> capy::task<std::expected<std::size_t, std::string>> {
            if (packets_.active()) {
                if (data.empty()) co_return std::unexpected(std::string("empty ") + Traits::kLabel + " packet output buffer");
                if (packet_offset_ == packet_output_.size()) {
                    auto packet = co_await packets_.receive(Clock::now() + 300s);
                    if (!packet) co_return std::unexpected(std::string(Traits::kLabel) + " packet read failed");
                    auto framed = snell_packet_to_frame(*packet, false);
                    if (!framed) { cancel(); co_return std::unexpected(framed.error()); }
                    packet_output_ = std::move(*framed);
                    packet_offset_ = 0;
                }
                auto n = std::min(data.size(), packet_output_.size() - packet_offset_);
                std::ranges::copy(std::span(packet_output_).subspan(packet_offset_, n), data.begin());
                packet_offset_ += n;
                session_.touched = Clock::now();
                co_return n;
            }
            if (!stream_) co_return std::unexpected(std::string(Traits::kLabel) + " stream not started");
            auto const read_timeout = stream_->reply_pending()
                ? std::chrono::milliseconds(profile_.timeout ? profile_.timeout : 10000u)
                : std::chrono::milliseconds(300000);
            auto value = co_await stream_->read(data, Clock::now() + read_timeout);
            if (!value) {
                auto const& remote = stream_->reply_error();
                if (remote && std::holds_alternative<snell::RemoteError>(*remote)) {
                    auto const& error = std::get<snell::RemoteError>(*remote);
                    co_return std::unexpected("Snell remote error " + std::to_string(error.code) + ": " + error.message);
                }
                co_return std::unexpected(std::string(Traits::kLabel) + " stream read failed");
            }
            if (*value) session_.touched = Clock::now();
            co_return *value;
        }
        auto close_output() -> capy::task<bool> {
            return !stream_ ? ([]() -> capy::task<bool> { co_return false; }())
                : stream_->close_output(Clock::now() + 300s);
        }
        auto upload() -> capy::task<bool> {
            if (upload_started_ || !stream_) co_return false;
            upload_started_ = true;
            co_return co_await net::stream_relay::upload(net::ByteRelayAdapter{
                session_.client, *this, [this] { session_.touched = Clock::now(); }, local_, session_.traffic_delivery()});
        }
        auto download() -> capy::task<bool> {
            if (download_started_ || !stream_) co_return false;
            download_started_ = true;
            co_return co_await net::stream_relay::download(net::ByteRelayAdapter{
                session_.client, *this, [this] { session_.touched = Clock::now(); }, local_, session_.traffic_delivery()});
        }
    };

    template<class Traits>
    class SnellDirectTunnelCore {
        using Socket = net::UnifiedStreamSocket;
        using Profile = typename Traits::Profile;
        SnellMode mode_;
        Session& session_;
        corosio::io_context& context_;
        Profile const& profile_;
        TcpSocketOptions options_;
        TunnelFactory const* detour_;
        DnsSlot dns_;
        std::unique_ptr<LowerConnector> lower_;
        std::unique_ptr<SnellLower> lower_stream_;
        std::unique_ptr<corosio::tcp_socket> tcp_;
        std::unique_ptr<net::FastOpenStream> fast_;
        Socket socket_;
        typename Traits::DirectTransport transport_;
        SnellRelayCore<Traits> relay_;
        std::stop_source stop_;
        bool local_, starting_ = false, connected_ = false;
    public:
        SnellDirectTunnelCore(SnellMode mode, Session& s, corosio::io_context& c, Profile const& p, bool local,
                              TcpSocketOptions options, TunnelFactory const* detour = nullptr)
            : mode_(mode), session_(s), context_(c), profile_(p), options_(std::move(options)), detour_(detour),
              transport_(socket_, p), relay_(s, transport_.socket(), p, local), local_(local) {}
        auto cancel() noexcept -> void {
            stop_.request_stop(); dns_.cancel(); relay_.cancel();
            if (lower_) lower_->cancel(); if (fast_) fast_->cancel(); if (tcp_) tcp_->cancel();
        }
        auto connect_until(corosio::endpoint target, Clock::time_point deadline) -> capy::task<TunnelConnectResult> { return start(target, deadline, false); }
        auto connect_domain(std::string_view domain, std::uint16_t port, Clock::time_point deadline) {
            return start(corosio::endpoint(corosio::ipv4_address{}, port), deadline, false, domain);
        }
        auto start(corosio::endpoint target, Clock::time_point deadline, bool packets, std::string_view domain = {})
            -> capy::task<TunnelConnectResult> {
            if (starting_ || connected_ || stop_.stop_requested() || session_.closed) co_return TunnelConnectResult::failed;
            if (Clock::now() >= deadline) co_return TunnelConnectResult::timeout;
            starting_ = true;
            struct Guard { SnellDirectTunnelCore& self; bool done = false; ~Guard() { self.starting_ = false; if (!done) self.cancel(); } } guard{*this};
            auto bound = co_await bind_snell_socket(mode_, session_, context_, profile_.target, options_, detour_,
                dns_, lower_, lower_stream_, tcp_, fast_, socket_, deadline);
            if (stop_.stop_requested() || session_.closed) co_return TunnelConnectResult::failed;
            if (bound != TunnelConnectResult::connected) co_return bound;
            TunnelConnectResult result = packets ? co_await relay_.start_packets(deadline) : co_await relay_.start(target, deadline, domain);
            if (stop_.stop_requested() || session_.closed) co_return TunnelConnectResult::failed;
            if (result != TunnelConnectResult::connected) co_return Clock::now() >= deadline ? TunnelConnectResult::timeout : result;
            connected_ = true; guard.done = true; co_return result;
        }
        auto send(std::span<std::uint8_t const> b) { return relay_.send(b); }
        auto read(std::span<std::uint8_t> b) { return relay_.read(b); }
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
        SnellMode mode_;
        Session state_;
        OutboundContext env_;
        Profile const& profile_;
        TcpSocketOptions options_;
        TunnelFactory const* detour_;
        DnsSlot dns_;
        std::unique_ptr<LowerConnector> lower_;
        std::unique_ptr<SnellLower> lower_stream_;
        std::unique_ptr<corosio::tcp_socket> tcp_;
        std::unique_ptr<net::FastOpenStream> fast_;
        Socket socket_;
        typename Traits::LazyTransport transport_;
        std::unique_ptr<Stream> stream_;
        std::optional<Reuse> reusable_;
        bool stopping_ = false, open_ = false;
    public:
        SnellNodeCore(SnellMode mode, OutboundContext const& env, Profile const& profile,
                      TcpSocketOptions options, TunnelFactory const* detour)
            : mode_(mode), state_(env.context), env_(env), profile_(profile), options_(std::move(options)), detour_(detour) {
            state_.dns = env.resolve_dns(); state_.local_dns = env.resolve_local_dns();
            state_.tunnel_factories = env.factories; state_.direct_tcp_options = env.direct_options;
        }
        ~SnellNodeCore() { cancel(); }
        [[nodiscard]] auto stopping() const noexcept -> bool { return stopping_; }
        [[nodiscard]] auto reusable() const noexcept -> bool { return !stopping_ && open_ && reusable_.has_value() && !stream_; }
        auto cancel() noexcept -> void {
            if (stopping_) return;
            stopping_ = true; dns_.cancel();
            if (stream_) stream_->cancel();
            reusable_.reset(); transport_.cancel();
            socket_.cancel(); if (lower_) lower_->cancel(); if (fast_) fast_->cancel(); if (tcp_) tcp_->cancel();
            state_.close();
        }
        auto connect(Clock::time_point deadline) -> capy::task<TunnelConnectResult> {
            if (stopping_ || Clock::now() >= deadline)
                co_return Clock::now() >= deadline ? TunnelConnectResult::timeout : TunnelConnectResult::failed;
            if (open_) co_return TunnelConnectResult::connected;
            auto bound = co_await bind_snell_socket(mode_, state_, env_.context, profile_.target, options_, detour_,
                dns_, lower_, lower_stream_, tcp_, fast_, socket_, deadline);
            if (stopping_ || state_.closed) co_return TunnelConnectResult::failed;
            if (bound != TunnelConnectResult::connected) co_return bound;
            transport_.bind(socket_, profile_);
            open_ = true;
            co_return TunnelConnectResult::connected;
        }
        auto start(corosio::endpoint target, Clock::time_point deadline, std::string_view domain = {})
            -> capy::task<TunnelConnectResult> {
            if (stopping_ || stream_ || (domain.empty() && !valid_destination(target))) co_return TunnelConnectResult::failed;
            auto connected = co_await connect(deadline);
            if (connected != TunnelConnectResult::connected) co_return connected;
            snell::Request request{5, {}, domain.empty() ? target.address().to_string() : std::string(domain), target.port()};
            auto& sock = transport_.socket();
            if (reusable_) {
                auto resumed = co_await Traits::resume_start(sock, profile_, std::move(*reusable_), std::move(request), deadline);
                reusable_.reset();
                if (stopping_) co_return TunnelConnectResult::failed;
                if (!resumed) co_return resumed.error() == snell::IoError::timeout ? TunnelConnectResult::timeout : TunnelConnectResult::failed;
                stream_ = Stream::resume(sock, profile_.owner, std::move(*resumed));
                if (!stream_) co_return TunnelConnectResult::failed;
            } else {
                auto writer = co_await profile_.owner.start(sock, std::move(request), {}, deadline);
                if (stopping_) co_return TunnelConnectResult::failed;
                if (!writer) co_return writer.error() == snell::IoError::timeout ? TunnelConnectResult::timeout : TunnelConnectResult::failed;
                stream_ = std::make_unique<Stream>(sock, profile_.owner, std::move(*writer));
            }
            co_return TunnelConnectResult::connected;
        }
        auto finish() -> bool {
            if (stopping_ || !stream_) return false;
            auto completed = stream_->finish();
            if (!completed) return false;
            stream_.reset();
            reusable_.emplace(std::move(*completed));
            return true;
        }
        auto stream() noexcept -> Stream* { return stream_.get(); }
    };

    template<class Traits>
    struct SnellOutboundWorker {
        using Profile = typename Traits::Profile;
        using Node = SnellNodeCore<Traits>;
        SnellMode mode;
        OutboundContext env;
        Profile const& profile;
        TcpSocketOptions options;
        TunnelFactory const* detour;
        snell::ClientPool<Node> pool;
        SnellOutboundWorker(SnellMode m, OutboundContext const& e, Profile const& p, TcpSocketOptions o, TunnelFactory const* d)
            : mode(m), env(e), profile(p), options(std::move(o)), detour(d), pool(e.context) {}
        auto create() -> std::unique_ptr<Node> { return std::make_unique<Node>(mode, env, profile, options, detour); }
    };

    template<class Profile>
    auto snell_slots(Profile& profile, SnellMode mode) noexcept -> auto& {
        if (mode == SnellMode::layered) return profile.layered;
        if (mode == SnellMode::fast_open) return profile.fast;
        return profile.physical;
    }

    template<class Traits>
    auto snell_find(typename Traits::Profile& profile, SnellMode mode, corosio::io_context& context) noexcept
        -> SnellOutboundWorker<Traits>* {
        for (auto const& worker : snell_slots(profile, mode))
            if (worker && &worker->env.context == &context) return worker.get();
        return nullptr;
    }

    template<class Traits>
    auto snell_find_cached(typename Traits::Profile& profile, SnellMode mode, corosio::io_context& context) noexcept
        -> SnellOutboundWorker<Traits>* {
        return cached_worker_ptr<SnellOutboundWorker<Traits>, SnellMode>(
            profile.workers_epoch, profile.mutex, &context, mode,
            [&]() noexcept { return snell_find<Traits>(profile, mode, context); });
    }

    template<class Traits>
    auto snell_initialize(typename Traits::Profile& profile, SnellMode mode, OutboundContext const& env,
                          TunnelFactory const* detour, bool direct) -> bool {
        std::lock_guard lock(profile.mutex);
        if (snell_find<Traits>(profile, mode, env.context) || (direct && !env.direct_options)) return false;
        auto& slots = snell_slots(profile, mode);
        auto slot = std::ranges::find_if(slots, [](auto const& value) { return !value; });
        bool append = slot == slots.end();
        if (append) slots.reserve(slots.size() + 1);
        auto worker = std::make_unique<SnellOutboundWorker<Traits>>(
            mode, env, profile, direct ? *env.direct_options : profile.options, detour);
        worker->pool.start();
        if (!append) *slot = std::move(worker); else slots.push_back(std::move(worker));
        profile.workers_epoch.bump();
        return true;
    }

    template<class Traits>
    auto snell_stop(typename Traits::Profile& profile, corosio::io_context& context) noexcept -> void {
        for (auto mode : {SnellMode::physical, SnellMode::layered, SnellMode::fast_open}) {
            SnellOutboundWorker<Traits>* worker = nullptr;
            { std::lock_guard lock(profile.mutex); worker = snell_find<Traits>(profile, mode, context); if (worker) profile.workers_epoch.bump(); }
            if (worker) worker->pool.stop();
        }
    }

    template<class Traits>
    auto snell_finish(typename Traits::Profile& profile, corosio::io_context& context) noexcept -> void {
        std::lock_guard lock(profile.mutex);
        for (auto mode : {SnellMode::physical, SnellMode::layered, SnellMode::fast_open})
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
        bool local_, starting_ = false, ready_ = false, finished_ = false, upload_started_ = false, download_started_ = false;
        std::stop_source stop_;
        std::optional<typename Pool::Lease> lease_;
        pro::proxy<TunnelFacade> packet_tunnel_;
    public:
        SnellPooledTunnelCore(Session& session, Worker& worker, bool local) : session_(session), worker_(worker), local_(local) {}
        ~SnellPooledTunnelCore() { cancel(); }
        auto cancel() noexcept -> void {
            stop_.request_stop();
            if (packet_tunnel_) packet_tunnel_->cancel();
            if (lease_ && !finished_) { auto node = lease_->hold(); finished_ = node->finish(); if (!finished_) node->cancel(); }
        }
        auto connect_domain(std::string_view d, std::uint16_t p, Clock::time_point dl) {
            return connect_until(corosio::endpoint(corosio::ipv4_address{}, p), dl, d);
        }
        auto connect_until(corosio::endpoint endpoint, Clock::time_point deadline, std::string_view domain = {})
            -> capy::task<TunnelConnectResult> {
            if (starting_ || ready_ || packet_tunnel_ || stop_.stop_requested() || session_.closed) co_return TunnelConnectResult::failed;
            if (Clock::now() >= deadline) co_return TunnelConnectResult::timeout;
            starting_ = true;
            struct Guard { SnellPooledTunnelCore& self; bool done = false; ~Guard() { self.starting_ = false; if (!done) self.cancel(); } } guard{*this};
            auto lease = worker_.pool.take([this] { return worker_.create(); });
            if (!lease) co_return TunnelConnectResult::failed;
            lease_.emplace(std::move(*lease));
            auto result = co_await lease_->node().start(endpoint, deadline, domain);
            if (stop_.stop_requested() || session_.closed || lease_->node().stopping()) co_return TunnelConnectResult::failed;
            if (result != TunnelConnectResult::connected) co_return result;
            ready_ = true; guard.done = true; co_return result;
        }
        auto connect_packets(Clock::time_point deadline) -> capy::task<TunnelConnectResult> {
            if (starting_ || ready_ || packet_tunnel_ || stop_.stop_requested() || session_.closed) co_return TunnelConnectResult::failed;
            starting_ = true;
            struct Guard { SnellPooledTunnelCore& self; bool done = false; ~Guard() { self.starting_ = false; if (!done) self.cancel(); } } guard{*this};
            packet_tunnel_ = pro::make_proxy<TunnelFacade, SnellDirectTunnelCore<Traits>>(
                worker_.mode, session_, worker_.env.context, worker_.profile, local_, worker_.options, worker_.detour);
            auto result = co_await packet_tunnel_->connect_packets(deadline);
            if (stop_.stop_requested() || session_.closed) co_return TunnelConnectResult::failed;
            if (result == TunnelConnectResult::connected) { ready_ = true; guard.done = true; }
            co_return result;
        }
        auto send(std::span<std::uint8_t const> data) -> capy::task<bool> {
            if (packet_tunnel_) co_return co_await packet_tunnel_->send(data);
            if (!ready_ || stop_.stop_requested()) co_return false;
            auto result = co_await lease_->node().stream()->send(data, Clock::now() + 300s);
            if (result) session_.touched = Clock::now();
            co_return result;
        }
        auto read(std::span<std::uint8_t> data) -> capy::task<std::expected<std::size_t, std::string>> {
            if (packet_tunnel_) co_return co_await packet_tunnel_->read(data);
            if (!ready_ || stop_.stop_requested()) co_return std::unexpected(std::string(Traits::kLabel) + " stream closed");
            auto* stream = lease_->node().stream();
            auto const read_timeout = stream->reply_pending()
                ? std::chrono::milliseconds(worker_.profile.timeout ? worker_.profile.timeout : 10000u)
                : std::chrono::milliseconds(300000);
            auto result = co_await stream->read(data, Clock::now() + read_timeout);
            if (!result) {
                auto const& remote = stream->reply_error();
                if (remote && std::holds_alternative<snell::RemoteError>(*remote)) {
                    auto const& error = std::get<snell::RemoteError>(*remote);
                    co_return std::unexpected("Snell remote error " + std::to_string(error.code) + ": " + error.message);
                }
                co_return std::unexpected(std::string(Traits::kLabel) + " stream read failed");
            }
            if (*result) session_.touched = Clock::now();
            co_return *result;
        }
        auto close_output() -> capy::task<bool> {
            if (packet_tunnel_) co_return co_await packet_tunnel_->close_output();
            if (!ready_ || stop_.stop_requested()) co_return false;
            co_return co_await lease_->node().stream()->close_output(Clock::now() + 300s);
        }
        auto relay_dir(bool up) -> capy::task<bool> {
            if (packet_tunnel_) co_return co_await (up ? packet_tunnel_->upload() : packet_tunnel_->download());
            auto& flag = up ? upload_started_ : download_started_;
            if (!ready_ || flag) co_return false;
            flag = true;
            net::ByteRelayAdapter adapter{session_.client, *this, [this] { session_.touched = Clock::now(); }, local_, session_.traffic_delivery()};
            co_return co_await (up ? net::stream_relay::upload(std::move(adapter)) : net::stream_relay::download(std::move(adapter)));
        }
        auto upload() -> capy::task<bool> { return relay_dir(true); }
        auto download() -> capy::task<bool> { return relay_dir(false); }
        auto packet_transport() const noexcept -> net::PacketTransport { return {net::PacketTransportKind::framed, {}, false}; }
    };

    template<class Traits>
    auto build_snell_outbound_factory(config::SnellOutbound const& cfg, std::unique_ptr<typename Traits::Profile> profile) -> TunnelFactory {
        bool const fast_open = cfg.tcp_fast_open.value_or(false);
        bool const reuse = cfg.reuse;
        auto* borrowed = profile.get();
        TunnelFactory factory{[profile = std::move(profile), fast_open, reuse](
            Session& s, corosio::io_context& c, bool local, TcpSocketOptions const* inherited) -> pro::proxy<TunnelFacade> {
            if (reuse) {
                if (auto w = snell_find_cached<Traits>(*profile, SnellMode::fast_open, c))
                    return pro::make_proxy<TunnelFacade, SnellPooledTunnelCore<Traits>>(s, *w, local);
                if (auto w = snell_find_cached<Traits>(*profile, SnellMode::physical, c))
                    return pro::make_proxy<TunnelFacade, SnellPooledTunnelCore<Traits>>(s, *w, local);
                return {};
            }
            auto mode = (inherited ? inherited->tcp_fast_open.value_or(false) : fast_open) ? SnellMode::fast_open : SnellMode::physical;
            return pro::make_proxy<TunnelFacade, SnellDirectTunnelCore<Traits>>(mode, s, c, *profile, local, inherited ? *inherited : profile->options);
        }, cfg.connect_timeout_ms, [borrowed, reuse](
            Session& s, corosio::io_context& c, TunnelFactory const& detour, bool local) -> pro::proxy<TunnelFacade> {
            if (reuse) {
                auto w = snell_find_cached<Traits>(*borrowed, SnellMode::layered, c);
                return w ? pro::make_proxy<TunnelFacade, SnellPooledTunnelCore<Traits>>(s, *w, local) : pro::proxy<TunnelFacade>{};
            }
            return pro::make_proxy<TunnelFacade, SnellDirectTunnelCore<Traits>>(SnellMode::layered, s, c, *borrowed, local, borrowed->options, &detour);
        }, std::nullopt, cfg.tcp_options.configured() || fast_open};
        factory.pinned_egress = PinnedEgress::from(cfg.tcp_options.binding);
        if (reuse) {
            factory.start_context = [borrowed, fast_open](OutboundContext const& env, TunnelFactory const* detour, bool direct) {
                auto fast = direct && env.direct_options ? env.direct_options->tcp_fast_open.value_or(false) : fast_open;
                return detour ? snell_initialize<Traits>(*borrowed, SnellMode::layered, env, detour, direct)
                    : snell_initialize<Traits>(*borrowed, fast ? SnellMode::fast_open : SnellMode::physical, env, nullptr, direct);
            };
            factory.stop_context = [borrowed](corosio::io_context& c) noexcept { snell_stop<Traits>(*borrowed, c); };
            factory.reap_context = [borrowed](corosio::io_context& c) noexcept {
                for (auto m : {SnellMode::physical, SnellMode::layered, SnellMode::fast_open}) {
                    SnellOutboundWorker<Traits>* w = nullptr;
                    { std::lock_guard lock(borrowed->mutex); w = snell_find<Traits>(*borrowed, m, c); }
                    if (w) w->pool.reap(Clock::time_point::max());
                }
            };
            factory.quiesced_context = [borrowed](corosio::io_context& c) noexcept {
                std::lock_guard lock(borrowed->mutex);
                return std::ranges::none_of(std::array{SnellMode::physical, SnellMode::layered, SnellMode::fast_open},
                    [&](auto m) { auto* w = snell_find<Traits>(*borrowed, m, c); return w && !w->pool.drained(); });
            };
            factory.finish_context = [borrowed](corosio::io_context& c) noexcept { snell_finish<Traits>(*borrowed, c); };
        }
        return factory;
    }
}
