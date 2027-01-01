export module tls.connector;
import std;
import functional;
import tls.corosio_client;
import tls.client_handshake_io;
import tls.corosio_application;
import tls.encrypted_extensions;
import net.stream_relay;
import net.tcp_connect;
import net.connect_stage;
import net.tcp_fast_open_stream;
import net.unified_stream;
import net.finalmask_tcp;
import platform.wall_clock;
import quic.ech_config;
import capy;
import corosio;

export namespace tls::detail {
    using ConnectResult = net::ConnectResult;
    using ConnectClock=std::chrono::steady_clock;

    // Reserve time for later addresses. An established stream keeps the original TLS deadline.
    inline auto dial_deadline(ConnectClock::time_point deadline, std::size_t remaining) noexcept
        -> ConnectClock::time_point {
        if (remaining <= 1 || deadline == ConnectClock::time_point::max()) return deadline;
        auto now = ConnectClock::now();
        return now >= deadline ? deadline : now + (deadline - now) / static_cast<ConnectClock::rep>(remaining);
    }
    using Handshake = std::expected<ClientHandshakeIo, std::string>;

    struct HandshakeTime {
        std::uint64_t now, end;
        std::int64_t verification;

        static auto current(ConnectClock::time_point deadline) -> std::expected<HandshakeTime, ConnectResult> {
            using namespace std::chrono;
            auto const now = duration_cast<milliseconds>(ConnectClock::now().time_since_epoch()).count();
            auto const end = duration_cast<milliseconds>(deadline.time_since_epoch()).count();
            auto const seconds = platform::calibrated_wall_seconds();
            if (seconds < 0) return std::unexpected(ConnectResult::failed);
            if (now < 0 || end <= now) return std::unexpected(ConnectResult::timeout);
            return HandshakeTime{static_cast<std::uint64_t>(now), static_cast<std::uint64_t>(end), seconds};
        }

        auto begin(this HandshakeTime const& self, auto const& profile, corosio::endpoint const* ep,
                   quic::EchConfig const* ech) -> Handshake {
            std::array<std::uint8_t, 19> peer{};
            if (ep) {
                peer[0] = ep->is_v4() ? 4 : 6;
                peer[1] = static_cast<std::uint8_t>(ep->port() >> 8);
                peer[2] = static_cast<std::uint8_t>(ep->port());
                if (ep->is_v4()) std::ranges::copy(ep->address().to_v4().to_bytes(), peer.begin() + 3);
                else std::ranges::copy(ep->address().to_v6().to_bytes(), peer.begin() + 3);
            }
            using Target = std::span<std::uint8_t const>;
            return profile.handshake(self.now, self.end, self.verification, ep ? Target(peer) : Target{}, ech);
        }
    };
    // DoT and DoH already have a concrete upstream. No resolve operation or
    // transient vector is needed, even for the delayed Fast Open handshake.
    struct FixedPeer {
        corosio::endpoint endpoint;
        auto cancel() noexcept -> void {}
    };

    template<class Resolver>
    struct Resolution {
        using Result = std::remove_cvref_t<decltype(std::declval<Resolver&>()(ConnectClock::time_point{}).await_resume())>;
        std::optional<Result> answer;
    };
    template<> struct Resolution<FixedPeer> {};

    // Resolver owns a cancellable query slot and returns all node candidates
    // under this one deadline. Protocol authentication starts after TLS.
    template<class Resolver,class Profile>
    class PhysicalConnector {
        corosio::io_context& context_;
        Resolver resolver_;
        Profile const& profile_;
        platform::TcpSocketOptions const& options_;
        std::unique_ptr<OwnedClient> owner_;
        bool starting_=false,canceled_=false;
    public:
        using Socket=corosio::tcp_socket;
        PhysicalConnector(corosio::io_context& context,Resolver resolver,Profile const& profile,platform::TcpSocketOptions const& options)
            : context_(context),resolver_(std::move(resolver)),profile_(profile),options_(options) {}
        PhysicalConnector(PhysicalConnector const&)=delete;
        auto operator=(PhysicalConnector const&) -> PhysicalConnector& = delete;
        auto cancel() noexcept -> void { canceled_=true; resolver_.cancel(); if (owner_) owner_->cancel(); }
        auto application() noexcept -> ApplicationConnection<corosio::tcp_socket>* {
            return owner_ && owner_->client() ? owner_->client()->application() : nullptr;
        }
        auto negotiated() const noexcept -> EncryptedExtensions const* {
            return owner_ && owner_->client() ? owner_->client()->negotiated() : nullptr;
        }
        auto start(ConnectClock::time_point deadline,quic::EchConfig const* ech=nullptr) -> capy::task<ConnectResult> {
            if (starting_ || owner_ || canceled_) co_return ConnectResult::failed;
            if (ConnectClock::now()>=deadline) co_return ConnectResult::timeout;
            starting_=true;
            struct Guard { PhysicalConnector& owner; bool done=false; ~Guard() { owner.starting_=false; if (!done) owner.cancel(); } } guard{*this};
            Resolution<Resolver> resolved;
            std::span<corosio::endpoint const> candidates;
            if constexpr (std::same_as<Resolver, FixedPeer>) {
                candidates = {&resolver_.endpoint, 1};
            } else {
                auto& result = resolved.answer.emplace(co_await resolver_(deadline));
                if (canceled_) co_return ConnectResult::failed;
                if (!result || result->empty())
                    co_return ConnectClock::now()>=deadline ? ConnectResult::timeout : ConnectResult::retryable;
                candidates=*result;
            }
            for (auto const& endpoint:candidates) {
                if (!endpoint.port() || endpoint.address().is_unspecified()) continue;
                if (canceled_) co_return ConnectResult::failed;
                auto time = HandshakeTime::current(deadline);
                if (!time) co_return time.error();
                auto handshake = time->begin(profile_, &endpoint, ech);
                if (!handshake) co_return ConnectResult::failed;
                owner_=std::make_unique<OwnedClient>(context_,std::move(*handshake));
                auto* interfaces=options_.binding.network ? &options_ : nullptr;
                if (!interfaces && options_.configured()) {
                    auto* socket=owner_->unconnected_socket();
                    if (!socket || (options_.binding.protect_path.empty() ? net::prepare_tcp_socket(*socket,endpoint,options_,deadline) :
                        co_await net::prepare_protected_tcp(*socket,endpoint,options_,deadline))) co_return ConnectResult::failed;
                }
                auto connected=co_await owner_->start(endpoint,interfaces);
                if (canceled_) co_return ConnectResult::failed;
                if (connected) {
                    if constexpr (requires {resolver_.connected(endpoint);}) resolver_.connected(endpoint);
                    guard.done=true;
                    co_return ConnectResult::connected;
                }
                if (connected.error()==AsyncHandshakeError::socket_policy) co_return ConnectResult::failed;
                auto timeout=connected.error()==AsyncHandshakeError::timeout || ConnectClock::now()>=deadline;
                owner_.reset();
                if (timeout) co_return ConnectResult::timeout;
            }
            co_return ConnectResult::retryable;
        }
    };
    // The TLS ClientHello is the first write on the delayed physical stream.
    // FastOpenStream retries only candidates on which no bytes were accepted;
    // after any TLS failure the caller must not replay the handshake elsewhere.
    template<class Resolver,class Profile>
    class FastOpenPhysicalConnector {
        corosio::io_context& context_;
        Resolver resolver_;
        Profile const& profile_;
        platform::TcpSocketOptions const& options_;
        std::unique_ptr<net::FastOpenStream> lower_;
    public:
        using Socket=FastOpenSocket;
    private:
        std::unique_ptr<Socket> socket_;
        std::unique_ptr<ClientConnection<Socket>> owner_;
        bool starting_=false,canceled_=false;
    public:
        FastOpenPhysicalConnector(corosio::io_context& context,Resolver resolver,Profile const& profile,
            platform::TcpSocketOptions const& options)
            :context_(context),resolver_(std::move(resolver)),profile_(profile),options_(options) {}
        FastOpenPhysicalConnector(FastOpenPhysicalConnector const&)=delete;
        auto operator=(FastOpenPhysicalConnector const&) -> FastOpenPhysicalConnector& = delete;
        auto cancel() noexcept -> void { canceled_=true;resolver_.cancel();if(owner_)owner_->cancel();if(lower_)lower_->cancel(); }
        auto client() noexcept -> ClientConnection<Socket>* { return owner_.get(); }
        auto socket() noexcept -> Socket* { return owner_ && owner_->application() ? socket_.get() : nullptr; }
        auto application() noexcept -> ApplicationConnection<Socket>* { return owner_ ? owner_->application() : nullptr; }
        auto negotiated() const noexcept -> EncryptedExtensions const* { return owner_ ? owner_->negotiated() : nullptr; }
        auto start(ConnectClock::time_point deadline,quic::EchConfig const* ech=nullptr) -> capy::task<ConnectResult> {
            if(starting_ || owner_ || canceled_)co_return ConnectResult::failed;
            if(ConnectClock::now()>=deadline)co_return ConnectResult::timeout;
            starting_=true;
            struct Guard {FastOpenPhysicalConnector& owner;bool done=false;~Guard(){owner.starting_=false;if(!done)owner.cancel();}} guard{*this};
            Resolution<Resolver> resolved;
            if constexpr (!std::same_as<Resolver, FixedPeer>) {
                auto& endpoints = resolved.answer.emplace(co_await resolver_(deadline));
                if (canceled_) co_return ConnectResult::failed;
                if (!endpoints || endpoints->empty())
                    co_return ConnectClock::now()>=deadline ? ConnectResult::timeout : ConnectResult::retryable;
            }
            auto time = HandshakeTime::current(deadline);
            if (!time) co_return time.error();
            auto handshake = time->begin(profile_, nullptr, ech);
            if (!handshake) co_return ConnectResult::failed;
            if constexpr (std::same_as<Resolver, FixedPeer>)
                lower_=std::make_unique<net::FastOpenStream>(context_,resolver_.endpoint,deadline,options_);
            else
                lower_=std::make_unique<net::FastOpenStream>(context_,std::move(**resolved.answer),deadline,options_);
            socket_=std::make_unique<Socket>(*lower_);
            owner_=std::make_unique<ClientConnection<Socket>>(*socket_,std::move(*handshake));
            auto ready=co_await owner_->start();
            if(canceled_)co_return ConnectResult::failed;
            if(!ready)co_return ready.error()==AsyncHandshakeError::timeout || ConnectClock::now()>=deadline ?
                ConnectResult::timeout : ConnectResult::failed;
            if constexpr (requires {resolver_.connected(lower_->remote_endpoint());})
                resolver_.connected(lower_->remote_endpoint());
            guard.done=true;co_return ConnectResult::connected;
        }
    };
    // Dial owns candidate selection and retries. Sharing its stream type
    // keeps TLS record I/O independent of the resolver and dialing strategy.
    template<class Dial,class Profile>
    class LayerConnector {
    public:
        using Socket = net::ByteStreamAdapter<decltype(Dial::stream)>;
    private:
        Dial dial_;
        Socket socket_;
        Profile const& profile_;
        std::unique_ptr<ClientConnection<Socket>> owner_;
        bool starting_=false,canceled_=false;
    public:
        template<class... Args>
        LayerConnector(Profile const& profile,Args&&... args)
            : dial_(std::forward<Args>(args)...),socket_(dial_.stream),profile_(profile) {}
        LayerConnector(LayerConnector const&)=delete;
        auto operator=(LayerConnector const&) -> LayerConnector& = delete;
        auto cancel() noexcept -> void { canceled_=true; if (owner_) owner_->cancel(); dial_.cancel(); }
        auto application() noexcept -> ApplicationConnection<Socket>* { return owner_ ? owner_->application() : nullptr; }
        auto negotiated() const noexcept -> EncryptedExtensions const* {return owner_ ? owner_->negotiated() : nullptr;}
        auto start(ConnectClock::time_point deadline,quic::EchConfig const* ech=nullptr) -> capy::task<ConnectResult> {
            if (starting_ || owner_ || canceled_) co_return ConnectResult::failed;
            if (ConnectClock::now()>=deadline) co_return ConnectResult::timeout;
            starting_=true;
            struct Guard { LayerConnector& owner; bool done=false; ~Guard() { owner.starting_=false; if (!done) owner.cancel(); } } guard{*this};
            typename Dial::Candidates candidates;
            for (;;) {
                auto connected=co_await dial_.connect(deadline,candidates);
                if (connected!=ConnectResult::connected || canceled_) co_return canceled_ ? ConnectResult::failed : connected;
                auto time = HandshakeTime::current(deadline);
                if (!time) co_return time.error();
                auto handshake = time->begin(profile_, nullptr, ech);
                if (!handshake) co_return ConnectResult::failed;
                owner_=std::make_unique<ClientConnection<Socket>>(socket_,std::move(*handshake));
                auto ready=co_await owner_->start();
                if (canceled_) co_return ConnectResult::failed;
                if (ready) { guard.done=true; co_return ConnectResult::connected; }
                auto timeout=ready.error()==AsyncHandshakeError::timeout || ConnectClock::now()>=deadline;
                owner_.reset();
                if (timeout) co_return ConnectResult::timeout;
                if (!dial_.retry()) co_return ConnectResult::failed;
            }
        }
    };

    using TransportMode = net::StreamCarrier;

    using EchRetry = functional::move_only_function<std::optional<quic::EchConfig>(std::span<std::uint8_t const>)>;

    // Only the startup frame borrows these operations. The nonmovable connector
    // owns the active resolver or lower link through cancellation and drain.
    struct Dial {
        using Time = ConnectClock::time_point;
        using Addresses = std::optional<std::vector<corosio::endpoint>>;
        void* source;
        void (*cancel)(void*) noexcept;
        Handshake (*handshake)(void*, HandshakeTime const&, corosio::endpoint const*, quic::EchConfig const*);
        std::span<net::finalmask::TcpMaskEntry const> mask{};
        net::ConnectStage* progress{};
        corosio::endpoint const* (*fixed)(void*){};
        capy::task<Addresses> (*resolve)(void*, Time){};
        void (*connected)(void*, corosio::endpoint const&) noexcept {};
        void (*bind)(void*, net::UnifiedStreamSocket&){};
        capy::task<ConnectResult> (*connect)(void*, Time, net::DialCandidates&){};
        bool (*retry)(void*) noexcept {};

        auto stage(this Dial const& self, net::ConnectStage value) noexcept -> void {
            if (self.progress) *self.progress = value;
        }
    };

    class UnifiedTransport {
        TransportMode mode_;
        corosio::io_context& context_;
        platform::TcpSocketOptions options_;
        std::optional<corosio::tcp_socket> tcp_;
        std::unique_ptr<net::FastOpenStream> fast_;
        net::UnifiedStreamSocket inner_socket_, socket_;
        std::unique_ptr<net::finalmask::TcpMaskStream<net::UnifiedStreamSocket>> tcp_mask_;
        std::unique_ptr<ClientConnection<net::UnifiedStreamSocket>> owner_;
        bool starting_=false,canceled_=false;

        auto reset_physical() noexcept -> void {
            owner_.reset();
            socket_.reset();
            tcp_mask_.reset();
            inner_socket_.reset();
            fast_.reset();
            tcp_.reset();
        }
        auto bind_transport(Dial const& dial) -> void {
            auto& target = dial.mask.empty() ? socket_ : inner_socket_;
            if (tcp_) target.bind(*tcp_);
            else if (fast_) target.bind(*fast_);
            else dial.bind(dial.source, target);
            if (dial.mask.empty()) return;
            tcp_mask_ = std::make_unique<net::finalmask::TcpMaskStream<net::UnifiedStreamSocket>>(target, dial.mask);
            socket_.bind(*tcp_mask_);
        }
    public:
        using Socket = net::UnifiedStreamSocket;
        UnifiedTransport(TransportMode mode, corosio::io_context& context, platform::TcpSocketOptions&& options = {})
            : mode_(mode), context_(context), options_(std::move(options)) {}
        auto cancel(auto* resolver) noexcept -> void {
            canceled_ = true;
            if (resolver) resolver->cancel();
            if (owner_) owner_->cancel();
            socket_.cancel();
            if (tcp_mask_) tcp_mask_->cancel();
            if (tcp_) tcp_->cancel();
            if (fast_) fast_->cancel();
        }
        auto socket() noexcept -> Socket* { return owner_ && owner_->application() ? &socket_ : nullptr; }
        auto application() noexcept -> ApplicationConnection<Socket>* { return owner_ ? owner_->application() : nullptr; }
        auto negotiated() const noexcept -> EncryptedExtensions const* { return owner_ ? owner_->negotiated() : nullptr; }
        auto start(Dial dial, ConnectClock::time_point deadline, quic::EchConfig const* ech, EchRetry on_ech_retry)
            -> capy::task<ConnectResult> {
            if (starting_ || owner_ || canceled_) co_return ConnectResult::failed;
            if (ConnectClock::now()>=deadline) co_return ConnectResult::timeout;
            starting_=true;
            struct Guard {
                UnifiedTransport& owner;
                Dial const& dial;
                bool done = false;
                ~Guard() { owner.starting_ = false; if (!done) dial.cancel(dial.source); }
            } guard{*this, dial};
            quic::EchConfig const* active_ech=ech;
            std::optional<quic::EchConfig> retry_ech;
            bool ech_retried=false;
            auto pick_ech_retry=[&](std::span<std::uint8_t const> wire) -> quic::EchConfig const* {
                if (ech_retried || !active_ech || wire.empty() || ConnectClock::now()>=deadline) return nullptr;
                ech_retried=true;
                if (on_ech_retry) { retry_ech=on_ech_retry(wire); return retry_ech ? &*retry_ech : nullptr; }
                auto parsed=quic::select_ech_config(wire);
                if (!parsed) return nullptr;
                retry_ech.emplace(std::move(*parsed));
                return &*retry_ech;
            };
            // The mutually exclusive paths share one owned address list.
            net::DialCandidates addresses;
            std::span<corosio::endpoint const> candidates;
            if (mode_ == TransportMode::layered) bind_transport(dial);
            else if (auto* ep = dial.fixed ? dial.fixed(dial.source) : nullptr) candidates = {ep, 1};
            else {
                dial.stage(net::ConnectStage::bootstrap);
                auto resolved = co_await dial.resolve(dial.source, deadline);
                if (canceled_) co_return ConnectResult::failed;
                if (!resolved || resolved->empty())
                    co_return ConnectClock::now() >= deadline ? ConnectResult::timeout : ConnectResult::retryable;
                addresses.endpoints = std::move(*resolved);
                candidates = addresses.endpoints;
            }
            if (mode_ == TransportMode::fast_open) dial.stage(net::ConnectStage::fast_open);
            for (;;) {
                corosio::endpoint const* ep = nullptr;
                if (mode_ == TransportMode::layered) {
                    auto connected = co_await dial.connect(dial.source, deadline, addresses);
                    if (canceled_) co_return ConnectResult::failed;
                    if (connected != ConnectResult::connected) co_return connected;
                    dial.stage(net::ConnectStage::tls);
                } else if (mode_ == TransportMode::physical) {
                    while (!candidates.empty() && (!candidates.front().port() || candidates.front().address().is_unspecified()))
                        candidates = candidates.subspan(1);
                    if (candidates.empty()) co_return ConnectResult::retryable;
                    if (canceled_) co_return ConnectResult::failed;
                    ep = &candidates.front();
                }
                auto const until = ep ? dial_deadline(deadline, candidates.size()) : deadline;
                auto time = HandshakeTime::current(deadline);
                if (!time) co_return time.error();
                auto hs = dial.handshake(dial.source, *time, ep, active_ech);
                if (!hs) co_return ConnectResult::failed;
                if (ep) {
                    tcp_.emplace(context_);
                    bool prep_failed = false;
                    std::error_code error;
                    if (options_.binding.network) {
                        dial.stage(net::ConnectStage::tcp_network);
                        auto task = net::connect_tcp_endpoints(*tcp_, candidates.first(1), options_, prep_failed, until);
                        auto result = co_await corosio::timeout(std::move(task), until);
                        error = std::get<0>(result);
                    } else {
                        dial.stage(net::ConnectStage::tcp_prepare);
                        if (options_.configured() && (options_.binding.protect_path.empty()
                                ? net::prepare_tcp_socket(*tcp_, *ep, options_, until)
                                : co_await net::prepare_protected_tcp(*tcp_, *ep, options_, until))) {
                            tcp_.reset();
                            co_return ConnectResult::failed;
                        }
                        dial.stage(net::ConnectStage::tcp);
                        auto [ec] = co_await corosio::timeout(tcp_->connect(*ep), until);
                        error = ec;
                    }
                    if (error || canceled_ || ConnectClock::now() >= deadline) {
                        auto timeout = !canceled_ && (capy::is_timeout(error) || ConnectClock::now() >= deadline);
                        tcp_.reset();
                        if (canceled_ || prep_failed) co_return ConnectResult::failed;
                        if (timeout && (candidates.size() == 1 || ConnectClock::now() >= deadline))
                            co_return ConnectResult::timeout;
                        candidates = candidates.subspan(1);
                        continue;
                    }
                    dial.stage(net::ConnectStage::tls);
                    platform::tune_tcp_low_latency(tcp_->native_handle());
                    bind_transport(dial);
                } else if (mode_ == TransportMode::fast_open) {
                    // Only ECH retry can need this list after the first write.
                    if (candidates.size() == 1)
                        fast_ = std::make_unique<net::FastOpenStream>(context_, candidates.front(), deadline, options_);
                    else if (active_ech && !ech_retried)
                        fast_ = std::make_unique<net::FastOpenStream>(context_, addresses.endpoints, deadline, options_);
                    else {
                        candidates = {};
                        fast_ = std::make_unique<net::FastOpenStream>(context_, std::move(addresses.endpoints), deadline, options_);
                    }
                    bind_transport(dial);
                }
                owner_ = std::make_unique<ClientConnection<Socket>>(socket_, std::move(*hs));
                auto ready = co_await owner_->start();
                if (canceled_) {
                    if (ep) reset_physical();
                    else if (mode_ == TransportMode::layered) owner_.reset();
                    co_return ConnectResult::failed;
                }
                if (ready) {
                    if (dial.connected && ep) dial.connected(dial.source, *ep);
                    if (dial.connected && fast_) dial.connected(dial.source, fast_->remote_endpoint());
                    guard.done = true;
                    co_return ConnectResult::connected;
                }
                auto timeout = ready.error() == AsyncHandshakeError::timeout || ConnectClock::now() >= deadline;
                auto retry_wire = std::move(*owner_).take_ech_retry_configs();
                if (mode_ == TransportMode::layered) owner_.reset();
                else reset_physical();
                if (timeout) co_return ConnectResult::timeout;
                // Retire the failed stream before resetting the cursor. Only
                // ECH can repeat an address or replay a Fast Open handshake.
                if (mode_ == TransportMode::layered && !dial.retry(dial.source)) co_return ConnectResult::failed;
                if (auto const* next = pick_ech_retry(retry_wire)) {
                    active_ech = next;
                    if (mode_ == TransportMode::layered) addresses = {};
                } else if (ep) candidates = candidates.subspan(1);
                else if (mode_ == TransportMode::fast_open) co_return ConnectResult::failed;
            }
        }
    };

    template<class Resolver, class Lower, class Profile>
    class UnifiedConnector {
        Profile const& profile_;
        std::variant<Resolver, Lower> source_;
        UnifiedTransport transport_;

        static auto self(void* source) noexcept -> UnifiedConnector& { return *static_cast<UnifiedConnector*>(source); }
    public:
        using Socket = UnifiedTransport::Socket;
        UnifiedConnector(TransportMode mode, corosio::io_context& context, Resolver resolver, Profile const& profile,
                         platform::TcpSocketOptions options)
            : profile_(profile), source_(std::move(resolver)), transport_(mode, context, std::move(options)) {}
        template<class... Args>
        UnifiedConnector(corosio::io_context& context, Profile const& profile, std::in_place_t, Args&&... args)
            : profile_(profile), source_(std::in_place_type<Lower>, std::forward<Args>(args)...),
              transport_(TransportMode::layered, context) {}
        UnifiedConnector(UnifiedConnector const&) = delete;
        auto operator=(UnifiedConnector const&) -> UnifiedConnector& = delete;
        auto cancel() noexcept -> void {
            transport_.cancel(std::get_if<Resolver>(&source_));
            if (auto* lower = std::get_if<Lower>(&source_)) lower->cancel();
        }
        auto application() noexcept { return transport_.application(); }
        auto socket() noexcept -> Socket* { return transport_.socket(); }
        auto negotiated() const noexcept { return transport_.negotiated(); }
        auto start(Dial::Time deadline, quic::EchConfig const* ech = nullptr, EchRetry retry = {}) -> capy::task<ConnectResult> {
            Dial dial{this, [](void* p) noexcept { self(p).cancel(); },
                [](void* p, HandshakeTime const& time, corosio::endpoint const* ep, quic::EchConfig const* config) {
                    return time.begin(self(p).profile_, ep, config);
                }};
            if constexpr (requires { profile_.finalmask_tcp(); }) dial.mask = profile_.finalmask_tcp();
            if (auto* lower = std::get_if<Lower>(&source_)) {
                if constexpr (requires { lower->connect_stage(); }) dial.progress = &lower->connect_stage();
                dial.bind = [](void* p, Socket& socket) { socket.bind(std::get<Lower>(self(p).source_)); };
                dial.connect = [](void* p, Dial::Time until, net::DialCandidates& candidates) {
                    return std::get<Lower>(self(p).source_).connect(until, candidates);
                };
                dial.retry = [](void* p) noexcept { return std::get<Lower>(self(p).source_).retry(); };
            } else {
                auto& resolver = std::get<Resolver>(source_);
                if constexpr (requires { resolver.connect_stage(); }) dial.progress = &resolver.connect_stage();
                if constexpr (requires { resolver.static_endpoint(); })
                    dial.fixed = [](void* p) { return std::get<Resolver>(self(p).source_).static_endpoint(); };
                dial.resolve = [](void* p, Dial::Time until) { return std::get<Resolver>(self(p).source_)(until); };
                if constexpr (requires(corosio::endpoint ep) { resolver.connected(ep); })
                    dial.connected = [](void* p, corosio::endpoint const& ep) noexcept {
                        std::get<Resolver>(self(p).source_).connected(ep);
                    };
            }
            return transport_.start(dial, deadline, ech, std::move(retry));
        }
    };
}
