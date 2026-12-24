export module tls.connector;
import std;
import functional;
import tls.corosio_client;
import tls.corosio_application;
import tls.encrypted_extensions;
import net.stream_relay;
import net.tcp_connect;
import net.tcp_fast_open_stream;
import net.unified_stream;
import net.finalmask_tcp;
import platform.wall_clock;
import quic.ech_config;
import capy;
import corosio;

export namespace tls::detail {
    enum class ConnectResult { connected,retryable,failed,timeout };
    using ConnectClock=std::chrono::steady_clock;

    // Reserve time for later addresses. An established stream keeps the original TLS deadline.
    inline auto dial_deadline(ConnectClock::time_point deadline, std::size_t remaining) noexcept
        -> ConnectClock::time_point {
        if (remaining <= 1 || deadline == ConnectClock::time_point::max()) return deadline;
        auto now = ConnectClock::now();
        return now >= deadline ? deadline : now + (deadline - now) / static_cast<ConnectClock::rep>(remaining);
    }
    template<class Profile>
    auto physical_handshake(Profile const& profile,std::uint64_t now,std::uint64_t deadline,
        std::int64_t verification_time,corosio::endpoint const& endpoint,quic::EchConfig const* ech=nullptr) {
        if constexpr (requires {profile.handshake(now,deadline,verification_time,std::span<std::uint8_t const>{},ech);}) {
            std::array<std::uint8_t,19> target{};
            target[0]=endpoint.is_v4() ? 4 : 6;
            target[1]=static_cast<std::uint8_t>(endpoint.port()>>8);
            target[2]=static_cast<std::uint8_t>(endpoint.port());
            if (endpoint.is_v4()) std::ranges::copy(endpoint.address().to_v4().to_bytes(),target.begin()+3);
            else std::ranges::copy(endpoint.address().to_v6().to_bytes(),target.begin()+3);
            return profile.handshake(now,deadline,verification_time,std::span<std::uint8_t const>(target),ech);
        } else if constexpr (requires {profile.handshake(now,deadline,verification_time,std::span<std::uint8_t const>{});}) {
            std::array<std::uint8_t,19> target{};
            target[0]=endpoint.is_v4() ? 4 : 6;
            target[1]=static_cast<std::uint8_t>(endpoint.port()>>8);
            target[2]=static_cast<std::uint8_t>(endpoint.port());
            if (endpoint.is_v4()) std::ranges::copy(endpoint.address().to_v4().to_bytes(),target.begin()+3);
            else std::ranges::copy(endpoint.address().to_v6().to_bytes(),target.begin()+3);
            return profile.handshake(now,deadline,verification_time,std::span<std::uint8_t const>(target));
        } else return profile.handshake(now,deadline,verification_time);
    }
    template<class Profile>
    auto profile_handshake(Profile const& profile,std::uint64_t now,std::uint64_t deadline,
        std::int64_t verification_time,quic::EchConfig const* ech=nullptr) {
        if constexpr (requires {profile.handshake(now,deadline,verification_time,std::span<std::uint8_t const>{},ech);})
            return profile.handshake(now,deadline,verification_time,std::span<std::uint8_t const>{},ech);
        else return profile.handshake(now,deadline,verification_time);
    }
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
            using ResolveResult=std::remove_cvref_t<decltype(resolver_(deadline).await_resume())>;
            std::optional<ResolveResult> resolved;
            std::array<corosio::endpoint,1> static_arr{};
            std::span<corosio::endpoint const> candidates;
            if constexpr (requires { resolver_.static_endpoint(); }) {
                if (auto ep=resolver_.static_endpoint()) {
                    static_arr[0]=*ep;
                    candidates=static_arr;
                }
            }
            if (candidates.empty()) {
                resolved.emplace(co_await resolver_(deadline));
                if (canceled_) co_return ConnectResult::failed;
                if (!*resolved || (**resolved).empty() || (**resolved).size()>64)
                    co_return ConnectClock::now()>=deadline ? ConnectResult::timeout : ConnectResult::retryable;
                candidates=**resolved;
            }
            for (auto const& endpoint:candidates) {
                if (!endpoint.port() || endpoint.address().is_unspecified()) continue;
                if (canceled_) co_return ConnectResult::failed;
                auto now=std::chrono::duration_cast<std::chrono::milliseconds>(ConnectClock::now().time_since_epoch()).count();
                auto end=std::chrono::duration_cast<std::chrono::milliseconds>(deadline.time_since_epoch()).count();
                auto seconds=platform::calibrated_wall_seconds();
                if (seconds<0) co_return ConnectResult::failed;
                if (now<0 || end<=now) co_return ConnectResult::timeout;
                auto handshake=physical_handshake(profile_,static_cast<std::uint64_t>(now),static_cast<std::uint64_t>(end),seconds,endpoint,ech);
                if (!handshake) co_return ConnectResult::failed;
                owner_=std::make_unique<OwnedClient>(context_,std::move(*handshake));
                auto* interfaces=options_.binding.network ? &options_ : nullptr;
                if (!interfaces && options_.configured()) {
                    auto* socket=owner_->unconnected_socket();
                    if (!socket || net::prepare_tcp_socket(*socket,endpoint,options_,deadline)) co_return ConnectResult::failed;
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
        using Socket=net::ByteStreamAdapter<net::FastOpenStream>;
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
            auto endpoints=co_await resolver_(deadline);
            if(canceled_)co_return ConnectResult::failed;
            if(!endpoints || endpoints->empty() || endpoints->size()>64)
                co_return ConnectClock::now()>=deadline ? ConnectResult::timeout : ConnectResult::retryable;
            auto now=std::chrono::duration_cast<std::chrono::milliseconds>(ConnectClock::now().time_since_epoch()).count();
            auto end=std::chrono::duration_cast<std::chrono::milliseconds>(deadline.time_since_epoch()).count();
            auto seconds=platform::calibrated_wall_seconds();
            if(seconds<0)co_return ConnectResult::failed;
            if(now<0 || end<=now)co_return ConnectResult::timeout;
            auto handshake=profile_handshake(profile_,static_cast<std::uint64_t>(now),static_cast<std::uint64_t>(end),seconds,ech);
            if(!handshake)co_return ConnectResult::failed;
            lower_=std::make_unique<net::FastOpenStream>(context_,std::move(*endpoints),deadline,options_);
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
    // Lower provides a connected byte stream, node candidate state and retry.
    // Keeping it concrete preserves the existing layered TLS I/O adapter.
    template<class Lower,class Profile>
    class LayerConnector {
        Lower lower_;
        net::ByteStreamAdapter<Lower> socket_;
        Profile const& profile_;
        std::unique_ptr<ClientConnection<net::ByteStreamAdapter<Lower>>> owner_;
        bool starting_=false,canceled_=false;
    public:
        using Socket=net::ByteStreamAdapter<Lower>;
        template<class... Args>
        LayerConnector(Profile const& profile,Args&&... args)
            : lower_(std::forward<Args>(args)...),socket_(lower_),profile_(profile) {}
        LayerConnector(LayerConnector const&)=delete;
        auto operator=(LayerConnector const&) -> LayerConnector& = delete;
        auto cancel() noexcept -> void { canceled_=true; if (owner_) owner_->cancel(); lower_.cancel(); }
        auto application() noexcept -> ApplicationConnection<net::ByteStreamAdapter<Lower>>* { return owner_ ? owner_->application() : nullptr; }
        auto negotiated() const noexcept -> EncryptedExtensions const* {return owner_ ? owner_->negotiated() : nullptr;}
        auto start(ConnectClock::time_point deadline,quic::EchConfig const* ech=nullptr) -> capy::task<ConnectResult> {
            if (starting_ || owner_ || canceled_) co_return ConnectResult::failed;
            if (ConnectClock::now()>=deadline) co_return ConnectResult::timeout;
            starting_=true;
            struct Guard { LayerConnector& owner; bool done=false; ~Guard() { owner.starting_=false; if (!done) owner.cancel(); } } guard{*this};
            typename Lower::Candidates candidates;
            for (;;) {
                auto connected=co_await lower_.connect(deadline,candidates);
                if (connected!=ConnectResult::connected || canceled_) co_return canceled_ ? ConnectResult::failed : connected;
                auto now=std::chrono::duration_cast<std::chrono::milliseconds>(ConnectClock::now().time_since_epoch()).count();
                auto end=std::chrono::duration_cast<std::chrono::milliseconds>(deadline.time_since_epoch()).count();
                auto seconds=platform::calibrated_wall_seconds();
                if (seconds<0) co_return ConnectResult::failed;
                if (now<0 || end<=now) co_return ConnectResult::timeout;
                auto handshake=profile_handshake(profile_,static_cast<std::uint64_t>(now),static_cast<std::uint64_t>(end),seconds,ech);
                if (!handshake) co_return ConnectResult::failed;
                owner_=std::make_unique<ClientConnection<net::ByteStreamAdapter<Lower>>>(socket_,std::move(*handshake));
                auto ready=co_await owner_->start();
                if (canceled_) co_return ConnectResult::failed;
                if (ready) { guard.done=true; co_return ConnectResult::connected; }
                auto timeout=ready.error()==AsyncHandshakeError::timeout || ConnectClock::now()>=deadline;
                owner_.reset();
                if (timeout) co_return ConnectResult::timeout;
                if (!lower_.retry()) co_return ConnectResult::failed;
            }
        }
    };

    enum class TransportMode : std::uint8_t { physical, layered, fast_open };

    template<class Resolver,class Lower,class Profile>
    class UnifiedConnector {
        TransportMode mode_;
        corosio::io_context& context_;
        Profile const& profile_;
        platform::TcpSocketOptions options_{};
        std::optional<Resolver> resolver_;
        std::optional<Lower> lower_;
        std::optional<corosio::tcp_socket> tcp_;
        std::unique_ptr<net::FastOpenStream> fast_;
        net::UnifiedStreamSocket inner_socket_, socket_;
        std::unique_ptr<net::finalmask::TcpMaskStream<net::UnifiedStreamSocket>> tcp_mask_;
        std::unique_ptr<ClientConnection<net::UnifiedStreamSocket>> owner_;
        bool starting_=false,canceled_=false;

        template<class Underlying>
        auto bind_transport(Underlying& underlying) -> void {
            if constexpr (requires { profile_.finalmask_tcp(); }) {
                if (auto fm = profile_.finalmask_tcp(); !fm.empty()) {
                    inner_socket_.bind(underlying);
                    tcp_mask_ = std::make_unique<net::finalmask::TcpMaskStream<net::UnifiedStreamSocket>>(inner_socket_, fm);
                    socket_.bind(*tcp_mask_);
                    return;
                }
            }
            socket_.bind(underlying);
        }

        auto make_handshake(ConnectClock::time_point deadline,corosio::endpoint const* ep,quic::EchConfig const* ech=nullptr)
            -> std::expected<decltype(profile_.handshake(0,0,0)),ConnectResult> {
            auto now=std::chrono::duration_cast<std::chrono::milliseconds>(ConnectClock::now().time_since_epoch()).count();
            auto end=std::chrono::duration_cast<std::chrono::milliseconds>(deadline.time_since_epoch()).count();
            auto secs=platform::calibrated_wall_seconds();
            if (secs<0) return std::unexpected(ConnectResult::failed);
            if (now<0 || end<=now) return std::unexpected(ConnectResult::timeout);
            auto hs=ep ? physical_handshake(profile_,static_cast<std::uint64_t>(now),static_cast<std::uint64_t>(end),secs,*ep,ech)
                       : profile_handshake(profile_,static_cast<std::uint64_t>(now),static_cast<std::uint64_t>(end),secs,ech);
            if (!hs) return std::unexpected(ConnectResult::failed);
            return std::move(hs);
        }
    public:
        using Socket=net::UnifiedStreamSocket;
        UnifiedConnector(TransportMode mode,corosio::io_context& context,Resolver resolver,Profile const& profile,platform::TcpSocketOptions options)
            : mode_(mode),context_(context),profile_(profile),options_(std::move(options)),resolver_(std::move(resolver)) {}
        template<class... Args>
        UnifiedConnector(corosio::io_context& context,Profile const& profile,std::in_place_t,Args&&... args)
            : mode_(TransportMode::layered),context_(context),profile_(profile) { lower_.emplace(std::forward<Args>(args)...); }
        UnifiedConnector(UnifiedConnector const&)=delete;
        auto operator=(UnifiedConnector const&) -> UnifiedConnector& = delete;
        auto cancel() noexcept -> void {
            canceled_=true;
            if (resolver_) resolver_->cancel();
            if (owner_) owner_->cancel();
            socket_.cancel();
            if (tcp_mask_) tcp_mask_->cancel();
            if (tcp_) tcp_->cancel();
            if (fast_) fast_->cancel();
            if (lower_) lower_->cancel();
        }
        auto socket() noexcept -> Socket* { return owner_ && owner_->application() ? &socket_ : nullptr; }
        auto application() noexcept -> ApplicationConnection<Socket>* { return owner_ ? owner_->application() : nullptr; }
        auto negotiated() const noexcept -> EncryptedExtensions const* { return owner_ ? owner_->negotiated() : nullptr; }
        auto start(ConnectClock::time_point deadline,quic::EchConfig const* ech=nullptr,
                   functional::move_only_function<std::optional<quic::EchConfig>(std::span<std::uint8_t const>)> on_ech_retry={}) -> capy::task<ConnectResult> {
            if (starting_ || owner_ || canceled_) co_return ConnectResult::failed;
            if (ConnectClock::now()>=deadline) co_return ConnectResult::timeout;
            starting_=true;
            struct Guard { UnifiedConnector& owner; bool done=false; ~Guard() { owner.starting_=false; if (!done) owner.cancel(); } } guard{*this};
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
            if (mode_==TransportMode::layered) {
                typename Lower::Candidates candidates;
                bind_transport(*lower_);
                for (;;) {
                    auto connected=co_await lower_->connect(deadline,candidates);
                    if (connected!=ConnectResult::connected || canceled_) co_return canceled_ ? ConnectResult::failed : connected;
                    auto hs=make_handshake(deadline,nullptr,active_ech);
                    if (!hs) co_return hs.error();
                    owner_=std::make_unique<ClientConnection<Socket>>(socket_,std::move(**hs));
                    auto ready=co_await owner_->start();
                    if (canceled_) { owner_.reset(); co_return ConnectResult::failed; }
                    if (ready) { guard.done=true; co_return ConnectResult::connected; }
                    auto timeout=ready.error()==AsyncHandshakeError::timeout || ConnectClock::now()>=deadline;
                    auto rc=owner_->ech_retry_configs();
                    std::vector<std::uint8_t> retry_wire(rc.begin(),rc.end());
                    owner_.reset();
                    if (timeout) co_return ConnectResult::timeout;
                    if (auto const* next=pick_ech_retry(retry_wire)) { active_ech=next; candidates={}; continue; }
                    if (!lower_->retry()) co_return ConnectResult::failed;
                }
            }
            using ResolveResult=std::remove_cvref_t<decltype((*resolver_)(deadline).await_resume())>;
            std::optional<ResolveResult> resolved;
            std::array<corosio::endpoint,1> static_arr{};
            std::span<corosio::endpoint const> candidates;
            if constexpr (requires { resolver_->static_endpoint(); }) {
                if (auto ep=resolver_->static_endpoint()) {
                    static_arr[0]=*ep;
                    candidates=static_arr;
                }
            }
            if (candidates.empty()) {
                resolved.emplace(co_await (*resolver_)(deadline));
                if (canceled_) co_return ConnectResult::failed;
                if (!*resolved || (**resolved).empty() || (**resolved).size()>64)
                    co_return ConnectClock::now()>=deadline ? ConnectResult::timeout : ConnectResult::retryable;
                candidates=**resolved;
            }
            if (mode_==TransportMode::fast_open) {
                std::vector<corosio::endpoint> fast_eps(candidates.begin(),candidates.end());
                for (int attempt=0; attempt<2; ++attempt) {
                    auto hs=make_handshake(deadline,nullptr,active_ech);
                    if (!hs) co_return hs.error();
                    auto eps_copy = attempt == 0 ? fast_eps : std::move(fast_eps);
                    fast_=std::make_unique<net::FastOpenStream>(context_,std::move(eps_copy),deadline,options_);
                    bind_transport(*fast_);
                    owner_=std::make_unique<ClientConnection<Socket>>(socket_,std::move(**hs));
                    auto ready=co_await owner_->start();
                    if (canceled_) co_return ConnectResult::failed;
                    if (ready) {
                        if constexpr (requires { resolver_->connected(fast_->remote_endpoint()); }) resolver_->connected(fast_->remote_endpoint());
                        guard.done=true;
                        co_return ConnectResult::connected;
                    }
                    auto timeout=ready.error()==AsyncHandshakeError::timeout || ConnectClock::now()>=deadline;
                    auto rc=owner_->ech_retry_configs();
                    std::vector<std::uint8_t> retry_wire(rc.begin(),rc.end());
                    owner_.reset(); socket_.reset(); tcp_mask_.reset(); inner_socket_.reset(); fast_.reset();
                    if (timeout) co_return ConnectResult::timeout;
                    if (auto const* next=pick_ech_retry(retry_wire)) { active_ech=next; continue; }
                    co_return ConnectResult::failed;
                }
                co_return ConnectResult::failed;
            }
            auto remaining = candidates.size();
            for (auto const& endpoint : candidates) {
                --remaining;
                if (!endpoint.port() || endpoint.address().is_unspecified()) continue;
                for (int attempt=0; attempt<2; ++attempt) {
                    if (canceled_) co_return ConnectResult::failed;
                    auto const until = dial_deadline(deadline, remaining + 1);
                    auto hs=make_handshake(deadline,&endpoint,active_ech);
                    if (!hs) co_return hs.error();
                    tcp_.emplace(context_);
                    bool prep_failed=false;
                    std::error_code error;
                    if (options_.binding.network) {
                        auto cand=net::connect_tcp_candidates(*tcp_,std::array{endpoint},[](auto const&,auto const&){return true;},options_,prep_failed,until);
                        auto [res,sel]=co_await corosio::timeout(std::move(cand),until);
                        (void)sel; error=res;
                    } else {
                        if (options_.configured() && net::prepare_tcp_socket(*tcp_,endpoint,options_,until)) { tcp_.reset(); co_return ConnectResult::failed; }
                        auto [res]=co_await corosio::timeout(tcp_->connect(endpoint),until);
                        error=res;
                    }
                    if (error || canceled_ || ConnectClock::now()>=deadline) {
                        auto timeout=!canceled_ && (capy::is_timeout(error) || ConnectClock::now()>=deadline);
                        tcp_.reset();
                        if (canceled_ || prep_failed) co_return ConnectResult::failed;
                        if (timeout && (!remaining || ConnectClock::now()>=deadline)) co_return ConnectResult::timeout;
                        break;
                    }
                    platform::tune_tcp_low_latency(tcp_->native_handle());
                    bind_transport(*tcp_);
                    owner_=std::make_unique<ClientConnection<Socket>>(socket_,std::move(**hs));
                    auto ready=co_await owner_->start();
                    if (canceled_) { owner_.reset(); socket_.reset(); tcp_mask_.reset(); inner_socket_.reset(); tcp_.reset(); co_return ConnectResult::failed; }
                    if (ready) {
                        if constexpr (requires { resolver_->connected(endpoint); }) resolver_->connected(endpoint);
                        guard.done=true;
                        co_return ConnectResult::connected;
                    }
                    auto timeout=ready.error()==AsyncHandshakeError::timeout || ConnectClock::now()>=deadline;
                    auto rc=owner_->ech_retry_configs();
                    std::vector<std::uint8_t> retry_wire(rc.begin(),rc.end());
                    owner_.reset(); socket_.reset(); tcp_mask_.reset(); inner_socket_.reset(); tcp_.reset();
                    if (timeout) co_return ConnectResult::timeout;
                    if (auto const* next=pick_ech_retry(retry_wire)) { active_ech=next; continue; }
                    break;
                }
            }
            co_return ConnectResult::retryable;
        }
    };
}
