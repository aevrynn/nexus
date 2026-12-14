export module ss_udp.listener;
import std;
import containers.ring_queue;
import platform.socket_fast_io;
import platform.socket_options;
import platform.udp_batch;
import platform.wall_clock;
import crypto;
import shadowsocks.key;
import shadowsocks.identity;
import rules;
import relay;
import relay.principal_limits;
import relay.session_quota;
import net.udp_socket;
import dns.policy;
import ss_udp.ordered_route;
import ss_udp.ordered_sniff;
export import ss_udp.listener_state;
export import ss_udp.listener_ingress;
export import ss_udp.listener_traffic;
export import ss_udp.listener_route;
import ss_udp.listener_receive;
import ss_udp.relay_waiter;
export import ss_udp.resolve;

export namespace shadowsocks::detail {
    using UdpDnsRouting = UdpResponseRouting;

    template<class Lookup>
    class BasicUdpListener {
        friend struct ListenerRouteOps;
        friend struct ListenerReceiveOps;
        using Clock=std::chrono::steady_clock;
        using Cache=typename Lookup::Cache;
        using OwnedCache=std::conditional_t<std::same_as<Cache,dns::AddressCache>,std::optional<dns::AddressCache>,std::monostate>;
        udp_io::io_context& context_;
        UdpListenerIngress* ingress_;
        std::uint64_t generation_;
        std::vector<udp_io::endpoint> endpoints_;
        std::span<std::optional<UdpIdentityRoute> const> identities_;
        std::vector<std::stop_source> receive_stops_;
        std::vector<std::unique_ptr<udp_io::udp_socket>> sockets_;
        // Borrowed policies remain stable until the listener and all DNS work drain.
        std::span<rules::RouteProgram const> policies_;
        UdpListenerState& state_;
        std::optional<UdpListenerTraffic> traffic_;
        [[no_unique_address]] OwnedCache owned_cache_;
        Cache& cache_;
        dns::LocalSnapshotSource& local_source_;
        std::size_t local_rotation_=0;
        BasicUdpResolveOwner<Lookup> resolver_;
        udp_io::endpoint upstream_;
        UdpResolveOptions dns_options_;
        std::optional<UdpDnsRouting> dns_routing_;
        std::shared_ptr<UdpOrderedRouting const> ordered_;
        std::optional<OrderedUdpSniffOwner> sniff_owner_;
#ifdef NEXUS_DNS_RESPONSE
        bool has_response_program_=false;
#endif
        bool started_=false,stopped_=false,timer_active_=false,timer_waiting_=false,relay_active_=false,attached_=false,stop_ordered_=true,reuse_port_=false;
        std::atomic_bool running_atomic_{false}; std::size_t receive_active_=0;
        std::stop_source timer_stop_,relay_stop_;
        UdpRelayWaiter relay_waiter_;
        udp_capy::async_event send_space_;
        std::chrono::milliseconds tick_interval_;
        // A Corosio UDP socket permits one send and one receive in flight,
        // not multiple sends. Keep an independent bounded FIFO per socket.
        struct Sender {
            static constexpr std::size_t capacity=16;
            std::array<std::optional<UdpResponse>,capacity> queued;
            containers::RingQueue<capacity> slots;
            bool active=false;

            auto push(UdpResponse response) noexcept -> void {
                queued[slots.tail()].emplace(std::move(response));
                slots.commit();
            }

            auto pop() noexcept -> UdpResponse {
                auto& front=queued[slots.front()];
                auto result=std::move(*front);
                front.reset();
                slots.consume();
                return result;
            }

            auto clear() noexcept -> void {
                while (!slots.empty()) {
                    queued[slots.front()].reset();
                    slots.consume();
                }
            }
        };
        static_assert(std::is_nothrow_move_constructible_v<UdpResponse>);
        std::vector<Sender> senders_;
        std::size_t send_active_=0,send_pending_=0;
        static auto select_cache(OwnedCache& owned,Cache* borrowed) -> Cache& {
            if (borrowed) return *borrowed;
            if constexpr (std::same_as<Cache,dns::AddressCache>) return owned.emplace(256);
            else throw std::invalid_argument("shared UDP cache required");
        }
        static auto wall() -> std::optional<std::uint64_t> {
            auto value=platform::calibrated_wall_seconds();
            if (value<0) return {};
            return static_cast<std::uint64_t>(value);
        }
        static auto peer(udp_io::endpoint const& ep) -> std::optional<UdpPeer> {
            UdpPeer out{}; out.port=ep.port();
            if (ep.address().is_v4()) { out.family=4; auto b=ep.address().to_v4().to_bytes(); std::ranges::copy(b,out.address.begin()); }
            else if (ep.address().is_v6()) {
                auto address=ep.address().to_v6();
                if (address.scope_id()!=0) return {};
                out.family=6; auto b=address.to_bytes(); std::ranges::copy(b,out.address.begin());
            }
            else return {};
            return out;
        }
        static auto endpoint(UdpPeer const& p) -> udp_io::endpoint {
            if (p.family==4) { udp_io::ipv4_address::bytes_type b{}; std::copy_n(p.address.begin(),4,b.begin());
                return {udp_io::ipv4_address(b),p.port}; }
            udp_io::ipv6_address::bytes_type b{}; std::ranges::copy(p.address,b.begin());
            return {udp_io::ipv6_address(b),p.port};
        }
        auto validate_dns() -> bool {
            if (!dns_routing_) return true;
            auto& routing=*dns_routing_;
            if (routing.servers.empty() || routing.servers.size()>64 || routing.rules.size()>65535 ||
                routing.fallback>=routing.servers.size()) return false;
            for (auto& server:routing.servers) {
                auto const& ep=server.endpoint;
                if ((!ep.port() && (!server.host.empty() || server.resolver || server.tcp_only)) ||
                    (!ep.address().is_v4() && !ep.address().is_v6()) ||
                    (ep.address().is_v6() && ep.address().to_v6().scope_id()!=0)) return false;
                if (server.host.empty()!=!server.resolver.has_value()) return false;
                if (server.resolver && *server.resolver>=routing.servers.size()) return false;
                if (!server.host.empty()) {
                    auto normalized=rules::normalize_rule({"domain-suffix",server.host});
                    if (!normalized) return false;
                    server.host=std::move(normalized->value);
                }
            }
            for (std::size_t i=0;i<routing.servers.size();++i) {
                auto current=i; std::size_t depth=0;
                while (routing.servers[current].resolver) {
                    if (++depth>=routing.servers.size()) return false;
                    current=*routing.servers[current].resolver;
                }
            }
            for (auto& rule:routing.rules)
                if (!policy::normalize_dns_rule(rule,routing.servers.size())) return false;
            if (!policy::validate_dns_response_tags(routing.rules)) return false;
            if (!policy::validate_dns_concurrency(routing.rules)) return false;
#ifdef NEXUS_DNS_RESPONSE
            has_response_program_=policy::dns_has_response_program(routing.rules);
#endif
            return true;
        }
        auto dns_plan(std::size_t selected) const -> UdpResolvePlan {
            UdpResolvePlan result;
            auto root=selected;
            std::vector<std::size_t> chain;
            while (dns_routing_->servers[root].resolver) {
                chain.push_back(root); root=*dns_routing_->servers[root].resolver;
            }
            for (auto it=chain.rbegin();it!=chain.rend();++it) {
                auto const& server=dns_routing_->servers[*it];
                result.hops.push_back({server.host,server.endpoint.port(),*it+1,server.tcp_only});
            }
            result.upstream=dns_routing_->servers[root].endpoint;
            result.view=root+1;
            result.tcp=dns_routing_->servers[root].tcp_only;
            return result;
        }
        auto advance_ordered(OrderedUdpDecision& decision, std::uint64_t token, Clock::time_point& deadline)
            -> std::expected<UdpResolvedAction, UdpResolveError> {
            return ListenerRouteOps::advance_ordered(*this, decision, token, deadline);
        }
        auto start_resolution(UdpPending pending, UdpPeer source, std::optional<std::string_view> inbound,
            Clock::time_point deadline, std::shared_ptr<OrderedUdpDecision> decision = {}) -> bool {
            return ListenerRouteOps::start_resolution(*this, std::move(pending), source, inbound, deadline, std::move(decision));
        }
        auto drain_ordered() -> void { ListenerRouteOps::drain_ordered(*this); }
        auto handle_datagram(std::size_t index, std::span<std::uint8_t const> wire, UdpPeer remote, bool allow_new,
            std::optional<UdpRequestIdentity> identity = {}) -> bool {
            return ListenerReceiveOps::handle_datagram(*this, index, wire, remote, allow_new, identity);
        }
        auto receive(std::size_t index) -> udp_capy::task<> {
            return ListenerReceiveOps::receive(*this, index);
        }
        [[nodiscard]] auto identity_route(std::size_t index) const noexcept -> UdpIdentityRoute const* {
            return ListenerReceiveOps::identity_route(*this, index);
        }
        auto bind_socket(udp_io::udp_socket& socket, udp_io::endpoint endpoint, bool share)
            -> std::expected<bool, std::error_code> {
            return ListenerReceiveOps::bind_socket(*this, socket, endpoint, share);
        }
        auto register_ingress() -> void { ListenerReceiveOps::register_ingress(*this); }
        // A single executor serializes timer ticks with receives and stops.
        auto drive() -> udp_capy::task<> {
            while (!stopped_) {
                timer_waiting_=true;
                auto [error]=co_await udp_io::delay(tick_interval_);
                timer_waiting_=false;
                if (stopped_) break;
                if (error || !tick()) { stop(); break; }
            }
        }
        auto send(std::size_t index) -> udp_capy::task<> {
            auto& sender=senders_[index];
            while (!stopped_ && !sender.slots.empty()) {
                auto response=sender.pop();
                struct PendingGuard { std::size_t& count; udp_capy::async_event& space; ~PendingGuard() { if (--count<16) space.set(); } } guard{send_pending_,send_space_};
                if (traffic_ && !state_.dispatcher().current(response.session)) continue;
                auto credit=state_.dispatcher().reserve_bytes(response.session,false,response.payload_size,Clock::now());
                if (!credit) continue;
                auto target=endpoint(response.peer);
                credit->submit();
                auto [error,size]=co_await sockets_[index]->send_to(
                    udp_capy::const_buffer(response.wire.data(),response.wire.size()),target);
                if (!error && size==response.wire.size()) {
                    credit->complete(response.payload_size);
                    state_.dispatcher().delivered(response.session,false,response.payload_size,response.is_proxy);
                }
            }
        }
        auto send_done(std::size_t index,bool failed) noexcept -> void {
            senders_[index].active=false; --send_active_;
            if (failed) { stop(); return; }
            // A completion callback can be scheduled after the worker has
            // observed an empty queue, while another task enqueues a reply.
            if (!stopped_ && !senders_[index].slots.empty()) {
                try { start_send(index); } catch (...) { stop(); }
            }
        }
        auto start_send(std::size_t index) -> void {
            senders_[index].active=true; ++send_active_;
            try {
                udp_capy::run_async(context_.get_executor(),[this,index] { send_done(index,false); },
                [this,index](std::exception_ptr) noexcept { send_done(index,true); })(send(index)); }
            catch (...) { senders_[index].active=false; --send_active_; throw; }
        }
        // The sender must verify its committed source authorization before
        // calling this sink. It is serialized on the listener executor.
        auto queue_tunnel_reply(UdpSessionHandle const& session,UdpPeer source,std::span<std::uint8_t const> payload)
            -> UdpTunnelReplyResult {
            if(stopped_)return UdpTunnelReplyResult::error;
            if(send_pending_>=16)return UdpTunnelReplyResult::busy;
            auto seconds=wall();if(!seconds)return UdpTunnelReplyResult::error;
            auto response=state_.dispatcher().tunnel_response(state_.key(),session,source,payload,Clock::now(),*seconds);
            if(!response)return UdpTunnelReplyResult::error;
            if(!*response)return UdpTunnelReplyResult::dropped;
            (**response).is_proxy=true;
            auto index=(**response).peer.ingress;
            if(index>=senders_.size())return UdpTunnelReplyResult::error;
            auto& sender=senders_[index];sender.push(std::move(**response));++send_pending_;
            if(!sender.active) {
                try {start_send(index);} catch (...) {stop();return UdpTunnelReplyResult::error;}
            }
            return UdpTunnelReplyResult::delivered;
        }
    public:
        BasicUdpListener(udp_io::io_context& context,UdpListenerState& state,
                    udp_io::endpoint upstream,std::size_t pending=64,
                    std::chrono::milliseconds tick_interval=std::chrono::milliseconds(5),UdpResolveOptions dns_options={},
                    std::optional<UdpDnsRouting> dns_routing={},Cache* borrowed_cache=nullptr,
                    typename Lookup::Reader* reader=nullptr,typename Lookup::Extra extra={},std::shared_ptr<UdpOrderedRouting const> ordered={},
                    UdpListenerIngress* ingress=nullptr,std::uint64_t generation=0)
            : context_(context),ingress_(ingress),generation_(generation),state_(state),cache_(select_cache(owned_cache_,borrowed_cache)),
              local_source_(dns::system_local_snapshots()),
              resolver_(state.dispatcher(),context,cache_,pending,&local_source_,&local_rotation_,reader,extra),
              upstream_(upstream),dns_options_(dns_options),dns_routing_(std::move(dns_routing)),ordered_(std::move(ordered)),relay_waiter_(context),tick_interval_(tick_interval) {}
        // A borrowed cache must outlive this listener and its completions. All
        // its users must share one executor and identical DNS view assignments.
        // Stop and drain before destruction; releasing the lease earlier would
        // allow another listener to race in-flight operations on the owner.
        ~BasicUdpListener() {
            if (attached_) {
                if (!stopped_ || !drained()) std::terminate();
                state_.dispatcher().observe_fds({});
                if (ordered_ && stop_ordered_) { try { ordered_->finish(); } catch (...) { std::terminate(); } }
                traffic_.reset();
                state_.set_attached(false);
            }
        }
        auto set_stop_ordered(bool value) noexcept -> void { stop_ordered_ = value; }
        auto set_reuse_port(bool value) noexcept -> void { reuse_port_ = value; }
        BasicUdpListener(BasicUdpListener const&)=delete;
        auto operator=(BasicUdpListener const&) -> BasicUdpListener& = delete;
        [[nodiscard]] auto start(udp_io::endpoint listen) -> std::error_code {
            return start(std::span{&listen,1});
        }
        // All sockets share a single serialized session/replay owner. The
        // latest authenticated request selects the socket used for replies.
        [[nodiscard]] auto start(std::span<udp_io::endpoint const> listens,std::span<rules::RouteProgram const> policies={},
            std::span<relay::Server* const> traffic_listeners={},std::span<std::optional<UdpIdentityRoute> const> identities={})
            -> std::error_code {
            if (started_ || stopped_) return std::make_error_code(std::errc::operation_not_permitted);
            if ((state_.key().size()!=16 && state_.key().size()!=32) || tick_interval_<=std::chrono::milliseconds::zero() ||
                listens.empty() || (!policies.empty() && policies.size()!=listens.size())) return std::make_error_code(std::errc::invalid_argument);
            if (state_.attached()) return std::make_error_code(std::errc::operation_not_permitted);
            if (!traffic_listeners.empty() && traffic_listeners.size()!=listens.size())
                return std::make_error_code(std::errc::invalid_argument);
            if (!identities.empty() && identities.size()!=listens.size())
                return std::make_error_code(std::errc::invalid_argument);
            if (!ingress_ && std::ranges::any_of(identities,[](auto const& identity) {return identity.has_value();}))
                return std::make_error_code(std::errc::invalid_argument);
            if (ordered_ && (!ordered_->program || ordered_->sniff_timeout<=Clock::duration::zero() || !ordered_->allows || !ordered_->send || !ordered_->stop || !ordered_->drained || !ordered_->finish))
                return std::make_error_code(std::errc::invalid_argument);
            if (!validate_dns()) return std::make_error_code(std::errc::invalid_argument);
            if (ordered_) sniff_owner_.emplace(state_.dispatcher(),ordered_->sniff_timeout,ordered_->sniff_max_packets,ordered_->sniff_max_bytes,ordered_->sniff_max_flows);
            std::vector<std::uint8_t> receivers(listens.size(), 0);
            identities_=identities;
            try {
                for (std::size_t index=0;index<listens.size();++index) {
                    auto socket=std::make_unique<udp_io::udp_socket>(context_);
                    auto receiver=bind_socket(*socket,listens[index],identity_route(index)!=nullptr);
                    if (!receiver) {sockets_.clear();return receiver.error();}
                    platform::tune_udp_buffers_native(platform::to_socket_handle(socket->native_handle()));
                    receivers[index] = *receiver ? 1 : 0;
                    sockets_.push_back(std::move(socket));
                }
                if (ingress_) endpoints_.assign(listens.begin(),listens.end());
                receive_stops_.resize(sockets_.size());
                senders_.resize(sockets_.size());
                std::shared_ptr<relay::ShadowsocksDynamicUser> dyn_user =
                    (!identities.empty() && identities[0]) ? identities[0]->dynamic_user : nullptr;
                if (dyn_user || std::ranges::any_of(traffic_listeners,[](auto* listener) {return listener!=nullptr;}))
                    traffic_.emplace(state_.dispatcher(),traffic_listeners,state_.session_limit(),std::move(dyn_user));
                register_ingress();
            } catch (...) {
                if (ingress_) ingress_->remove(this);
                sockets_.clear();
                throw;
            }
            policies_=policies;
            state_.set_attached(true); attached_=true; started_=true; running_atomic_.store(true,std::memory_order_release);
            for (std::size_t i=0;i<sockets_.size();++i) {
                if (!receivers[i]) continue;
                ++receive_active_;
                try { udp_capy::run_async(context_.get_executor(),receive_stops_[i].get_token(),[this] { --receive_active_; },
                    [this](std::exception_ptr) noexcept { --receive_active_; stop(); })(receive(i)); }
                catch (...) { --receive_active_; stop(); throw; }
            }
            timer_active_=true;
            try { udp_capy::run_async(context_.get_executor(),timer_stop_.get_token(),[this] { timer_active_=false; },
                [this](std::exception_ptr) noexcept { timer_active_=false; stop(); })(drive()); }
            catch (...) { timer_active_=false; stop(); throw; }
            if (relay_waiter_.enabled()) {
                state_.dispatcher().observe_fds({&relay_waiter_,
                    [](void* p,int fd,std::uint64_t k) noexcept { static_cast<UdpRelayWaiter*>(p)->add(fd,k); },
                    [](void* p,int fd) noexcept { static_cast<UdpRelayWaiter*>(p)->remove(fd); }});
                relay_active_=true;
                try { udp_capy::run_async(context_.get_executor(),relay_stop_.get_token(),[this] { relay_active_=false; },
                    [this](std::exception_ptr) noexcept { relay_active_=false; stop(); })(relay_loop()); }
                catch (...) { relay_active_=false; stop(); throw; }
            }
            return {};
        }
        [[nodiscard]] auto local_endpoint(std::size_t index=0) const -> udp_io::endpoint {
            return sockets_.at(index)->local_endpoint();
        }
    private:
        auto enqueue_response(UdpResponse&& response) -> bool {
            auto index=response.peer.ingress;
            if (index>=senders_.size()) return true;
            auto& sender=senders_[index];
            if (!sender.active && sender.slots.empty() && platform::has_nonblock_udp_sendto()) {
                if (traffic_ && !state_.dispatcher().current(response.session)) return !stopped_;
                auto credit = state_.dispatcher().reserve_bytes(response.session, false, response.payload_size, Clock::now());
                if (!credit) return !stopped_;
                platform::SocketPeer dst{response.peer.family, response.peer.address, response.peer.port, 0};
                auto res = platform::try_sendto_nonblock(platform::to_socket_handle(sockets_[index]->native_handle()), dst, std::as_bytes(std::span(response.wire)));
                if (res.status == platform::FastIoStatus::ok) {
                    if (res.bytes == response.wire.size()) { credit->submit(); credit->complete(response.payload_size); state_.dispatcher().delivered(response.session, false, response.payload_size, response.is_proxy); }
                    return !stopped_;
                }
                if (res.status == platform::FastIoStatus::error) return !stopped_;
            }
            sender.push(std::move(response)); ++send_pending_;
            if (!sender.active) {
                try { start_send(index); } catch (...) { stop(); throw; }
            }
            return !stopped_;
        }
        [[nodiscard]] auto drain_session(std::uint64_t key) -> bool {
            auto now=Clock::now(); auto seconds=wall(); if (!seconds) { stop(); return false; }
            for (unsigned i=0;i<16 && !stopped_ && send_pending_<16;++i) {
                auto response=state_.dispatcher().poll_session(key,state_.key(),now,*seconds);
                if (!response) {
                    if (std::holds_alternative<UdpRelayFailure>(response.error())) return true;
                    stop(); return false;
                }
                if (!*response) break;
                if (!enqueue_response(std::move(**response))) return false;
            }
            return !stopped_;
        }
        auto relay_loop() -> udp_capy::task<> {
            std::array<std::uint64_t,32> ready{};
            while (!stopped_) {
                if (send_pending_>=16) {
                    send_space_.clear();
                    if (stopped_) break;
                    if (send_pending_>=16) {
                        auto [ec]=co_await send_space_.wait();
                        if (ec || stopped_) break;
                        continue;
                    }
                }
                auto count=co_await relay_waiter_.wait_ready(ready);
                if (stopped_ || count==0) break;
                for (std::size_t i=0;i<count && !stopped_ && send_pending_<16;++i)
                    if (!drain_session(ready[i])) co_return;
            }
        }
        // At most 16 responses are being sent or waiting across all sockets.
        [[nodiscard]] auto tick() -> bool {
            if (!started_ || stopped_) return false;
            auto now=Clock::now(); auto seconds=wall(); if (!seconds) { stop(); return false; }
            resolver_.cancel_expired(now);
            if (!state_.dispatcher().expire(now,*seconds)) { stop(); return false; }
            if (traffic_) traffic_->maintain(now);
            if (sniff_owner_) {sniff_owner_->tick(now);drain_ordered();now=Clock::now();}
            for (unsigned i=0;i<64 && send_pending_<16;++i) {
                auto response=state_.dispatcher().poll(state_.key(),now,*seconds);
                if (!response) {
                    // A relay socket error has already closed that socket. Other
                    // sessions can continue on the next tick.
                    if (std::holds_alternative<UdpRelayFailure>(response.error())) break;
                    stop(); return false;
                }
                if (!*response) break;
                if (!enqueue_response(std::move(**response))) return false;
            }
            return true;
        }
    public:
        auto stop() noexcept -> void {
            if (stopped_) return;
            stopped_=true; running_atomic_.store(false,std::memory_order_release);
            if (attached_) state_.dispatcher().observe_fds({});
            if (ingress_) ingress_->remove(this);
            for (auto& receive : receive_stops_) receive.request_stop();
            timer_stop_.request_stop();
            relay_stop_.request_stop();
            relay_waiter_.stop();
            send_space_.set();
            resolver_.stop();
            if (sniff_owner_) sniff_owner_->stop();
            if (ordered_ && stop_ordered_) { try { ordered_->stop(); } catch (...) { std::terminate(); } }
            for (auto& sender:senders_) { send_pending_-=sender.slots.size(); sender.clear(); }
            for (auto& socket:sockets_) socket->close(); if (attached_) state_.dispatcher().close_relays();
        }
        [[nodiscard]] auto timer_waiting() const noexcept -> bool { return timer_waiting_; }
        [[nodiscard]] auto running() const noexcept -> bool { return running_atomic_.load(std::memory_order_acquire); }
        [[nodiscard]] auto relay_sockets() const noexcept -> std::size_t { return state_.dispatcher().sockets(); }
        [[nodiscard]] auto idle() const noexcept -> bool {
            return !state_.dispatcher().active() && !send_pending_ && resolver_.drained() &&
                (!sniff_owner_ || sniff_owner_->empty());
        }
        [[nodiscard]] auto drained() const noexcept -> bool {
            if (ordered_ && stop_ordered_) { try { if (!ordered_->drained()) return false; } catch (...) { std::terminate(); } }
            return !receive_active_ && !timer_active_ && !relay_active_ && !send_active_ && !send_pending_ && resolver_.drained() &&
                (!sniff_owner_ || sniff_owner_->empty());
        }
    };
    using UdpListener=BasicUdpListener<UdpDefaultLookup>;
}
