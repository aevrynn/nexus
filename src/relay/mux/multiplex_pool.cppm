module;
#include "../../../include/nexus/protocol_multiplex.h"

module relay:multiplex_pool;
import std;
import capy;
import corosio;
import relay.plugin;
import net.udp_socket;
import net.socket_stream;
import net.unified_stream;
import net.tcp_fast_open_stream;
import net.connection_pool;
import :types;
import :tunnel_facade;
import :session_interface;
import :internal_decls;
import :relay_pool;
import :stream_dial;
import :multiplex_session;
#ifdef MCPP_FEATURE_SETUP_HTTP_TUNNEL
import :http_tunnel_pool;
import :multiplex_tls;
#endif

namespace relay::multiplex {
    using Mode = net::StreamCarrier;
    using Result = TunnelConnectResult;
    struct Worker;

    struct Profile {
        plugin::Handle handle;
        DialTarget target;
        std::uint32_t timeout;
        TcpSocketOptions options;
        bool fast_open;
        bool udp;
#ifdef MCPP_FEATURE_SETUP_HTTP_TUNNEL
        std::optional<SecureOptions> secure;
#endif
        WorkerEpoch workers_epoch{};
        std::mutex mutex;
        std::vector<std::unique_ptr<Worker>> physical, layered, fast;

        Profile(plugin::Handle plugin, DialTarget dest, std::uint32_t ms, TcpSocketOptions socket,
                bool fast, bool packets);
        ~Profile();
    };

    class RawCarrier {
        net::UdpEndpoint peer_{};
        std::vector<net::UdpEndpoint> peers_;
        Session session_;
        StreamDial dial_;
        net::UnifiedStreamSocket socket_;
        net::SocketByteStream<net::UnifiedStreamSocket> stream_{socket_};
    public:
        explicit RawCarrier(OutboundContext const& env, bool layered) : session_(env.context) {
            env.init_session(session_);
            session_.physical_peer = &peer_;
            if (layered) session_.physical_peers = &peers_;
        }
        ~RawCarrier() { cancel(); }
        auto connect(this RawCarrier& self, corosio::io_context& ctx, Mode mode, DialTarget const& target,
                     TcpSocketOptions const& options, TunnelFactory const* detour, Time deadline)
            -> capy::task<Result> {
            return self.dial_.connect(self.session_, ctx, mode, target, options, detour, deadline, &self.socket_);
        }
        auto io(this RawCarrier& self) noexcept -> plugin::StreamIo { return plugin::StreamIo(self.stream_); }
        auto cancel(this RawCarrier& self) noexcept -> void {
            self.dial_.cancel();
            self.session_.close();
        }
        auto record_peer(this RawCarrier& self, Session& owner, Mode mode) -> void {
            if (!owner.physical_peer && !owner.physical_peers) return;
            if (mode == Mode::fast_open && !self.peer_.port)
                self.session_.record_physical_peer(self.dial_.fast().remote_endpoint());
            if (owner.physical_peer) {
                if (self.peer_.port) *owner.physical_peer = self.peer_;
                else if (!self.peers_.empty()) *owner.physical_peer = self.peers_.front();
            }
            if (auto* peers = owner.physical_peers) {
                if (!self.peers_.empty()) peers->insert(peers->end(), self.peers_.begin(), self.peers_.end());
                else if (self.peer_.port) peers->push_back(self.peer_);
            }
        }
    };

    // The pool owns the parent until both the reader root and every
    // independent lease release it. Teardown can reenter via a woken waiter.
    class Parent {
        Worker& worker_;
        capy::async_event& changed_;
        std::size_t max_streams_, leases_ = 0;
        unsigned active_calls_ = 0;
        bool running_ = false, stopped_ = false, starting_ = false;
#ifdef MCPP_FEATURE_SETUP_HTTP_TUNNEL
        std::unique_ptr<SecureCarrier> secure_;
        std::unique_ptr<RpcCarrier> rpc_;
#endif
        std::unique_ptr<RawCarrier> raw_;
        std::optional<Connection> protocol_;

        struct Guard {
            Parent& owner;
            explicit Guard(Parent& p) noexcept : owner(p) { ++owner.active_calls_; }
            ~Guard() {
                if (owner.active_calls_ == 1 && owner.stopped_ && !owner.starting_ &&
                    !owner.running_ && !owner.leases_) owner.clear();
                --owner.active_calls_;
                owner.changed_.set();
            }
        };
        struct Root {
            Parent* owner;
            explicit Root(Parent& p) noexcept : owner(&p) { p.running_ = true; }
            Root(Root const&) = delete;
            Root(Root&& other) noexcept : owner(std::exchange(other.owner, nullptr)) {}
            ~Root() {
                if (owner) {
                    Guard guard(*owner);
                    owner->running_ = false;
                    owner->cancel();
                }
            }
        };
        static auto run(Root root) -> capy::task<> { (void)co_await root.owner->protocol_->run(); }
        auto clear(this Parent& self) noexcept -> void {
            self.protocol_.reset();
            self.raw_.reset();
#ifdef MCPP_FEATURE_SETUP_HTTP_TUNNEL
            self.secure_.reset();
            self.rpc_.reset();
#endif
        }

    public:
        Parent(Worker& worker, capy::async_event& event, std::size_t maximum)
            : worker_(worker), changed_(event), max_streams_(maximum) {}
        Parent(Parent const&) = delete;
        ~Parent() {
            if (!drained()) std::terminate();
            clear();
        }
        auto protocol(this Parent& self) noexcept -> Connection& { return *self.protocol_; }
        auto record_peer(this Parent& self, Session& session, Mode mode) -> void {
            if (self.raw_) self.raw_->record_peer(session, mode);
        }
        auto acquired(this Parent& self) noexcept -> void { ++self.leases_; }
        auto released(this Parent& self) noexcept -> void {
            Guard guard(self);
            if (--self.leases_ == 0 && self.protocol_ && self.protocol_->exhausted()) self.cancel();
        }
        auto usable(this Parent const& self) noexcept -> bool {
            return !self.stopped_ && self.protocol_ && self.protocol_->usable() &&
                   (self.leases_ || !self.protocol_->exhausted());
        }
        auto available(this Parent const& self) noexcept -> bool {
            return self.usable() && (!self.max_streams_ || self.leases_ < self.max_streams_) &&
                   self.protocol_->available();
        }
        auto drained(this Parent const& self) noexcept -> bool {
            return !self.leases_ && !self.active_calls_ && !self.starting_ && !self.running_;
        }
        auto cancel(this Parent& self) noexcept -> void {
            if (std::exchange(self.stopped_, true)) return;
            Guard guard(self);
            if (self.protocol_) self.protocol_->cancel();
            if (self.raw_) self.raw_->cancel();
#ifdef MCPP_FEATURE_SETUP_HTTP_TUNNEL
            if (self.secure_) self.secure_->cancel();
            if (self.rpc_) self.rpc_->cancel();
#endif
        }
        auto start(this Parent&, Time) -> capy::task<Result>;
        auto launch(this Parent& self, corosio::io_context& context) -> void {
            capy::run_async(context.get_executor(), [] {}, [](std::exception_ptr) noexcept {})(run(Root(self)));
        }
    };

    struct Worker {
        using Pool = net::ConnectionPool<Parent, true>;
        using Lease = Pool::Lease;
        using Acquired = std::expected<Lease, Result>;

        Profile const& profile;
        OutboundContext env;
        Mode mode;
        TcpSocketOptions options;
        TunnelFactory const* detour;
        State state;
#ifdef MCPP_FEATURE_SETUP_HTTP_TUNNEL
        std::optional<http_tunnel_pool::PoolWorker> http_tunnel;
#endif
        DirectBufferPool buffers;
        capy::async_event changed;
        Pool pool;
        std::size_t starting = 0;
        std::stop_source stop_source, generation;
        bool monitoring = false;

        Worker(Profile const& p, OutboundContext const& context, Mode m, TcpSocketOptions const& opts,
               TunnelFactory const* lower)
            : profile(p), env(context), mode(m), options(opts), detour(lower),
              state(p.handle->multiplex->worker(p.handle->configuration), p.handle->multiplex->destroy_worker),
              pool(net::PoolOptions{.max_sessions = p.handle->limits.max_sessions,
                    .min_idle = p.handle->limits.min_idle,
                    .idle_timeout = std::chrono::milliseconds(p.handle->limits.idle_timeout_ms),
                    .check_interval = std::chrono::milliseconds(p.handle->limits.check_interval_ms),
                    .max_leases = std::size_t{0}}) {
#ifdef MCPP_FEATURE_SETUP_HTTP_TUNNEL
            if (p.secure && p.secure->rpc) http_tunnel.emplace(env, p.secure->endpoint(p.target), lower, opts, m);
#endif
        }
        ~Worker() {
            stop();
            if (!drained()) std::terminate();
        }

        auto environment(this Worker const& self) noexcept -> OutboundContext const& { return self.env; }
        auto stopped(this Worker const& self) noexcept -> bool { return self.stop_source.stop_requested(); }
        auto stop(this Worker& self) noexcept -> void {
            if (!self.stop_source.request_stop()) return;
            self.pool.stop();
            self.generation.request_stop();
#ifdef MCPP_FEATURE_SETUP_HTTP_TUNNEL
            if (self.http_tunnel) self.http_tunnel->stop();
#endif
            self.changed.set();
        }
        auto reap(this Worker& self, bool reset) noexcept -> void {
            self.buffers.clear();
            if (reset) {
                self.pool.reset_network();
                auto previous = std::exchange(self.generation, std::stop_source{});
                previous.request_stop();
            } else self.pool.trim_idle();
#ifdef MCPP_FEATURE_SETUP_HTTP_TUNNEL
            if (self.http_tunnel) self.http_tunnel->reap(reset);
#endif
            self.changed.set();
        }
        auto drained(this Worker const& self) noexcept -> bool {
#ifdef MCPP_FEATURE_SETUP_HTTP_TUNNEL
            if (self.http_tunnel && !self.http_tunnel->drained()) return false;
#endif
            return !self.monitoring && !self.starting && self.pool.drained();
        }

        auto start(this Worker&) -> void;
        auto create(this Worker&, Pool::Creation, Time, std::stop_token, bool warm) -> capy::task<Acquired>;
        auto acquire(this Worker&, std::stop_source&, Time, Index, bool&) -> capy::task<Acquired>;
    };
    inline Profile::Profile(plugin::Handle plugin, DialTarget dest, std::uint32_t ms, TcpSocketOptions socket,
                bool fast, bool packets)
        : handle(std::move(plugin)), target(std::move(dest)), timeout(ms),
          options(std::move(socket)), fast_open(fast), udp(packets) {}
    inline Profile::~Profile() = default;
}
