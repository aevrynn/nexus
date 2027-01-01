// Sequential stream leases. The module decides when the next handshake is
// legal. The worker owns expiry, carrier lifetime and network generations.
module relay:plugin_pool;
import std;
import capy;
import corosio;
import proxy.v5;
import utility;
import functional;
import net.datagram_frame;
import net.unified_stream;
import relay.plugin;
import :types;
import :route_interface;
import :tunnel_facade;
import :session_interface;
import :internal_decls;
import :tcp_proxy_handshake;
import :relay_pool;
import :transport_workers;

namespace relay::plugin_pool {
    using Result = TunnelConnectResult;
    using Deadline = Clock::time_point;
    // The existing TCP and TLS tunnels own the dial, negotiated transport
    // and initial handshake. Keep a stable view of their persistent filter.
    struct Channel {
        std::optional<plugin::Stream>* storage;
        pro::proxy<TunnelFacade> transport;
        bool stopping = false;

        template<class T>
        explicit Channel(std::unique_ptr<T> owner) : storage(&owner->storage), transport(std::move(owner)) {}
        auto stream(this Channel& self) noexcept -> plugin::Stream& { return **self.storage; }
        auto cancel(this Channel& self) noexcept -> void {
            if (!std::exchange(self.stopping, true)) self.transport->cancel();
        }
    };

    template<class T, class... Args>
    auto bind(Args&&... args) -> Channel {
        return Channel{std::make_unique<tcp_proxy_detail::Filtered<T>>(std::forward<Args>(args)...)};
    }

    using Open = functional::move_only_function<Channel(Session&, corosio::io_context&, TcpSocketOptions const&,
                                                        TunnelFactory const*) const>;
    struct Worker;
    struct Profile {
        TcpSocketOptions options;
        plugin::Handle codec;
        Open open;
        std::uint32_t timeout_ms;
        bool udp, fast_open;
        WorkerEpoch workers_epoch;
        std::mutex mutex;
        std::vector<std::unique_ptr<Worker>> physical, fast, layered;

        Profile(TcpSocketOptions tcp, plugin::Handle handle, Open make, bool datagrams, std::uint32_t timeout);
        ~Profile();
    };

    struct Connection {
        Session physical;
        Channel channel;
        bool parked = false;
        Connection(OutboundContext const& env, Profile const& profile, TcpSocketOptions const& options,
                   TunnelFactory const* detour)
            : physical(env.context), channel(profile.open(physical, env.context, options, detour)) {
            env.init_session(physical);
        }
        ~Connection() { cancel(); }
        auto cancel(this Connection& self) noexcept -> void {
            self.channel.cancel();
            if (!self.physical.closed) self.physical.close();
        }
    };

    struct Lease {
        Worker& worker;
        std::shared_ptr<Connection> connection;
        std::uint64_t generation = 0;
        Lease** link = nullptr;
        Lease* next = nullptr;

        explicit Lease(Worker& owner) noexcept : worker(owner) {}
        Lease(Lease const&) = delete;
        ~Lease();
        auto unlink(this Lease& self) noexcept -> void {
            if (!self.link) return;
            *self.link = self.next;
            if (self.next) self.next->link = self.link;
            self.link = nullptr;
        }
    };

    struct Worker {
        struct Idle {
            std::shared_ptr<Connection> connection;
            Deadline expires;
        };
        Profile const& profile;
        OutboundContext env;
        TcpSocketOptions const& options;
        TunnelFactory const* detour;
        PoolReaper reaper;
        // Fixed storage keeps release non-allocating. Detach a slot before
        // cancellation because a lower tunnel can release a lease inline.
        std::vector<Idle> idle;
        std::size_t first = 0, count = 0;
        Lease* active = nullptr;
        std::size_t outstanding = 0;
        std::uint64_t generation = 1;
        bool stopped = false;

        Worker(Profile const& p, OutboundContext const& e, TcpSocketOptions const& tcp,
               TunnelFactory const* lower) : profile(p), env(e), options(tcp), detour(lower) {
            idle.resize(profile.codec->cache.idle_limit);
        }
        auto environment(this Worker const& self) noexcept -> OutboundContext const& { return self.env; }
        auto size(this Worker const& self) noexcept -> std::size_t { return self.count; }
        auto next_reap(this Worker const& self) noexcept -> Deadline { return self.idle[self.first].expires; }
        auto drained(this Worker const& self) noexcept -> bool { return !self.outstanding && !self.reaper.active(); }

        auto reap(this Worker& self, Deadline now) noexcept -> void {
            while (self.count && self.idle[self.first].expires <= now) {
                auto node = std::move(self.idle[self.first].connection);
                if (++self.first == self.idle.size()) self.first = 0;
                --self.count;
                node->cancel();
            }
        }
        auto reap(this Worker& self, bool network) noexcept -> void {
            if (network && !++self.generation) return self.stop();
            self.reap(Deadline::max());
        }
        auto stop(this Worker& self) noexcept -> void {
            if (std::exchange(self.stopped, true)) return;
            self.reaper.stop();
            self.reap(Deadline::max());
            while (self.active) {
                // Pin the physical connection until synchronous cancellation
                // returns, even if the logical tunnel was destroyed meanwhile.
                auto node = self.active->connection;
                self.active->unlink();
                node->cancel();
            }
        }
        auto slot(this Worker& self, std::size_t offset) noexcept -> Idle& {
            auto pos = self.first + offset;
            return self.idle[pos < self.idle.size() ? pos : pos - self.idle.size()];
        }
        [[nodiscard]] auto take(this Worker& self, Lease& lease) -> bool {
            if (self.count) self.reap(Clock::now());
            if (self.stopped) return false;
            if (self.count) lease.connection = std::move(self.slot(--self.count).connection);
            else lease.connection = std::make_shared<Connection>(self.env, self.profile, self.options, self.detour);
            lease.generation = self.generation;
            lease.link = &self.active;
            lease.next = std::exchange(self.active, &lease);
            if (lease.next) lease.next->link = &lease.next;
            ++self.outstanding;
            return true;
        }
        auto release(this Worker& self, Lease& lease) noexcept -> void {
            lease.unlink();
            --self.outstanding;
            auto const& policy = self.profile.codec->cache;
            auto& connection = lease.connection;
            if (self.stopped || self.generation != lease.generation || !connection->parked ||
                connection->channel.stopping || self.count >= policy.idle_limit) {
                connection->cancel();
                return;
            }
            auto expiry = Clock::now() + std::chrono::milliseconds(policy.idle_ms);
            self.slot(self.count++) = {std::move(connection), expiry};
            self.reaper.added(self.count);
        }
    };

    Profile::Profile(TcpSocketOptions tcp, plugin::Handle handle, Open make, bool datagrams, std::uint32_t timeout)
        : options(std::move(tcp)), codec(std::move(handle)), open(std::move(make)),
          timeout_ms(timeout), udp(datagrams), fast_open(options.tcp_fast_open.value_or(false)) {}
    Profile::~Profile() = default;
    Lease::~Lease() { if (connection) worker.release(*this); }

    class Tunnel {
        Session& session_;
        Lease lease_;
        std::optional<Channel> packets_;
        Channel* channel_ = nullptr;
        bool local_, ready_ = false, stopped_ = false;

        auto connect(this Tunnel& self, corosio::endpoint endpoint, std::string_view domain, Deadline until,
                     bool packets, net::ProxyAddress const* first = nullptr) -> capy::task<Result> {
            auto& worker = self.lease_.worker;
            auto& session = self.session_;
            if (self.channel_ || self.stopped_ || session.closed || worker.stopped ||
                (packets ? !worker.profile.udp : domain.empty() && !valid_destination(endpoint))) co_return Result::failed;
            if (Clock::now() >= until) co_return Result::timeout;
            auto const generation = worker.generation;
            if (packets) {
                self.channel_ = &self.packets_.emplace(
                    worker.profile.open(session, worker.env.context, worker.options, worker.detour));
            } else {
                if (!worker.take(self.lease_)) co_return Result::failed;
                self.channel_ = &self.lease_.connection->channel;
            }
            utility::scope_exit rollback{[&]() noexcept { if (!self.ready_) self.cancel(); }};
            auto& channel = *self.channel_;
            Result result;
            if (packets) {
                result = first ? co_await channel.transport->connect_packets(*first, until)
                               : co_await channel.transport->connect_packets(until);
            } else if (std::exchange(self.lease_.connection->parked, false)) {
                auto accepted = co_await channel.stream().connect(endpoint, domain, false, until, session.stop.get_token(),
                                                                  nullptr, worker.profile.timeout_ms);
                result = accepted ? Result::connected : Result::failed;
            } else {
                result = domain.empty() ? co_await channel.transport->connect_until(endpoint, until)
                                        : co_await channel.transport->connect_domain(domain, endpoint.port(), until);
            }
            if (channel.stopping || session.closed || worker.stopped) co_return Result::failed;
            if (Clock::now() >= until) co_return Result::timeout;
            if (result != Result::connected) co_return result;
            if (!*channel.storage) co_return Result::failed;
            if (generation != worker.generation) co_return Result::retryable;
            self.ready_ = true;
            co_return Result::connected;
        }
    public:
        Tunnel(Session& s, Worker& w, bool local) : session_(s), lease_(w), local_(local) {}
        Tunnel(Tunnel const&) = delete;
        ~Tunnel() { cancel(); }

        auto cancel(this Tunnel& self) noexcept -> void {
            if (std::exchange(self.stopped_, true) || !self.channel_) return;
            if (self.packets_) return self.packets_->cancel();
            auto node = self.lease_.connection;
            if (self.ready_ && !node->channel.stopping && node->channel.stream().park()) node->parked = true;
            else node->cancel();
        }
        auto connect_until(this Tunnel& self, corosio::endpoint endpoint, Deadline until) -> capy::task<Result> {
            return self.connect(endpoint, {}, until, false);
        }
        auto connect_domain(this Tunnel& self, std::string_view domain, std::uint16_t port, Deadline until)
            -> capy::task<Result> {
            return self.connect(corosio::endpoint(corosio::ipv4_address{}, port), domain, until, false);
        }
        auto connect_packets(this Tunnel& self, Deadline until) -> capy::task<Result> {
            return self.connect({}, {}, until, true);
        }
        auto connect_packets(this Tunnel& self, net::ProxyAddress const& first, Deadline until) -> capy::task<Result> {
            return self.connect({}, {}, until, true, &first);
        }
        auto packet_transport(this Tunnel const& self) noexcept -> net::PacketTransport {
            auto const& profile = self.lease_.worker.profile;
            if (!profile.udp) return {};
            return {net::PacketTransportKind::framed, profile.codec->framing(), false};
        }
        auto send(this Tunnel& self, plugin::Input data) -> capy::task<bool> {
            if (!self.ready_ || self.stopped_) co_return false;
            auto sent = co_await self.channel_->stream().send(data);
            if (sent) self.session_.touched = Clock::now();
            co_return sent;
        }
        auto read(this Tunnel& self, plugin::Bytes data) -> capy::task<std::expected<std::size_t, std::string>> {
            if (!self.ready_ || self.stopped_) co_return std::unexpected("pooled stream closed");
            auto result = co_await self.channel_->stream().read(data);
            if (result && *result) self.session_.touched = Clock::now();
            co_return result;
        }
        auto close_output(this Tunnel& self) -> capy::task<bool> {
            if (!self.ready_ || self.stopped_ || self.packets_) co_return false;
            co_return co_await self.channel_->stream().close_output();
        }
        auto upload(this Tunnel& self) -> capy::task<bool> {
            return self.session_.upload_stream(self, self.local_);
        }
        auto download(this Tunnel& self) -> capy::task<bool> {
            return self.session_.download_stream(self, self.local_);
        }
    };

    auto factory(TcpSocketOptions tcp, plugin::Handle codec, bool udp, std::uint32_t timeout, Open open)
        -> TunnelFactory {
        auto profile = std::make_unique<Profile>(std::move(tcp), codec, std::move(open), udp, timeout);
        auto result = transport_workers::make_tunnel_factory(std::move(profile), timeout,
            [](Session& session, Worker& worker, Profile&, bool local) {
                return pro::make_proxy<TunnelFacade, Tunnel>(session, worker, local);
            },
            [](Profile& owner, net::StreamCarrier mode, OutboundContext const& env, TunnelFactory const* lower, bool direct) {
                return transport_workers::install_worker(owner, mode, env, direct, [&](TcpSocketOptions const& options) {
                    auto worker = std::make_unique<Worker>(owner, env, options, lower);
                    worker->reaper.start(env.context, *worker);
                    return worker;
                });
            });
        result.plugin_profile = std::move(codec);
        result.packet_dual_family = udp;
        return result;
    }
}
