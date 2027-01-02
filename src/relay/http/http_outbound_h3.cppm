module relay:http_outbound_h3;
import std;
import proxy.v5;
import :http_stream;
import :http_h3_connect;
import :http_h3_client;
import quic.http3_client_profile;
import quic.transport_options;
import tls.profiles;
import tls.fingerprint;
import quic.ech_config;
import net.connection_pool;
import net.operation_token;
import net.packet_stream_socket;
import net.unified_datagram;
import net.datagram_frame;
import platform.socket_options;
import capy;
import corosio;
import :types;
import :relay_pool;
import :server_interface;
import :tunnel_facade;
import :route_interface;
import :session_interface;
import :internal_decls;
import :quic_ech;
import :http_outbound_common;
import :http_connection_pool;
import :lower_packet_stream;

namespace relay::http_outbound {
    struct UnifiedH3Connector {
        using Socket = net::UnifiedDatagramSocket;
        LowerPacketStream lower;
        corosio::io_context& context;
        DialTarget const& target;
        TcpSocketOptions const& options;
        TunnelFactory const* factory = nullptr;
        quic_ech::Profile const& ech;
        DnsSlot dns, ech_dns;
        std::optional<quic::EchConfig> ech_cfg;
        bool canceled = false;

        UnifiedH3Connector(corosio::io_context& ctx, OutboundContext const& env, DialTarget const& peer,
                           TcpSocketOptions const& opts, TunnelFactory const* detour, quic_ech::Profile const& e)
            : lower(ctx), context(ctx), target(peer), options(opts), factory(detour), ech(e) {
            env.init_session(lower.session);
        }
        ~UnifiedH3Connector() { cancel(); }
        auto resolved_ech() const noexcept -> quic::EchConfig const* { return ech_cfg ? &*ech_cfg : nullptr; }
        auto cancel() noexcept -> void {
            canceled = true; ech_dns.cancel(); dns.cancel();
            lower.cancel();
        }
        auto prepare(Socket& socket, Clock::time_point deadline) -> capy::task<std::optional<corosio::endpoint>> {
            auto& state = lower.session;
            auto loaded_ech = co_await ech.resolve(state, context, ech_dns, target.bootstrap, target.port, deadline, quic_ech::Transport::quic);
            if (canceled || !loaded_ech) co_return std::nullopt;
            ech_cfg = std::move(*loaded_ech);
            std::optional<std::vector<corosio::endpoint>> resolved;
            auto const* fixed = target.address();
            if (fixed) {
                if (!valid_bootstrap_endpoint(state, *fixed)) co_return std::nullopt;
            } else {
                resolved = target.bootstrap
                    ? co_await resolve_bootstrap_owned(state, context, dns, *target.bootstrap, target.host, target.port, deadline)
                    : co_await resolve_local_owned(state, context, dns, target.host, target.port, deadline);
                if (canceled || !resolved) co_return std::nullopt;
            }
            auto candidates = fixed ? std::span(fixed, 1) : std::span<corosio::endpoint const>(*resolved);
            for (auto const& peer : candidates) {
                if (canceled) co_return std::nullopt;
                if (!valid_destination(peer)) continue;
                if (factory) {
                    if (co_await lower.connect(*factory, context, socket, peer, deadline) == TunnelConnectResult::connected)
                        co_return peer;
                    lower.cancel(); break;
                }
                auto error = options.binding.protect_path.empty()
                    ? socket.prepare_physical(peer, &options.binding, deadline)
                    : co_await socket.prepare_protected(peer, options.binding, deadline);
                if (canceled || state.closed) co_return std::nullopt;
                if (!error) co_return peer;
            }
            co_return std::nullopt;
        }
    };

    struct H3Worker : HttpConnectionPool<http_stream::OwnedH3ConnectClient<UnifiedH3Connector>> {
        using Conn = http_stream::OwnedH3ConnectClient<UnifiedH3Connector>;
        using Base = HttpConnectionPool<Conn>;
        using Pool = typename Base::Pool;

        DialTarget const& target;
        quic::Http3ClientProfile const& client_profile;
        quic_ech::Profile const& ech;
        TcpSocketOptions options; TunnelFactory const* detour; bool enable_datagrams;
        std::size_t retiring_ = 0;

        H3Worker(OutboundContext const& env, DialTarget const& peer,
                 quic::Http3ClientProfile const& mp, quic_ech::Profile const& e,
                 TcpSocketOptions opts, TunnelFactory const* lower, std::size_t max_sessions, std::uint32_t rotation_ms, std::uint32_t idle_ms, bool dgram)
            : Base(env, max_sessions, rotation_ms, idle_ms), target(peer),
              client_profile(mp), ech(e), options(std::move(opts)), detour(lower), enable_datagrams(dgram) {}

        auto retire_conn(std::unique_ptr<Conn> conn) noexcept -> void {
            ++retiring_;
            Conn::retire(std::move(conn), [](void* p) noexcept { --static_cast<H3Worker*>(p)->retiring_; }, this);
        }
        auto drained() const noexcept -> bool { return !reaper_.active() && !starting_conn && !retiring_ && pool.drained(); }
        auto reap(bool network) noexcept -> void {
            if (!network) return pool.trim_idle();
            if (starting_conn) starting_conn->stop();
            if (detour) return pool.retire_all();
            pool.retire_or_keep([this](auto& conn) noexcept -> bool {
                if (!conn.can_active_migrate()) return false;
                auto physical = options.binding;
                if (physical.network) {
                    auto paths = (*physical.network)(conn.peer_endpoint().is_v6());
                    physical.network = {};
                    if (!paths.indices.empty()) physical.interface_index = paths.indices.front();
                }
                return conn.migrate(&physical).has_value();
            });
        }
        ~H3Worker() { stop(); if (!drained()) std::terminate(); }

        struct AcquireResult {
            std::optional<typename Pool::Lease> lease;
            bool reused = false;
            TunnelConnectResult error = TunnelConnectResult::failed;
        };

        auto dial(Pool::Creation& slot, std::stop_source& caller_stop, Clock::time_point deadline)
            -> capy::task<AcquireResult> {
            auto conn = std::make_unique<Conn>(client_profile, enable_datagrams, env_.context,
                env_, target, options, detour, ech);
            struct Reg {
                H3Worker& w; std::unique_ptr<Conn>& conn;
                Reg(H3Worker& owner, std::unique_ptr<Conn>& c) noexcept : w(owner), conn(c) { w.starting_conn = c.get(); }
                ~Reg() { w.starting_conn = nullptr; if (conn) w.retire_conn(std::move(conn)); }
            } reg(*this, conn);
            typename Conn::StartResult started;
            {
                std::stop_callback cb(caller_stop.get_token(), [p = conn.get()]() noexcept { p->stop(); });
                started = co_await conn->start(env_.context, deadline);
            }
            if (started != Conn::StartResult::connected || caller_stop.stop_requested() || stopped) {
                co_return AcquireResult{.error = started == Conn::StartResult::timeout || Clock::now() >= deadline
                    ? TunnelConnectResult::timeout : TunnelConnectResult::failed};
            }
            auto lease = slot.commit(std::move(conn));
            if (!lease) co_return AcquireResult{.error = TunnelConnectResult::failed};
            co_return AcquireResult{.lease = std::move(*lease), .reused = false};
        }
    };

    struct H3Profile {
        DialTarget target;
        std::unique_ptr<http_stream::Profile> http;
        std::uint32_t timeout_ms = 10000;
        std::size_t max_sessions = 0;
        std::uint32_t rotation_ms = 0;
        TcpSocketOptions options;
        std::unique_ptr<quic::Http3ClientProfile> client_profile;
        quic_ech::Profile ech;
        WorkerEpoch workers_epoch{};
        std::mutex mutex;
        std::vector<std::unique_ptr<H3Worker>> physical;
        std::vector<std::unique_ptr<H3Worker>> layered;

        H3Profile(std::string h, std::uint16_t p, std::unique_ptr<http_stream::Profile> stream,
                  std::optional<std::size_t> bs, std::uint32_t tms,
                  std::size_t ms, TcpSocketOptions opts,
                  std::unique_ptr<quic::Http3ClientProfile> cp, quic_ech::Profile ech_in = {})
            : target{std::move(h), p, bs}, http(std::move(stream)),
              timeout_ms(tms), max_sessions(ms), options(std::move(opts)),
              client_profile(std::move(cp)), ech(std::move(ech_in)) {}

    };

    class H3Tunnel {
        using Worker = H3Worker;
        using Conn = typename Worker::Conn;
        using Lease = typename Worker::Pool::Lease;
        using StreamHandle = typename Conn::StreamHandle;

        // Bind a fresh deadline at each operation. The transfer loop owns
        // traffic accounting and cancels just the leased stream on failure.
        struct ByteStream {
            H3Profile const& profile;
            std::unique_ptr<StreamHandle> handle;
            auto deadline(this ByteStream const& self, bool closing = false) noexcept -> Clock::time_point {
                return Clock::now() + stream_timeout(*self.profile.http, closing);
            }
            auto send(this ByteStream& self, std::span<std::uint8_t const> bytes) -> capy::task<bool> {
                return self.handle->send(bytes, self.deadline());
            }
            auto read(this ByteStream& self, std::span<std::uint8_t> bytes) -> Session::ReadTask {
                return self.handle->read(bytes, self.deadline());
            }
            auto close_output(this ByteStream& self) -> capy::task<bool> {
                return self.handle->close_output(self.deadline(true));
            }
            auto cancel(this ByteStream& self) noexcept -> void { self.handle->cancel(); }
        };

        Session& session_;
        Worker& worker_;
        bool relay_local_;
        std::stop_source stop_;
        std::optional<Lease> lease_;
        ByteStream stream_;
        net::ProxyAddress remote_addr_{};
        std::string remote_host_;
        net::DatagramOutputFrame datagram_;
        bool ready_ = false, udp_mode_ = false, udp_opened_ = false, canceled_ = false, lease_reused_ = false;
        bool up_done_ = false, down_done_ = false;
        capy::async_event udp_opened_event_;

        auto connect_auth(std::string authority, Clock::time_point deadline) -> capy::task<TunnelConnectResult> {
            return connect_auth_pooled(worker_, stream_.profile, session_, stop_, canceled_, ready_, lease_, stream_.handle,
                std::move(authority), deadline);
        }

    public:
        H3Tunnel(Session& session, Worker& worker, H3Profile const& profile, bool relay_local)
            : session_(session), worker_(worker), relay_local_(relay_local), stream_{profile, {}} {}
        ~H3Tunnel() { cancel(); stream_.handle.reset(); lease_.reset(); }

        auto cancel() noexcept -> void {
            if (std::exchange(canceled_, true)) return;
            udp_opened_event_.set();
            stop_.request_stop();
            if (stream_.handle) stream_.handle->release();
            if (ready_ && relay_local_) session_.client.cancel();
        }
        auto connect_until(corosio::endpoint dst, Clock::time_point deadline) -> capy::task<TunnelConnectResult> { return connect_auth(format_authority(dst), deadline); }
        auto connect_domain(std::string_view domain, std::uint16_t port, Clock::time_point deadline) -> capy::task<TunnelConnectResult> { return connect_auth(format_domain_authority(domain, port), deadline); }
        auto packet_transport() const noexcept -> net::PacketTransport {
            return worker_.enable_datagrams ? net::PacketTransport{net::PacketTransportKind::framed, {}, false} : net::PacketTransport{};
        }
        auto connect_packets(Clock::time_point deadline) -> capy::task<TunnelConnectResult> { return connect_packets(net::ProxyAddress{}, deadline); }
        auto connect_packets(net::ProxyAddress const&, Clock::time_point deadline) -> capy::task<TunnelConnectResult> {
            if (!worker_.enable_datagrams || ready_ || canceled_ || session_.closed) co_return TunnelConnectResult::failed;
            auto res = co_await acquire_pooled_connection(worker_, stop_, deadline);
            if (!res.lease) co_return res.error;
            lease_.emplace(std::move(*res.lease));
            lease_reused_ = res.reused;
            udp_mode_ = true;
            ready_ = true;
            co_return TunnelConnectResult::connected;
        }

        auto send(std::span<std::uint8_t const> bytes) -> capy::task<bool> {
            if (!ready_ || canceled_) co_return false;
            if (udp_mode_) {
                auto frame = net::parse_uot(bytes);
                if (!frame) co_return false;
                if (!udp_opened_) {
                    if (!lease_) co_return false;
                    if (!frame->destination.store(remote_addr_)) co_return false;
                    if (remote_addr_.family == net::ProxyAddressFamily::ipv4) {
                        corosio::ipv4_address::bytes_type b{};
                        std::copy_n(remote_addr_.bytes.begin(), 4, b.begin());
                        remote_host_ = corosio::ipv4_address(b).to_string();
                    } else if (remote_addr_.family == net::ProxyAddressFamily::ipv6) {
                        corosio::ipv6_address::bytes_type b{};
                        std::copy_n(remote_addr_.bytes.begin(), 16, b.begin());
                        remote_host_ = corosio::ipv6_address(b).to_string();
                    } else {
                        remote_host_.assign(reinterpret_cast<char const*>(remote_addr_.bytes.data()), remote_addr_.length);
                    }
                    auto open_deadline = Clock::now() + std::chrono::milliseconds(stream_.profile.timeout_ms);
                    auto open_dl = lease_reused_ ? std::min(open_deadline, Clock::now() + std::chrono::seconds(3)) : open_deadline;
                    auto open_op = lease_->connection().open_connect_udp(
                        stream_.profile.client_profile->authority(), remote_host_, remote_addr_.port,
                        stream_.profile.http->authorization(), open_dl);
                    auto st = co_await net::OperationToken(std::move(open_op), stop_);
                    if (!st && !canceled_ && !session_.closed && (!lease_->connection().usable() || (lease_reused_ && Clock::now() >= open_dl)) && Clock::now() < open_deadline) {
                        std::uint64_t skip_seq = 0;
                        if (!lease_->connection().usable() || lease_->connection().leased_count() <= 1) lease_->connection().stop();
                        else skip_seq = lease_->sequence();
                        lease_.reset();
                        lease_reused_ = false;
                        auto fresh = co_await acquire_pooled_connection(worker_, stop_, open_deadline, skip_seq);
                        if (fresh.lease && !canceled_ && !session_.closed) {
                            lease_.emplace(std::move(*fresh.lease));
                            auto retry_op = lease_->connection().open_connect_udp(
                                stream_.profile.client_profile->authority(), remote_host_, remote_addr_.port, stream_.profile.http->authorization(), open_deadline);
                            st = co_await net::OperationToken(std::move(retry_op), stop_);
                        }
                    }
                    if (!st || canceled_ || session_.closed) {
                        if (st) (*st)->release();
                        lease_.reset();
                        co_return false;
                    }
                    stream_.handle = std::move(*st);
                    udp_opened_ = true;
                    udp_opened_event_.set();
                } else if (!frame->destination.matches(remote_addr_)) co_return false;
                bool ok = stream_.handle->send_datagram(frame->payload);
                if (ok) session_.touched = Clock::now();
                co_return ok;
            }
            if (!stream_.handle) co_return false;
            bool ok = co_await stream_.send(bytes);
            if (ok) session_.touched = Clock::now();
            co_return ok;
        }

        auto read(std::span<std::uint8_t> bytes) -> capy::task<std::expected<std::size_t, std::string>> {
            if (!ready_ || canceled_) co_return std::unexpected("HTTP/3 tunnel closed");
            if (udp_mode_) {
                while (!udp_opened_) {
                    udp_opened_event_.clear();
                    if (udp_opened_) break;
                    if (canceled_ || session_.closed) co_return std::unexpected("HTTP/3 UDP closed");
                    auto [ec] = co_await udp_opened_event_.wait();
                    if (ec) co_return std::unexpected("HTTP/3 UDP interrupted");
                }
                for (;;) {
                    if (bytes.empty()) co_return std::size_t{};
                    if (datagram_.pending()) {
                        session_.touched = Clock::now();
                        co_return datagram_.drain(bytes);
                    }
                    auto pkt = co_await stream_.handle->recv_datagram(stream_.deadline());
                    if (!pkt) co_return std::unexpected("HTTP/3 datagram stream closed");
                    if (auto written = datagram_.deliver({net::address_view(remote_addr_), *pkt}, bytes)) {
                        session_.touched = Clock::now();
                        co_return written;
                    }
                }
            }
            if (!stream_.handle) co_return std::unexpected("HTTP/3 stream closed");
            auto r = co_await stream_.read(bytes);
            if (r) session_.touched = Clock::now();
            co_return r;
        }

        auto close_output() -> capy::task<bool> {
            if (udp_mode_) return datagram_eof();
            if (!stream_.handle || canceled_) return Session::unavailable_transfer();
            return stream_.close_output();
        }
        auto upload() -> capy::task<bool> {
            if (!ready_ || !stream_.handle || canceled_ || std::exchange(up_done_, true)) return Session::unavailable_transfer();
            return session_.upload_stream(stream_, relay_local_);
        }
        auto download() -> capy::task<bool> {
            if (!ready_ || !stream_.handle || canceled_ || std::exchange(down_done_, true)) return Session::unavailable_transfer();
            return session_.download_stream(stream_, relay_local_);
        }
    private:
        static auto datagram_eof() -> capy::task<bool> { co_return true; }
    };

    auto make_h3_factory(std::unique_ptr<H3Profile>, bool enable_datagrams) -> TunnelFactory;
    auto make_h3_client_profile(tls::ClientProfile const&, std::string_view host, std::uint16_t port,
                                quic::TransportOptions, tls::Fingerprint) -> std::unique_ptr<quic::Http3ClientProfile>;
}
