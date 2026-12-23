module relay:naive_outbound_h2;
import std;
import crypto;
import naive.h2_connect;
import net.connection_pool;
import net.operation_token;
import net.stream_relay;
import platform.socket_options;
import tls.profiles;
import tls.byte_stream;
import tls.corosio_application;
import tls.connector;
import quic.ech_config;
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
import :naive_outbound_common;

namespace relay::naive_out_detail {
    struct H2Resolver {
        Session& session;
        corosio::io_context& context;
        std::string const& host;
        std::uint16_t port;
        std::optional<std::size_t> bootstrap;
        DnsSlot slot;

        auto operator()(Clock::time_point deadline) -> capy::task<std::optional<std::vector<corosio::endpoint>>> {
            if (bootstrap) co_return co_await resolve_bootstrap_owned(session, context, slot, *bootstrap, host, port, deadline);
            co_return co_await resolve_local_owned(session, context, slot, host, port, deadline);
        }
        auto cancel() noexcept -> void { slot.cancel(); }
    };

    struct H2Lower {
        using Candidates = LowerConnector::Candidates;
        Session& session;
        LowerConnector connector;
        H2Lower(Session& s, OutboundContext const& env, TunnelFactory const& detour,
                std::string const& host, std::uint16_t port, std::optional<std::size_t> bs)
            : session(s), connector{{}, &env.context, &detour, host, port, bs} {}
        auto connect(Clock::time_point dl, Candidates& c) -> capy::task<tls::detail::ConnectResult> {
            switch (co_await connector.connect(session, dl, c)) {
            case TunnelConnectResult::connected: co_return tls::detail::ConnectResult::connected;
            case TunnelConnectResult::retryable: co_return tls::detail::ConnectResult::retryable;
            case TunnelConnectResult::timeout: co_return tls::detail::ConnectResult::timeout;
            default: co_return tls::detail::ConnectResult::failed;
            }
        }
        auto retry() noexcept -> bool { return connector.retry(); }
        auto read(std::span<std::uint8_t> bytes) { return connector.tunnel->read(bytes); }
        auto send(std::span<std::uint8_t const> bytes) { return connector.tunnel->send(bytes); }
        auto close_output() { return connector.tunnel->close_output(); }
        auto cancel() noexcept -> void { connector.cancel(); }
    };

    class H2TlsConnector {
        using Inner = tls::detail::UnifiedConnector<H2Resolver, H2Lower, tls::ShapedClientProfile>;

        corosio::io_context& context_;
        std::uint16_t port_;
        std::optional<std::size_t> bootstrap_;
        quic_ech::Profile const& ech_;
        DnsSlot ech_dns_;
        Session state_;
        std::optional<Inner> inner_;

    public:
        using Socket = typename Inner::Socket;

        H2TlsConnector(tls::detail::TransportMode mode, OutboundContext const& env, std::string const& host,
                       std::uint16_t port, std::optional<std::size_t> bootstrap,
                       tls::ShapedClientProfile const& tls_profile, quic_ech::Profile const& ech,
                       TunnelFactory const* detour, TcpSocketOptions const& options)
            : context_(env.context), port_(port), bootstrap_(bootstrap), ech_(ech), state_(env.context) {
            state_.dns = env.resolve_dns();
            state_.local_dns = env.resolve_local_dns();
            state_.route_snapshot = env.resolve_route_snapshot();
            state_.tunnel_factories = env.factories;
            state_.direct_tcp_options = env.direct_options;
            if (mode == tls::detail::TransportMode::layered)
                inner_.emplace(env.context, tls_profile, std::in_place, state_, env, *detour, host, port, bootstrap);
            else
                inner_.emplace(mode, env.context, H2Resolver{state_, env.context, host, port, bootstrap, {}}, tls_profile, options);
        }
        ~H2TlsConnector() { cancel(); }
        auto connect(Clock::time_point dl) -> capy::task<bool> {
            auto ech = co_await ech_.resolve(state_, context_, ech_dns_, bootstrap_, port_, dl, quic_ech::Transport::tcp);
            if (state_.closed || !ech) co_return false;
            co_return co_await inner_->start(dl, *ech ? &**ech : nullptr,
                [&](std::span<std::uint8_t const> wire) { return ech_.record_retry_configs(port_, wire, quic_ech::Transport::tcp); }) == tls::detail::ConnectResult::connected;
        }
        auto application() noexcept -> tls::detail::ApplicationConnection<Socket>* { return inner_->application(); }
        auto negotiated_alpn() const noexcept -> std::string_view {
            auto const* neg = inner_->negotiated();
            if (!neg || !neg->alpn || neg->alpn->empty()) return {};
            return std::string_view(reinterpret_cast<char const*>(neg->alpn->data()), neg->alpn->size());
        }
        auto cancel() noexcept -> void {
            ech_dns_.cancel();
            if (inner_) inner_->cancel();
            state_.close();
        }
    };

    struct H2Profile;

    struct H2Worker : NaivePoolBase<naive::OwnedH2Connection<H2TlsConnector>> {
        using Connector = H2TlsConnector;
        using Conn = naive::OwnedH2Connection<Connector>;
        using Base = NaivePoolBase<Conn>;
        using Pool = typename Base::Pool;

        tls::detail::TransportMode mode;
        H2Profile const& profile;
        TunnelFactory const* detour;
        TcpSocketOptions options;

        H2Worker(tls::detail::TransportMode m, OutboundContext const& env, H2Profile const& p,
                 TunnelFactory const* lower, TcpSocketOptions opts, std::size_t max_sessions, std::uint32_t rotation_ms)
            : Base(env, max_sessions, rotation_ms), mode(m), profile(p), detour(lower), options(std::move(opts)) {}

        auto drained() const noexcept -> bool { return !reaper_.active() && !starting_conn && pool.drained(); }
        ~H2Worker() { stop(); if (!drained()) std::terminate(); }

        struct AcquireResult {
            std::optional<typename Pool::Lease> lease;
            std::unique_ptr<Connector> h1_fallback;
            bool reused = false;
            TunnelConnectResult error = TunnelConnectResult::failed;
        };

        auto acquire(std::stop_source& caller_stop, Clock::time_point deadline, bool allow_reuse = true,
                     std::uint64_t exclude_seq = 0) -> capy::task<AcquireResult>;
    };

    struct H2Profile {
        std::string host;
        std::uint16_t port = 443;
        std::string auth_header;
        std::vector<std::pair<std::string, std::string>> extra_headers;
        bool padding = false;
        bool allow_h1_fallback = false;
        bool fast_open = false;
        std::optional<std::size_t> bootstrap;
        std::uint32_t timeout_ms = 10000;
        std::size_t max_sessions = 0;
        std::uint32_t rotation_ms = 0;
        std::size_t stream_window = 0, connection_window = 0;
        TcpSocketOptions options;
        tls::ShapedClientProfile tls;
        quic_ech::Profile ech;
        WorkerEpoch workers_epoch{};
        std::mutex mutex;
        std::vector<std::unique_ptr<H2Worker>> physical;
        std::vector<std::unique_ptr<H2Worker>> layered;
        std::vector<std::unique_ptr<H2Worker>> fast;

        H2Profile(std::string h, std::uint16_t p, std::string auth,
                  std::vector<std::pair<std::string, std::string>> eh,
                  bool pad, bool h1fb, bool fo, std::optional<std::size_t> bs,
                  std::uint32_t tms, std::size_t ms, TcpSocketOptions opts,
                  tls::ShapedClientProfile tls_in, quic_ech::Profile ech_in = {})
            : host(std::move(h)), port(p), auth_header(std::move(auth)),
              extra_headers(std::move(eh)), padding(pad), allow_h1_fallback(h1fb),
              fast_open(fo), bootstrap(bs), timeout_ms(tms), max_sessions(ms),
              options(std::move(opts)), tls(std::move(tls_in)), ech(std::move(ech_in)) {}

        ~H2Profile() { cleanse_secret(auth_header); }
    };

    inline auto H2Worker::acquire(std::stop_source& caller_stop, Clock::time_point deadline, bool allow_reuse,
        std::uint64_t exclude_seq) -> capy::task<AcquireResult> {
        co_return co_await acquire_pooled_connection<AcquireResult>(*this, caller_stop, deadline, allow_reuse, exclude_seq,
            [&](auto& slot) -> capy::task<AcquireResult> {
                auto conn = std::make_unique<Conn>(mode, environment, profile.host, profile.port,
                                                   profile.bootstrap, profile.tls, profile.ech, detour, options);
                struct Reg {
                    H2Worker& w;
                    Reg(H2Worker& owner, Conn* c) noexcept : w(owner) { w.starting_conn = c; }
                    ~Reg() { w.starting_conn = nullptr; }
                } reg(*this, conn.get());
                typename Conn::StartResult started;
                {
                    std::stop_callback cb(caller_stop.get_token(), [p = conn.get()]() noexcept { p->stop(); });
                    started = co_await conn->start(deadline, profile.stream_window, profile.connection_window);
                }
                if (caller_stop.stop_requested() || stopped) co_return AcquireResult{.error = TunnelConnectResult::failed};
                if (started == Conn::StartResult::non_h2_tls && profile.allow_h1_fallback) {
                    auto fallback = conn->take_non_h2_connector();
                    if (fallback) co_return AcquireResult{.h1_fallback = std::move(fallback)};
                    co_return AcquireResult{.error = TunnelConnectResult::failed};
                }
                if (started != Conn::StartResult::connected)
                    co_return AcquireResult{.error = started == Conn::StartResult::timeout || Clock::now() >= deadline
                        ? TunnelConnectResult::timeout : TunnelConnectResult::failed};
                auto lease = slot.commit(std::move(conn));
                if (!lease) co_return AcquireResult{.error = TunnelConnectResult::failed};
                if (!lease->connection().run(environment.context))
                    co_return AcquireResult{.error = TunnelConnectResult::failed};
                co_return AcquireResult{.lease = std::move(*lease), .reused = false};
            });
    }

    class H2Tunnel {
        using Worker = H2Worker;
        using Connector = typename Worker::Connector;
        using TlsByteStream = tls::detail::ByteStream<typename Connector::Socket>;
        using H2Stream = naive::H2ClientStream<typename Worker::Conn::Stream>;

        Session& session_;
        Worker& worker_;
        H2Profile const& profile_;
        bool relay_local_;
        std::stop_source stop_;
        std::optional<typename Worker::Pool::Lease> lease_;
        std::unique_ptr<H2Stream> stream_;
        std::unique_ptr<Connector> h1_conn_;
        std::unique_ptr<TlsByteStream> h1_stream_;
        std::string h1_tail_;
        std::size_t h1_tail_off_ = 0;
        bool ready_ = false, canceled_ = false, up_done_ = false, down_done_ = false;

        auto handshake_h1(std::string_view authority, Clock::time_point deadline) -> capy::task<TunnelConnectResult> {
            auto* app = h1_conn_->application();
            if (!app) co_return TunnelConnectResult::failed;
            h1_stream_ = std::make_unique<TlsByteStream>(*app);
            std::string req = "CONNECT ";
            struct CleanseReq {
                std::string& s;
                ~CleanseReq() noexcept {
                    if (!s.empty()) crypto::cleanse(std::span<std::uint8_t>(reinterpret_cast<std::uint8_t*>(s.data()), s.size()));
                }
            } cleanse_req{req};
            req.append(authority).append(" HTTP/1.1\r\nHost: ").append(authority).append("\r\n");
            if (!profile_.auth_header.empty()) req.append("Proxy-Authorization: ").append(profile_.auth_header).append("\r\n");
            for (auto const& [k, v] : profile_.extra_headers) req.append(k).append(": ").append(v).append("\r\n");
            req += "Proxy-Connection: keep-alive\r\n\r\n";
            if (!co_await h1_stream_->send({reinterpret_cast<std::uint8_t const*>(req.data()), req.size()}, deadline))
                co_return TunnelConnectResult::failed;
            crypto::cleanse(std::span<std::uint8_t>(reinterpret_cast<std::uint8_t*>(req.data()), req.size()));
            req.clear();
            std::string buf;
            std::array<std::uint8_t, 1024> chunk{};
            while (buf.size() < 8192) {
                auto got = co_await h1_stream_->read(chunk, deadline);
                if (!got || !*got) co_return TunnelConnectResult::failed;
                buf.append(reinterpret_cast<char const*>(chunk.data()), *got);
                auto pos = buf.find("\r\n\r\n");
                if (pos != std::string::npos) {
                    auto sl = std::string_view(buf).substr(0, buf.find("\r\n"));
                    if (!sl.starts_with("HTTP/1.") || sl.size() < 12 || sl.substr(9, 3) != "200")
                        co_return TunnelConnectResult::failed;
                    if (pos + 4 < buf.size()) h1_tail_ = buf.substr(pos + 4);
                    ready_ = true;
                    co_return TunnelConnectResult::connected;
                }
            }
            co_return TunnelConnectResult::failed;
        }

        auto connect_auth(std::string authority, Clock::time_point deadline) -> capy::task<TunnelConnectResult> {
            co_return co_await connect_auth_pooled(worker_, profile_, session_, stop_, canceled_, ready_, lease_, stream_,
                authority, deadline, [&](std::unique_ptr<Connector> fb) -> capy::task<TunnelConnectResult> {
                    h1_conn_ = std::move(fb);
                    co_return co_await handshake_h1(authority, deadline);
                });
        }

    public:
        H2Tunnel(Session& session, Worker& worker, H2Profile const& profile, bool relay_local)
            : session_(session), worker_(worker), profile_(profile), relay_local_(relay_local) {}
        ~H2Tunnel() { cancel(); stream_.reset(); lease_.reset(); h1_stream_.reset(); h1_conn_.reset(); }

        auto cancel() noexcept -> void {
            if (std::exchange(canceled_, true)) return;
            stop_.request_stop();
            if (stream_) stream_->release();
            if (h1_stream_) h1_stream_->cancel();
            if (h1_conn_) h1_conn_->cancel();
            if (ready_ && relay_local_) session_.client.cancel();
        }
        auto connect_until(corosio::endpoint dst, Clock::time_point deadline) -> capy::task<TunnelConnectResult> {
            return connect_auth(format_authority(dst), deadline);
        }
        auto connect_domain(std::string_view domain, std::uint16_t port, Clock::time_point deadline) -> capy::task<TunnelConnectResult> {
            return connect_auth(format_domain_authority(domain, port), deadline);
        }
        auto packet_transport() const noexcept -> net::PacketTransport { return {}; }
        auto connect_packets(Clock::time_point) -> capy::task<TunnelConnectResult> { co_return TunnelConnectResult::failed; }

        auto send(std::span<std::uint8_t const> bytes) -> capy::task<bool> {
            if (!ready_ || canceled_) co_return false;
            auto dl = Clock::now() + std::chrono::seconds(300);
            bool ok = stream_ ? co_await stream_->send(bytes, dl) : co_await h1_stream_->send(bytes, dl);
            if (ok) session_.touched = Clock::now();
            co_return ok;
        }
        auto read(std::span<std::uint8_t> bytes) -> capy::task<std::expected<std::size_t, std::string>> {
            if (!ready_ || canceled_) co_return std::unexpected("HTTP/2 tunnel closed");
            if (h1_tail_off_ < h1_tail_.size()) {
                auto n = std::min(bytes.size(), h1_tail_.size() - h1_tail_off_);
                std::copy_n(h1_tail_.data() + h1_tail_off_, n, reinterpret_cast<char*>(bytes.data()));
                h1_tail_off_ += n;
                if (h1_tail_off_ == h1_tail_.size()) { std::string{}.swap(h1_tail_); h1_tail_off_ = 0; }
                session_.touched = Clock::now();
                co_return n;
            }
            auto dl = Clock::now() + std::chrono::seconds(300);
            if (stream_) {
                auto r = co_await stream_->read(bytes, dl);
                if (r) session_.touched = Clock::now();
                co_return r;
            }
            auto r = co_await h1_stream_->read(bytes, dl);
            if (!r) co_return std::unexpected("HTTP/1.1 TLS read failed");
            session_.touched = Clock::now();
            co_return *r;
        }
        auto close_output() -> capy::task<bool> {
            if (!ready_ || canceled_) co_return false;
            auto dl = Clock::now() + std::chrono::seconds(30);
            if (stream_) co_return co_await stream_->close_output(dl);
            co_return co_await h1_stream_->close_output(dl);
        }
        auto upload() -> capy::task<bool> {
            if (!ready_ || up_done_) co_return false;
            up_done_ = true;
            co_return co_await net::stream_relay::upload(net::ByteRelayAdapter{
                session_.client, *this, [this] { session_.touched = Clock::now(); }, relay_local_, session_.traffic_delivery()});
        }
        auto download() -> capy::task<bool> {
            if (!ready_ || down_done_) co_return false;
            down_done_ = true;
            co_return co_await net::stream_relay::download(net::ByteRelayAdapter{
                session_.client, *this, [this] { session_.touched = Clock::now(); }, relay_local_, session_.traffic_delivery()});
        }
    };
}
