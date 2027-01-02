module;
#include "../../../include/nexus/protocol_http.h"
module relay:http_outbound_h2;
import std;
import crypto;
import :http_stream;
import :http_h2_connect;
import net.connection_pool;
import net.operation_token;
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
import :tls_dial;
import :http_outbound_common;
import :http_connection_pool;

namespace relay::http_outbound {
    class H2TlsConnector {
        using Inner = tls_dial::Connector;

        corosio::io_context& context_;
        DialTarget const& target_;
        quic_ech::Profile const& ech_;
        DnsSlot ech_dns_;
        Session state_;
        std::optional<Inner> inner_;

    public:
        using Socket = typename Inner::Socket;

        H2TlsConnector(tls::detail::TransportMode mode, OutboundContext const& env, DialTarget const& target,
                       tls::ShapedClientProfile const& tls_profile, quic_ech::Profile const& ech,
                       TunnelFactory const* detour, TcpSocketOptions const& options)
            : context_(env.context), target_(target), ech_(ech), state_(env.context) {
            env.init_session(state_);
            if (mode == tls::detail::TransportMode::layered)
                inner_.emplace(env.context, tls_profile, std::in_place, state_, env.context, *detour, target.host, target.port, target.bootstrap, target.address());
            else
                inner_.emplace(mode, env.context, tls_dial::Resolver{state_, env.context, target.host, target.port, target.bootstrap, target.address()}, tls_profile, options);
        }
        ~H2TlsConnector() { cancel(); }
        auto connect(Clock::time_point dl) -> capy::task<bool> {
            auto ech = co_await ech_.resolve(state_, context_, ech_dns_, target_.bootstrap, target_.port, dl, quic_ech::Transport::tcp);
            if (state_.closed || !ech) co_return false;
            co_return co_await inner_->start(dl, *ech ? &**ech : nullptr,
                [&](std::span<std::uint8_t const> wire) { return ech_.record_retry_configs(target_.port, wire, quic_ech::Transport::tcp); }) == tls::detail::ConnectResult::connected;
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

    struct H2Worker : HttpConnectionPool<http_stream::ConnectH2Connection<H2TlsConnector>> {
        using Connector = H2TlsConnector;
        using Conn = http_stream::ConnectH2Connection<Connector>;
        using Base = HttpConnectionPool<Conn>;
        using Pool = typename Base::Pool;

        tls::detail::TransportMode mode;
        H2Profile const& profile;
        TunnelFactory const* detour;
        TcpSocketOptions options;

        H2Worker(tls::detail::TransportMode m, OutboundContext const& env, H2Profile const& p,
                 TunnelFactory const* lower, TcpSocketOptions opts, std::size_t max_sessions, std::uint32_t rotation_ms, std::uint32_t idle_ms)
            : Base(env, max_sessions, rotation_ms, idle_ms), mode(m), profile(p), detour(lower), options(std::move(opts)) {}

        auto drained() const noexcept -> bool { return !reaper_.active() && !starting_conn && pool.drained(); }
        auto reap(bool network) noexcept -> void {
            if (!network) return pool.trim_idle();
            if (starting_conn) starting_conn->stop();
            pool.reset_network();
        }
        ~H2Worker() { stop(); if (!drained()) std::terminate(); }

        struct AcquireResult {
            std::optional<typename Pool::Lease> lease;
            std::unique_ptr<Connector> h1_fallback;
            bool reused = false;
            TunnelConnectResult error = TunnelConnectResult::failed;
        };

        auto dial(Pool::Creation& slot, std::stop_source& caller_stop, Clock::time_point deadline)
            -> capy::task<AcquireResult>;
    };

    struct H2Profile {
        DialTarget target;
        std::unique_ptr<http_stream::Profile> http;
        bool allow_h1_fallback = false;
        bool fast_open = false;
        std::uint32_t timeout_ms = 10000;
        std::size_t max_sessions = 0;
        std::uint32_t rotation_ms = 0;
        TcpSocketOptions options;
        tls::ShapedClientProfile tls;
        quic_ech::Profile ech;
        WorkerEpoch workers_epoch{};
        std::mutex mutex;
        std::vector<std::unique_ptr<H2Worker>> physical;
        std::vector<std::unique_ptr<H2Worker>> layered;
        std::vector<std::unique_ptr<H2Worker>> fast;

        H2Profile(std::string h, std::uint16_t p, std::unique_ptr<http_stream::Profile> stream,
                  bool h1fb, bool fo, std::optional<std::size_t> bs,
                  std::uint32_t tms, std::size_t ms, TcpSocketOptions opts,
                  tls::ShapedClientProfile tls_in, quic_ech::Profile ech_in = {})
            : target{std::move(h), p, bs}, http(std::move(stream)), allow_h1_fallback(h1fb),
              fast_open(fo), timeout_ms(tms), max_sessions(ms),
              options(std::move(opts)), tls(std::move(tls_in)), ech(std::move(ech_in)) {}

    };

    inline auto H2Worker::dial(Pool::Creation& slot, std::stop_source& caller_stop, Clock::time_point deadline)
        -> capy::task<AcquireResult> {
        auto conn = std::make_unique<Conn>(mode, env_, profile.target, profile.tls, profile.ech, detour, options);
        struct Reg {
            H2Worker& w;
            Reg(H2Worker& owner, Conn* c) noexcept : w(owner) { w.starting_conn = c; }
            ~Reg() { w.starting_conn = nullptr; }
        } reg(*this, conn.get());
        typename Conn::StartResult started;
        {
            std::stop_callback cb(caller_stop.get_token(), [p = conn.get()]() noexcept { p->stop(); });
            started = co_await conn->start(deadline, profile.http->plan.stream_window, profile.http->plan.connection_window);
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
        if (!lease->connection().run(env_.context))
            co_return AcquireResult{.error = TunnelConnectResult::failed};
        co_return AcquireResult{.lease = std::move(*lease), .reused = false};
    }

    class H2Tunnel {
        using Worker = H2Worker;
        using Connector = typename Worker::Connector;
        using TlsByteStream = tls::detail::ByteStream<typename Connector::Socket>;
        using H2Stream = http_stream::H2ClientStream<typename Worker::Conn::Stream>;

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
            if (!profile_.http->authorization().empty()) req.append("Proxy-Authorization: ").append(profile_.http->authorization()).append("\r\n");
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
            return connect_auth_pooled(worker_, profile_, session_, stop_, canceled_, ready_, lease_, stream_,
                std::move(authority), deadline, [this](std::unique_ptr<Connector> fb, std::string_view host, Clock::time_point until) {
                    h1_conn_ = std::move(fb);
                    return handshake_h1(host, until);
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

    private:
        auto send_h1(std::span<std::uint8_t const> bytes) -> capy::task<bool> {
            if (!ready_ || canceled_ || !h1_stream_) co_return false;
            auto dl = Clock::now() + stream_timeout(*profile_.http);
            bool ok = co_await h1_stream_->send(bytes, dl);
            if (ok) session_.touched = Clock::now();
            co_return ok;
        }
        auto read_h1(std::span<std::uint8_t> bytes) -> Session::ReadTask {
            if (!ready_ || canceled_ || !h1_stream_) co_return std::unexpected("HTTP/2 tunnel closed");
            if (h1_tail_off_ < h1_tail_.size()) {
                auto n = std::min(bytes.size(), h1_tail_.size() - h1_tail_off_);
                std::copy_n(h1_tail_.data() + h1_tail_off_, n, reinterpret_cast<char*>(bytes.data()));
                h1_tail_off_ += n;
                if (h1_tail_off_ == h1_tail_.size()) { std::string{}.swap(h1_tail_); h1_tail_off_ = 0; }
                session_.touched = Clock::now();
                co_return n;
            }
            auto dl = Clock::now() + stream_timeout(*profile_.http);
            auto r = co_await h1_stream_->read(bytes, dl);
            if (!r) co_return std::unexpected("HTTP/1.1 TLS read failed");
            session_.touched = Clock::now();
            co_return *r;
        }
    public:
        auto send(std::span<std::uint8_t const> bytes) -> capy::task<bool> {
            if (!stream_) return send_h1(bytes);
            return stream_->send(bytes, Clock::now() + stream_timeout(*profile_.http), session_.touched);
        }
        auto read(std::span<std::uint8_t> bytes) -> Session::ReadTask {
            if (!stream_) return read_h1(bytes);
            return stream_->read(bytes, Clock::now() + stream_timeout(*profile_.http), session_.touched);
        }
        auto close_output() -> capy::task<bool> {
            if (!ready_ || canceled_) return Session::unavailable_transfer();
            auto dl = Clock::now() + stream_timeout(*profile_.http, true);
            if (stream_) return stream_->close_output(dl);
            return h1_stream_->close_output(dl);
        }
        auto upload() -> capy::task<bool> {
            if (!ready_ || canceled_ || std::exchange(up_done_, true)) return Session::unavailable_transfer();
            return session_.upload_stream(*this, relay_local_);
        }
        auto download() -> capy::task<bool> {
            if (!ready_ || canceled_ || std::exchange(down_done_, true)) return Session::unavailable_transfer();
            return session_.download_stream(*this, relay_local_);
        }
    };

    auto make_h2_factory(std::unique_ptr<H2Profile>) -> TunnelFactory;
}
