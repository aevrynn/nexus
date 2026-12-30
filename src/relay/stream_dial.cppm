// One attempt per owner. Transport adapters borrow the selected socket until
// their pending reads and writes drain, including after cancellation.
module relay:stream_dial;
import std;
import capy;
import corosio;
import proxy.v4;
import net.tcp_fast_open_stream;
import net.unified_stream;
import :types;
import :tunnel_facade;
import :route_interface;
import :session_interface;
import :internal_decls;

namespace relay {
    enum class StreamCarrier : std::uint8_t { physical, layered, fast_open };

    class StreamDial {
        struct Lower : LowerConnector {
            auto read(std::span<std::uint8_t> bytes) { return tunnel->read(bytes); }
            auto send(std::span<std::uint8_t const> bytes) { return tunnel->send(bytes); }
            auto close_output() { return tunnel->close_output(); }
        };
        DnsSlot dns_;
        std::optional<corosio::tcp_socket> tcp_;
        std::unique_ptr<net::FastOpenStream> fast_;
        std::unique_ptr<Lower> lower_;
        bool started_ = false;
    public:
        StreamDial() = default;
        StreamDial(StreamDial const&) = delete;
        ~StreamDial();
        auto cancel() noexcept -> void;
        auto connect(Session&, corosio::io_context&, StreamCarrier, std::string const& host,
                     std::uint16_t port, std::optional<std::size_t> bootstrap,
                     TcpSocketOptions const&, TunnelFactory const*, Clock::time_point,
                     net::UnifiedStreamSocket* = nullptr) -> capy::task<TunnelConnectResult>;
        // Statically specialized adapters may bind directly after success.
        auto tcp() noexcept -> corosio::tcp_socket& { return *tcp_; }
        auto fast() noexcept -> net::FastOpenStream& { return *fast_; }
        auto tunnel() noexcept -> pro::proxy<TunnelFacade>& { return lower_->tunnel; }
    };

    StreamDial::~StreamDial() = default;

    auto StreamDial::cancel() noexcept -> void {
        if (dns_.canceled) return;
        dns_.cancel();
        if (lower_) lower_->cancel();
        else if (fast_) fast_->cancel();
        else if (tcp_) tcp_->cancel();
    }

    auto StreamDial::connect(Session& session, corosio::io_context& ctx, StreamCarrier mode,
                             std::string const& host, std::uint16_t port, std::optional<std::size_t> bootstrap,
                             TcpSocketOptions const& options, TunnelFactory const* detour, Clock::time_point deadline,
                             net::UnifiedStreamSocket* socket) -> capy::task<TunnelConnectResult> {
        using Result = TunnelConnectResult;
        if (started_ || dns_.canceled || session.closed || (mode == StreamCarrier::layered) != bool(detour))
            co_return Result::failed;
        started_ = true;
        if (Clock::now() >= deadline) co_return Result::timeout;
        if (detour) {
            lower_.reset(new Lower{{{}, &ctx, detour, host, port, bootstrap}});
            LowerConnector::Candidates candidates;
            auto result = co_await lower_->connect(session, deadline, candidates);
            if (session.closed || dns_.canceled) co_return Result::failed;
            if (result == Result::connected && socket) socket->bind(*lower_);
            co_return result;
        }
        auto resolved = bootstrap
            ? co_await resolve_bootstrap_owned(session, ctx, dns_, *bootstrap, host, port, deadline)
            : co_await resolve_local_owned(session, ctx, dns_, host, port, deadline);
        if (session.closed || dns_.canceled) co_return Result::failed;
        if (Clock::now() >= deadline) co_return Result::timeout;
        if (!resolved || resolved->empty()) co_return Result::retryable;
        if (mode == StreamCarrier::fast_open) {
            fast_ = std::make_unique<net::FastOpenStream>(ctx, std::move(*resolved), deadline, options);
            if (socket) socket->bind(*fast_);
            co_return Result::connected;
        }
        bool preparation_failed = false;
        auto attempt = connect_valid_destinations(tcp_.emplace(ctx), *resolved, options, preparation_failed, deadline);
        auto [error, selected] = co_await corosio::timeout(std::move(attempt), deadline);
        if (session.closed || dns_.canceled) co_return Result::failed;
        if (error) {
            if (capy::is_timeout(error) || Clock::now() >= deadline) co_return Result::timeout;
            co_return preparation_failed ? Result::failed : Result::retryable;
        }
        if (socket) socket->bind(*tcp_);
        co_return Result::connected;
    }
}
