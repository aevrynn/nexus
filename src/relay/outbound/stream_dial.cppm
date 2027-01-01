// One attempt per owner. Transport adapters borrow the selected socket until
// their pending reads and writes drain, including after cancellation.
module relay:stream_dial;
import std;
import capy;
import corosio;
import proxy.v4;
import net.tcp_fast_open_stream;
import net.unified_stream;
import net.connect_stage;
import :types;
import :tunnel_facade;
import :route_interface;
import :session_interface;
import :internal_decls;
import :physical_dial;

namespace relay {
    using StreamCarrier = net::StreamCarrier;

    // A companion datagram socket may need the exact interface chosen by TCP.
    struct PhysicalPeer {
        corosio::endpoint endpoint;
        std::uint32_t interface_index = 0;
    };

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
        auto connect(Session&, corosio::io_context&, StreamCarrier, DialTarget const&,
                     TcpSocketOptions const&, TunnelFactory const*, Clock::time_point,
                     net::UnifiedStreamSocket* = nullptr, PhysicalPeer* = nullptr) -> capy::task<TunnelConnectResult>;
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
                             DialTarget const& peer,
                             TcpSocketOptions const& options, TunnelFactory const* detour, Clock::time_point deadline,
                             net::UnifiedStreamSocket* socket, PhysicalPeer* control) -> capy::task<TunnelConnectResult> {
        using Result = TunnelConnectResult;
        if (started_ || dns_.canceled || session.closed || (mode == StreamCarrier::layered) != bool(detour))
            co_return Result::failed;
        started_ = true;
        if (Clock::now() >= deadline) co_return Result::timeout;
        auto const* fixed = peer.address();
        if (detour) {
            lower_.reset(new Lower{{{}, &ctx, detour, peer.host, peer.port, peer.bootstrap}});
            LowerConnector::Candidates candidates;
            auto result = co_await lower_->connect(session, deadline, candidates, fixed);
            if (session.closed || dns_.canceled) co_return Result::failed;
            if (Clock::now() >= deadline) co_return Result::timeout;
            if (result == Result::connected && socket) socket->bind(*lower_);
            co_return result;
        }
        std::optional<std::vector<corosio::endpoint>> resolved;
        if (fixed) {
            if (!valid_bootstrap_endpoint(session, *fixed)) co_return Result::retryable;
        } else {
            session.connect_stage = net::ConnectStage::bootstrap;
            resolved = peer.bootstrap
                ? co_await resolve_bootstrap_owned(session, ctx, dns_, *peer.bootstrap, peer.host, peer.port, deadline)
                : co_await resolve_local_owned(session, ctx, dns_, peer.host, peer.port, deadline);
            if (session.closed || dns_.canceled) co_return Result::failed;
            if (Clock::now() >= deadline) co_return Result::timeout;
            if (!resolved || resolved->empty()) co_return Result::retryable;
        }
        if (mode == StreamCarrier::fast_open) {
            session.connect_stage = net::ConnectStage::fast_open;
            fast_ = fixed ? std::make_unique<net::FastOpenStream>(ctx, *fixed, deadline, options)
                          : std::make_unique<net::FastOpenStream>(ctx, std::move(*resolved), deadline, options);
            if (socket) socket->bind(*fast_);
            co_return Result::connected;
        }
        bool preparation_failed = false;
        auto endpoints = fixed ? std::span(fixed, 1) : std::span<corosio::endpoint const>(*resolved);
        session.connect_stage = options.binding.network ? net::ConnectStage::tcp_network : net::ConnectStage::tcp;
        auto [error, selected] = co_await physical_dial(tcp_.emplace(ctx), endpoints, options, preparation_failed,
                                                        deadline, control ? &control->interface_index : nullptr);
        auto result = dial_result(error, preparation_failed, deadline, session.closed || dns_.canceled);
        if (result != Result::connected) co_return result;
        if (control) control->endpoint = selected;
        if (session.physical_peer || session.physical_peers) session.record_physical_peer(selected);
        if (session.physical_peers) session.record_physical_candidates(endpoints);
        if (socket) socket->bind(*tcp_);
        co_return Result::connected;
    }
}
