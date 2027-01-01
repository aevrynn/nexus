// Borrow a single dial for the lifetime of the connection. Select the
// carrier once. Ordinary reads and writes forward the original task.
module relay:tcp_proxy_stream;
import std;
import capy;
import corosio;
import proxy.v5;
import net.socket_stream;
import net.tcp_fast_open_stream;
import net.unified_stream;
import net.connect_stage;
import net.stream_relay;
import :types;
import :tunnel_facade;
import :session_interface;
import :internal_decls;
import :stream_dial;
import :tcp_proxy_handshake;
#ifdef NEXUS_PLUGIN_TLS
import httpupgrade;
import httpupgrade.stream;
import net.finalmask_tcp;
#endif

namespace relay::tcp_proxy_detail {
    class TcpProxyStream {
        using Input = std::span<std::uint8_t const>;
        using Output = std::span<std::uint8_t>;
        using Read = capy::task<std::expected<std::size_t, std::error_code>>;
        using Native = net::SocketByteStream<corosio::tcp_socket>;
        struct Layered {
            ProxyLowerStream raw;
            net::ByteStreamAdapter<ProxyLowerStream> socket{raw};
            net::SocketByteStream<decltype(socket)> stream{socket};
            explicit Layered(StreamDial& dial) : raw{dial.tunnel()} {}
        };

        StreamDial dial_;
        std::variant<std::monostate, Native, net::FastOpenStream*, Layered> carrier_;
#ifdef NEXUS_PLUGIN_TLS
        struct Masked {
            net::UnifiedStreamSocket source;
            net::finalmask::TcpMaskStream<net::UnifiedStreamSocket> mask;
            net::UnifiedStreamSocket wrapped;
            net::SocketByteStream<net::UnifiedStreamSocket> stream{wrapped};
            explicit Masked(PlainTransport const& options) : mask(source, options.mask) {
                wrapped.bind(mask);
            }
        };
        std::unique_ptr<Masked> masked_;
        std::vector<std::uint8_t> prefix_;
        std::size_t offset_ = 0;

        auto pull_prefix(Output out) -> Read {
            auto size = std::min(out.size(), prefix_.size() - offset_);
            std::copy_n(prefix_.data() + offset_, size, out.data());
            if ((offset_ += size) == prefix_.size()) {
                std::vector<std::uint8_t>{}.swap(prefix_);
                offset_ = 0;
            }
            co_return size;
        }
#endif
        template<class F>
        auto dispatch(F call) {
#ifdef NEXUS_PLUGIN_TLS
            if (masked_) return call(masked_->stream);
#endif
            if (auto* tcp = std::get_if<Native>(&carrier_)) return call(*tcp);
            if (auto* tfo = fast()) return call(*tfo);
            return call(std::get<Layered>(carrier_).stream);
        }

    public:
        TcpProxyStream() = default;
        TcpProxyStream(TcpProxyStream const&) = delete;

        auto fast() noexcept -> net::FastOpenStream* {
            auto* slot = std::get_if<net::FastOpenStream*>(&carrier_);
            return slot ? *slot : nullptr;
        }
        auto cancel() noexcept -> void {
#ifdef NEXUS_PLUGIN_TLS
            if (masked_) masked_->mask.cancel();
#endif
            dial_.cancel();
        }
        auto read(Output bytes, net::StreamDeadline deadline = {}) -> Read {
#ifdef NEXUS_PLUGIN_TLS
            if (!prefix_.empty()) return pull_prefix(bytes);
#endif
            return dispatch([&](auto& stream) { return stream.read(bytes, deadline); });
        }
        auto send(Input bytes, net::StreamDeadline deadline = {}) -> capy::task<bool> {
            return dispatch([&](auto& stream) { return stream.send(bytes, deadline); });
        }
        auto close_output() -> capy::task<bool> {
            return dispatch([](auto& stream) { return stream.close_output(); });
        }

        template<class Tls>
        auto connect(Session& session, corosio::io_context& ctx, BasicTcpProxyProfile<Tls> const& profile,
                     TcpSocketOptions const& options, TunnelFactory const* detour, Clock::time_point deadline,
                     PhysicalPeer* control = nullptr) -> capy::task<TunnelConnectResult> {
            using Result = TunnelConnectResult;
            auto mode = detour ? net::StreamCarrier::layered :
                options.tcp_fast_open.value_or(false) ? net::StreamCarrier::fast_open : net::StreamCarrier::physical;
            net::UnifiedStreamSocket* masked_source = nullptr;
#ifdef NEXUS_PLUGIN_TLS
            if (profile.plain && !profile.plain->mask.empty()) {
                masked_ = std::make_unique<Masked>(*profile.plain);
                masked_source = &masked_->source;
            }
#endif
            auto ready = co_await dial_.connect(session, ctx, mode, profile, options, detour, deadline,
                                                 masked_source, control);
            if (ready != Result::connected) co_return ready;
            if (mode != net::StreamCarrier::fast_open) session.connect_stage = net::ConnectStage::protocol;
            if (mode == net::StreamCarrier::fast_open) carrier_.emplace<net::FastOpenStream*>(&dial_.fast());
            else if (!masked_source) {
                if (detour) carrier_.emplace<Layered>(dial_);
                else carrier_.emplace<Native>(dial_.tcp());
            }
#ifdef NEXUS_PLUGIN_TLS
            if (profile.plain && profile.plain->upgrade) {
                auto upgraded = co_await httpupgrade::connect(*this, *profile.plain->upgrade, deadline);
                if (!upgraded) co_return Clock::now() >= deadline ? Result::timeout : Result::failed;
                prefix_ = std::move(upgraded->unread);
            }
#endif
            co_return Result::connected;
        }
    };
}
