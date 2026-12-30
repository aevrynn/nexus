module relay;
import std;
import net.datagram_frame;
import proxy.v4;
import config;
import rulefile;
import crypto;
import shadowtls.v3;
import shadowtls.codec;
import shadowtls.stream;
import tls.profiles;
import tls.fingerprint;
import net.stream_relay;
import net.tcp_fast_open_stream;
import :stream_dial;
import capy;
import corosio;

namespace relay {
    namespace {
        struct StlsProfile {
            std::string host;
            std::uint16_t port = 0;
            std::string password;
            tls::ClientProfile tls;
            tls::Fingerprint fingerprint = tls::Fingerprint::native;
            std::optional<std::size_t> bootstrap;
            TcpSocketOptions options;
            bool strict_tls13 = true;

            ~StlsProfile() {
                crypto::cleanse(std::span(reinterpret_cast<std::uint8_t*>(password.data()), password.size()));
            }
        };

        template<StreamCarrier Mode>
        class StlsTunnel {
            using Lower = ProxyLowerStream;
            using Transport = std::conditional_t<Mode == StreamCarrier::layered, Lower, net::FastOpenStream>;
            using Socket = std::conditional_t<Mode == StreamCarrier::physical, io::tcp_socket,
                                              net::ByteStreamAdapter<Transport>>;
            Session& session_;
            io::io_context& context_;
            StlsProfile const& profile_;
            TcpSocketOptions const& physical_options_;
            bool relay_local_;
            TunnelFactory const* detour_ = nullptr;
            StreamDial dial_;
            // The verified stream borrows its socket. Keep all layers alive until
            // pending I/O has drained and destroy them in reverse binding order.
            [[no_unique_address]] std::conditional_t<Mode == StreamCarrier::layered,
                std::optional<Lower>, std::monostate> lower_;
            [[no_unique_address]] std::conditional_t<Mode == StreamCarrier::physical,
                std::monostate, std::optional<Socket>> adapter_;
            std::optional<shadowtls::VerifiedSocket<Socket>> stream_;
            bool canceled_ = false;

        public:
            StlsTunnel(Session& session, io::io_context& context, StlsProfile const& profile,
                       TcpSocketOptions const& options, bool relay_local, TunnelFactory const* detour = nullptr)
                : session_(session), context_(context), profile_(profile), physical_options_(options),
                  relay_local_(relay_local), detour_(detour) {}

            auto connect_until(io::endpoint, Clock::time_point deadline) -> capy::task<TunnelConnectResult> {
                auto connected = co_await dial_.connect(session_, context_, Mode, profile_.host, profile_.port,
                                                        profile_.bootstrap, physical_options_, detour_, deadline);
                if (canceled_ || session_.closed) co_return TunnelConnectResult::failed;
                if (connected != TunnelConnectResult::connected) co_return connected;
                auto& socket = [&]() -> Socket& {
                    if constexpr (Mode == StreamCarrier::physical) return dial_.tcp();
                    else if constexpr (Mode == StreamCarrier::fast_open) return adapter_.emplace(dial_.fast());
                    else return adapter_.emplace(lower_.emplace(dial_.tunnel()));
                }();
                auto now_sec = std::chrono::duration_cast<std::chrono::seconds>(std::chrono::system_clock::now().time_since_epoch()).count();
                auto hs = co_await shadowtls::handshake_client(
                    socket, profile_.tls, profile_.fingerprint, profile_.password,
                    deadline, now_sec, profile_.strict_tls13);
                if (!hs || canceled_ || session_.closed) {
                    cancel();
                    co_return Clock::now() >= deadline ? TunnelConnectResult::timeout : TunnelConnectResult::failed;
                }
                stream_.emplace(socket, std::move(hs->stream), std::move(hs->unread_wire));
                co_return TunnelConnectResult::connected;
            }

            auto cancel() noexcept -> void {
                if (std::exchange(canceled_, true)) return;
                if (stream_) stream_->cancel();
                else dial_.cancel();
            }
            auto packet_transport() const noexcept -> net::PacketTransport { return {}; }
            auto connect_packets(Clock::time_point) -> capy::task<TunnelConnectResult> { co_return TunnelConnectResult::failed; }
            auto send(std::span<std::uint8_t const> bytes) -> capy::task<bool> {
                if (!stream_) co_return false;
                auto ok = co_await stream_->send(bytes);
                if (ok) session_.touched = Clock::now();
                co_return ok;
            }
            auto read(std::span<std::uint8_t> bytes) -> capy::task<std::expected<std::size_t, std::string>> {
                if (!stream_) co_return std::unexpected("ShadowTLS closed");
                auto n = co_await stream_->read(bytes);
                if (n && *n) session_.touched = Clock::now();
                co_return n;
            }
            auto close_output() -> capy::task<bool> {
                return stream_ ? stream_->close_output() : Session::unavailable_transfer();
            }
            auto upload() -> capy::task<bool> {
                if (!stream_ || canceled_) return Session::unavailable_transfer();
                return net::stream_relay::upload(session_.byte_relay(*stream_, relay_local_));
            }
            auto download() -> capy::task<bool> {
                if (!stream_ || canceled_) return Session::unavailable_transfer();
                return net::stream_relay::download(session_.byte_relay(*stream_, relay_local_));
            }
        };
    }

#ifdef NEXUS_PROTOCOL_MODULES
#define make_shadowtls_factory nx_shadowtls
#endif
    auto make_shadowtls_factory(std::string_view host, std::uint16_t port, std::string_view password_file,
        std::string_view server_name, std::string_view ca_file, TlsKeyExchange exchange,
        std::optional<std::size_t> bootstrap, std::uint32_t timeout_ms, TcpSocketOptions options,
        TlsFingerprint fingerprint, bool strict_tls13, std::span<std::array<std::uint8_t,32> const> pins) -> std::expected<TunnelFactory, std::string> {
        if (!shadowtls::filter_codec()) return std::unexpected("invalid ShadowTLS filter ABI");
        if (host.empty() || host.size() > 253 || !port || !timeout_ms || timeout_ms > 3600000 || !options.valid())
            return std::unexpected("invalid ShadowTLS outbound options");
        auto pass = rulefile::read_password_file(password_file);
        if (!pass || pass->empty()) return std::unexpected("invalid ShadowTLS password-file");
        auto tls = tls::ClientProfile::load(
            server_name, ca_file, exchange == TlsKeyExchange::x25519 ? 0x001d : 0x11ec,
            exchange == TlsKeyExchange::x25519_mlkem768_only);
        if (!tls) return std::unexpected(std::move(tls.error()));
        tls->certificate_pins.assign(pins.begin(), pins.end());
        auto profile = std::make_unique<StlsProfile>(
            std::string(host), port, std::move(*pass), std::move(*tls), fingerprint, bootstrap, std::move(options), strict_tls13);
        auto* borrowed = profile.get();
        TunnelFactory factory{
            [profile = std::move(profile)](Session& s, io::io_context& ctx, bool relay_local, TcpSocketOptions const* inherited) -> pro::proxy<TunnelFacade> {
                auto const& physical = inherited ? *inherited : profile->options;
                if (physical.tcp_fast_open.value_or(false))
                    return pro::make_proxy<TunnelFacade, StlsTunnel<StreamCarrier::fast_open>>(s,ctx,*profile,physical,relay_local);
                return pro::make_proxy<TunnelFacade, StlsTunnel<StreamCarrier::physical>>(s,ctx,*profile,physical,relay_local);
            },
            timeout_ms,
            [borrowed](Session& s, io::io_context& ctx, TunnelFactory const& detour, bool relay_local) -> pro::proxy<TunnelFacade> {
                return pro::make_proxy<TunnelFacade, StlsTunnel<StreamCarrier::layered>>(
                    s, ctx, *borrowed, borrowed->options, relay_local, &detour);
            },
            std::nullopt, borrowed->options.configured()};
        factory.pinned_egress = PinnedEgress::from(borrowed->options.binding);
        return factory;
    }
}
