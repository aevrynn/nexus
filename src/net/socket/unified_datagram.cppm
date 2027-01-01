module;
#include <proxy/proxy_macros.h>

export module net.unified_datagram;
import std;
import proxy.v4;
import net.datagram_frame;
import net.packet_stream_socket;
import net.udp_connect;
import platform.socket_fast_io;
import platform.socket_options;
import capy;
import corosio;

export namespace net {
    PRO_DEF_MEM_DISPATCH(PacketLowerSend, send);
    PRO_DEF_MEM_DISPATCH(PacketLowerRead, read);
    PRO_DEF_MEM_DISPATCH(PacketLowerCancel, cancel);

    struct PacketLowerFacade : pro::facade_builder
        ::add_convention<PacketLowerSend, capy::task<bool>(std::span<std::uint8_t const>)>
        ::add_convention<PacketLowerRead, capy::task<std::expected<std::size_t, std::string>>(std::span<std::uint8_t>)>
        ::add_convention<PacketLowerCancel, void() noexcept>
        ::build {};

    struct ErasedPacketLower {
        pro::proxy_view<PacketLowerFacade> view;

        auto send(std::span<std::uint8_t const> bytes) -> capy::task<bool> {
            return view->send(bytes);
        }
        auto read(std::span<std::uint8_t> bytes) -> capy::task<std::expected<std::size_t, std::string>> {
            return view->read(bytes);
        }
        auto cancel() noexcept -> void {
            if (view) view->cancel();
        }
    };

    // Unified datagram socket supporting physical UDP sockets and packet-tunnel detours.
    // A physical socket only stores a pointer. The view and packet codec
    // share one allocation for the lifetime of an attached detour.
    class UnifiedDatagramSocket {
        corosio::io_context& context_;
        corosio::udp_socket udp_;
        struct Detour {
            ErasedPacketLower lower{};
            PacketStreamSocket<ErasedPacketLower> socket;
            explicit Detour(corosio::io_context& ctx) noexcept : socket(ctx) {}
        };
        std::unique_ptr<Detour> layered_;

    public:
        explicit UnifiedDatagramSocket(corosio::io_context& ctx) : context_(ctx), udp_(ctx) {}
        UnifiedDatagramSocket(UnifiedDatagramSocket const&) = delete;
        auto operator=(UnifiedDatagramSocket const&) -> UnifiedDatagramSocket& = delete;
        UnifiedDatagramSocket(UnifiedDatagramSocket&&) = delete;
        auto operator=(UnifiedDatagramSocket&&) -> UnifiedDatagramSocket& = delete;

        [[nodiscard]] auto is_layered() const noexcept -> bool { return layered_ != nullptr; }
        [[nodiscard]] auto native_handle() const noexcept -> int { return layered_ ? -1 : static_cast<int>(udp_.native_handle()); }

        auto prepare_physical(corosio::endpoint peer, platform::SocketBinding const* binding,
                              platform::SocketDeadline deadline) -> std::error_code {
            if (layered_ || (binding && !binding->protect_path.empty()))
                return std::make_error_code(std::errc::operation_not_supported);
            return net::prepare_udp_socket(udp_, peer, binding, deadline);
        }

        auto prepare_protected(corosio::endpoint const& peer, platform::SocketBinding const& binding,
                               platform::SocketDeadline deadline) -> capy::task<std::error_code> {
            if (layered_ || udp_.is_open()) return reject_protection();
            return net::prepare_protected_udp(udp_, peer, binding, deadline);
        }

        auto commit_physical(corosio::udp_socket&& fresh) noexcept -> void {
            if (layered_) return;
            udp_ = std::move(fresh);
        }

        template<class Lower>
        auto attach_detour(Lower& lower, PacketTransport transport, corosio::endpoint peer) -> bool {
            std::unique_ptr<Detour> layer(new (std::nothrow) Detour(context_));
            if (!layer) return false;
            layer->lower.view = pro::make_proxy_view<PacketLowerFacade>(lower);
            if (!layer->socket.attach(layer->lower, transport, peer)) return false;
            layered_ = std::move(layer);
            return true;
        }

        auto prepare_detour(std::chrono::steady_clock::time_point deadline) -> capy::task<bool> {
            if (!layered_) co_return false;
            co_return co_await layered_->socket.prepare(deadline);
        }

        [[nodiscard]] auto local_endpoint() const -> corosio::endpoint {
            return layered_ ? layered_->socket.local_endpoint() : udp_.local_endpoint();
        }

        auto close() noexcept -> void {
            if (layered_) {
                layered_->socket.close();
                layered_->lower.view = {};
            }
            udp_.close();
        }

        auto wait(corosio::wait_type w) {
            auto aw = udp_.wait(w);
            if (layered_) aw.ec_ = std::make_error_code(std::errc::operation_not_supported);
            else if (!udp_.is_open()) aw.ec_ = std::make_error_code(std::errc::bad_file_descriptor);
            return aw;
        }

        auto recv_from(capy::mutable_buffer buf, corosio::endpoint& from) -> capy::task<capy::results<std::size_t>> {
            return layered_ ? layered_->socket.recv_from(buf, from) : recv_physical(buf, from);
        }

        auto send_to(capy::const_buffer buf, corosio::endpoint to) -> capy::task<capy::results<std::size_t>> {
            return layered_ ? layered_->socket.send_to(buf, to) : send_physical(buf, to);
        }

    private:
        static auto reject_protection() -> capy::task<std::error_code> {
            co_return std::make_error_code(std::errc::operation_not_supported);
        }

        auto recv_physical(capy::mutable_buffer buf, corosio::endpoint& from) -> capy::task<capy::results<std::size_t>> {
            co_return co_await udp_.recv_from(buf, from);
        }

        auto send_physical(capy::const_buffer buf, corosio::endpoint to) -> capy::task<capy::results<std::size_t>> {
            if (platform::has_nonblock_udp_sendto() && udp_.is_open()) {
                platform::SocketPeer dst{};
                dst.port = to.port();
                if (to.is_v4()) {
                    dst.family = 4;
                    auto b = to.address().to_v4().to_bytes();
                    std::copy_n(b.begin(), 4, dst.address.begin());
                } else if (to.is_v6()) {
                    dst.family = 6;
                    auto v6 = to.address().to_v6();
                    auto b = v6.to_bytes();
                    std::copy_n(b.begin(), 16, dst.address.begin());
                    dst.scope_id = v6.scope_id();
                }
                if (dst.family == 4 || dst.family == 6) {
                    auto res = platform::try_sendto_nonblock(platform::to_socket_handle(udp_.native_handle()),
                        dst, {static_cast<std::byte const*>(buf.data()), buf.size()});
                    if (res.status == platform::FastIoStatus::ok)
                        co_return capy::results<std::size_t>{std::error_code{}, res.bytes};
                    if (res.status == platform::FastIoStatus::error)
                        co_return capy::results<std::size_t>{res.error, 0};
                }
            }
            co_return co_await udp_.send_to(buf, to);
        }
    };
}
