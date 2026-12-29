export module net.udp_connect;
import std;
import platform.socket_options;
import platform.network_selection;
import platform.udp_batch;
import corosio;
import capy;
import net.socket_protection;

export namespace net {
    namespace detail {
        [[nodiscard]] inline auto prepare_udp_socket_once(corosio::udp_socket& socket,
            corosio::endpoint const& peer,platform::SocketBinding const* binding,
            platform::SocketDeadline deadline) -> std::error_code {
            if (binding && !binding->valid()) return std::make_error_code(std::errc::invalid_argument);
            if (binding && !binding->network_namespace.empty()) {
                auto opened=platform::open_physical_socket_handle(peer.is_v6(),true,false,binding->network_namespace);
                if (!opened) return opened.error();
                using NativeSocket = decltype(socket.native_handle());
                if constexpr (std::is_signed_v<NativeSocket>) {
                    if (*opened > static_cast<std::uintptr_t>(std::numeric_limits<NativeSocket>::max())) {
                        platform::close_unadopted_socket(*opened);
                        return std::make_error_code(std::errc::value_too_large);
                    }
                }
                if (auto error=socket.assign(static_cast<NativeSocket>(*opened))) {
                    platform::close_unadopted_socket(*opened);
                    return error;
                }
            } else if (auto error=socket.open(peer.address().family())) return error;
            auto const handle = platform::to_socket_handle(socket.native_handle());
            platform::disable_udp_connreset(handle);
            auto port=binding ? binding->udp_bind_port.value_or(0) : std::uint16_t{};
            corosio::endpoint local;
            if (peer.is_v6()) {
                auto source = platform::network::bind_source<16>(binding);
                if (!source) { socket.close(); return source.error(); }
                local={corosio::ipv6_address(*source),port};
            } else {
                auto source = platform::network::bind_source<4>(binding);
                if (!source) { socket.close(); return source.error(); }
                local={corosio::ipv4_address(*source),port};
            }
            auto error=binding ? platform::apply_socket_binding(handle,*binding,true,deadline) : std::error_code{};
            if (!error && std::chrono::steady_clock::now()>=deadline) error=std::make_error_code(std::errc::timed_out);
            if (!error) error=socket.bind(local);
            if (!error) platform::tune_udp_buffers_native(handle);
            if (error) socket.close();
            return error;
        }
    }

    // One native socket per peer address family. A failed preparation leaves
    // the socket closed so another peer can be tried on the same owner.
    [[nodiscard]] auto prepare_udp_socket(corosio::udp_socket& socket,
        corosio::endpoint const& peer,platform::SocketBinding const* binding=nullptr,
        platform::SocketDeadline deadline=platform::SocketDeadline::max(),
        std::uint16_t avoid_local_port=0) -> std::error_code {
        auto error = detail::prepare_udp_socket_once(socket, peer, binding, deadline);
        if (error) return error;
        bool const ephemeral = !binding || !binding->udp_bind_port || *binding->udp_bind_port == 0;
        if (avoid_local_port != 0 && ephemeral && socket.local_endpoint().port() == avoid_local_port) {
            // Hold the colliding socket open while re-binding so the OS assigns a distinct port.
            corosio::udp_socket colliding = std::move(socket);
            socket = corosio::udp_socket(colliding.context());
            if (auto retry = detail::prepare_udp_socket_once(socket, peer, binding, deadline)) return retry;
            if (socket.local_endpoint().port() == avoid_local_port) {
                socket.close();
                return std::make_error_code(std::errc::address_in_use);
            }
        }
        return {};
    }

    auto prepare_protected_udp(corosio::udp_socket& socket, corosio::endpoint const& peer,
                               platform::SocketBinding binding, platform::SocketDeadline deadline)
        -> capy::task<std::error_code> {
        if (!binding.valid()) co_return std::make_error_code(std::errc::invalid_argument);
        auto path = std::exchange(binding.protect_path, {});
        if (auto ec = prepare_udp_socket(socket, peer, &binding, deadline)) co_return ec;
        auto ec = co_await protect_async(socket, path, deadline);
        if (ec) socket.close();
        co_return ec;
    }
}
