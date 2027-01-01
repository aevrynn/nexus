// Shared TCP & UDP inbound listener socket creation and ListenOptions application.
export module relay.listener_options;
import std;
import config.listen_types;
import platform.socket_options;
import platform.udp_batch;
import capy;
import corosio;

export namespace relay {
    [[nodiscard]] inline auto to_socket_binding(config::ListenOptions const& opt,
        std::optional<std::uint32_t> fallback_mark = {}) noexcept
        -> std::expected<platform::SocketBinding, std::error_code> {
        if (!opt.valid()) return std::unexpected(std::make_error_code(std::errc::invalid_argument));
        platform::SocketBinding binding{};
        binding.network_namespace = opt.netns;
        if (!opt.bind_interface.empty()) {
            if (opt.bind_interface.size() >= binding.bind_interface.size())
                return std::unexpected(std::make_error_code(std::errc::invalid_argument));
            std::ranges::copy(opt.bind_interface, binding.bind_interface.begin());
        }
        binding.routing_mark = opt.routing_mark ? opt.routing_mark : fallback_mark;
        binding.reuse_addr = opt.reuse_addr;
        binding.udp_fragment = opt.udp_fragment;
        if (!binding.valid()) return std::unexpected(std::make_error_code(std::errc::invalid_argument));
        return binding;
    }

    [[nodiscard]] inline auto to_tcp_socket_options(config::ListenOptions const& opt,
        std::optional<std::uint32_t> fallback_mark = {}) noexcept
        -> std::expected<platform::TcpSocketOptions, std::error_code> {
        auto binding = to_socket_binding(opt, fallback_mark);
        if (!binding) return std::unexpected(binding.error());
        platform::TcpSocketOptions tcp{};
        tcp.binding = std::move(*binding);
        tcp.keepalive = opt.tcp_keepalive;
        tcp.keepalive_idle_seconds = opt.tcp_keepalive_idle_s;
        tcp.keepalive_interval_seconds = opt.tcp_keepalive_interval_s;
        tcp.keepalive_count = opt.tcp_keepalive_count;
        tcp.multipath_tcp = opt.multipath_tcp;
        tcp.tcp_fast_open = opt.tcp_fast_open;
        if (!tcp.valid()) return std::unexpected(std::make_error_code(std::errc::invalid_argument));
        return tcp;
    }

    [[nodiscard]] inline auto effective_udp_timeout_ms(config::ListenOptions const& opt,
        std::uint32_t fallback_ms = 300000) noexcept -> std::uint32_t {
        return opt.udp_timeout_ms.value_or(fallback_ms);
    }

    [[nodiscard]] inline auto apply_tcp_listen_options(std::uintptr_t handle, config::ListenOptions const& opt, bool ipv6,
        bool tproxy = false, bool admission_reuse = false,
        std::optional<std::uint32_t> fallback_mark = {}) noexcept -> std::error_code {
        if (handle == platform::kInvalidSocketHandle) return std::make_error_code(std::errc::bad_file_descriptor);
        using NativeSocket = decltype(std::declval<corosio::tcp_socket const&>().native_handle());
        if constexpr (std::is_signed_v<NativeSocket>) {
            if (handle > static_cast<std::uintptr_t>(std::numeric_limits<NativeSocket>::max()))
                return std::make_error_code(std::errc::bad_file_descriptor);
        }
        auto tcp = to_tcp_socket_options(opt, fallback_mark);
        if (!tcp) return tcp.error();
        if (admission_reuse && !tcp->binding.reuse_addr && platform::supports_reuse_port())
            tcp->binding.reuse_addr = true;
        if (tcp->configured()) {
            if (auto err = platform::apply_tcp_options(handle, *tcp)) return err;
        }
        return platform::configure_tcp_listener_socket(
            handle, tcp->binding.reuse_addr, admission_reuse, opt.tcp_fast_open, ipv6, tproxy);
    }

    [[nodiscard]] inline auto apply_tcp_listen_options(int fd, config::ListenOptions const& opt, bool ipv6,
        bool tproxy = false, bool admission_reuse = false,
        std::optional<std::uint32_t> fallback_mark = {}) noexcept -> std::error_code {
        return apply_tcp_listen_options(platform::to_socket_handle(fd), opt, ipv6, tproxy, admission_reuse, fallback_mark);
    }

    [[nodiscard]] inline auto open_and_bind_tcp_listener(corosio::tcp_acceptor& acceptor,
        corosio::endpoint const& endpoint, config::ListenOptions const& opt,
        bool tproxy = false, bool reuse_port = false, bool admission_reuse = false,
        bool dual_stack_v6 = false, std::optional<std::uint32_t> fallback_mark = {}) noexcept -> std::error_code {
        if (!opt.valid()) return std::make_error_code(std::errc::invalid_argument);
        bool const ipv6 = endpoint.address().is_v6();
        bool const multipath = opt.multipath_tcp.value_or(false);
        if (multipath || !opt.netns.empty()) {
            auto handle = platform::open_physical_socket_handle(ipv6, false, multipath, opt.netns);
            if (!handle) return handle.error();
            using NativeSocket = decltype(acceptor.native_handle());
            if constexpr (std::is_signed_v<NativeSocket>) {
                if (*handle > static_cast<std::uintptr_t>(std::numeric_limits<NativeSocket>::max())) {
                    platform::close_unadopted_socket(*handle);
                    return std::make_error_code(std::errc::value_too_large);
                }
            }
            if (auto err = acceptor.assign(static_cast<NativeSocket>(*handle))) {
                platform::close_unadopted_socket(*handle);
                return err;
            }
        } else if (auto err = acceptor.open(ipv6 ? corosio::family::v6 : corosio::family::v4)) {
            return err;
        }
        if (auto err = apply_tcp_listen_options(platform::to_socket_handle(acceptor.native_handle()), opt, ipv6, tproxy, admission_reuse, fallback_mark))
            return err;
        if (ipv6) {
            if (auto err = acceptor.set_option(corosio::socket_option::v6_only(!dual_stack_v6))) return err;
        }
        if (reuse_port) {
            if (!platform::supports_reuse_port()) return std::make_error_code(std::errc::operation_not_supported);
            if (auto err = acceptor.set_option(corosio::socket_option::reuse_port(true))) return err;
        }
        return acceptor.bind(endpoint);
    }

    [[nodiscard]] inline auto apply_udp_listen_options(std::uintptr_t handle, config::ListenOptions const& opt, bool ipv6) noexcept
        -> std::error_code {
        if (handle == platform::kInvalidSocketHandle) return std::make_error_code(std::errc::bad_file_descriptor);
        using NativeSocket = decltype(std::declval<corosio::tcp_socket const&>().native_handle());
        if constexpr (std::is_signed_v<NativeSocket>) {
            if (handle > static_cast<std::uintptr_t>(std::numeric_limits<NativeSocket>::max()))
                return std::make_error_code(std::errc::bad_file_descriptor);
        }
        platform::disable_udp_connreset(handle);
        auto binding = to_socket_binding(opt);
        if (!binding) return binding.error();
        if (binding->configured()) {
            if (auto err = platform::apply_socket_binding(handle, *binding, true)) return err;
        }
        return platform::configure_udp_listener_socket(handle, binding->reuse_addr, binding->udp_fragment, ipv6);
    }

    [[nodiscard]] inline auto apply_udp_listen_options(int fd, config::ListenOptions const& opt, bool ipv6) noexcept
        -> std::error_code {
        return apply_udp_listen_options(platform::to_socket_handle(fd), opt, ipv6);
    }

    [[nodiscard]] inline auto open_and_bind_udp_listener(corosio::udp_socket& sock,
        corosio::endpoint const& endpoint, config::ListenOptions const& opt,
        bool reuse_port = false) noexcept -> std::error_code {
        if (!opt.valid()) return std::make_error_code(std::errc::invalid_argument);
        bool const ipv6 = endpoint.address().is_v6();
        if (!opt.netns.empty()) {
            auto handle = platform::open_physical_socket_handle(ipv6, true, false, opt.netns);
            if (!handle) return handle.error();
            using NativeSocket = decltype(sock.native_handle());
            if constexpr (std::is_signed_v<NativeSocket>) {
                if (*handle > static_cast<std::uintptr_t>(std::numeric_limits<NativeSocket>::max())) {
                    platform::close_unadopted_socket(*handle);
                    return std::make_error_code(std::errc::value_too_large);
                }
            }
            if (auto err = sock.assign(static_cast<NativeSocket>(*handle))) {
                platform::close_unadopted_socket(*handle);
                return err;
            }
        } else if (auto err = sock.open(ipv6 ? corosio::family::v6 : corosio::family::v4)) {
            return err;
        }
        if (auto err = apply_udp_listen_options(platform::to_socket_handle(sock.native_handle()), opt, ipv6)) return err;
        if (ipv6) {
            if (auto err = sock.set_option(corosio::socket_option::v6_only(true))) return err;
        }
        if (reuse_port) {
            if (!platform::supports_reuse_port()) return std::make_error_code(std::errc::operation_not_supported);
            if (auto err = sock.set_option(corosio::socket_option::reuse_port(true))) return err;
        }
        if (auto err = sock.bind(endpoint)) return err;
        platform::tune_udp_buffers_native(platform::to_socket_handle(sock.native_handle()));
        return {};
    }

    template<class CloseFn>
    inline auto relay_detour_stream(corosio::tcp_socket& client, corosio::tcp_socket& target,
        corosio::endpoint target_ep, bool const& closed,
        std::chrono::steady_clock::time_point& touched, CloseFn close_session) -> capy::task<> {
        if (target_ep.is_v6() && target_ep.address().to_v6().is_unspecified())
            target_ep = corosio::endpoint(corosio::ipv6_address::loopback(), target_ep.port());
        else if (target_ep.is_v4() && target_ep.address().to_v4().to_uint() == 0)
            target_ep = corosio::endpoint(corosio::ipv4_address::loopback(), target_ep.port());
        auto [ec] = co_await target.connect(target_ep);
        if (ec || closed) { close_session(); co_return; }
        auto pump = [&](corosio::tcp_socket& src, corosio::tcp_socket& dst) -> capy::task<capy::results<>> {
            std::array<std::uint8_t, 16384> buf;
            while (!closed) {
                auto [re, n] = co_await src.read_some(capy::mutable_buffer(buf.data(), buf.size()));
                if (re || !n) { (void)dst.shutdown(corosio::shutdown_send); break; }
                if (closed) break;
                auto [we, w] = co_await capy::write(dst, capy::const_buffer(buf.data(), n));
                if (we || w != n) { close_session(); co_return capy::results<>{}; }
                touched = std::chrono::steady_clock::now();
            }
            co_return capy::results<>{};
        };
        (void)co_await capy::when_all(pump(client, target), pump(target, client));
    }
}
