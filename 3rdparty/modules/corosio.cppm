module;
#include <boost/corosio/backend.hpp>
#include <boost/corosio/connect.hpp>
#include <boost/corosio/io_context.hpp>
#include <boost/corosio/local_stream_socket.hpp>
#include <boost/corosio/local_connect_pair.hpp>
#include <boost/corosio/tcp_socket.hpp>
#include <boost/corosio/tcp_acceptor.hpp>
#include <boost/corosio/socket_option.hpp>
#include <boost/corosio/udp_socket.hpp>
#include <boost/corosio/posix_stream_descriptor.hpp>
#if BOOST_COROSIO_HAS_IOCP
#include <boost/corosio/win_object_handle.hpp>
#endif
#include <boost/corosio/resolver.hpp>
#include <boost/corosio/endpoint.hpp>
#include <boost/corosio/local_endpoint.hpp>
#include <boost/corosio/ipv4_address.hpp>
#include <boost/corosio/ipv6_address.hpp>
#include <boost/corosio/delay.hpp>
#include <boost/corosio/shutdown_type.hpp>
#include <boost/corosio/signal_set.hpp>
#include <boost/corosio/timeout.hpp>

#include <memory>
#include <optional>
#include <string_view>
#include <system_error>
#include <utility>

export module corosio;
namespace corosio::detail { using ::boost::corosio::socket_option::reuse_address; }
export namespace corosio {
    using ::boost::corosio::io_context;
    using ::boost::corosio::io_context_options;
    using ::boost::corosio::local_stream_socket;
    using ::boost::corosio::connect_pair;
    using ::boost::corosio::connect;
    using ::boost::corosio::tcp_socket;
    using ::boost::corosio::tcp_acceptor;
    using ::boost::corosio::family;
    using ::boost::corosio::udp_socket;
#if BOOST_COROSIO_POSIX || defined(BOOST_COROSIO_MRDOCS)
    using ::boost::corosio::posix_stream_descriptor;
#endif
    using ::boost::corosio::resolver;
    using ::boost::corosio::endpoint;
    using ::boost::corosio::endpoint_format;
    using ::boost::corosio::detect_endpoint_format;
    using ::boost::corosio::make_endpoint;
    using ::boost::corosio::local_endpoint;
    using ::boost::corosio::make_local_endpoint;
    using ::boost::corosio::ipv4_address;
    using ::boost::corosio::ipv6_address;
    using ::boost::corosio::delay;
    using ::boost::corosio::shutdown_send;
    using ::boost::corosio::signal_set;
    using ::boost::corosio::wait_type;
    using ::boost::corosio::timeout;
#if BOOST_COROSIO_HAS_EPOLL
    using ::boost::corosio::epoll;
#endif
#if BOOST_COROSIO_HAS_KQUEUE
    using ::boost::corosio::kqueue;
#endif
#if BOOST_COROSIO_HAS_IOCP
    using ::boost::corosio::iocp;
    using ::boost::corosio::win_object_handle;
#endif
    namespace socket_option {
        using ::boost::corosio::socket_option::keep_alive;
        using ::boost::corosio::socket_option::linger;
        using ::boost::corosio::socket_option::no_delay;
        using ::boost::corosio::socket_option::send_buffer_size;
        using ::boost::corosio::socket_option::receive_buffer_size;
        using ::boost::corosio::socket_option::reuse_port;
        using ::boost::corosio::socket_option::v6_only;
    }
    [[nodiscard]] auto set_listener_address_reuse(tcp_acceptor& acc) noexcept -> std::error_code;
    [[nodiscard]] inline constexpr auto unsafe_io_options() noexcept -> io_context_options {
        io_context_options opts{};
        opts.locking = ::boost::corosio::locking_mode::unsafe_io;
        return opts;
    }
#if BOOST_COROSIO_HAVE_LIBURING
    using ::boost::corosio::uring;
    inline constexpr bool has_uring=true;
#else
    inline constexpr bool has_uring=false;
#endif
    /// Probes once at runtime whether io_uring is usable (honors NEXUS_IO_BACKEND=epoll|io_uring|auto).
    [[nodiscard]] auto should_use_uring() noexcept -> bool;
    /// Returns the active runtime I/O backend name ("io_uring", "epoll", "kqueue", "iocp", "unknown").
    [[nodiscard]] auto runtime_backend_name() noexcept -> std::string_view;

    namespace detail {
        template <class Fn>
        constexpr auto with_backend_tag(bool use_uring, Fn&& fn) -> decltype(auto) {
#if BOOST_COROSIO_HAVE_LIBURING
            if (use_uring) return std::forward<Fn>(fn)(uring);
            return std::forward<Fn>(fn)(epoll);
#elif BOOST_COROSIO_HAS_EPOLL
            (void)use_uring;
            return std::forward<Fn>(fn)(epoll);
#elif BOOST_COROSIO_HAS_KQUEUE
            (void)use_uring;
            return std::forward<Fn>(fn)(kqueue);
#elif BOOST_COROSIO_HAS_IOCP
            (void)use_uring;
            return std::forward<Fn>(fn)(iocp);
#else
            (void)use_uring;
            return std::forward<Fn>(fn)();
#endif
        }
    }

    inline auto make_io_context(bool use_uring) -> io_context {
        return detail::with_backend_tag(use_uring, [](auto... tag) { return io_context(tag...); });
    }

    inline auto make_io_context(bool use_uring, io_context_options const& opts) -> io_context {
        return detail::with_backend_tag(use_uring, [&](auto... tag) { return io_context(tag..., opts); });
    }

    inline auto make_unique_io_context(bool use_uring, io_context_options const& opts) -> std::unique_ptr<io_context> {
        return detail::with_backend_tag(use_uring, [&](auto... tag) { return std::make_unique<io_context>(tag..., opts); });
    }

    inline auto emplace_io_context(std::optional<io_context>& dst, bool use_uring) -> io_context& {
        return detail::with_backend_tag(use_uring, [&](auto... tag) -> io_context& { return dst.emplace(tag...); });
    }
}
