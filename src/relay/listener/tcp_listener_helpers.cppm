module;
#include <cerrno>

module relay:tcp_listener_helpers;
import std;
import corosio;
import platform.socket_options;
import :types;

namespace relay::tcp_listener_detail {
    namespace io = ::corosio;

    using NativeSocketHandle = decltype(std::declval<io::tcp_socket const&>().native_handle());

    inline constexpr NativeSocketHandle kInvalidNativeSocket =
        std::is_unsigned_v<NativeSocketHandle> ? ~NativeSocketHandle(0) : static_cast<NativeSocketHandle>(-1);

    [[nodiscard]] inline constexpr auto is_valid_native_socket(NativeSocketHandle h) noexcept -> bool {
        if constexpr (std::is_unsigned_v<NativeSocketHandle>) return h != kInvalidNativeSocket;
        else return h >= 0;
    }

    inline auto close_native_socket(NativeSocketHandle h) noexcept -> void {
        if (!is_valid_native_socket(h)) return;
        platform::close_unadopted_socket(platform::to_socket_handle(h));
    }

    [[nodiscard]] auto dissociate_native_socket(NativeSocketHandle h) noexcept -> bool;

    [[nodiscard]] auto duplicate_native_socket(NativeSocketHandle src) noexcept
        -> std::expected<NativeSocketHandle, std::error_code>;

    [[nodiscard]] auto listen_native_socket(NativeSocketHandle fd) noexcept -> std::error_code;

    auto tune_accepted_tcp_low_latency(NativeSocketHandle h) noexcept -> void;

    // Move-only RAII guard for a released native TCP socket in cross-worker handoff.
    class AdoptedNativeSocket {
        NativeSocketHandle handle_ = kInvalidNativeSocket;
    public:
        AdoptedNativeSocket() noexcept = default;
        explicit AdoptedNativeSocket(NativeSocketHandle h) noexcept : handle_(h) {}
        AdoptedNativeSocket(AdoptedNativeSocket const&) = delete;
        auto operator=(AdoptedNativeSocket const&) -> AdoptedNativeSocket& = delete;
        AdoptedNativeSocket(AdoptedNativeSocket&& other) noexcept
            : handle_(std::exchange(other.handle_, kInvalidNativeSocket)) {}
        auto operator=(AdoptedNativeSocket&& other) noexcept -> AdoptedNativeSocket& {
            if (this != &other) { reset(); handle_ = std::exchange(other.handle_, kInvalidNativeSocket); }
            return *this;
        }
        ~AdoptedNativeSocket() { reset(); }
        [[nodiscard]] auto valid() const noexcept -> bool { return is_valid_native_socket(handle_); }
        [[nodiscard]] auto handle_ref() noexcept -> NativeSocketHandle& { return handle_; }
        [[nodiscard]] auto release() noexcept -> NativeSocketHandle {
            return std::exchange(handle_, kInvalidNativeSocket);
        }
        auto reset() noexcept -> void {
            close_native_socket(std::exchange(handle_, kInvalidNativeSocket));
        }
    };

    // Linux accept can report errors from a pending connection or
    // temporary descriptor and kernel buffer exhaustion.
    inline auto transient_accept_error(std::error_code error) noexcept -> bool {
        return error == std::errc::connection_aborted || error == std::errc::interrupted ||
            error == std::errc::network_down || error == std::errc::protocol_error ||
            error == std::errc::no_protocol_option || error == std::errc::host_unreachable ||
            error == std::errc::operation_not_supported || error == std::errc::network_unreachable ||
            error == std::errc::too_many_files_open || error == std::errc::too_many_files_open_in_system ||
            error == std::errc::no_buffer_space || error == std::errc::not_enough_memory
#ifdef EHOSTDOWN
            || error.default_error_condition() == std::error_condition(EHOSTDOWN, std::generic_category())
#endif
#ifdef ENONET
            || error.default_error_condition() == std::error_condition(ENONET, std::generic_category())
#endif
            ;
    }

    inline auto listener_endpoint(std::uint16_t port, bool ipv6,
        std::optional<std::array<std::uint8_t, 16>> const& address) -> io::endpoint {
        if (!address)
            return ipv6 ? io::endpoint(io::ipv6_address::loopback(), port)
                        : io::endpoint(io::ipv4_address::loopback(), port);
        if (ipv6) return {io::ipv6_address(*address), port};
        io::ipv4_address::bytes_type bytes{};
        std::copy_n(address->begin(), bytes.size(), bytes.begin());
        return {io::ipv4_address(bytes), port};
    }
}
