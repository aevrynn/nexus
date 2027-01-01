module relay;
import platform.socket_options;
import :tcp_listener_helpers;

namespace relay {
    namespace tcp_listener_detail {
        auto tune_accepted_tcp_low_latency(NativeSocketHandle h) noexcept -> void {
            if (is_valid_native_socket(h)) platform::tune_tcp_low_latency(h);
        }
    }
}
