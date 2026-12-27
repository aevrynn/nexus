module relay;
import :tcp_listener_helpers;

namespace relay {
    namespace tcp_listener_detail {
        auto tune_accepted_tcp_low_latency(NativeSocketHandle) noexcept -> void {}
    }
}
