module tls.outbound_fragment;
import std;

namespace tls::detail {
    auto tcp_handle_acked_all(std::uintptr_t) noexcept -> bool {
        return false;
    }
}
