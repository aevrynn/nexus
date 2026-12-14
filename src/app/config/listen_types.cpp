module config.listen_types;
import std;

namespace config {
    auto ListenOptions::configured() const noexcept -> bool {
        return !bind_interface.empty() || routing_mark.has_value() || !netns.empty() ||
            tcp_fast_open.has_value() || multipath_tcp.has_value() || tcp_keepalive.has_value() ||
            tcp_keepalive_idle_s.has_value() || tcp_keepalive_interval_s.has_value() ||
            tcp_keepalive_count.has_value() || reuse_addr.has_value() || udp_fragment.has_value() ||
            udp_timeout_ms.has_value() || detour.has_value();
    }

    auto ListenOptions::valid() const noexcept -> bool {
        if (!bind_interface.empty()) {
            if (bind_interface.size() >= 16 || bind_interface == "." || bind_interface == ".." ||
                std::ranges::any_of(bind_interface, [](unsigned char c) {
                    return c == '/' || c == ':' || c <= 32 || c == 127;
                }))
                return false;
        }
        if (!netns.empty() && (netns.front() != '/' || netns.size() >= 4096 || netns.contains('\0')))
            return false;
        auto secs = [](auto v) { return !v || (*v >= 1 && *v <= 32767); };
        if (!secs(tcp_keepalive_idle_s) || !secs(tcp_keepalive_interval_s) ||
            (tcp_keepalive_count && (*tcp_keepalive_count < 1 || *tcp_keepalive_count > 127)))
            return false;
        if (tcp_keepalive == false && (tcp_keepalive_idle_s || tcp_keepalive_interval_s || tcp_keepalive_count))
            return false;
        if (udp_timeout_ms && (*udp_timeout_ms < 1000 || *udp_timeout_ms > 3600000))
            return false;
        return true;
    }

    auto GrpcTransport::effective_max_concurrent_streams(bool) const noexcept -> std::uint32_t {
        return max_concurrent_streams.value_or(0u);
    }
}
