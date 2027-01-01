export module net.connect_stage;
import std;

export namespace net {
    // Both plain and TLS dials propagate the lower link's outcome unchanged.
    enum class ConnectResult { connected, retryable, failed, timeout };

    // Last pending operation on the session's serialized executor. TCP Fast
    // Open may combine dialing with the first write, so report it separately.
    // tcp_prepare covers explicit socket setup. tcp_network includes the
    // interface selector and its connection attempts as one operation.
    enum class ConnectStage : std::uint8_t { other, bootstrap, tcp, fast_open, tls, protocol, prepare, tcp_prepare, tcp_network };
    inline constexpr auto connect_stage_names = std::to_array<std::string_view>({
        "other", "bootstrap", "tcp", "fast_open", "tls", "protocol", "prepare", "tcp_prepare", "tcp_network"
    });
    static_assert(connect_stage_names.size() == std::to_underlying(ConnectStage::tcp_network) + 1u);
}
