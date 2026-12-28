export module net.connect_stage;
import std;

export namespace net {
    // Last pending operation on the session's serialized executor. TCP Fast
    // Open may combine dialing with the first write, so report it separately.
    enum class ConnectStage : std::uint8_t { other, bootstrap, tcp, fast_open, tls, protocol, prepare };
    inline constexpr auto connect_stage_names = std::to_array<std::string_view>({
        "other", "bootstrap", "tcp", "fast_open", "tls", "protocol", "prepare"
    });
    static_assert(connect_stage_names.size() == std::to_underlying(ConnectStage::prepare) + 1u);
}
