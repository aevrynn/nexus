export module platform.core_shutdown;
import std;

export namespace platform::core_shutdown {
    // Upper bounds for exit notifications. Normal exits wake the supervisor immediately.
    inline constexpr int max_grace_ms = 30'000;
    inline constexpr int timeout_ms = max_grace_ms + 15'000; // DNS, firewall, policy and device cleanup
    inline constexpr int helper_timeout_ms = timeout_ms + 5'000; // reaping and returning the reply
    inline constexpr auto timeout = std::chrono::milliseconds(timeout_ms);
}
