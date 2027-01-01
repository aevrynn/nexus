export module cli.proxy_ntp;
import std;
import config;
import logging.cli;
import platform.wall_clock;

export namespace cli {
    class NtpRuntime {
    public:
        NtpRuntime() = default;
        ~NtpRuntime() { stop(); }
        NtpRuntime(NtpRuntime const&) = delete;
        auto operator=(NtpRuntime const&) -> NtpRuntime& = delete;

        [[nodiscard]] auto start(std::optional<config::NtpConfig> const& cfg, logging::Runtime&)
            -> std::expected<void, std::string> {
            if (!cfg) {
                platform::set_wall_clock_offset_ms(0);
                return {};
            }
            return std::unexpected("NTP is not available in this build");
        }

        auto stop() noexcept -> void {
            platform::set_wall_clock_offset_ms(0);
        }
    };
}
