export module cli.proxy_ntp;
import std;
import config;
import corosio;
import logging.cli;

export namespace cli {
    class NtpRuntime {
        struct Session {
            corosio::io_context io;
            std::stop_source stop_src;
            std::jthread worker;

            auto shutdown() noexcept -> void {
                stop_src.request_stop();
                if (worker.joinable()) worker.join();
            }
            ~Session() { shutdown(); }
        };
        std::optional<Session> session_;
    public:
        NtpRuntime();
        ~NtpRuntime();
        NtpRuntime(NtpRuntime const&) = delete;
        auto operator=(NtpRuntime const&) -> NtpRuntime& = delete;

        [[nodiscard]] auto start(std::optional<config::NtpConfig> const& cfg, logging::Runtime& logs)
            -> std::expected<void, std::string>;
        auto stop() noexcept -> void;
    };
}
