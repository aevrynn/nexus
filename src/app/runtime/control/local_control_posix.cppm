export module cli.local_control;
import std;
import cli.control_types;
import platform.unique_fd;

namespace cli::control_detail {
    inline constexpr std::string_view kControlVersion = "NEXUS/1";
    inline constexpr std::size_t kControlMaxRequest = 1024;
    inline constexpr std::size_t kControlMaxReply = 65536;

    auto dispatch_control_request(std::string_view wire, ControlRole role, ControlHandler handler)
        -> std::expected<std::string, std::string>;
#ifndef NEXUS_CONTROL_SEQPACKET
    auto send_control_once(std::string_view path, std::uint32_t owner_uid, std::span<std::string const> tokens)
        -> std::expected<std::string, std::pair<int, std::string>>;
#endif
    auto validate_control_socket_path(std::string_view path) noexcept -> bool;
    auto control_peer_uid(int fd) noexcept -> std::optional<std::uint32_t>;
    auto fill_control_random(std::span<std::uint8_t> out) noexcept -> bool;

    auto control_system_error(std::string_view action, int err) -> std::string;
    auto format_control_response(std::string_view req, bool oversized, ControlRole role, ControlHandler handler) -> std::string;
    auto encode_control_request(std::span<std::string const> tokens) -> std::expected<std::string, std::pair<int, std::string>>;
    auto decode_control_reply(std::string_view wire) -> std::expected<std::string, std::pair<int, std::string>>;
    auto prepare_control_directory(std::string_view path, bool shared_reader,
                                   platform::UniqueFd& directory, std::string& entry, std::string& instance)
        -> std::expected<void, std::string>;
    auto publish_control_socket(int directory_fd, std::string const& entry, int listener_fd, bool shared_reader,
                                std::uint64_t& device, std::uint64_t& inode) -> std::expected<void, std::string>;
}

export namespace cli {
    class LocalControl {
        using Clock = std::chrono::steady_clock;
        struct Peer {
            platform::UniqueFd fd;
            Clock::time_point expiry{};
            ControlRole role = ControlRole::reader;
            std::string in, out;
            std::size_t out_offset = 0;
            bool writing = false;
        };
        platform::UniqueFd listener_;
        platform::UniqueFd directory_;
        std::string entry_;
        std::string instance_;
        ControlDiagnostics diagnostics_{};
        std::uint64_t device_ = 0;
        std::uint64_t inode_ = 0;
        std::vector<Peer> peers_;
        std::optional<std::uint32_t> reader_;
        bool active_ = false;
    public:
        LocalControl() noexcept;
        ~LocalControl();
        LocalControl(LocalControl const&) = delete;
        auto operator=(LocalControl const&) -> LocalControl& = delete;
        auto start(std::string_view path, std::optional<std::uint32_t> reader = {}) -> std::expected<void, std::string>;
        auto poll(ControlHandler handler) -> void;
        auto stop() noexcept -> void;
        [[nodiscard]] auto active() const noexcept -> bool;
        [[nodiscard]] auto listen_native_fd() const noexcept -> int;
        [[nodiscard]] auto next_poll_delay() const noexcept -> std::optional<std::chrono::milliseconds>;
        [[nodiscard]] auto instance() const noexcept -> std::string_view;
        [[nodiscard]] auto diagnostics() const noexcept -> ControlDiagnostics;
    };

    auto run_control(int argc, char** argv) -> int;
#if defined(NEXUS_CONTROL_SEQPACKET) && defined(MCPP_FEATURE_MANAGEMENT) && !defined(MCPP_FEATURE_RUNTIME_ONLY)
    // One foreground management operation. Cancellation also interrupts pending socket waits.
    [[nodiscard]] auto request_local_control(std::string_view path, std::optional<std::uint32_t> server_uid,
        std::span<std::string const> tokens, std::stop_token stop = {},
        std::chrono::steady_clock::time_point deadline = {}) -> std::expected<std::string, std::string>;
#endif
}
