export module cli.local_control;
import std;
import cli.control_types;

export namespace cli {
    class LocalControl {
        static constexpr std::size_t kPipeSlots = 4;
        struct PipeSlotStorage {
            static constexpr std::uintptr_t kInvalidHandle = ~std::uintptr_t{0};
            std::uintptr_t pipe = kInvalidHandle;
            std::uintptr_t event = kInvalidHandle;
            alignas(std::uintptr_t) std::array<std::uint64_t, 4> overlapped{};
        };
        std::string pipe_utf8_;
        std::string instance_;
        std::wstring pipe_wide_;
        std::array<PipeSlotStorage, kPipeSlots> slots_{};
        AsyncPipeEngine engine_{kPipeSlots, std::chrono::milliseconds(2000)};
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
}
