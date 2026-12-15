export module packet.fd;
export import packet;
import std;

export namespace packet {
    enum class FdError { invalid_fd, blocking_fd, invalid_limit, end_of_file, packet_too_large, partial_write };
    template<class DeviceFailure> using FdFailureFor = std::variant<FdError, DeviceFailure, std::error_code>;
    template<class DeviceFailure> struct FdStepFor {
        bool input = false, input_delivered = false, input_backpressured = false;
        bool output_delivered = false, output_backpressured = false, output_discarded = false;
        std::optional<FdFailureFor<DeviceFailure>> input_error, output_error;
    };
    using FdFailure = FdFailureFor<DeviceError>;
    using FdStep = FdStepFor<DeviceError>;

    namespace fd_detail {
        using SetupFailure = std::variant<FdError, std::error_code>;
        [[nodiscard]] auto system_error() noexcept -> std::error_code;
        [[nodiscard]] auto raw_is_nonblocking(int fd) noexcept -> std::expected<bool, std::error_code>;
        [[nodiscard]] auto raw_read(int fd, void* data, std::size_t size) noexcept -> std::ptrdiff_t;
        [[nodiscard]] auto raw_write(int fd, void const* data, std::size_t size) noexcept -> std::ptrdiff_t;
        inline auto temporary(std::error_code error) noexcept -> bool {
            return error == std::errc::resource_unavailable_try_again ||
                   error == std::errc::operation_would_block ||
                   error == std::errc::no_buffer_space ||
                   error == std::errc::not_enough_memory ||
                   error == std::errc::interrupted;
        }
        inline auto validate(int fd, std::size_t mtu, std::size_t capacity) noexcept -> std::expected<void, SetupFailure> {
            if (fd < 0) return std::unexpected(SetupFailure{FdError::invalid_fd});
            if (!mtu || mtu > 65535 || mtu > capacity) return std::unexpected(SetupFailure{FdError::invalid_limit});
            auto nonblock = raw_is_nonblocking(fd);
            if (!nonblock) return std::unexpected(SetupFailure{nonblock.error()});
            if (!*nonblock) return std::unexpected(SetupFailure{FdError::blocking_fd});
            return {};
        }
        template<class Failure> inline auto convert(SetupFailure error) -> Failure {
            return std::visit([](auto value) -> Failure { return Failure{value}; }, error);
        }

        template<class Device>
        auto step_output(int fd, Device& device, std::size_t mtu, std::optional<typename Device::Packet>& output,
            FdStepFor<typename Device::Failure>& result) -> void {
            using Failure = FdFailureFor<typename Device::Failure>;
            if (!output) {
                auto packet = device.receive_packet();
                if (!packet) result.output_error = Failure{packet.error()};
                else if (*packet) output = std::move(**packet);
            }
            if (output && !device.valid_output(*output)) { output.reset(); result.output_discarded = true; }
            if (output) {
                auto bytes = device.packet_bytes(*output);
                if (bytes.size() > mtu) { result.output_error = Failure{FdError::packet_too_large}; output.reset(); }
                else {
                    auto count = raw_write(fd, bytes.data(), bytes.size());
                    if (count < 0) {
                        auto error = system_error();
                        if (temporary(error)) result.output_backpressured = true;
                        else { result.output_error = Failure{error}; output.reset(); }
                    } else if (static_cast<std::size_t>(count) != bytes.size()) {
                        result.output_error = Failure{FdError::partial_write};
                        output.reset();
                    } else {
                        if constexpr (requires { device.output_delivered(bytes); }) device.output_delivered(bytes);
                        result.output_delivered = true;
                        output.reset();
                    }
                }
            }
        }

        template<class Device>
        auto step(int fd, Device& device, std::size_t mtu, std::span<std::uint8_t> buffer, std::size_t& input_size,
            std::optional<typename Device::Packet>& output) -> FdStepFor<typename Device::Failure> {
            using Failure = FdFailureFor<typename Device::Failure>;
            FdStepFor<typename Device::Failure> result;
            step_output(fd, device, mtu, output, result);
            if (!input_size) {
                auto count = raw_read(fd, buffer.data(), buffer.size());
                if (count < 0) {
                    auto error = system_error();
                    if (!temporary(error)) result.input_error = Failure{error};
                } else if (!count) {
                    result.input_error = Failure{FdError::end_of_file};
                } else if (static_cast<std::size_t>(count) > mtu) {
                    result.input_error = Failure{FdError::packet_too_large};
                } else {
                    result.input = true;
                    input_size = static_cast<std::size_t>(count);
                }
            }
            if (input_size) {
                try {
                    auto sent = device.send(std::span<std::uint8_t const>(buffer).first(input_size));
                    if (sent) { result.input_delivered = true; input_size = 0; }
                    else if (device.retryable(sent.error())) result.input_backpressured = true;
                    else { result.input_error = Failure{sent.error()}; input_size = 0; }
                } catch (std::bad_alloc const&) { result.input_backpressured = true; }
            }
            return result;
        }
    }

    class FdPump {
        int fd_;
        MemoryLink* link_;
        std::size_t mtu_;
        Bytes buffer_;
        std::size_t input_size_ = 0;
        std::optional<QueuedPacket> output_;
        FdPump(int fd, MemoryLink& link, std::size_t mtu);
    public:
        ~FdPump();
        FdPump(FdPump&&) noexcept;
        auto operator=(FdPump&&) noexcept -> FdPump&;
        FdPump(FdPump const&) = delete;
        auto operator=(FdPump const&) -> FdPump& = delete;
        [[nodiscard]] static auto create(int fd, MemoryLink& link, std::size_t mtu) -> std::expected<FdPump, FdFailure>;
        using OutputValidator = bool (*)(void*, QueuedPacket const&) noexcept;
        [[nodiscard]] auto step(OutputValidator validator = nullptr, void* context = nullptr) -> FdStep;
        [[nodiscard]] auto step_output(OutputValidator validator = nullptr, void* context = nullptr) -> FdStep;
    };
}
