module relay:platform;
import std;
import corosio;
import platform.unique_fd;
import :types;

namespace relay::unix_listener_detail {
    [[nodiscard]] auto open_unix_socket() noexcept -> platform::UniqueFd;
    [[nodiscard]] auto accept_unix_socket(int listener_fd) noexcept -> platform::UniqueFd;
}

namespace relay::udp_batch_platform {
    struct UdpBatchOutItem {
        io::endpoint peer;
        std::uint8_t const* data = nullptr;
        std::size_t size = 0;
    };

    struct UdpBatchSlice {
        std::uint8_t const* data = nullptr;
        std::size_t size = 0;
    };

    using KeepGoingFn = bool (*)(void*) noexcept;
    using OnPacketFn = void (*)(void*, io::endpoint const&, std::span<std::uint8_t const>);

    auto drain_udp_recv_batch(std::uintptr_t handle, int max_rounds,
        KeepGoingFn keep_going, OnPacketFn on_packet, void* ctx) -> void;

    [[nodiscard]] auto try_send_udp_batch_multi(std::uintptr_t handle,
        std::span<UdpBatchOutItem const> items) noexcept -> std::expected<std::size_t, std::error_code>;

    [[nodiscard]] auto try_send_udp_batch_single(std::uintptr_t handle, io::endpoint const& peer,
        std::span<UdpBatchSlice const> items) noexcept -> std::expected<std::size_t, std::error_code>;
}
