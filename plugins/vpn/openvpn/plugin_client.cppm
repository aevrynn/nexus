module;
#include <nexus/protocol_ip.h>
#include <nexus/protocol_tls_memory.h>
export module plugin.openvpn.client;
import std;
export import plugin.openvpn.tunnel;

export namespace ovpn {
    class Client {
        Profile const& cfg_;
        nx_ip_host_v1 const& host_;
        nx_ip_io_v1 const& io_;
        std::uint64_t generation_;
        std::vector<std::size_t> order_;
        std::size_t start_{}, position_{};
        Attempt attempt_;
        std::uint64_t dial_{}, read_{}, write_{}, channel_{};
        std::uint64_t slice_{}, resume_{}, stop_deadline_{}, next_poll_{never};
        std::optional<nx_socket_address> peer_;
        bool tcp_{}, retiring_{}, stopped_{}, published_{};
        std::optional<Tunnel> tunnel_;
        TcpFrames frames_;
        std::unique_ptr<std::uint8_t[]> receive_;
        std::size_t capacity_{};
        struct Write {
            Bytes wire;
            std::size_t frames = 1;
        };
        std::deque<Write> queue_;
        std::size_t queued_frames_{};
        Bytes tcp_spare_;
        // Only the unconsumed suffix of a single read is ever retained.
        std::vector<Bytes> pending_;
        Bytes scratch_;

        static constexpr std::size_t max_queue = 256;
        static auto completed(void*, std::uint64_t, std::uint64_t, int, std::uint64_t,
                              std::size_t, nx_socket_address const*) noexcept -> void;
        auto now(this Client const& self) noexcept -> std::uint64_t {
            return self.cfg_.api.host->monotonic_ms();
        }
        auto wake(this Client const& self) noexcept -> void {
            self.host_.wake(self.host_.context, self.generation_);
        }
        auto close_channel(this Client& self) noexcept -> void {
            if (auto id = std::exchange(self.channel_, 0)) self.io_.close(self.host_.context, id);
        }
        auto submit_read() -> bool;
        auto emit(Packet ip) -> int;
        auto resume_read() -> bool;
        auto submit_write() -> bool;
        auto pop_write() -> void;
        auto drain() -> bool;
        auto send_stream(std::span<nx_ip_packet const> packets, std::uint64_t ms) -> int;
        auto send_datagrams(std::span<nx_ip_packet const> packets, std::uint64_t ms) -> int;
        auto launch(std::uint64_t ms) -> bool;
        auto retire(std::uint64_t ms) -> void;
        auto connected(std::uint64_t ms) -> bool;
        auto publish(PushConfig const& push) -> bool;
        auto process(Outcome result) -> bool;
        auto receive(Packet packet, std::uint64_t ms) -> bool;
        auto queue(Bytes packet) -> bool;
    public:
        Client(Profile const& cfg, nx_ip_host_v1 const& host, std::uint64_t generation);
        auto stop() -> void;
        [[nodiscard]] auto poll(std::uint64_t ms, std::uint64_t& next_ns) -> int;
        [[nodiscard]] auto send(std::uint64_t revision, std::span<nx_ip_packet const> packets, std::uint64_t ms) -> int;
    };
}
