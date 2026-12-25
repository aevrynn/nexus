export module shadowsocks.udp_client;
import std;
import crypto.aead_context;
import shadowsocks.udp_replay;
import shadowsocks.key;
import shadowsocks.udp_cipher;
import shadowsocks.udp_common;
export import shadowsocks.udp_packet;

export namespace shadowsocks {
    enum class UdpClientError { invalid_key, packet, duplicate, too_old, full, exhausted, time_reversed,
                                missing, random, session_conflict, failed };

    // Serialized owner for one client ID. Its caller reserves locally emitted
    // IDs and handles sharing the same key with other processes. A response
    // using this association's client ID as its server ID is rejected.
    class UdpClientSession {
        using Clock=std::chrono::steady_clock;
        UdpPskState psk_state_{};
        crypto::AeadContext tx_aead_{};
        crypto::AeadContext rx_aead_{};
        std::array<std::uint8_t,8> rx_session_id_{};
        std::array<std::uint8_t,8> client_{};
        std::uint64_t next_=0;
        bool exhausted_=false;
        bool clock_failed_=false;
        std::optional<Clock::time_point> last_;
        Clock::time_point anchor_mono_{};
        std::uint64_t anchor_wall_=0;
        std::uint64_t last_wall_=0;
        std::size_t capacity_;
        CipherMethod method_;
        // A normal association sees a single server ID. Only rotated or
        // multi-worker IDs need the secondary lookup table.
        struct PrimaryServer {
            std::uint64_t key;
            UdpReplayWindow replay;
            explicit PrimaryServer(std::uint64_t id) : key(id) {}
        };
        std::unique_ptr<PrimaryServer> primary_;
        udp_detail::IntrusiveU64Table<UdpReplayWindow> additional_;
        [[nodiscard]] auto replay_for(std::uint64_t key) -> UdpReplayWindow*;
        [[nodiscard]] auto advance(Clock::time_point now, std::uint64_t wall) noexcept -> bool;
    public:
        UdpClientSession(std::span<std::uint8_t const> key, std::array<std::uint8_t,8> client,
                         std::size_t server_capacity,CipherMethod method=CipherMethod::aes);
        ~UdpClientSession();
        UdpClientSession(UdpClientSession const&)=delete;
        auto operator=(UdpClientSession const&) -> UdpClientSession& = delete;
        // Consumes the packet ID even when encoding fails. A failed or dropped
        // send must never be retried by reusing its packet ID. Recycled
        // storage must be disjoint from the input spans.
        [[nodiscard]] auto request(std::span<std::uint8_t const> address,
            std::span<std::uint8_t const> payload, std::span<std::uint8_t const> padding,
            Clock::time_point now,std::uint64_t wall,std::span<std::array<std::uint8_t,32> const> identities={},
            std::vector<std::uint8_t> storage={})
            -> std::expected<std::vector<std::uint8_t>,UdpClientError>;
        // The transport must independently verify the remote endpoint. Auth
        // and semantic validation precede allocation and replay updates.
        // The returned view is valid only until buffer is reused or destroyed.
        [[nodiscard]] auto receive_view(UdpPacketBuffer& buffer,std::span<std::uint8_t const> wire,
            Clock::time_point now,std::uint64_t wall) -> std::expected<UdpPacketView,UdpClientError>;
        [[nodiscard]] auto receive(std::span<std::uint8_t const> wire, Clock::time_point now, std::uint64_t wall)
            -> std::expected<UdpPacket,UdpClientError>;
    };
}
