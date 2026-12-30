export module shadowsocks.udp_packet;
import std;
import crypto.aead_context;
import shadowsocks.key;
import shadowsocks.udp_cipher;

export namespace shadowsocks {
    enum class UdpDirection { client, server };
    enum class UdpPacketError { invalid_key, invalid_length, authentication, invalid_type, invalid_timestamp, invalid_session, session_collision, invalid_address, crypto };
    struct UdpPacket {
        std::array<std::uint8_t,8> session_id{};
        std::uint64_t packet_id=0;
        std::uint64_t timestamp=0;
        std::optional<std::array<std::uint8_t,8>> client_session;
        std::vector<std::uint8_t> address;
        std::vector<std::uint8_t> payload;
    };
    struct UdpPacketView {
        std::array<std::uint8_t,8> session_id{};
        std::uint64_t packet_id=0;
        std::uint64_t timestamp=0;
        std::optional<std::array<std::uint8_t,8>> client_session;
        std::span<std::uint8_t const> address;
        std::span<std::uint8_t const> payload;
        [[nodiscard]] auto own() const -> UdpPacket;
    };
    // Synchronous packet views borrow the plaintext until the next use of
    // this buffer. Larger frames grow on demand. All written bytes are wiped.
    class UdpPacketBuffer {
        std::array<std::uint8_t,16+2048> local_; // separate header + common body
        std::unique_ptr<std::uint8_t[]> heap_;
        std::size_t capacity_=local_.size(), used_=0;
        auto data() noexcept -> std::uint8_t* { return heap_ ? heap_.get() : local_.data(); }
    public:
        UdpPacketBuffer()=default;
        ~UdpPacketBuffer();
        UdpPacketBuffer(UdpPacketBuffer const&)=delete;
        auto operator=(UdpPacketBuffer const&) -> UdpPacketBuffer& = delete;
        [[nodiscard]] auto prepare(std::size_t size) -> std::span<std::uint8_t>;
    };
    // Inputs are owned by the caller; the session owner enforces packet ID
    // uniqueness and supplies fresh session IDs and any desired random padding.
    [[nodiscard]] auto encode_udp_packet_into(UdpPskState const& state, UdpDirection direction,
        UdpPacketView const& packet, std::span<std::uint8_t const> padding,
        std::span<std::uint8_t> output, crypto::AeadContext const* session_aead=nullptr,
        std::span<std::array<std::uint8_t,32> const> identities={})
        -> std::expected<std::size_t,UdpPacketError>;
    // Optional recycled storage must not back any input spans.
    [[nodiscard]] auto encode_udp_packet_view(UdpPskState const& state, UdpDirection direction,
        UdpPacketView const& packet, std::span<std::uint8_t const> padding,
        crypto::AeadContext const* session_aead=nullptr,
        std::span<std::array<std::uint8_t,32> const> identities={},
        std::vector<std::uint8_t> storage={}) -> std::expected<std::vector<std::uint8_t>,UdpPacketError>;
    [[nodiscard]] auto encode_udp_packet_view(std::span<std::uint8_t const> psk, UdpDirection direction,
        UdpPacketView const& packet, std::span<std::uint8_t const> padding,CipherMethod method=CipherMethod::aes,
        std::span<std::array<std::uint8_t,32> const> identities={}) -> std::expected<std::vector<std::uint8_t>,UdpPacketError>;
    [[nodiscard]] auto encode_udp_packet(std::span<std::uint8_t const> psk, UdpDirection direction,
        UdpPacket const& packet, std::span<std::uint8_t const> padding,CipherMethod method=CipherMethod::aes,
        std::span<std::array<std::uint8_t,32> const> identities={}) -> std::expected<std::vector<std::uint8_t>,UdpPacketError>;
    // Authenticate before parsing. For server messages, expected_client is
    // mandatory and must identify the client session to which it belongs.
    // This function does not update replay windows or any network endpoint.
    [[nodiscard]] auto decode_udp_packet_view(UdpPacketBuffer& buffer,UdpPskState const& state, UdpDirection direction,
        std::span<std::uint8_t const> packet, std::uint64_t now,
        std::optional<std::array<std::uint8_t,8>> expected_client = {},
        crypto::AeadContext const* session_aead=nullptr)
        -> std::expected<UdpPacketView,UdpPacketError>;
    [[nodiscard]] auto decode_udp_aes_body_view(UdpPacketBuffer& buffer,UdpPskState const& state,
        std::array<std::uint8_t,16> header, std::span<std::uint8_t const> ciphertext,
        UdpDirection direction, std::uint64_t now,
        std::optional<std::array<std::uint8_t,8>> expected_client = {},
        crypto::AeadContext const* session_aead=nullptr)
        -> std::expected<UdpPacketView,UdpPacketError>;
    [[nodiscard]] auto decode_udp_packet(UdpPskState const& state, UdpDirection direction,
        std::span<std::uint8_t const> packet, std::uint64_t now,
        std::optional<std::array<std::uint8_t,8>> expected_client = {},
        crypto::AeadContext const* session_aead=nullptr)
        -> std::expected<UdpPacket,UdpPacketError>;
    [[nodiscard]] auto decode_udp_packet(std::span<std::uint8_t const> psk, UdpDirection direction,
        std::span<std::uint8_t const> packet, std::uint64_t now,
        std::optional<std::array<std::uint8_t,8>> expected_client = {},CipherMethod method=CipherMethod::aes)
        -> std::expected<UdpPacket,UdpPacketError>;
    [[nodiscard]] auto decode_udp_packet_view(UdpPacketBuffer& buffer,std::span<std::uint8_t const> psk, UdpDirection direction,
        std::span<std::uint8_t const> packet, std::uint64_t now,
        std::optional<std::array<std::uint8_t,8>> expected_client = {},CipherMethod method=CipherMethod::aes)
        -> std::expected<UdpPacketView,UdpPacketError>;
    [[nodiscard]] auto decode_udp_identity_view(UdpPacketBuffer& buffer,std::span<std::uint8_t const> psk,
        std::array<std::uint8_t,16> header,std::span<std::uint8_t const> ciphertext,std::uint64_t now)
        -> std::expected<UdpPacketView,UdpPacketError>;
}
