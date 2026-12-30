export module shadowsocks.chunk;
import std;
import crypto.aead_context;
import shadowsocks.key;
import shadowsocks.codec;
export namespace shadowsocks {
    enum class ChunkError { invalid_key, invalid_length, authentication_failed, backend_failure, closed, invalid_header, replay };
    // One instance is one direction of one stream. Use a fresh session key per stream.
    // Each successful call consumes one nonce; never reuse a key and nonce across instances.
    class ChunkCipher {
        std::unique_ptr<crypto::AeadContext> aead_;
        Channel const* api_;
        ChannelState state_{};
        CipherMethod method_;
        ChunkCipher(std::unique_ptr<crypto::AeadContext> aead, Channel const* api, CipherMethod method) noexcept;
    public:
        ~ChunkCipher();
        ChunkCipher(ChunkCipher const&) = delete;
        auto operator=(ChunkCipher const&) -> ChunkCipher& = delete;
        ChunkCipher(ChunkCipher&&) noexcept;
        auto operator=(ChunkCipher&&) noexcept -> ChunkCipher&;
        [[nodiscard]] static auto create(SessionKey&& key, bool encrypt) -> std::expected<ChunkCipher,ChunkError>;
        [[nodiscard]] auto method() const noexcept -> CipherMethod {return method_;}
        [[nodiscard]] auto begin(std::span<std::uint8_t> output, std::uint64_t time,
            std::span<std::uint8_t const> binding, std::span<std::uint8_t const> address,
            std::span<std::uint8_t const> padding, std::span<std::uint8_t const> payload)
            -> std::expected<void,ChunkError>;
        [[nodiscard]] auto accept(std::span<std::uint8_t const> input, std::uint64_t now,
            std::span<std::uint8_t const> binding, ReplayAdmit admit, void* context)
            -> std::expected<std::uint16_t,ChunkError>;
        [[nodiscard]] auto frame(std::span<std::uint8_t const> payload, std::span<std::uint8_t> output)
            -> std::expected<std::size_t,ChunkError>;
        [[nodiscard]] auto records() const noexcept -> auto const& { return *api_->records; }
        [[nodiscard]] auto state() noexcept -> ChannelState& { return state_; }
        // Ciphertext includes the 16-byte tag. Failure permanently closes the stream.
        [[nodiscard]] auto process(std::span<std::uint8_t const> input)
            -> std::expected<std::vector<std::uint8_t>,ChunkError>;
        // Zero-allocation variant writing directly into caller-provided output buffer.
        [[nodiscard]] auto process_to(std::span<std::uint8_t const> input, std::span<std::uint8_t> output)
            -> std::expected<std::size_t,ChunkError>;
    };
}
