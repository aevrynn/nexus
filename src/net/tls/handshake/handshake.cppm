export module tls.handshake;
export import memory.budget;
import std;

export namespace tls {
    enum class HandshakeError { invalid_type, message_too_large, input_too_large, truncated, invalid_state, too_many_messages, budget_exceeded };
    struct HandshakeMessage {
        std::uint8_t type = 0;
        std::vector<std::uint8_t> body;
        auto operator==(HandshakeMessage const&) const -> bool = default;
    };

    // Reassembles TLS Handshake messages from arbitrary record payload fragments.
    // It owns at most max_message_size + four bytes of incomplete input.
    // Moving transfers partial input and permanently invalidates the source.
    class HandshakeDecoder {
        // Reservations are declared before pending_ so pending_ frees before budget release.
        std::shared_ptr<memory::Budget> budget_;
        std::optional<memory::Budget::Reservation> initial_reservation_;
        std::optional<memory::Budget::Reservation> reassembly_reservation_;
        std::vector<memory::Budget::Reservation> output_reservations_;
        std::vector<std::uint8_t> pending_;
        std::size_t initial_capacity_ = 0;
        std::size_t expected_ = 0;
        std::size_t max_message_size_;
        bool failed_ = false;
        HandshakeDecoder(std::size_t max_message_size, std::shared_ptr<memory::Budget> budget,
                         std::optional<memory::Budget::Reservation> initial_reservation, std::size_t initial_capacity);
        auto fail(HandshakeError error) -> std::expected<std::vector<HandshakeMessage>, HandshakeError>;
    public:
        [[nodiscard]] static auto create(std::size_t max_message_size = 1u << 20,
                                         std::shared_ptr<memory::Budget> budget = {})
            -> std::expected<HandshakeDecoder, HandshakeError>;
        HandshakeDecoder(HandshakeDecoder&&) noexcept;
        auto operator=(HandshakeDecoder&&) noexcept -> HandshakeDecoder&;
        HandshakeDecoder(HandshakeDecoder const&) = delete;
        auto operator=(HandshakeDecoder const&) -> HandshakeDecoder& = delete;
        // Each input is at most 2^14 bytes: a TLS plaintext record payload.
        // A call may contain part of a header, one message, or several messages.
        // On error or exception the decoder fails, releases pending storage and
        // discards completed messages from that call.
        // A finite message limit rejects additional messages before allocating them.
        [[nodiscard]] auto feed(std::span<std::uint8_t const> input, std::size_t max_messages = std::numeric_limits<std::size_t>::max())
            -> std::expected<std::vector<HandshakeMessage>, HandshakeError>;
        // Release decoded message body reservations after the caller destroys them.
        auto release_output_budget() noexcept -> void { output_reservations_.clear(); }
        // End of the enclosing byte stream. A partial message permanently fails the decoder.
        [[nodiscard]] auto finish() -> std::expected<void, HandshakeError>;
        [[nodiscard]] auto failed() const noexcept -> bool { return failed_; }
        [[nodiscard]] auto pending_bytes() const noexcept -> std::size_t { return pending_.size(); }
        [[nodiscard]] static auto encode(std::uint8_t type, std::span<std::uint8_t const> body,
                                         std::size_t max_message_size = 1u << 20)
            -> std::expected<std::vector<std::uint8_t>, HandshakeError>;
    };
}
