module tls.handshake;
import std;

namespace tls {
    HandshakeDecoder::HandshakeDecoder(std::size_t max_message_size, std::shared_ptr<memory::Budget> budget,
                                       std::optional<memory::Budget::Reservation> initial_reservation,
                                       std::size_t initial_capacity)
        : budget_(std::move(budget)),
          initial_reservation_(std::move(initial_reservation)),
          initial_capacity_(initial_capacity),
          max_message_size_(max_message_size) {
        pending_.reserve(initial_capacity_);
    }
    HandshakeDecoder::HandshakeDecoder(HandshakeDecoder&& other) noexcept
        : budget_(std::move(other.budget_)),
          initial_reservation_(std::move(other.initial_reservation_)),
          reassembly_reservation_(std::move(other.reassembly_reservation_)),
          output_reservations_(std::move(other.output_reservations_)),
          pending_(std::move(other.pending_)),
          initial_capacity_(other.initial_capacity_),
          expected_(other.expected_),
          max_message_size_(other.max_message_size_),
          failed_(other.failed_) {
        other.failed_ = true; other.expected_ = 0;
    }
    auto HandshakeDecoder::operator=(HandshakeDecoder&& other) noexcept -> HandshakeDecoder& {
        if (this != &other) {
            std::vector<std::uint8_t>{}.swap(pending_);
            output_reservations_.clear();
            reassembly_reservation_.reset();
            initial_reservation_.reset();
            budget_ = std::move(other.budget_);
            initial_reservation_ = std::move(other.initial_reservation_);
            reassembly_reservation_ = std::move(other.reassembly_reservation_);
            output_reservations_ = std::move(other.output_reservations_);
            pending_ = std::move(other.pending_);
            initial_capacity_ = other.initial_capacity_;
            expected_ = other.expected_;
            max_message_size_ = other.max_message_size_;
            failed_ = other.failed_;
            other.failed_ = true; other.expected_ = 0;
        }
        return *this;
    }
    auto HandshakeDecoder::create(std::size_t max_message_size, std::shared_ptr<memory::Budget> budget)
        -> std::expected<HandshakeDecoder, HandshakeError> {
        if (max_message_size == 0 || max_message_size > 0x00ffffffu)
            return std::unexpected(HandshakeError::message_too_large);
        std::size_t const initial_capacity = std::min<std::size_t>(max_message_size + 4, 4096);
        std::optional<memory::Budget::Reservation> initial_reservation;
        if (budget) {
            initial_reservation = memory::Budget::reserve(budget, initial_capacity);
            if (!initial_reservation) return std::unexpected(HandshakeError::budget_exceeded);
        }
        return HandshakeDecoder(max_message_size, std::move(budget), std::move(initial_reservation), initial_capacity);
    }
    auto HandshakeDecoder::fail(HandshakeError error) -> std::expected<std::vector<HandshakeMessage>, HandshakeError> {
        failed_ = true;
        std::vector<std::uint8_t>{}.swap(pending_);
        output_reservations_.clear();
        reassembly_reservation_.reset();
        initial_reservation_.reset();
        expected_ = 0;
        return std::unexpected(error);
    }
    auto HandshakeDecoder::feed(std::span<std::uint8_t const> input, std::size_t max_messages)
        -> std::expected<std::vector<HandshakeMessage>, HandshakeError> {
        if (failed_) return std::unexpected(HandshakeError::invalid_state);
        if (input.size() > 16384) return fail(HandshakeError::input_too_large);
        output_reservations_.clear();
        try {
        std::vector<HandshakeMessage> result;
        std::size_t offset = 0;
        while (offset < input.size()) {
            if (result.size() >= max_messages) { result.clear(); return fail(HandshakeError::too_many_messages); }
            if (pending_.size() < 4) {
                auto need = 4 - pending_.size();
                auto count = std::min(need, input.size() - offset);
                pending_.insert(pending_.end(), input.begin() + static_cast<std::ptrdiff_t>(offset),
                                input.begin() + static_cast<std::ptrdiff_t>(offset + count));
                offset += count;
                if (pending_.size() < 4) break;
                auto body_size = (std::size_t{pending_[1]} << 16) |
                                 (std::size_t{pending_[2]} << 8) | pending_[3];
                if (pending_[0] == 0xfe) { result.clear(); return fail(HandshakeError::invalid_type); }
                if (body_size > max_message_size_) { result.clear(); return fail(HandshakeError::message_too_large); }
                expected_ = body_size + 4;
                if (budget_ && expected_ > initial_capacity_) {
                    auto extra = memory::Budget::reserve(budget_, expected_ - initial_capacity_);
                    if (!extra) { result.clear(); return fail(HandshakeError::budget_exceeded); }
                    reassembly_reservation_ = std::move(extra);
                }
                pending_.reserve(expected_);
            }
            auto need = expected_ - pending_.size();
            auto count = std::min(need, input.size() - offset);
            pending_.insert(pending_.end(), input.begin() + static_cast<std::ptrdiff_t>(offset),
                            input.begin() + static_cast<std::ptrdiff_t>(offset + count));
            offset += count;
            if (pending_.size() != expected_) continue;
            std::size_t const body_size = expected_ - 4;
            if (budget_ && body_size > 0) {
                auto out_res = memory::Budget::reserve(budget_, body_size);
                if (!out_res) { result.clear(); return fail(HandshakeError::budget_exceeded); }
                output_reservations_.push_back(std::move(*out_res));
            }
            HandshakeMessage message;
            message.type = pending_[0];
            message.body.assign(pending_.begin() + 4, pending_.end());
            result.push_back(std::move(message));
            if (reassembly_reservation_) {
                std::vector<std::uint8_t>{}.swap(pending_);
                reassembly_reservation_.reset();
                pending_.reserve(initial_capacity_);
            } else {
                pending_.clear();
            }
            expected_ = 0;
        }
        return result;
        } catch (...) {
            failed_ = true;
            std::vector<std::uint8_t>{}.swap(pending_);
            output_reservations_.clear();
            reassembly_reservation_.reset();
            initial_reservation_.reset();
            expected_ = 0;
            throw;
        }
    }
    auto HandshakeDecoder::finish() -> std::expected<void, HandshakeError> {
        if (failed_) return std::unexpected(HandshakeError::invalid_state);
        if (!pending_.empty()) {
            failed_ = true;
            std::vector<std::uint8_t>{}.swap(pending_);
            output_reservations_.clear();
            reassembly_reservation_.reset();
            initial_reservation_.reset();
            expected_ = 0;
            return std::unexpected(HandshakeError::truncated);
        }
        return {};
    }
    auto HandshakeDecoder::encode(std::uint8_t type, std::span<std::uint8_t const> body,
                                  std::size_t max_message_size) -> std::expected<std::vector<std::uint8_t>, HandshakeError> {
        if (type == 0xfe) return std::unexpected(HandshakeError::invalid_type);
        if (max_message_size == 0 || max_message_size > 0x00ffffffu || body.size() > max_message_size)
            return std::unexpected(body.size() > max_message_size ? HandshakeError::message_too_large : HandshakeError::input_too_large);
        std::vector<std::uint8_t> result(4+body.size());
        result[0] = type;
        result[1] = static_cast<std::uint8_t>(body.size() >> 16);
        result[2] = static_cast<std::uint8_t>(body.size() >> 8);
        result[3] = static_cast<std::uint8_t>(body.size());
        std::ranges::copy(body,result.begin()+4);
        return result;
    }
}
