module;
#include <nexus/protocol_multiplex_transport.h>
export module plugin.smux.input;
import std;
import plugin.smux.wire;

export namespace nexus::smux {
    class InputState {
        std::array<Byte, frame_header_size> header_{};
        std::array<Byte, 8> control_{};
        std::optional<Header> current_;
        std::size_t filled_ = 0, remaining_ = 0, control_size_ = 0;

        static auto take(Input& input, Output destination) noexcept -> std::size_t {
            auto count = std::min(destination.size(), input.size());
            if (count) std::copy_n(input.begin(), count, destination.begin());
            input = input.subspan(count);
            return count;
        }

    public:
        template<class Session>
        auto consume(Session& session, Input& input) -> int {
            while (!input.empty() || (current_ && !remaining_)) {
                if (!current_) {
                    filled_ += take(input, Output(header_).subspan(filled_));
                    if (filled_ != header_.size()) break;
                    current_ = frame_header(Input(header_));
                    if (!current_ || !session.set_version(current_->version)) return -1;
                    remaining_ = current_->size;
                    control_size_ = 0;
                    filled_ = 0;
                }
                auto const frame = *current_;
                if (frame.command == Command::psh && remaining_) {
                    auto data = input.first(std::min(input.size(), remaining_));
                    if (data.empty()) break;
                    auto count = session.receive(frame.id, data);
                    if (count > data.size()) return -1;
                    if (!count) return NX_WAIT;
                    remaining_ -= count;
                    input = input.subspan(count);
                } else if (frame.command == Command::upd && remaining_) {
                    auto size = take(input, Output(control_).subspan(control_size_, remaining_));
                    control_size_ += size;
                    remaining_ -= size;
                }
                if (!remaining_) {
                    if (frame.command != Command::psh &&
                        !session.control(frame, Input(control_).first(control_size_))) return -1;
                    current_.reset();
                }
            }
            return NX_READY;
        }
    };

    class PrefaceInput {
        std::array<Byte, 5> head_{};
        std::size_t filled_ = 0, remaining_ = 0;
        bool padded_ = false, parsed_ = false;

    public:
        auto consume(Input& bytes, bool require_padding) noexcept -> int {
            while (!parsed_ && !bytes.empty()) {
                head_[filled_++] = bytes.front();
                bytes = bytes.subspan(1);
                if (filled_ != 2 && filled_ != 3 && filled_ != 5) continue;
                if (filled_ == 2) {
                    if (head_[0] > 1 || head_[1] != inner_protocol) return -1;
                    parsed_ = !head_[0];
                } else if (filled_ == 3) {
                    if (head_[2] > 1) return -1;
                    padded_ = head_[2] != 0;
                    parsed_ = !padded_;
                } else {
                    remaining_ = be16(Input(head_).subspan(3));
                    parsed_ = true;
                }
            }
            if (!parsed_) return NX_MORE;
            if (require_padding && !padded_) return -1;
            auto skip = std::min(bytes.size(), remaining_);
            bytes = bytes.subspan(skip);
            remaining_ -= skip;
            return remaining_ ? NX_MORE : NX_READY;
        }

        auto padded() const noexcept -> bool { return padded_; }
    };

    class PaddingInput {
        std::array<Byte, 4> header_{};
        std::size_t filled_ = 0;
        std::uint16_t body_ = 0, padding_ = 0;
        std::uint8_t chunks_ = 0;

    public:
        auto enable(bool enabled) noexcept -> void { chunks_ = enabled ? padding_chunks : 0; }

        template<class Session>
        auto consume(Session& session, InputState& decoder, Input& wire) -> int {
            while (chunks_ && !wire.empty()) {
                if (filled_ < header_.size()) {
                    auto count = std::min(header_.size() - filled_, wire.size());
                    std::copy_n(wire.begin(), count, header_.begin() + filled_);
                    filled_ += count;
                    wire = wire.subspan(count);
                    if (filled_ < header_.size()) return NX_READY;
                    body_ = be16(header_);
                    padding_ = be16(Input(header_).last(2));
                }
                if (body_) {
                    auto count = std::min<std::size_t>(body_, wire.size());
                    auto input = wire.first(count);
                    auto result = decoder.consume(session, input);
                    auto used = count - input.size();
                    body_ -= static_cast<std::uint16_t>(used);
                    wire = wire.subspan(used);
                    if (result != NX_READY || body_) return result;
                }
                auto skip = std::min<std::size_t>(padding_, wire.size());
                padding_ -= static_cast<std::uint16_t>(skip);
                wire = wire.subspan(skip);
                if (padding_) return NX_READY;
                filled_ = 0;
                --chunks_;
            }
            return decoder.consume(session, wire);
        }
    };
}
