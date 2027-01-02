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

}
