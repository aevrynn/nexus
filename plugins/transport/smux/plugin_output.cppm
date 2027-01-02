module;
#include <nexus/protocol_multiplex_transport.h>
export module plugin.smux.output;
import std;
import plugin.smux.wire;

export namespace nexus::smux {
    class OutputQueue {
        static constexpr std::size_t queue_size = 32;
        struct Slot {
            std::vector<Byte> wire;
            Ticket ticket = 0;
            bool payload = false;
        };

        // A slot stays in the queue until the whole write has completed.
        // Reusing its exact allocation avoids a fresh record per child write.
        std::array<Slot, queue_size> slots_;
        std::size_t head_ = 0, count_ = 0;
        Ticket next_ = 1, committed_ = 0;
        unsigned padded_ = 0;
        Byte version_ = 2;

        auto append(bool payload) -> Slot& {
            auto& tail = slots_[(head_ + count_) % queue_size];
            tail.payload = payload;
            tail.ticket = next_;
            return tail;
        }

        auto publish(Ticket& ticket) noexcept -> void {
            ++count_;
            ticket = next_++;
        }

    public:
        auto set_version(Byte version) noexcept -> void { version_ = version; }
        auto use_padding(bool enabled) noexcept -> void { padded_ = enabled ? padding_chunks : 0; }
        auto available() const noexcept -> std::size_t { return queue_size - count_; }

        auto preface(nx_host_v1 const& host, bool padded) -> void {
            auto extent = padded ? padding(host) : 0;
            auto& slot = append(false);
            slot.wire.resize(padded ? extent + 5 : 3, 0);
            slot.wire[0] = 1;
            slot.wire[1] = inner_protocol;
            slot.wire[2] = padded;
            if (padded) {
                slot.wire[3] = static_cast<Byte>(extent >> 8);
                slot.wire[4] = static_cast<Byte>(extent);
            }
            Ticket ignored = 0;
            publish(ignored);
            use_padding(padded);
        }

        auto frame(nx_host_v1 const& host, Command cmd, StreamId id, Input payload, Ticket& ticket) -> int {
            if (!available()) return NX_WAIT;
            std::size_t header = padded_ ? 4 : 0;
            auto extent = padded_ ? padding(host) : 0;
            auto wire_size = frame_header_size + payload.size();
            auto& slot = append(cmd == Command::psh && !payload.empty());
            slot.wire.resize(header + wire_size + extent);
            auto wire = Output(slot.wire);
            if (padded_) {
                wire[0] = static_cast<Byte>(wire_size >> 8);
                wire[1] = static_cast<Byte>(wire_size);
                wire[2] = static_cast<Byte>(extent >> 8);
                wire[3] = static_cast<Byte>(extent);
                std::ranges::fill(wire.last(extent), 0);
                --padded_;
            }
            frame_header(wire.subspan(header), version_, cmd, id, payload.size());
            std::ranges::copy(payload, wire.begin() + header + frame_header_size);
            publish(ticket);
            return NX_READY;
        }

        auto poll(nx_multiplex_state& state) const noexcept -> void {
            if (count_) {
                auto const& slot = slots_[head_];
                state.wire = slot.wire.data();
                state.length = slot.wire.size();
                if (slot.payload) state.flags |= NX_MULTIPLEX_DATA;
            }
            state.committed = committed_;
        }

        auto commit() noexcept -> int {
            if (!count_) return -1;
            auto& slot = slots_[head_];
            committed_ = slot.ticket;
            slot.wire.clear();
            head_ = (head_ + 1) % queue_size;
            --count_;
            return NX_READY;
        }
    };
}
