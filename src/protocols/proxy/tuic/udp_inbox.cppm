export module tuic.udp_inbox;
import std;
import containers.flat_id_map;
import tuic.application;
import tuic.wire;

export namespace tuic::detail {
    // A single packet belongs to two FIFOs. A read always consumes the oldest
    // packet of its association, even when reading in global arrival order.
    class UdpInbox {
        using Index = std::uint16_t;
        static constexpr Index none = std::numeric_limits<Index>::max();
        static constexpr std::size_t max_packets = 1024, max_bytes = 1024 * 1024, max_per_assoc = 512;
        static_assert(max_packets < none);
        struct Slot {
            IncomingUdpPacket packet;
            Index prev = none, next = none, next_in_assoc = none;
        };
        struct Queue { Index head = none, tail = none, count = 0; };
        containers::FlatIdMap<std::uint16_t, Queue> queues_;
        // Slots are addressed by stable integer indices and recycled through
        // free_. A contiguous store avoids deque's segmented allocation while
        // retaining the same index semantics.
        std::vector<Slot> slots_;
        Index first_ = none, last_ = none, free_ = none;
        std::size_t count_ = 0, bytes_ = 0;

        auto pop(Queue& queue) noexcept -> IncomingUdpPacket {
            auto const index = queue.head;
            auto& slot = slots_[index];
            queue.head = slot.next_in_assoc;
            if (--queue.count == 0) queue.tail = none;
            if (slot.prev == none) first_ = slot.next;
            else slots_[slot.prev].next = slot.next;
            if (slot.next == none) last_ = slot.prev;
            else slots_[slot.next].prev = slot.prev;
            bytes_ -= slot.packet.payload.size();
            --count_;
            slot.next = free_;
            free_ = index;
            return std::move(slot.packet);
        }

        auto enqueue(Queue& queue, IncomingUdpPacket packet) -> bool {
            auto const length = packet.payload.size();
            if (count_ >= max_packets || length > max_bytes - bytes_) return false;
            if (queues_.size() > 1 && queue.count >= max_per_assoc) return false;
            Index index = free_;
            if (index == none) {
                // Preserve pointers returned by peek across subsequent pushes.
                if (slots_.empty()) slots_.reserve(max_packets);
                index = static_cast<Index>(slots_.size());
                slots_.emplace_back();
            } else free_ = slots_[index].next;
            auto& slot = slots_[index];
            slot.packet = std::move(packet);
            slot.prev = last_;
            slot.next = slot.next_in_assoc = none;
            if (last_ == none) first_ = index;
            else slots_[last_].next = index;
            last_ = index;
            if (queue.tail == none) queue.head = index;
            else slots_[queue.tail].next_in_assoc = index;
            queue.tail = index;
            ++queue.count;
            ++count_;
            bytes_ += length;
            return true;
        }

    public:
        auto open(std::uint16_t id) -> void { queues_.emplace(id); }
        auto contains(std::uint16_t id) const noexcept -> bool { return queues_.contains(id); }
        auto push(IncomingUdpPacket packet) -> bool {
            auto it = queues_.find(packet.assoc_id);
            return it != queues_.end() && enqueue(it->second, std::move(packet));
        }

        auto receive(PacketView const& packet, bool over_stream, UdpDefragmenter& fragments, std::uint64_t now_ns)
            -> std::expected<bool, WireError> {
            // Late replies must neither allocate a payload nor evict a live
            // association's partial packet. Reuse this lookup on completion.
            auto it = queues_.find(packet.header.assoc_id);
            if (it == queues_.end()) return false;
            auto ready = fragments.feed(packet, now_ns);
            if (!ready) return std::unexpected(ready.error());
            if (!*ready) return false;
            auto& p = **ready;
            return enqueue(it->second, {p.assoc_id, std::move(p.destination), std::move(p.payload), over_stream});
        }

        auto peek(std::optional<std::uint16_t> id = {}) const noexcept -> IncomingUdpPacket const* {
            if (first_ == none) return nullptr;
            auto const& front = slots_[first_].packet;
            if (!id || *id == front.assoc_id) return &front;
            auto it = queues_.find(*id);
            if (it == queues_.end() || !it->second.count) return nullptr;
            return &slots_[it->second.head].packet;
        }
        auto take(std::optional<std::uint16_t> id = {}) noexcept -> std::optional<IncomingUdpPacket> {
            if (first_ == none) return {};
            auto it = queues_.find(id ? *id : slots_[first_].packet.assoc_id);
            if (it == queues_.end() || !it->second.count) return {};
            return pop(it->second);
        }
        auto close(std::uint16_t id) noexcept -> void {
            auto it = queues_.find(id);
            if (it == queues_.end()) return;
            while (it->second.count) pop(it->second);
            queues_.erase(it);
            if (queues_.size() == 0) clear();
        }
        auto clear() noexcept -> void {
            queues_.clear();
            slots_.clear();
            first_ = last_ = free_ = none;
            count_ = bytes_ = 0;
        }
    };
}
