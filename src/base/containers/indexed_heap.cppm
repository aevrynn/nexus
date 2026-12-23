export module containers.indexed_heap;
import std;

export namespace containers {
    // Non-owning min-heap. The caller owns the active prefix and each slot's
    // heap_pos. Move neighbours into the hole, then place the saved ID once.
    template<class Slot, class Key>
    class IndexedHeap {
        using Id = std::uint32_t;
        std::span<Id> ids_;
        Slot* slots_;
        [[no_unique_address]] Key key_;

        auto place(std::size_t pos, Id id) noexcept -> void {
            ids_[pos] = id;
            slots_[id].heap_pos = static_cast<Id>(pos);
        }
    public:
        IndexedHeap(std::span<Id> ids, Slot* slots, Key key) noexcept
            : ids_(ids), slots_(slots), key_(key) {}

        auto sift_up(std::size_t pos, Id id) noexcept -> void {
            auto const key = key_(slots_[id]);
            while (pos) {
                auto const parent = (pos - 1) / 2;
                auto const other = ids_[parent];
                if (!(key < key_(slots_[other]))) break;
                place(pos, other);
                pos = parent;
            }
            if (slots_[id].heap_pos != pos) place(pos, id);
        }

        auto sift_down(std::size_t pos, Id id) noexcept -> void {
            auto const key = key_(slots_[id]);
            while (pos < ids_.size() / 2) {
                auto child = 2 * pos + 1;
                if (child + 1 < ids_.size() &&
                    key_(slots_[ids_[child + 1]]) < key_(slots_[ids_[child]])) ++child;
                auto const other = ids_[child];
                if (!(key_(slots_[other]) < key)) break;
                place(pos, other);
                pos = child;
            }
            if (slots_[id].heap_pos != pos) place(pos, id);
        }

        // The former last slot can violate only one side of the heap order.
        auto replace(std::size_t pos, Id last) noexcept -> void {
            if (pos && key_(slots_[last]) < key_(slots_[ids_[(pos - 1) / 2]]))
                sift_up(pos, last);
            else
                sift_down(pos, last);
        }
    };
}
