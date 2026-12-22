export module quic.stream_slots;
import std;

export namespace quic {
    // [0, size) indexes live streams. The remainder holds reusable indices.
    // Stream objects stay at stable addresses while both vectors grow.
    template<std::size_t Limit>
    class StreamSlots {
        using Index = std::uint32_t;
        using Storage = std::conditional_t<Limit == 0, std::vector<Index>, std::array<Index, Limit>>;
        Storage indices_{};
        std::size_t size_ = 0;
    public:
        StreamSlots() noexcept {
            if constexpr (Limit != 0) std::iota(indices_.begin(), indices_.end(), Index{0});
        }
        auto size() const noexcept -> std::size_t { return size_; }
        auto operator[](std::size_t pos) const noexcept -> Index { return indices_[pos]; }

        template<class Streams, class State>
        auto insert(Streams& streams, std::unique_ptr<State> state) -> State* {
            if (size_ == indices_.size()) {
                if constexpr (Limit != 0) return nullptr;
                else {
                    if (size_ >= std::numeric_limits<Index>::max()) return nullptr;
                    indices_.push_back(static_cast<Index>(size_));
                    try { streams.emplace_back(); }
                    catch (...) { indices_.pop_back(); throw; }
                }
            }
            auto const slot = indices_[size_];
            state->slot = slot;
            state->active_pos = static_cast<Index>(size_++);
            streams[slot] = std::move(state);
            return streams[slot].get();
        }
        auto erase(auto& streams, std::size_t slot) noexcept -> void {
            auto const pos = streams[slot]->active_pos;
            auto const last = indices_[--size_];
            if (pos < size_) {
                indices_[pos] = last;
                streams[last]->active_pos = pos;
            }
            indices_[size_] = static_cast<Index>(slot);
            streams[slot].reset();
        }
        // Rejection of early data can discard multiple streams in place.
        auto rebuild(auto& streams) noexcept -> void {
            size_ = 0;
            auto free = indices_.size();
            for (std::size_t i = 0; i < streams.size(); ++i) {
                if (streams[i]) {
                    streams[i]->active_pos = static_cast<Index>(size_);
                    indices_[size_++] = static_cast<Index>(i);
                } else indices_[--free] = static_cast<Index>(i);
            }
        }
    };

    struct StreamLink {
        static constexpr std::uint32_t none = std::numeric_limits<std::uint32_t>::max();
        std::uint32_t prev = none, next = none;
    };
    // Each independent queue uses a separate link in the stream.
    template<auto Link>
    struct StreamQueue {
        static constexpr auto none = StreamLink::none;
        std::uint32_t head = none, tail = none;
        std::size_t count = 0;

        auto push(auto& streams, std::uint32_t idx) noexcept -> void {
            auto& link = (*streams[idx]).*Link;
            if (head == idx || link.prev != none) return;
            link.prev = tail;
            if (tail != none) ((*streams[tail]).*Link).next = idx;
            else head = idx;
            tail = idx;
            ++count;
        }
        auto remove(auto& streams, std::uint32_t idx) noexcept -> void {
            auto& link = (*streams[idx]).*Link;
            if (link.prev != none) ((*streams[link.prev]).*Link).next = link.next;
            else if (head == idx) head = link.next;
            else return;
            if (link.next != none) ((*streams[link.next]).*Link).prev = link.prev;
            else tail = link.prev;
            link = {};
            --count;
        }
        auto pop(auto& streams) noexcept -> std::uint32_t {
            auto idx = head;
            remove(streams, idx);
            return idx;
        }
    };
}
