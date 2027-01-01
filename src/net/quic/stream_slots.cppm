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
        Index recent_ = 0;
    public:
        StreamSlots() noexcept {
            if constexpr (Limit != 0) std::iota(indices_.begin(), indices_.end(), Index{0});
        }
        auto size() const noexcept -> std::size_t { return size_; }
        auto operator[](std::size_t pos) const noexcept -> Index { return indices_[pos]; }

        // Consecutive header callbacks often lack an owner. Cache a slot,
        // never a pointer: erasure, 0-RTT rebuild and ID changes are legal.
        template<class Streams>
        auto find(Streams& streams, std::int64_t id) noexcept -> decltype(streams[0].get()) {
            if (recent_ < streams.size()) {
                auto* state = streams[recent_].get();
                if (state && state->id == id && id >= 0) return state;
            }
            for (std::size_t i = 0; i < size_; ++i) {
                auto slot = indices_[i];
                if (streams[slot]->id == id) {
                    recent_ = slot;
                    return streams[slot].get();
                }
            }
            return nullptr;
        }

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

    // Give the next class the first chance after a successful write. Skipping
    // an empty class must not give its neighbour two turns in each cycle.
    template<unsigned Classes>
    class OutputTurns {
        static_assert(Classes > 0 && Classes <= 256);
        std::uint8_t next_ = 0;
    public:
        auto write(auto&& attempt) -> std::expected<std::size_t, int> {
            for (unsigned step = 0; step < Classes; ++step) {
                auto const kind = (next_ + step) % Classes;
                auto sent = attempt(kind);
                if (!sent) return sent;
                if (*sent) {
                    next_ = static_cast<std::uint8_t>((kind + 1) % Classes);
                    return sent;
                }
            }
            return 0;
        }
    };

    struct StreamLink {
        static constexpr std::uint32_t none = std::numeric_limits<std::uint32_t>::max();
        std::uint32_t prev = none, next = none;
    };
    // Select a separate link at compile time. A numeric index also avoids
    // mangling an imported pointer-to-member in the Microsoft ABI.
    template<std::size_t Link>
    struct StreamQueue {
    private:
        static auto at(auto& streams, std::uint32_t slot) noexcept -> StreamLink& {
            return std::get<Link>(streams[slot]->links);
        }
    public:
        static constexpr auto none = StreamLink::none;
        std::uint32_t head = none, tail = none;
        std::size_t count = 0;

        auto push(auto& streams, std::uint32_t idx) noexcept -> void {
            auto& link = at(streams, idx);
            if (head == idx || link.prev != none) return;
            link.prev = tail;
            if (tail != none) at(streams, tail).next = idx;
            else head = idx;
            tail = idx;
            ++count;
        }
        auto remove(auto& streams, std::uint32_t idx) noexcept -> void {
            auto& link = at(streams, idx);
            if (link.prev != none) at(streams, link.prev).next = link.next;
            else if (head == idx) head = link.next;
            else return;
            if (link.next != none) at(streams, link.next).prev = link.prev;
            else tail = link.prev;
            link = {};
            --count;
        }
        // Take a round-robin turn without unlinking a still-writable stream.
        // Single-stream turns leave both the queue and the link untouched.
        auto rotate(auto& streams) noexcept -> std::uint32_t {
            auto const idx = head;
            if (head == tail) return idx;
            auto& link = at(streams, idx);
            head = link.next;
            at(streams, head).prev = none;
            link = {tail, none};
            at(streams, tail).next = idx;
            tail = idx;
            return idx;
        }
        auto pop(auto& streams) noexcept -> std::uint32_t {
            auto idx = head;
            remove(streams, idx);
            return idx;
        }
    };
}
