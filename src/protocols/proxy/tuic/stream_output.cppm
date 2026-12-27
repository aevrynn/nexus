// TUIC per-stream QUIC output and receive ring buffers.
export module tuic.stream_output;
import std;
import quic.stream_output;

export namespace tuic::detail {
    template<std::size_t Capacity>
    using StreamOutput = quic::StreamOutput<Capacity, 1024, 4096, 16384, 32768, 65536, 262144, 1048576, 2097152>;

    // Lazy-growing power-of-2 FIFO receive ring avoiding O(N) memmove and size-class cliffs.
    template<std::size_t Capacity>
    class StreamRx {
        static_assert(Capacity && Capacity <= 2097152);
        std::unique_ptr<std::uint8_t[]> data_;
        std::size_t cap_ = 0, head_ = 0, size_ = 0;

        // Head is inside the ring and a valid offset spans at most one full turn.
        auto index_of(std::size_t offset) const noexcept -> std::size_t {
            auto const pos = head_ + offset;
            return pos < cap_ ? pos : pos - cap_;
        }
        auto linearize_into(std::uint8_t* dst) const noexcept -> void {
            if (!size_) return;
            auto const first = std::min(size_, cap_ - head_);
            std::memcpy(dst, data_.get() + head_, first);
            if (first < size_) std::memcpy(dst + first, data_.get(), size_ - first);
        }
    public:
        StreamRx() noexcept = default;
        StreamRx(StreamRx const&) = delete;
        auto operator=(StreamRx const&) -> StreamRx& = delete;

        [[nodiscard]] auto empty() const noexcept -> bool { return size_ == 0; }
        [[nodiscard]] auto size() const noexcept -> std::size_t { return size_; }
        [[nodiscard]] auto operator[](std::size_t i) const noexcept -> std::uint8_t {
            return data_[index_of(i)];
        }
        template<std::size_t Limit = Capacity>
        auto append(std::span<std::uint8_t const> bytes) noexcept -> bool {
            static_assert(Limit <= Capacity);
            if (size_ > Limit || bytes.size() > Limit - size_) return false;
            if (bytes.empty()) return true;
            if (size_ + bytes.size() > cap_) {
                auto const required = size_ + bytes.size();
                auto const target = StreamOutput<Limit>::next_capacity(required);
                auto* raw = new (std::nothrow) std::uint8_t[target];
                if (!raw) return false;
                linearize_into(raw);
                data_.reset(raw);
                cap_ = target;
                head_ = 0;
            }
            auto const tail = index_of(size_);
            auto const first = std::min(bytes.size(), cap_ - tail);
            std::memcpy(data_.get() + tail, bytes.data(), first);
            if (first < bytes.size()) std::memcpy(data_.get(), bytes.data() + first, bytes.size() - first);
            size_ += bytes.size();
            return true;
        }
        auto pull(std::span<std::uint8_t> out) noexcept -> std::size_t {
            auto const n = std::min(out.size(), size_);
            if (!n) return 0;
            auto const first = std::min(n, cap_ - head_);
            std::memcpy(out.data(), data_.get() + head_, first);
            if (first < n) std::memcpy(out.data() + first, data_.get(), n - first);
            consume(n);
            return n;
        }
        auto consume(std::size_t n) noexcept -> void {
            n = std::min(n, size_);
            size_ -= n;
            head_ = size_ ? index_of(n) : 0;
        }
        // Returns a contiguous view of all buffered bytes (zero-copy before first pull).
        [[nodiscard]] auto span() noexcept -> std::span<std::uint8_t const> {
            if (!size_) return {};
            if (head_ + size_ <= cap_) return {data_.get() + head_, size_};
            auto* raw = new (std::nothrow) std::uint8_t[cap_];
            if (!raw) return {};
            linearize_into(raw);
            data_.reset(raw);
            head_ = 0;
            return {data_.get(), size_};
        }
        auto release_if_drained() noexcept -> void {
            if (empty()) clear();
        }
        [[nodiscard]] auto allocated() const noexcept -> std::size_t { return cap_; }
        auto clear() noexcept -> void {
            data_.reset();
            cap_ = head_ = size_ = 0;
        }
    };
}
