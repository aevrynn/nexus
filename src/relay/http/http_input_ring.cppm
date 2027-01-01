module relay:http_input_ring;
import std;

namespace relay::http_stream {
    // Per-stream receive credit limits allocation, even for an idle parent
    // connection with many simultaneous streams. Linearize only on growth.
    class LazyInputRing {
        std::unique_ptr<std::uint8_t[]> bytes_;
        std::size_t capacity_ = 0, limit_, head_ = 0, size_ = 0;

        auto grow(this LazyInputRing& self, std::size_t needed) -> void {
            auto next = std::min(self.limit_, std::bit_ceil(std::max<std::size_t>(4096, needed)));
            auto mem = std::make_unique_for_overwrite<std::uint8_t[]>(next);
            if (self.size_) {
                auto first = std::min(self.size_, self.capacity_ - self.head_);
                std::memcpy(mem.get(), self.bytes_.get() + self.head_, first);
                if (first < self.size_) std::memcpy(mem.get() + first, self.bytes_.get(), self.size_ - first);
            }
            self.bytes_ = std::move(mem);
            self.capacity_ = next;
            self.head_ = 0;
        }

        [[nodiscard]] auto index(this LazyInputRing const& self, std::size_t offset) noexcept -> std::size_t {
            auto index = self.head_ + offset;
            return index < self.capacity_ ? index : index - self.capacity_;
        }

    public:
        explicit LazyInputRing(std::size_t limit = 128 * 1024) noexcept : limit_(limit) {}
        [[nodiscard]] auto size(this LazyInputRing const& self) noexcept -> std::size_t { return self.size_; }
        [[nodiscard]] auto capacity(this LazyInputRing const& self) noexcept -> std::size_t { return self.capacity_; }
        [[nodiscard]] auto append(this LazyInputRing& self, std::span<std::uint8_t const> input) -> bool {
            if (input.empty()) return true;
            if (input.size() > self.limit_ - self.size_) return false;
            if (self.size_ + input.size() > self.capacity_) self.grow(self.size_ + input.size());
            auto end = self.index(self.size_);
            auto first = std::min(input.size(), self.capacity_ - end);
            std::memcpy(self.bytes_.get() + end, input.data(), first);
            if (first < input.size()) std::memcpy(self.bytes_.get(), input.data() + first, input.size() - first);
            self.size_ += input.size();
            return true;
        }
        [[nodiscard]] auto peek(this LazyInputRing const& self) noexcept -> std::span<std::uint8_t const> {
            if (!self.size_) return {};
            return {self.bytes_.get() + self.head_, std::min(self.size_, self.capacity_ - self.head_)};
        }
        [[nodiscard]] auto consume(this LazyInputRing& self, std::size_t count) noexcept -> bool {
            if (count > self.size_) return false;
            self.head_ = self.index(count);
            self.size_ -= count;
            if (!self.size_) self.head_ = 0;
            return true;
        }
        auto discard(this LazyInputRing& self) noexcept -> void {
            self.bytes_.reset();
            self.capacity_ = self.head_ = self.size_ = 0;
        }
    };
}
