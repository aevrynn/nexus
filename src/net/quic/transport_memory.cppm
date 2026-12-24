export module quic.transport_memory;
import std;
import ngtcp2;

export namespace quic {
    struct NativeHeap {
        static auto allocate(std::size_t bytes) noexcept -> void* { return std::malloc(bytes); }
        static auto release(void* pointer) noexcept -> void { std::free(pointer); }
    };

    // Concrete non-moving allocation owner for ngtcp2 native memory blocks.
    template<class Heap = NativeHeap>
    class NativeTransportMemory {
        struct alignas(std::max_align_t) Header { std::size_t bytes; };
        static constexpr std::size_t block_charge = 16 * 1024;
        std::size_t limit_, used_ = 0;
        // One common receive block per live connection, shared across all streams.
        Header* spare_ = nullptr;

        auto trim() noexcept -> void {
            if (spare_) Heap::release(std::exchange(spare_, nullptr));
        }
    public:
        static constexpr std::size_t receive_block_bytes = block_charge - sizeof(Header);
        explicit NativeTransportMemory(std::size_t limit) noexcept : limit_(limit) {}
        ~NativeTransportMemory() {
            if (used_) std::terminate();
            trim();
        }
        NativeTransportMemory(NativeTransportMemory const&) = delete;
        auto operator=(NativeTransportMemory const&) -> NativeTransportMemory& = delete;
        auto used() const noexcept -> std::size_t { return used_; }
        auto reserved() const noexcept -> std::size_t { return used_ + (spare_ ? block_charge : 0); }
        auto limit() const noexcept -> std::size_t { return limit_; }

        static auto allocate(std::size_t bytes, void* owner) noexcept -> void* {
            auto& self = *static_cast<NativeTransportMemory*>(owner);
            if (bytes > std::numeric_limits<std::size_t>::max() - sizeof(Header)) return nullptr;
            auto const charge = std::max<std::size_t>(bytes, 1) + sizeof(Header);
            if (charge > self.limit_ - self.used_) return nullptr;
            if constexpr (std::same_as<Heap, NativeHeap>) {
                if (self.spare_) {
                    if (charge == block_charge) {
                        self.used_ += charge;
                        return std::exchange(self.spare_, nullptr) + 1;
                    }
                    // A cached block must never deny an otherwise admissible request.
                    if (charge > self.limit_ - self.reserved()) self.trim();
                }
            }
            auto* memory = static_cast<Header*>(Heap::allocate(charge));
            if (!memory && self.spare_) {
                self.trim();
                memory = static_cast<Header*>(Heap::allocate(charge));
            }
            if (!memory) return nullptr;
            memory->bytes = charge;
            self.used_ += charge;
            return memory + 1;
        }
        static auto release(void* pointer, void* owner) noexcept -> void {
            if (!pointer) return;
            auto& self = *static_cast<NativeTransportMemory*>(owner);
            auto* memory = static_cast<Header*>(pointer) - 1;
            self.used_ -= memory->bytes;
            if constexpr (std::same_as<Heap, NativeHeap>) {
                if (!self.used_) self.trim();
                else if (memory->bytes == block_charge && !self.spare_) {
                    self.spare_ = memory;
                    return;
                }
            }
            Heap::release(memory);
        }
        static auto zero(std::size_t count, std::size_t bytes, void* owner) noexcept -> void* {
            if (bytes && count > std::numeric_limits<std::size_t>::max() / bytes) return nullptr;
            auto amount = count * bytes;
            auto* memory = allocate(amount, owner);
            if (memory) std::memset(memory, 0, amount);
            return memory;
        }
        static auto resize(void* pointer, std::size_t bytes, void* owner) noexcept -> void* {
            if (!pointer) return allocate(bytes, owner);
            if (!bytes) { release(pointer, owner); return nullptr; }
            auto const old = (static_cast<Header*>(pointer) - 1)->bytes - sizeof(Header);
            if (old == bytes) return pointer;
            if constexpr (std::same_as<Heap, NativeHeap>) {
                // Keep the existing overlap budget even if realloc grows in place.
                auto& self = *static_cast<NativeTransportMemory*>(owner);
                if (bytes > std::numeric_limits<std::size_t>::max() - sizeof(Header)) return nullptr;
                auto const charge = bytes + sizeof(Header);
                if (charge > self.limit_ - self.used_) return nullptr;
                // Reuse an exact spare through allocate(). An unrelated cached
                // block need not force an allocate-copy-free on every resize.
                if (!self.spare_ || charge != block_charge) {
                    if (charge > self.limit_ - self.reserved()) self.trim();
                    auto* base = static_cast<Header*>(pointer) - 1;
                    auto* resized = static_cast<Header*>(std::realloc(base, charge));
                    if (!resized && self.spare_) {
                        self.trim();
                        resized = static_cast<Header*>(std::realloc(base, charge));
                    }
                    if (!resized) return nullptr;
                    resized->bytes = charge;
                    self.used_ = self.used_ - old + bytes;
                    return resized + 1;
                }
            }
            auto* memory = allocate(bytes, owner);
            if (!memory) return nullptr;
            std::memcpy(memory, pointer, std::min(old, bytes));
            release(pointer, owner);
            return memory;
        }
        auto transport() noexcept -> ngtcp2::ngtcp2_mem { return {this, allocate, release, zero, resize}; }
    };
}
