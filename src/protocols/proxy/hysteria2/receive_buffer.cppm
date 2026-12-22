export module hysteria2.receive_buffer;
import std;
import nghttp3;

export namespace hysteria2 {
    // Receive bytes have no borrowed readers. Free consumed blocks promptly,
    // and charge every block to the connection's QUIC/HTTP3 allocator.
    class ReceiveBuffer {
        // Reserve room for both Block::next and quic::NativeMemory's max_align_t
        // allocation header so every block malloc lands exactly in mimalloc's
        // 16 KiB bin instead of spilling into the 20 KiB size class.
        static constexpr std::size_t kAllocatorHeaderBytes=alignof(std::max_align_t);
        static constexpr std::size_t kTargetAllocBytes=16384;
        struct Block {
            Block* next;
            std::array<std::uint8_t,kTargetAllocBytes-kAllocatorHeaderBytes-sizeof(Block*)> data;
        };
        static_assert(sizeof(Block)+kAllocatorHeaderBytes==kTargetAllocBytes);
        nghttp3::nghttp3_mem memory_;
        Block* head_=nullptr;
        Block* tail_=nullptr;
        std::size_t limit_,size_=0,read_=0,written_=0;

        auto discard_head() noexcept -> void {
            auto* old=head_;
            head_=old->next;
            std::destroy_at(old);
            memory_.free(old,memory_.user_data);
            read_=0;
            if (!head_) {tail_=nullptr;written_=0;}
        }
    public:
        explicit ReceiveBuffer(nghttp3::nghttp3_mem memory,std::size_t limit) noexcept
            :memory_(memory),limit_(limit) {}
        ReceiveBuffer(ReceiveBuffer const&)=delete;
        auto operator=(ReceiveBuffer const&) -> ReceiveBuffer& = delete;
        ~ReceiveBuffer() {clear();}
        [[nodiscard]] auto size() const noexcept -> std::size_t {return size_;}
        auto clear() noexcept -> void {
            while (head_) discard_head();
            size_=0;
        }

        auto append(std::span<std::uint8_t const> bytes) noexcept -> bool {
            if (bytes.size()>limit_-size_) return false;
            if (bytes.empty()) return true;
            auto const first=tail_ ? std::min(bytes.size(),tail_->data.size()-written_) : 0;
            // Allocate the overflow chain before writing the existing tail. A failed
            // allocation leaves the queue and its memory accounting untouched.
            if (first<bytes.size()) {
                auto rest=bytes.subspan(first);
                Block* chain=nullptr;
                Block* last=nullptr;
                std::size_t used=0;
                while (!rest.empty()) {
                    auto* storage=memory_.malloc(sizeof(Block),memory_.user_data);
                    if (!storage) {
                        while (chain) {
                            auto* next=chain->next;
                            std::destroy_at(chain);
                            memory_.free(chain,memory_.user_data);
                            chain=next;
                        }
                        return false;
                    }
                    auto* block=::new(storage) Block;
                    block->next=nullptr;
                    if (last) last->next=block;
                    else chain=block;
                    last=block;
                    used=std::min(rest.size(),block->data.size());
                    std::memcpy(block->data.data(),rest.data(),used);
                    rest=rest.subspan(used);
                }
                if (tail_) {
                    if (first) std::memcpy(tail_->data.data()+written_,bytes.data(),first);
                    tail_->next=chain;
                } else head_=chain;
                tail_=last;
                written_=used;
            } else {
                std::memcpy(tail_->data.data()+written_,bytes.data(),first);
                written_+=first;
            }
            size_+=bytes.size();
            return true;
        }
        auto pull(std::span<std::uint8_t> output) noexcept -> std::size_t {
            auto total=std::min(output.size(),size_);
            output=output.first(total);
            while (!output.empty()) {
                auto end=head_==tail_ ? written_ : head_->data.size();
                auto count=std::min(output.size(),end-read_);
                std::memcpy(output.data(),head_->data.data()+read_,count);
                read_+=count;
                if (read_==end) discard_head();
                output=output.subspan(count);
            }
            size_-=total;
            return total;
        }
    };
}
