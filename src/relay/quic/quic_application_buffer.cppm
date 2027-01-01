export module relay.quic_application_buffer;
import std;
import quic.transport_memory;
import nghttp3;

export namespace relay::quic_app {
    // Retain storage only for previously queued datagrams. A successful
    // send returns a buffer to the ring. Rejection of early data prepends
    // the already accepted packets without disturbing their arrival order.
    class DatagramQueue {
        using Packet = std::vector<std::uint8_t>;
        std::vector<Packet> slots_;
        std::size_t head_{}, count_{};

        auto position(this DatagramQueue const& self, std::size_t n) noexcept -> std::size_t {
            return (self.head_ + n) & (self.slots_.size() - 1);
        }
        auto grow(this DatagramQueue& self) -> void {
            if (self.count_ < self.slots_.size()) return;
            auto size = self.slots_.empty() ? 4 : 2 * self.slots_.size();
            std::vector<Packet> enlarged(size);
            for (std::size_t i = 0; i < self.count_; ++i)
                enlarged[i] = std::move(self.slots_[self.position(i)]);
            self.head_ = 0;
            self.slots_ = std::move(enlarged);
        }
    public:
        auto size(this DatagramQueue const& self) noexcept -> std::size_t { return self.count_; }
        auto empty(this DatagramQueue const& self) noexcept -> bool { return self.count_ == 0; }
        auto front(this DatagramQueue& self) noexcept -> Packet& { return self.slots_[self.head_]; }
        auto emplace_back(this DatagramQueue& self) -> Packet& {
            self.grow();
            auto& packet = self.slots_[self.position(self.count_++)];
            packet.clear();
            return packet;
        }
        auto push_front(this DatagramQueue& self, Packet packet) -> void {
            self.grow();
            self.head_ = self.position(self.slots_.size() - 1);
            self.slots_[self.head_] = std::move(packet);
            ++self.count_;
        }
        auto pop_front(this DatagramQueue& self) noexcept -> void {
            self.head_ = self.position(1);
            --self.count_;
        }
    };

    // Receive bytes have no borrowed readers. Free consumed blocks promptly,
    // and charge every block to the connection's QUIC/HTTP3 allocator.
    class ReceiveBuffer {
        static constexpr auto block_bytes=quic::NativeTransportMemory<>::receive_block_bytes;
        struct Block {
            Block* next;
            std::array<std::uint8_t,block_bytes-sizeof(Block*)> data;
        };
        static_assert(sizeof(Block)==block_bytes);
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
            auto const first=tail_ ? tail_->data.size()-written_ : 0;
            if (bytes.size() <= first) {
                std::memcpy(tail_->data.data()+written_,bytes.data(),bytes.size());
                written_+=bytes.size();
                size_+=bytes.size();
                return true;
            }
            // Allocate the overflow chain before writing the existing tail. A failed
            // allocation leaves the queue and its memory accounting untouched.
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
