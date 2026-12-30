export module net.record_reader;
import std;

export namespace net {
    struct RecordStep {
        std::size_t consumed, direct_written;
        bool has_frame, has_overflow;
    };

    // One consumer, one outstanding record. Contiguous input stays borrowed.
    // A split record grows scratch in proportion to the bytes actually received.
    class RecordReader {
        using Input = std::span<std::uint8_t const>;
        using Output = std::span<std::uint8_t>;
        std::unique_ptr<std::uint8_t[]> scratch_;
        std::size_t capacity_=0, buffered_=0, body_=0, plain_=0;
        bool active_=true;

        auto take(Input& input, std::size_t size) -> Input {
            if (!buffered_ && input.size()>=size) {
                auto part=input.first(size);
                input=input.subspan(size);
                return part;
            }
            auto count=std::min(size-buffered_,input.size());
            auto total=buffered_+count;
            if (total>capacity_) {
                auto capacity=std::max(total,std::min(size,std::max(std::size_t{256},capacity_*2)));
                auto next=std::make_unique_for_overwrite<std::uint8_t[]>(capacity);
                if (buffered_) std::memcpy(next.get(),scratch_.get(),buffered_);
                scratch_=std::move(next);
                capacity_=capacity;
            }
            if (count) std::memcpy(scratch_.get()+buffered_,input.data(),count);
            input=input.subspan(count);
            buffered_=total;
            if (total<size) return {};
            buffered_=0;
            return {scratch_.get(),size};
        }
    public:
        [[nodiscard]] auto active() const noexcept -> bool { return active_; }
        [[nodiscard]] auto finish() noexcept -> bool {
            return std::exchange(active_,false) && !body_ && !buffered_;
        }
        // The same descriptor can be constant for a native codec or supplied
        // by a loaded library. No erased C++ callable or per-record owner.
        [[nodiscard]] auto feed(auto const& api, void* session, Input input, Output output,
                                 std::vector<std::uint8_t>& overflow) -> std::expected<RecordStep,int> {
            if (!std::exchange(active_,false)) return std::unexpected(0);
            auto const initial=input.size();
            if (!body_) {
                auto header=take(input,api.header_bytes);
                if (!header.empty()) {
                    plain_=std::numeric_limits<std::size_t>::max();
                    auto rc=api.header(session,header.data(),&body_,&plain_);
                    if (rc || !body_ || body_>api.max_body || plain_>api.max_plain) return std::unexpected(rc);
                }
            }
            if (body_ && !input.empty()) {
                auto body=take(input,body_);
                if (!body.empty()) {
                    bool const spill=plain_>output.size();
                    if (spill) {
                        overflow.resize(plain_);
                        output=overflow;
                    }
                    if (int rc=api.decode(session,body.data(),body_,output.data(),plain_)) {
                        if (spill) overflow.clear();
                        return std::unexpected(rc);
                    }
                    body_=0;
                    active_=true;
                    return RecordStep{initial-input.size(),spill ? 0 : plain_,true,spill};
                }
            }
            active_=true;
            return RecordStep{initial-input.size(),0,false,false};
        }
    };
}
