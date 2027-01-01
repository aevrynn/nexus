export module plugin.tailscale.derp;
import std;
export import plugin.tailscale.derp_types;
export import plugin.tailscale.relay_policy;
export import plugin.tailscale.message;
export import plugin.tailscale.map_decode;
export import plugin.tailscale.dns_wire;

export namespace tailscale::derp {
    inline auto known(Type type) noexcept -> bool {

        return ::tailscale::wire::derp_known(static_cast<std::uint8_t>(type));
    }
    inline auto parse_header(std::span<std::uint8_t const> bytes) noexcept -> std::expected<Header,Error> {

        std::uint8_t type;
        std::uint32_t length;
        if (!::tailscale::wire::derp_read(bytes.data(),bytes.size(),&type,&length)) return std::unexpected(Error::incomplete);
        return Header{static_cast<Type>(type),length};
    }
    inline auto encode_header(Type type,std::size_t size) noexcept -> std::expected<std::array<std::uint8_t,5>,Error> {

        std::array<std::uint8_t,header_size> result;
        if (::tailscale::wire::derp_write(result.data(),result.size(),static_cast<std::uint8_t>(type),size)!=header_size)
            return std::unexpected(Error::too_large);
        return result;
    }
    inline auto payload_limit(Type type) noexcept -> std::size_t {

        return ::tailscale::wire::derp_limit(static_cast<std::uint8_t>(type));
    }
    inline auto valid_payload(Frame frame) noexcept -> bool {

        return ::tailscale::wire::derp_valid(static_cast<std::uint8_t>(frame.type),frame.payload.data(),frame.payload.size());
    }
    inline auto encode_frame(Type type,std::span<std::uint8_t const> payload) -> std::expected<std::vector<std::uint8_t>,Error> {
        if (payload.size()>payload_limit(type)) return std::unexpected(Error::too_large);
        auto header=encode_header(type,payload.size());
        if (!header) return std::unexpected(header.error());
        std::vector<std::uint8_t> result;
        result.reserve(header_size+payload.size());
        result.insert(result.end(),header->begin(),header->end());
        result.insert(result.end(),payload.begin(),payload.end());
        return result;
    }
    // One retained frame, independent of I/O and authentication. Returned views
    // borrow until consume()/close(); trailing input belongs to the caller.
    class Decoder {
        std::array<std::uint8_t,header_size> header_{};
        std::size_t header_bytes_=0,limit_;
        std::optional<Header> parsed_;
        std::vector<std::uint8_t> payload_;
        std::optional<Error> failure_;
        bool ready_=false,closed_=false;
    public:
        explicit Decoder(std::size_t limit=max_frame_size) noexcept : limit_(std::min(limit,max_frame_size)) {}
        Decoder(Decoder const&)=delete;
        auto operator=(Decoder const&) -> Decoder& = delete;
        auto feed(std::span<std::uint8_t const> bytes) -> Feed {
            if (closed_) return {0,Error::closed};
            if (failure_) return {0,failure_};
            if (ready_) return {0,{},true};
            auto amount=std::min(header_size-header_bytes_,bytes.size());
            std::copy_n(bytes.begin(),amount,header_.begin()+header_bytes_);
            header_bytes_+=amount;
            if (header_bytes_<header_size) return {amount};
            if (!parsed_) {
                auto parsed=parse_header(header_);
                if (!parsed) { failure_=parsed.error(); return {amount,failure_}; }
                parsed_=*parsed;
                if (parsed_->length>std::min(limit_,payload_limit(parsed_->type))) {
                    failure_=Error::too_large; return {amount,failure_};
                }
                payload_.reserve(parsed_->length);
            }
            auto copied=std::min(std::size_t(parsed_->length)-payload_.size(),bytes.size()-amount);
            payload_.insert(payload_.end(),bytes.begin()+amount,bytes.begin()+amount+copied);
            ready_=payload_.size()==parsed_->length;
            return {amount+copied,{},ready_};
        }
        // A synchronous consumer can borrow a complete frame directly from
        // this input. Keep only split frames in the decoder across calls.
        auto receive(this Decoder& self,std::span<std::uint8_t const> input,auto&& accept) -> bool {
            while (!input.empty()) {
                if (self.at_boundary() && input.size()>=header_size) {
                    auto header=parse_header(input);
                    if (!header) return false;
                    if (header->length<=input.size()-header_size) {
                        if (header->length>std::min(self.limit_,payload_limit(header->type))) {
                            self.failure_=Error::too_large;
                            return false;
                        }
                        if (!accept(Frame{header->type,input.subspan(header_size,header->length)})) return false;
                        input=input.subspan(header_size+header->length);
                        continue;
                    }
                }
                auto step=self.feed(input);
                if (step.error || !step.consumed) return false;
                input=input.subspan(step.consumed);
                if (!step.ready) continue;
                if (!accept(*self.frame()) || !self.consume()) return false;
            }
            return true;
        }
        auto frame() const noexcept -> std::optional<Frame> {
            if (!ready_ || closed_ || failure_) return {};
            return Frame{parsed_->type,payload_};
        }
        auto consume() noexcept -> bool {
            if (!ready_ || closed_ || failure_) return false;
            ready_=false; header_bytes_=0; parsed_.reset(); payload_.clear(); return true;
        }
        auto finish() noexcept -> std::expected<void,Error> {
            if (closed_) return std::unexpected(Error::closed);
            if (failure_) return std::unexpected(*failure_);
            if (!ready_ && header_bytes_) { failure_=Error::truncated; return std::unexpected(*failure_); }
            return {};
        }
        auto at_boundary() const noexcept -> bool { return !closed_ && !failure_ && !ready_ && !header_bytes_; }
        auto retained_bytes() const noexcept -> std::size_t { return payload_.size(); }
        auto close() noexcept -> void { closed_=true; payload_.clear(); ready_=false; }
    };
}
