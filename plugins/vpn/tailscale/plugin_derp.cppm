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

        auto read_header(std::span<std::uint8_t const> bytes) noexcept -> std::size_t {
            if (parsed_) return 0;
            auto amount=std::min(header_size-header_bytes_,bytes.size());
            auto header=bytes.first(amount);
            if (header_bytes_ || amount<header_size) {
                if (amount) std::copy(header.begin(),header.end(),header_.begin()+header_bytes_);
                header_bytes_+=amount;
                if (header_bytes_<header_size) return amount;
                header=header_;
            } else {
                header_bytes_=header_size;
            }
            auto parsed=parse_header(header);
            if (!parsed) failure_=parsed.error();
            else if (parsed->length>std::min(limit_,payload_limit(parsed->type))) failure_=Error::too_large;
            else parsed_=*parsed;
            return amount;
        }

        auto buffer_payload(std::span<std::uint8_t const> bytes) -> std::size_t {
            auto copied=std::min(std::size_t(parsed_->length)-payload_.size(),bytes.size());
            if (copied) payload_.append_range(bytes.first(copied));
            ready_=payload_.size()==parsed_->length;
            return copied;
        }

        auto reset_frame() noexcept -> void {
            ready_=false;
            header_bytes_=0;
            parsed_.reset();
            payload_.clear();
        }

    public:
        explicit Decoder(std::size_t limit=max_frame_size) noexcept : limit_(std::min(limit,max_frame_size)) {}
        Decoder(Decoder const&)=delete;
        auto operator=(Decoder const&) -> Decoder& = delete;
        auto feed(std::span<std::uint8_t const> bytes) -> Feed {
            if (closed_) return {0,Error::closed};
            if (failure_) return {0,failure_};
            if (ready_) return {0,{},true};
            auto amount=read_header(bytes);
            if (!parsed_) return {amount,failure_};
            auto copied=buffer_payload(bytes.subspan(amount));
            return {amount+copied,{},ready_};
        }
        // A synchronous consumer can borrow a complete frame directly from
        // this input. Keep only split frames in the decoder across calls.
        auto receive(this Decoder& self,std::span<std::uint8_t const> input,auto&& accept) -> bool {
            while (!input.empty()) {
                if (self.closed_ || self.failure_ || self.ready_) return false;
                input=input.subspan(self.read_header(input));
                if (self.failure_) return false;
                if (!self.parsed_) return true;
                auto length=self.parsed_->length;
                if (self.payload_.empty() && length<=input.size()) {
                    Frame frame{self.parsed_->type,input.first(length)};
                    input=input.subspan(length);
                    self.reset_frame();
                    if (!accept(frame)) return false;
                    continue;
                }
                input=input.subspan(self.buffer_payload(input));
                if (!self.ready_) return true;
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
            reset_frame();
            return true;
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
