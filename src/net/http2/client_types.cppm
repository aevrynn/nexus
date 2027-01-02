export module http2.client_types;
import std;
import http2.headers;

export namespace http2 {
    struct FieldView { std::string_view name,value; };
    enum class ClientError { state,limit,allocation,http2,headers,reset,unprocessed,truncated,goaway,canceled,transport,timeout };
    struct ClientFailure { ClientError error; int code=0; std::int32_t stream=0; auto operator==(ClientFailure const&) const -> bool = default; };
    struct StreamTicket { std::uint32_t slot=0,generation=0; std::int32_t id=0; auto operator==(StreamTicket const&) const -> bool = default; };
    struct BodyView {
        std::span<std::uint8_t const> bytes;
        bool end_stream = true;
        std::span<std::uint8_t const> tail{};
        auto size() const noexcept -> std::size_t { return bytes.size() + tail.size(); }
        auto normalize() noexcept -> void { if (bytes.empty()) bytes = std::exchange(tail, {}); }
    };
    struct InputView {
        std::span<std::uint8_t const> first, second;
        auto empty() const noexcept -> bool { return first.empty(); }
        auto size() const noexcept -> std::size_t { return first.size() + second.size(); }
    };
    struct Goaway { std::int32_t last_id=std::numeric_limits<std::int32_t>::max(); std::uint32_t code=0; };
    struct ClientLimits {
        std::size_t stream_window=65535,connection_window=0,header_fields=100,header_bytes=8192;
        std::size_t library_bytes=4*1024*1024,shared_bytes=8*1024*1024;
        std::size_t outbound_ack=64,encoder_table=4096;
        std::size_t max_body_chunk=2*1024*1024;
        std::uint32_t decoder_table=4096;
        std::size_t outbound_queue_limit=5000;
        std::uint32_t idle_timeout_ms = 0, ping_timeout_ms = 0;
        bool permit_without_stream = false;
        std::optional<std::uint32_t> max_concurrent_streams{}; // unset => client: 0 (unbounded), server: 250; explicit 0 = unbounded
    };
    struct ResponseView {
        unsigned status=0;
        std::span<Header const> headers,trailers;
        bool local_end=false,remote_end=false,closed=false,body_released=false;
        std::optional<ClientFailure> failure;
        bool headers_end=false;
    };
    namespace detail {
        class InputRing {
            std::unique_ptr<std::uint8_t[]> bytes_;
            std::size_t capacity_=0,head_=0,size_=0;
        public:
            // Charge the entire window on admission. Allocate only on DATA and
            // keep the backing address stable while a reader holds a peek().
            explicit InputRing(std::size_t capacity) noexcept : capacity_(capacity) {}
            auto size() const noexcept -> std::size_t { return size_; }
            auto capacity() const noexcept -> std::size_t { return capacity_; }
            auto append(std::span<std::uint8_t const> input) noexcept -> std::expected<void,ClientError> {
                if (input.empty()) return {};
                if (input.size()>capacity_-size_) return std::unexpected(ClientError::limit);
                if (!bytes_) {
                    bytes_.reset(new (std::nothrow) std::uint8_t[capacity_]);
                    if (!bytes_) return std::unexpected(ClientError::allocation);
                }
                auto end=head_+size_;
                if (end>=capacity_) end-=capacity_;
                auto first=std::min(input.size(),capacity_-end);
                if (first) std::memcpy(bytes_.get()+end,input.data(),first);
                if (first<input.size()) std::memcpy(bytes_.get(),input.data()+first,input.size()-first);
                size_+=input.size(); return {};
            }
            auto peek() const noexcept -> std::span<std::uint8_t const> {
                if (!size_) return {};
                return {bytes_.get()+head_,std::min(size_,capacity_-head_)};
            }
            auto segments() const noexcept -> InputView {
                auto first = peek();
                if (first.size() == size_) return {first, {}};
                return {first, {bytes_.get(), size_ - first.size()}};
            }
            auto consume(std::size_t count) noexcept -> bool {
                if (!count) return true;
                if (count>size_) return false;
                size_-=count;
                head_=size_ ? head_+count : 0;
                if (head_>=capacity_) head_-=capacity_;
                return true;
            }
            auto discard() noexcept -> void { head_=size_=0; }
            auto release_if_empty() noexcept -> void {
                if (!size_) { bytes_.reset(); head_=0; }
            }
            auto allocated() const noexcept -> bool { return bool(bytes_); }
        };
        inline auto header_charge(std::span<Header const> fields) noexcept -> std::size_t {
            std::size_t result=fields.size()*sizeof(Header);
            for (auto const& field:fields) result+=field.name.size()+field.value.size();
            return result;
        }
        struct ClientStream {
            std::int32_t id=0;
            InputRing input;
            std::vector<Header> headers,trailers;
            std::vector<std::uint8_t> owned_body;
            std::span<std::uint8_t const> body, body_tail;
            std::uint64_t write_epoch=0;
            std::size_t body_offset=0,body_reserved=0,headers_charge=0,trailers_charge=0,received=0,provided=0;
            std::optional<std::size_t> request_length,response_length;
            std::optional<ClientFailure> failure;
            unsigned status=0,hints=0;
            bool head=false,no_body=false,headers_sent=false,end_requested=false,deferred=false;
            bool local_end=false,remote_end=false,closed=false,cancel_requested=false,headers_end=false;
            ClientStream(std::size_t capacity,BodyView initial)
                : input(capacity),body(initial.bytes),body_tail(initial.tail),body_reserved(initial.size()),provided(initial.size()),end_requested(initial.end_stream) {}
            auto finish_input() noexcept -> void {
                remote_end=true;
                input.release_if_empty();
            }
            auto consume_input(std::size_t count) noexcept -> void {
                input.consume(count);
                if (remote_end) input.release_if_empty();
            }
            auto release_body() noexcept -> void {
                body={}; body_tail={}; body_offset=body_reserved=0;
                owned_body.clear();
                if (owned_body.capacity()>input.capacity()) std::vector<std::uint8_t>{}.swap(owned_body);
            }
            auto charge() const noexcept -> std::size_t { return input.capacity()+headers_charge+trailers_charge+body_reserved; }
        };
    }
}
