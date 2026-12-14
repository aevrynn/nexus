module relay:xhttp_http3_streams;
import std;
import http2.headers;
import quic.http3_stream_table;
import nghttp3;
import ngtcp2;

namespace relay::vless_xhttp {
    namespace h3 = ::nghttp3;
    namespace q = ::ngtcp2;
    inline constexpr std::size_t h3_window = 128 * 1024;
    static_assert(std::has_single_bit(h3_window));

    class LazyInputRing {
        std::unique_ptr<std::uint8_t[]> bytes_;
        std::size_t capacity_ = 0, limit_ = h3_window, head_ = 0, size_ = 0;

        auto grow(std::size_t needed) noexcept -> bool {
            auto next = std::min(limit_, std::bit_ceil(std::max<std::size_t>(4096, needed)));
            auto* mem = new (std::nothrow) std::uint8_t[next];
            if (!mem) return false;
            if (size_) {
                auto first = std::min(size_, capacity_ - head_);
                std::memcpy(mem, bytes_.get() + head_, first);
                if (first < size_) std::memcpy(mem + first, bytes_.get(), size_ - first);
            }
            bytes_.reset(mem);
            capacity_ = next;
            head_ = 0;
            return true;
        }
    public:
        explicit LazyInputRing(std::size_t limit = h3_window) noexcept : limit_(limit) {}
        auto size() const noexcept -> std::size_t { return size_; }
        auto capacity() const noexcept -> std::size_t { return capacity_; }
        auto append(std::span<std::uint8_t const> input) noexcept -> bool {
            if (input.empty()) return true;
            if (input.size() > limit_ - size_) return false;
            if (size_ + input.size() > capacity_ && !grow(size_ + input.size())) return false;
            auto end = (head_ + size_) & (capacity_ - 1);
            auto first = std::min(input.size(), capacity_ - end);
            std::memcpy(bytes_.get() + end, input.data(), first);
            if (first < input.size()) std::memcpy(bytes_.get(), input.data() + first, input.size() - first);
            size_ += input.size();
            return true;
        }
        auto peek() const noexcept -> std::span<std::uint8_t const> {
            if (!size_) return {};
            return {bytes_.get() + head_, std::min(size_, capacity_ - head_)};
        }
        auto consume(std::size_t count) noexcept -> bool {
            if (count > size_) return false;
            head_ = (head_ + count) & (capacity_ - 1);
            size_ -= count;
            if (!size_) head_ = 0;
            return true;
        }
        auto discard() noexcept -> void { bytes_.reset(); capacity_ = head_ = size_ = 0; }
    };

    inline auto h3_field(std::string_view key, std::string_view value) noexcept -> h3::nghttp3_nv {
        return {reinterpret_cast<std::uint8_t const*>(key.data()), reinterpret_cast<std::uint8_t const*>(value.data()),
            key.size(), value.size(), h3::nv_flag_none};
    }

    struct Http3StreamState {
        LazyInputRing input{h3_window};
        std::vector<http2::Header> headers;
        std::vector<std::uint8_t> output;
        std::size_t header_bytes = 0, acked = 0;
        std::uint16_t status_code = 0;
        bool accepted = false, complete = false, failed = false, closed = false, retired = false, abort = false;
        bool remote_end = false, fin_requested = false, fin_written = false, supplied = false, credited = false;
    };

    template<class Registry, bool ServerSide, std::size_t Streams>
    using Http3Streams = quic::Http3StreamTable<Registry, Http3StreamState, ServerSide, Streams>;
}
