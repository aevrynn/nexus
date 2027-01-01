export module plugin.tailscale.control_http;
import std;
import plugin.tailscale.services;
import plugin.tailscale.derp;

export namespace tailscale::control_http {
    using Clock=std::chrono::steady_clock;
    inline constexpr std::size_t initiation_bytes=101;
    inline constexpr std::size_t max_early_payload=64<<10,max_map_frame=4<<20;
    enum class Error { state,closed,timeout,capacity,overlap,authority,initiation,header,status,upgrade,body,size,truncated };
    struct Feed {std::size_t consumed=0;bool ready=false;std::optional<Error> error;};
    namespace detail {
        inline auto overlaps(std::span<std::uint8_t> output,void const* data,std::size_t size) noexcept -> bool {
            if (output.empty() || !size) return false;
            auto first=reinterpret_cast<std::uintptr_t>(output.data()),second=reinterpret_cast<std::uintptr_t>(data);
            return first<=second ? second-first<output.size() : first-second<size;
        }
    }
    // The 101-byte Noise initiation is sent only in this header, with standard
    // padded base64. After Upgrade, continue the same handshake; never resend
    // it as a body or raw stream prefix. All validation precedes output writes.
    inline auto encode_upgrade_request(std::span<std::uint8_t> output,std::string_view authority,
        std::span<std::uint8_t const,initiation_bytes> initiation,std::string_view base={}) noexcept
        -> std::expected<std::size_t,Error> {
        auto result=wire::control_request(output,authority,base,initiation);
        switch (result) {
        case -1: return std::unexpected(Error::authority);
        case -2: return std::unexpected(Error::initiation);
        case -3: return std::unexpected(Error::capacity);
        case -4: return std::unexpected(Error::overlap);
        default:
            if (result<=0 || static_cast<std::size_t>(result)>output.size()) return std::unexpected(Error::state);
            return static_cast<std::size_t>(result);
        }
    }
    enum class PrefaceKind { pending,http2,early,failed,closed };
    // Feed authenticated Noise plaintext only. If the first nine bytes are
    // ordinary H2, prefix() returns them unchanged before further H2 input.
    // Early JSON is an opaque view: its typed parser must validate it before
    // use. Views are used before eof/close; storage remains caller-owned.
    class EarlyPrefaceDecoder {
        std::span<std::uint8_t> storage_;
        std::array<std::uint8_t,9> header_{};
        std::size_t header_used_=0,size_=0,used_=0;
        Clock::time_point started_,deadline_,last_;
        PrefaceKind kind_=PrefaceKind::pending;
        std::optional<Error> failed_;
        auto fail(Error error) noexcept -> void {kind_=PrefaceKind::failed;failed_=error;}
    public:
        EarlyPrefaceDecoder(std::span<std::uint8_t> storage,Clock::time_point started,Clock::time_point deadline) noexcept
            : storage_(storage),started_(started),deadline_(deadline),last_(started) {}
        EarlyPrefaceDecoder(EarlyPrefaceDecoder const&)=delete;
        auto operator=(EarlyPrefaceDecoder const&) -> EarlyPrefaceDecoder& = delete;
        auto kind() const noexcept -> PrefaceKind {return kind_;}
        auto prefix() const noexcept -> std::span<std::uint8_t const> {return kind_==PrefaceKind::http2 ? std::span(header_) : std::span<std::uint8_t const>{};}
        auto payload() const noexcept -> std::optional<std::span<std::uint8_t const>> {
            return kind_==PrefaceKind::early ? std::optional(std::span<std::uint8_t const>(storage_.first(size_))) : std::nullopt;
        }
        auto feed(std::span<std::uint8_t const> input,Clock::time_point now) noexcept -> Feed {
            if (kind_==PrefaceKind::closed) return {0,false,Error::closed};if (failed_) return {0,false,*failed_};
            if (kind_!=PrefaceKind::pending) return {0,true,{}};
            if (deadline_<=started_ || now<last_ || now>=deadline_) {fail(Error::timeout);return {0,false,failed_};}last_=now;
            if (detail::overlaps(storage_,input.data(),input.size())) {fail(Error::overlap);return {0,false,failed_};}
            std::size_t consumed=0;
            if (header_used_<header_.size()) {
                auto size=std::min(input.size(),header_.size()-header_used_);std::copy_n(input.begin(),size,header_.begin()+header_used_);
                header_used_+=size;consumed+=size;input=input.subspan(size);if (header_used_<header_.size()) return {consumed,false,{}};

                auto length=::tailscale::wire::early_size(header_.data(),header_.size());
                if (length==-1) {kind_=PrefaceKind::http2;return {consumed,true,{}};}
                if (length<0 || static_cast<std::size_t>(length)>max_early_payload) {fail(Error::size);return {consumed,false,failed_};}
                size_=static_cast<std::size_t>(length);
                if (size_>storage_.size()) {fail(Error::capacity);return {consumed,false,failed_};}
            }
            auto size=std::min(input.size(),size_-used_);std::copy_n(input.begin(),size,storage_.begin()+used_);used_+=size;consumed+=size;
            if (used_==size_) kind_=PrefaceKind::early;return {consumed,kind_==PrefaceKind::early,{}};
        }
        auto eof() noexcept -> std::expected<void,Error> {
            if (kind_==PrefaceKind::closed) return std::unexpected(Error::closed);
            auto ready=kind_==PrefaceKind::http2 || kind_==PrefaceKind::early;kind_=PrefaceKind::closed;
            if (failed_) return std::unexpected(*failed_);if (!ready) return std::unexpected(Error::truncated);return {};
        }
        auto close() noexcept -> void {kind_=PrefaceKind::closed;}
    };
    // Map HTTP response DATA consists of nonempty LE32 length-prefixed
    // messages. Compression is negotiated separately. This decoder never
    // merges messages, allocates payload storage, or installs peer policy.
    class MapFrameDecoder {
        std::span<std::uint8_t> storage_;
        std::array<std::uint8_t,4> header_{};
        std::size_t header_used_=0,size_=0,used_=0;
        bool ready_=false,closed_=false;
        std::optional<Error> failed_;
    public:
        explicit MapFrameDecoder(std::span<std::uint8_t> storage) noexcept : storage_(storage) {}
        MapFrameDecoder(MapFrameDecoder const&)=delete;
        auto operator=(MapFrameDecoder const&) -> MapFrameDecoder& = delete;
        auto payload() const noexcept -> std::optional<std::span<std::uint8_t const>> {
            return ready_ && !closed_ ? std::optional(std::span<std::uint8_t const>(storage_.first(size_))) : std::nullopt;
        }
        auto feed(std::span<std::uint8_t const> input) noexcept -> Feed {
            if (closed_) return {0,false,Error::closed};if (failed_) return {0,false,*failed_};if (ready_) return {0,true,{}};
            if (detail::overlaps(storage_,input.data(),input.size())) {failed_=Error::overlap;return {0,false,failed_};}
            std::size_t consumed=0;
            if (header_used_<header_.size()) {
                auto size=std::min(input.size(),header_.size()-header_used_);std::copy_n(input.begin(),size,header_.begin()+header_used_);
                header_used_+=size;consumed+=size;input=input.subspan(size);if (header_used_<header_.size()) return {consumed,false,{}};

                size_=::tailscale::wire::map_size(header_.data(),header_.size());
                if (!size_ || size_>max_map_frame) {failed_=Error::size;return {consumed,false,failed_};}
                if (size_>storage_.size()) {failed_=Error::capacity;return {consumed,false,failed_};}
            }
            auto size=std::min(input.size(),size_-used_);std::copy_n(input.begin(),size,storage_.begin()+used_);used_+=size;consumed+=size;
            ready_=used_==size_;return {consumed,ready_,{}};
        }
        auto consume() noexcept -> std::expected<void,Error> {
            if (closed_) return std::unexpected(Error::closed);if (failed_) return std::unexpected(*failed_);if (!ready_) return std::unexpected(Error::state);
            header_used_=size_=used_=0;ready_=false;return {};
        }
        auto eof() noexcept -> std::expected<void,Error> {
            if (closed_) return std::unexpected(Error::closed);closed_=true;
            if (failed_) return std::unexpected(*failed_);if (header_used_) return std::unexpected(Error::truncated);return {};
        }
        auto close() noexcept -> void {closed_=true;}
    };
}
