export module mux.stream;
import std;
import capy;
import platform.socket_options;

export namespace mux {
    // A framing adapter can strip metadata from the completed read in
    // place. A zero payload still represents progress on the wire.
    template<class Lower>
    auto read_wire(Lower& lower, std::span<std::uint8_t> buffer) {
        if constexpr (requires { lower.read_wire(buffer); }) return lower.read_wire(buffer);
        else return lower.read(buffer);
    }
    template<class Lower>
    auto decode_wire(Lower& lower, std::span<std::uint8_t> bytes) -> std::size_t {
        if constexpr (requires { lower.decode_wire(bytes); }) return lower.decode_wire(bytes);
        else return bytes.size();
    }

    // A stream is a byte sequence. Consume directly into the caller's buffer.
    // Flow-control limits are enforced by the owning protocol before append.
    class ByteQueue {
        using Storage=std::unique_ptr<std::uint8_t[]>;
        // Reserve one spare for each frame size class per worker, never per
        // stream. Larger bursts and additional simultaneous users stay dynamic.
        static constexpr std::size_t min_cached=64, max_cached=32768;
        static auto spare(std::size_t capacity) noexcept -> Storage& {
            struct Cache {
                std::array<Storage,std::bit_width(max_cached/min_cached)> slots;
                static auto reclaim(void* p) noexcept -> void {
                    for (auto& slot:static_cast<Cache*>(p)->slots) slot.reset();
                }
                Cache() noexcept { platform::register_thread_reclaim_hook(&reclaim,this); }
                ~Cache() { platform::unregister_thread_reclaim_hook(&reclaim,this); }
            };
            thread_local Cache cache;
            return cache.slots[std::countr_zero(capacity/min_cached)];
        }

        Storage data_;
        std::size_t capacity_=0, offset_=0, size_=0;

        auto copy_out(std::uint8_t* dst, std::size_t count) const noexcept -> void {
            auto first=std::min(count,capacity_-offset_);
            std::memcpy(dst,data_.get()+offset_,first);
            if (first<count) std::memcpy(dst+first,data_.get(),count-first);
        }
        auto grow(std::size_t need) -> void {
            auto capacity=need;
            if (capacity_<=std::numeric_limits<std::size_t>::max()/2)
                capacity=std::max(need,2*capacity_);
            Storage replacement;
            if (capacity<=max_cached) {
                capacity=std::bit_ceil(std::max(capacity,min_cached));
                replacement=std::move(spare(capacity));
            }
            if (!replacement) replacement=std::make_unique_for_overwrite<std::uint8_t[]>(capacity);
            if (size_) copy_out(replacement.get(),size_);
            data_=std::move(replacement);
            capacity_=capacity;
            offset_=0;
        }

    public:
        [[nodiscard]] auto empty() const noexcept -> bool {return !size_;}
        [[nodiscard]] auto size() const noexcept -> std::size_t {return size_;}
        [[nodiscard]] auto capacity() const noexcept -> std::size_t {return capacity_;}
        auto clear() noexcept -> void {
            if (capacity_ && capacity_<=max_cached) {
                auto& slot=spare(capacity_);
                if (!slot) slot=std::move(data_);
            }
            data_.reset();
            capacity_=offset_=size_=0;
        }
        auto append(std::span<std::uint8_t const> src) -> void {
            if (src.empty()) return;
            if (src.size()>capacity_-size_) {
                if (src.size()>std::numeric_limits<std::size_t>::max()-size_) throw std::bad_alloc();
                grow(size_+src.size());
            }
            auto const available=capacity_-offset_;
            auto tail=size_<available ? offset_+size_ : size_-available;
            auto first=std::min(src.size(),capacity_-tail);
            std::memcpy(data_.get()+tail,src.data(),first);
            if (first<src.size()) std::memcpy(data_.get(),src.data()+first,src.size()-first);
            size_+=src.size();
        }
        auto read(std::span<std::uint8_t> dst) noexcept -> std::size_t {
            auto n=std::min(dst.size(),size_);
            if (!n) return 0;
            copy_out(dst.data(),n);
            size_-=n;
            if (!size_) clear();
            else {
                auto const available=capacity_-offset_;
                offset_=n<available ? offset_+n : n-available;
            }
            return n;
        }
    };

    // A reader borrows the handle until it is moved or destroyed. Keeping
    // the ID by reference makes cancel() immediately visible.
    template<class Table>
    class StreamReader {
        Table* session_;
        std::uint32_t const& sid_;
        static auto closed_read() -> capy::task<std::expected<std::size_t, std::string>> {
            co_return std::unexpected(std::string(Table::closed_message));
        }
    public:
        StreamReader(Table* owner, std::uint32_t& sid) noexcept : session_(owner), sid_(sid) {}
        auto read(std::span<std::uint8_t> out,
                  std::optional<std::chrono::steady_clock::time_point> deadline = {}) const {
            return (!session_ || !sid_) ? closed_read() : session_->read_stream(sid_, out, deadline);
        }
    };

    // The session outlives all its stream handles. Moving a handle transfers
    // the release obligation. Cancel and destruction release each ID once.
    template<class Owner, class Table = Owner>
    class Stream {
        Owner* session_ = nullptr;
        std::uint32_t sid_ = 0;
        static auto closed_write() -> capy::task<bool> { co_return false; }
    public:
        Stream() noexcept = default;
        Stream(Owner& session, std::uint32_t sid) noexcept : session_(&session), sid_(sid) {}
        Stream(Stream const&) = delete;
        auto operator=(Stream const&) -> Stream& = delete;
        Stream(Stream&& other) noexcept
            : session_(std::exchange(other.session_, nullptr)), sid_(std::exchange(other.sid_, 0)) {}
        auto operator=(Stream&& other) noexcept -> Stream& {
            if (this != &other) {
                if (session_ && sid_) session_->release_stream(sid_);
                session_ = std::exchange(other.session_, nullptr);
                sid_ = std::exchange(other.sid_, 0);
            }
            return *this;
        }
        ~Stream() { if (session_ && sid_) session_->release_stream(sid_); }
        [[nodiscard]] auto id() const noexcept -> std::uint32_t { return sid_; }
        [[nodiscard]] auto reader() & noexcept -> StreamReader<Table> { return {session_,sid_}; }
        auto read(std::span<std::uint8_t> out,
                  std::optional<std::chrono::steady_clock::time_point> deadline = {}) {
            return reader().read(out, deadline);
        }
        auto send(std::span<std::uint8_t const> bytes) {
            return (!session_ || !sid_) ? closed_write() : session_->write_stream(sid_, bytes);
        }
        auto close_output() {
            return (!session_ || !sid_) ? closed_write() : session_->close_stream_output(sid_);
        }
        auto cancel() noexcept -> void {
            if (session_ && sid_) {
                session_->release_stream(sid_);
                sid_ = 0;
            }
        }
    };
}
