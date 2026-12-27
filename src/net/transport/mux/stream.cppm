export module mux.stream;
import std;
import capy;

export namespace mux {
    // The session outlives all its stream handles. Moving a handle transfers
    // the release obligation. Cancel and destruction release each ID once.
    template<class Owner>
    class Stream {
        Owner* session_ = nullptr;
        std::uint32_t sid_ = 0;
        static auto closed_read() -> capy::task<std::expected<std::size_t, std::string>> {
            co_return std::unexpected(std::string(Owner::closed_message));
        }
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
        auto read(std::span<std::uint8_t> out,
                  std::optional<std::chrono::steady_clock::time_point> deadline = {}) {
            return (!session_ || !sid_) ? closed_read() : session_->read_stream(sid_, out, deadline);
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
