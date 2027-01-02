// Coroutine smux v2 session multiplexer and RAII virtual Stream handle.
export module mux.smux_session;
import std;
import capy;
import corosio;
export import mux.stream;
import mux.smux_wire;
import mux.smux_streams;

export namespace mux::smux {
    template<class Lower> class Session;

    // The frame parser and receive-side operations are transport independent.
    // The connection driver retains static dispatch to Lower for every read/write.
    class Streams {
        template<class Lower> friend class Session;
        struct PendingCtrl {
            Command cmd = Command::fin;
            std::uint32_t sid = 0;
            UpdPayload upd{};
        };

        void* const lower_;
        void (*const cancel_lower_)(void*) noexcept;
        StreamTable streams_;
        capy::async_mutex write_mutex_;
        std::size_t waiting_opens_ = 0;
        std::array<std::uint8_t,header_size> write_header_;
        std::unique_ptr<std::uint8_t[]> write_buf_;
        std::size_t write_capacity_=0;
        capy::async_event space_, opened_, ctrl_ready_;
        std::deque<std::uint32_t> accepted_;
        std::deque<PendingCtrl> pending_ctrl_;
        bool client_;
        bool closed_{false}, running_{false};

        struct RunGuard {
            Streams& owner;
            ~RunGuard() { owner.running_ = false; owner.cancel(); }
        };
        struct PartGuard {
            Streams& owner;
            ~PartGuard() { owner.cancel(); }
        };

        auto enqueue_ctrl(PendingCtrl ctrl) noexcept -> void {
            if (closed_) return;
            try {
                pending_ctrl_.push_back(ctrl);
                ctrl_ready_.set();
            } catch (...) { cancel(); }
        }

        auto dispatch(FrameHeader const& hdr, std::span<std::uint8_t const> payload) -> std::optional<bool> {
            switch (hdr.cmd) {
            case Command::syn:
                if (client_ || !streams_.accept(hdr.stream_id)) return false;
                accepted_.push_back(hdr.stream_id);
                opened_.set();
                break;
            case Command::psh: {
                auto result = streams_.push(hdr.stream_id, payload);
                if (result == PushResult::backpressure) return std::nullopt;
                if (result == PushResult::too_large) return false;
                break;
            }
            case Command::fin:
                (void)streams_.finish_remote(hdr.stream_id);
                break;
            case Command::upd: {
                auto upd = decode_upd(std::span<std::uint8_t const, upd_payload_size>(payload.data(), upd_payload_size));
                if (!streams_.on_upd(hdr.stream_id, upd) && streams_.exists(hdr.stream_id)) return false;
                break;
            }
            case Command::nop:
                break;
            }
            return true;
        }

        template<class Lower>
        auto read_loop(Lower& lower) -> capy::task<capy::results<>> {
            PartGuard guard{*this};
            // Include the header in the normal buffer. A complete 32 KiB
            // data frame can then arrive in a single lower read.
            std::size_t capacity = header_size + default_max_frame_size;
            auto buffer = std::make_unique_for_overwrite<std::uint8_t[]>(capacity);
            std::size_t begin = 0, end = 0;
            std::optional<FrameHeader> header;
            while (!closed_) {
                if (!header && end-begin >= header_size) {
                    auto decoded = decode_header(std::span<std::uint8_t const,header_size>(buffer.get()+begin,header_size));
                    if (!decoded) co_return capy::results<>{std::make_error_code(std::errc::protocol_error)};
                    header = *decoded;
                    begin += header_size;
                }
                auto const needed = header ? header->length : header_size;
                if (end-begin < needed) {
                    auto const available = end-begin;
                    if (needed > capacity) {
                        capacity = std::numeric_limits<std::uint16_t>::max() + header_size;
                        auto larger = std::make_unique_for_overwrite<std::uint8_t[]>(capacity);
                        if (available) std::memcpy(larger.get(),buffer.get()+begin,available);
                        buffer = std::move(larger);
                        begin=0; end=available;
                    } else if (begin && (available==0 || capacity-begin<needed)) {
                        if (available) std::memmove(buffer.get(),buffer.get()+begin,available);
                        begin=0; end=available;
                    }
                    auto room = std::span(buffer.get()+end,capacity-end);
                    auto r = co_await mux::read_wire(lower, room);
                    if (!r || !*r || *r>room.size()) break;
                    end += mux::decode_wire(lower, room.first(*r));
                    continue;
                }
                auto payload = std::span<std::uint8_t const>(buffer.get()+begin,needed);
                while (true) {
                    auto handled = dispatch(*header,payload);
                    if (handled) {
                        if (!*handled) co_return capy::results<>{std::make_error_code(std::errc::protocol_error)};
                        break;
                    }
                    space_.clear();
                    auto [err] = co_await space_.wait();
                    if (err || closed_) co_return capy::results<>{err};
                }
                begin += needed;
                header.reset();
            }
            co_return capy::results<>{closed_ ? std::error_code{} : std::make_error_code(std::errc::io_error)};
        }

        auto prepare_frame(Command cmd, std::uint32_t sid, std::span<std::uint8_t const> payload)
            -> std::span<std::uint8_t const> {
            FrameHeader hdr{streams_.version(), cmd, static_cast<std::uint16_t>(payload.size()), sid};
            // All callers keep write_mutex_ locked until the lower write finishes.
            // Header-only frames also need storage that survives suspension.
            auto header = encode_header(hdr);
            if (payload.empty()) {
                write_header_ = header;
                return write_header_;
            }
            auto const total = header_size + payload.size();
            if (write_capacity_<total) {
                auto const size=std::max(total,std::min(write_capacity_*2,header_size+65535));
                write_buf_=std::make_unique_for_overwrite<std::uint8_t[]>(size);
                write_capacity_=size;
            }
            std::memcpy(write_buf_.get(),header.data(),header_size);
            std::memcpy(write_buf_.get()+header_size,payload.data(),payload.size());
            return {write_buf_.get(),total};
        }

        template<class Lower>
        Streams(Lower& lower, bool client, std::uint8_t version, Limits limits)
            : lower_(std::addressof(lower)), cancel_lower_([](void* p) noexcept {static_cast<Lower*>(p)->cancel();}),
              streams_(client,version,limits),client_(client) {}
        ~Streams() { cancel(); }
        Streams(Streams const&) = delete;
        auto operator=(Streams const&) -> Streams& = delete;

    public:
        static constexpr std::string_view closed_message = "smux stream closed";
        auto cancel() noexcept -> void {
            if (closed_) return;
            closed_ = true;
            streams_.close();
            cancel_lower_(lower_);
            space_.set();
            opened_.set();
            ctrl_ready_.set();
        }

        [[nodiscard]] auto usable() const noexcept -> bool { return !closed_ && !streams_.exhausted(); }
        [[nodiscard]] auto drained() const noexcept -> bool { return !running_; }
        // Count opens queued behind another writer while the pool chooses a
        // carrier. Once assigned an ID, each open is counted by the table.
        [[nodiscard]] auto active_streams() const noexcept -> std::size_t { return streams_.size() + waiting_opens_; }
        [[nodiscard]] auto protocol_version() const noexcept -> std::uint8_t { return streams_.version(); }

        auto accept_stream() -> capy::task<std::optional<std::uint32_t>> {
            while (!closed_) {
                if (!accepted_.empty()) {
                    auto sid = accepted_.front();
                    accepted_.pop_front();
                    co_return sid;
                }
                opened_.clear();
                if (!accepted_.empty()) continue;
                auto [err] = co_await opened_.wait();
                if (err || closed_) break;
            }
            co_return std::nullopt;
        }

        auto read_stream(std::uint32_t sid, std::span<std::uint8_t> out,
            std::optional<std::chrono::steady_clock::time_point> deadline = {})
            -> capy::task<std::expected<std::size_t, std::string>> {
            if (out.empty()) co_return std::size_t{0};
            for (;;) {
                auto res = streams_.read(sid, out);
                if (res) {
                    space_.set();
                    if (res->upd) enqueue_ctrl({Command::upd, sid, *res->upd});
                    co_return res->bytes_read;
                }
                if (res.error() != StreamError::backpressure)
                    co_return std::unexpected(std::string("smux stream closed"));
                if (deadline && std::chrono::steady_clock::now() >= *deadline)
                    co_return std::unexpected(std::string("smux stream read timeout"));
                auto* changed=streams_.readable(sid);
                if (!changed) co_return std::unexpected(std::string(closed_message));
                changed->clear();
                auto [err] = deadline ? co_await corosio::timeout(changed->wait(), *deadline) : co_await changed->wait();
                if (err) co_return std::unexpected(std::string("smux session canceled"));
            }
        }

        auto release_stream(std::uint32_t sid) noexcept -> void {
            if (streams_.finish_local(sid)) enqueue_ctrl({Command::fin, sid, {}});
            (void)streams_.release(sid);
            space_.set();
        }
    };

    template<class Lower>
    class Session final : public Streams {
        auto lower() const noexcept -> Lower& {return *static_cast<Lower*>(lower_);}

        auto send_locked(Command cmd, std::uint32_t sid, std::span<std::uint8_t const> payload = {})
            -> capy::task<bool> {
            return lower().send(prepare_frame(cmd, sid, payload));
        }

        auto write_frame(Command cmd, std::uint32_t sid, std::span<std::uint8_t const> payload = {})
            -> capy::task<bool> {
            if (closed_) co_return false;
            auto [err, guard] = co_await write_mutex_.scoped_lock();
            if (err || closed_) co_return false;
            co_return co_await send_locked(cmd, sid, payload);
        }

        auto ctrl_loop() -> capy::task<capy::results<>> {
            PartGuard guard{*this};
            while (!closed_) {
                if (pending_ctrl_.empty()) {
                    ctrl_ready_.clear();
                    if (!pending_ctrl_.empty()) continue;
                    auto [err] = co_await ctrl_ready_.wait();
                    if (err || closed_) break;
                    continue;
                }
                auto ctrl = pending_ctrl_.front();
                pending_ctrl_.pop_front();
                bool ok = false;
                if (ctrl.cmd == Command::upd) {
                    auto wire = encode_upd(ctrl.upd);
                    ok = co_await write_frame(Command::upd, ctrl.sid, wire);
                } else {
                    ok = co_await write_frame(ctrl.cmd, ctrl.sid);
                }
                if (!ok) co_return capy::results<>{std::make_error_code(std::errc::io_error)};
            }
            co_return capy::results<>{};
        }

    public:
        using StreamHandle = mux::Stream<Session, Streams>;
        Session(Lower& lower, bool client, std::uint8_t version = version_2, Limits limits = {})
            : Streams(lower,client,version,limits) {}

        auto run() -> capy::task<capy::results<>> {
            if (running_ || closed_)
                co_return capy::results<>{std::make_error_code(std::errc::operation_canceled)};
            running_ = true;
            RunGuard guard{*this};
            auto [err, r, c] = co_await capy::when_all(read_loop(lower()), ctrl_loop());
            (void)r; (void)c;
            co_return capy::results<>{err};
        }

        auto open_stream() -> capy::task<std::expected<std::uint32_t, StreamError>> {
            if (closed_) co_return std::unexpected(StreamError::closed);
            capy::async_mutex::lock_guard guard;
            {
                ++waiting_opens_;
                struct Waiting { std::size_t& count; ~Waiting() { --count; } } waiting{waiting_opens_};
                auto [err, lock] = co_await write_mutex_.scoped_lock();
                if (err || closed_) co_return std::unexpected(StreamError::closed);
                guard = std::move(lock);
            }
            auto sid = streams_.open();
            if (!sid) co_return std::unexpected(sid.error());
            if (!co_await send_locked(Command::syn, *sid)) {
                (void)streams_.release(*sid);
                cancel();
                co_return std::unexpected(StreamError::closed);
            }
            co_return *sid;
        }

        auto write_stream(std::uint32_t sid, std::span<std::uint8_t const> data) -> capy::task<bool> {
            while (!data.empty()) {
                auto n=streams_.reserve_tx(sid,data.size());
                if (!n) co_return false;
                if (!*n) {
                    auto* changed=streams_.writable(sid);
                    if (!changed) co_return false;
                    changed->clear();
                    auto [err] = co_await changed->wait();
                    if (err || closed_) co_return false;
                    continue;
                }
                auto chunk=data.first(*n);
                struct TxGuard {
                    StreamTable& table;
                    std::uint32_t id;
                    std::size_t n;
                    bool armed = true;
                    auto commit() noexcept -> void { armed = false; }
                    ~TxGuard() { if (armed) table.unrecord_tx(id, n); }
                } tx_guard{streams_, sid, chunk.size()};
                auto [err, lock] = co_await write_mutex_.scoped_lock();
                if (err || closed_ || !streams_.can_write(sid)) co_return false;
                if (!co_await send_locked(Command::psh, sid, chunk)) {
                    cancel();
                    co_return false;
                }
                tx_guard.commit();
                data = data.subspan(chunk.size());
            }
            co_return true;
        }

        auto close_stream_output(std::uint32_t sid) -> capy::task<bool> {
            if (!streams_.finish_local(sid)) co_return false;
            co_return co_await write_frame(Command::fin, sid);
        }
    };
}
