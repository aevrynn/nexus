module relay:http_h2_connect;
import std;
import :http_buffers;
import :http_stream;
import http2.headers;
import http2.client_types;
import http2.client;
import http2.client_channel;
import tls.corosio_application;
import tls.byte_stream;
import net.stream_relay;
import capy;
import corosio;

namespace relay::http_stream {
    using Clock = std::chrono::steady_clock;
    using Deadline = std::optional<Clock::time_point>;

    inline auto make_h2_limits() noexcept -> http2::ClientLimits {
        http2::ClientLimits limits;
        limits.stream_window = 65535;
        limits.header_fields = 100;
        limits.header_bytes = 16384;
        limits.max_body_chunk = 2 * 1024 * 1024;
        limits.shared_bytes = 64 * 1024 * 1024;
        return limits;
    }

    template<class Lower>
    class H2ClientStream {
    public:
        using Channel = http2::ClientChannel<Lower>;
        using RetireCallback = void (*)(void*, http2::StreamTicket) noexcept;

    private:
        Channel* channel_ = nullptr;
        http2::StreamTicket ticket_{};
        void* retire_ctx_ = nullptr;
        RetireCallback retire_fn_ = nullptr;
        http_stream::Channel exchange_;
        WriteBuffer encoded_;
        bool canceled_ = false;
        bool output_closed_ = false;

    public:
        H2ClientStream(Channel& channel, http2::StreamTicket ticket, http_stream::Channel exchange,
                       void* retire_ctx, RetireCallback retire_fn) noexcept
            : channel_(&channel), ticket_(ticket), retire_ctx_(retire_ctx), retire_fn_(retire_fn),
              exchange_(std::move(exchange)) {}
        H2ClientStream(H2ClientStream const&) = delete;
        auto operator=(H2ClientStream const&) -> H2ClientStream& = delete;
        ~H2ClientStream() { release(); }

        auto release() noexcept -> void {
            if (!channel_) return;
            canceled_ = true;
            auto state = channel_->response(ticket_);
            if (state && !channel_->failure() && !state->closed && (!state->local_end || !state->remote_end))
                (void)channel_->reset(ticket_);
            channel_->notify_waiters();
            auto released = channel_->release(ticket_);
            if (released && !*released && retire_fn_) retire_fn_(retire_ctx_, ticket_);
            channel_ = nullptr;
            retire_ctx_ = nullptr;
            retire_fn_ = nullptr;
        }

        auto cancel() noexcept -> void {
            if (std::exchange(canceled_, true)) return;
            if (channel_) { (void)channel_->reset(ticket_); channel_->notify_waiters(); }
        }

        auto send(std::span<std::uint8_t const> bytes, Clock::time_point deadline, Clock::time_point& touched)
            -> capy::task<bool> {
            if (!channel_ || canceled_ || output_closed_) co_return false;
            if (bytes.empty()) {
                touched = Clock::now();
                co_return true;
            }
            // nghttp2 borrows each chunk. Wait before reusing the encoding
            // scratch and once more after handing off the final chunk.
            bool encoded = false;
            for (;;) {
                if (!channel_ || canceled_) co_return false;
                auto consumed = channel_->tx_consumed(ticket_);
                if (!consumed) { cancel(); co_return false; }
                if (!*consumed) {
                    if (!co_await channel_->wait_change(deadline)) { cancel(); co_return false; }
                    continue;
                }
                if (bytes.empty()) break;
                if (!encoded && exchange_.writing()) {
                    if (!exchange_.encode(bytes, encoded_)) { cancel(); co_return false; }
                    bytes = encoded_.bytes();
                    encoded = true;
                }
                auto chunk = bytes.first(std::min<std::size_t>(bytes.size(), 1024 * 1024));
                auto accepted = channel_->provide(ticket_, {chunk, false});
                if (!accepted) { cancel(); co_return false; }
                if (*accepted) bytes = bytes.subspan(chunk.size());
            }
            if (!encoded_.empty() && !exchange_.writing()) encoded_ = {};
            touched = Clock::now();
            co_return true;
        }

        auto read(std::span<std::uint8_t> out, Clock::time_point deadline, Clock::time_point& touched)
            -> capy::task<std::expected<std::size_t, std::string>> {
            for (;;) {
                if (!channel_ || canceled_) co_return std::unexpected("HTTP/2 stream closed");
                if (out.empty()) break;
                auto state = channel_->response(ticket_);
                if (!state || state->failure) co_return std::unexpected("HTTP/2 stream failed");
                auto data = channel_->peek(ticket_);
                if (!data) co_return std::unexpected("HTTP/2 stream peek failed");
                if (!data->empty()) {
                    auto decoded = exchange_.decode(*data, out);
                    if (!decoded) co_return std::unexpected("HTTP/2 stream decoding failed");
                    if (!channel_->consume(ticket_, decoded->consumed))
                        co_return std::unexpected("HTTP/2 stream consume failed");
                    if (decoded->written) {
                        touched = Clock::now();
                        co_return decoded->written;
                    }
                    continue;
                }
                if (state->remote_end) {
                    if (!exchange_.finish()) co_return std::unexpected("truncated HTTP/2 frame");
                    break;
                }
                if (!co_await channel_->wait_change(deadline))
                    co_return std::unexpected("HTTP/2 read timed out");
            }
            touched = Clock::now();
            co_return std::size_t{0};
        }

        auto close_output(Clock::time_point deadline) -> capy::task<bool> {
            if (!channel_ || canceled_) co_return false;
            if (output_closed_) co_return true;
            output_closed_ = true;
            bool submitted = false;
            for (;;) {
                if (!channel_ || canceled_) co_return false;
                auto state = channel_->response(ticket_);
                if (!state || state->failure) co_return false;
                if (state->local_end) co_return true;
                if (!submitted && state->body_released) {
                    auto provided = channel_->provide(ticket_, {{}, true});
                    if (!provided || !*provided) co_return false;
                    submitted = true;
                    continue;
                }
                if (!co_await channel_->wait_change(deadline)) co_return false;
            }
        }
    };

    template<class Connector>
    class OwnedH2Connection {
    public:
        using Stream = tls::detail::ByteStream<typename Connector::Socket>;
        using Client = http2::Client;
        using Channel = http2::ClientChannel<Stream>;

    private:
        std::unique_ptr<Connector> connector_;
        std::optional<Stream> stream_;
        std::optional<Channel> channel_;
        std::vector<http2::StreamTicket> retired_{};
        bool starting_ = false, running_ = false, stopped_ = false, canceled_ = false;
        std::size_t leased_ = 0;
        unsigned active_calls_ = 0;

        auto clear() noexcept -> void {
            if (active_calls_ > 1 || starting_ || running_ || leased_ || !canceled_) return;
            retired_.clear();
            channel_.reset();
            stream_.reset();
            connector_.reset();
        }
        struct Call {
            OwnedH2Connection& owner;
            explicit Call(OwnedH2Connection& v) noexcept : owner(v) { ++owner.active_calls_; }
            ~Call() { owner.clear(); --owner.active_calls_; }
        };
        struct StartGuard {
            OwnedH2Connection& owner;
            bool done = false;
            ~StartGuard() { Call call(owner); owner.starting_ = false; if (!done) owner.stop(); }
        };
        struct RootGuard {
            OwnedH2Connection* owner;
            explicit RootGuard(OwnedH2Connection& v) noexcept : owner(&v) {}
            RootGuard(RootGuard const&) = delete;
            RootGuard(RootGuard&& o) noexcept : owner(std::exchange(o.owner, nullptr)) {}
            ~RootGuard() { if (owner) { Call call(*owner); owner->stop(); owner->running_ = false; } }
        };
        static auto root(RootGuard guard) -> capy::task<> {
            (void)co_await guard.owner->channel_->run();
        }

        auto retire_ticket(http2::StreamTicket t) noexcept -> void {
            try { retired_.push_back(t); } catch (...) {}
        }
        static auto on_stream_retire(void* ctx, http2::StreamTicket t) noexcept -> void {
            static_cast<OwnedH2Connection*>(ctx)->retire_ticket(t);
        }

        auto reap() noexcept -> void {
            if (!channel_ || retired_.empty()) return;
            std::erase_if(retired_, [this](http2::StreamTicket const& ticket) noexcept {
                auto state = channel_->response(ticket);
                if (state && !state->closed && !channel_->failure()) return false;
                auto res = channel_->release(ticket);
                return !res || *res;
            });
        }

    public:
        template<class... Args>
        explicit OwnedH2Connection(Args&&... args) : connector_(std::make_unique<Connector>(std::forward<Args>(args)...)) {}
        ~OwnedH2Connection() {
            if (starting_ || running_ || leased_ || active_calls_) std::terminate();
            stop();
            clear();
        }
        OwnedH2Connection(OwnedH2Connection const&) = delete;
        auto operator=(OwnedH2Connection const&) -> OwnedH2Connection& = delete;

        auto acquired() noexcept -> void { ++leased_; }
        auto released() noexcept -> void { Call call(*this); --leased_; reap(); }
        auto cancel() noexcept -> void { stop(); }
        auto stop() noexcept -> void {
            Call call(*this);
            stopped_ = canceled_ = true;
            if (channel_) channel_->cancel();
            if (connector_) connector_->cancel();
        }
        auto usable() const noexcept -> bool {
            return !canceled_ && !stopped_ && channel_ && !channel_->failure() && !channel_->goaway();
        }
        auto leased_count() const noexcept -> std::size_t { return leased_; }
        auto available() const noexcept -> bool { return usable() && channel_->available(); }
        auto drained() const noexcept -> bool { return !starting_ && !running_ && !leased_ && !active_calls_; }
        auto connector() noexcept -> Connector* { return connector_.get(); }

        enum class StartResult { connected, non_h2_tls, failed, timeout };

        auto start(Clock::time_point deadline, std::size_t stream_window = 0, std::size_t connection_window = 0) -> capy::task<StartResult> {
            if (Clock::now() >= deadline) co_return StartResult::timeout;
            if (starting_ || running_ || channel_ || canceled_ || !connector_) co_return StartResult::failed;
            starting_ = true;
            StartGuard guard{*this};
            if (!co_await connector_->connect(deadline) || canceled_)
                co_return Clock::now() >= deadline ? StartResult::timeout : StartResult::failed;
            if (connector_->negotiated_alpn() != "h2") {
                guard.done = true;
                co_return StartResult::non_h2_tls;
            }
            co_return finish_adopt_connected(guard, deadline, stream_window, connection_window);
        }

    private:
        auto finish_adopt_connected(StartGuard& guard, Clock::time_point deadline,
            std::size_t stream_window, std::size_t connection_window) -> StartResult {
            if (Clock::now() >= deadline) return StartResult::timeout;
            auto* app = connector_->application();
            if (!app) return StartResult::failed;
            auto limits = make_h2_limits();
            if (stream_window) limits.stream_window = stream_window;
            if (connection_window) limits.connection_window = connection_window;
            auto client = Client::create(limits);
            if (!client) return StartResult::failed;
            stream_.emplace(*app);
            channel_.emplace(*stream_, std::move(*client));
            guard.done = true;
            return StartResult::connected;
        }

    public:
        auto take_non_h2_connector() noexcept -> std::unique_ptr<Connector> {
            if (running_ || channel_) return nullptr;
            canceled_ = stopped_ = true;
            return std::move(connector_);
        }

        auto run(corosio::io_context& context) -> bool {
            if (starting_ || running_ || !usable()) return false;
            running_ = true;
            try {
                capy::run_async(context.get_executor(), [] {}, [this](std::exception_ptr) noexcept { stop(); })(root(RootGuard(*this)));
            } catch (...) {
                running_ = false;
                stop();
                throw;
            }
            return true;
        }

        auto open_connect(std::string_view authority, Profile const& profile, Clock::time_point deadline)
            -> capy::task<std::optional<std::unique_ptr<H2ClientStream<Stream>>>> {
            if (!usable()) co_return std::nullopt;
            http_stream::Channel exchange;
            Output request(profile);
            if (!exchange.request(profile, 2, authority, request)) co_return std::nullopt;
            Storage<http2::FieldView, 8> scratch(request.wire_count());
            auto fields = request.wire(scratch, [](std::string_view name, std::string_view value) {
                return http2::FieldView{name, value};
            });

            std::optional<http2::StreamTicket> ticket;
            while (usable()) {
                reap();
                auto submitted = channel_->submit(fields, http2::BodyView{{}, false});
                if (submitted) {
                    ticket = *submitted;
                    break;
                }
                if (submitted.error().error != http2::ClientError::limit) co_return std::nullopt;
                if (!co_await channel_->wait_change(deadline)) co_return std::nullopt;
            }
            if (!ticket) co_return std::nullopt;

            struct TicketGuard {
                OwnedH2Connection& owner;
                http2::StreamTicket ticket;
                bool active = true;
                ~TicketGuard() {
                    if (!active || !owner.channel_) return;
                    auto state = owner.channel_->response(ticket);
                    if (state && !state->closed && !owner.channel_->failure())
                        (void)owner.channel_->reset(ticket);
                    auto released = owner.channel_->release(ticket);
                    if (released && !*released) owner.retire_ticket(ticket);
                }
            } guard{*this, *ticket};
            while (usable()) {
                auto state = channel_->response(*ticket);
                if (!state || state->failure || state->closed) co_return std::nullopt;
                if (state->status != 0) {
                    if (!exchange.response(state->headers, 2, state->remote_end, request, state->status))
                        co_return std::nullopt;
                    auto stream = std::make_unique<H2ClientStream<Stream>>(
                        *channel_, *ticket, std::move(exchange), this, &on_stream_retire);
                    guard.active = false;
                    co_return stream;
                }
                if (!co_await channel_->wait_change(deadline)) break;
            }
            co_return std::nullopt;
        }
    };
}
