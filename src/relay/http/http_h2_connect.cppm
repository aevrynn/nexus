module relay:http_h2_connect;
import std;
import :http_buffers;
import :http_h2_connection;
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

    private:
        Channel* channel_ = nullptr;
        http2::StreamTicket ticket_{};
        http_stream::Channel exchange_;
        WriteBuffer encoded_;
        bool canceled_ = false;
        bool output_closed_ = false;

    public:
        H2ClientStream(Channel& channel, http2::StreamTicket ticket, http_stream::Channel exchange) noexcept
            : channel_(&channel), ticket_(ticket), exchange_(std::move(exchange)) {}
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
            channel_->abandon(ticket_);
            channel_ = nullptr;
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
    class ConnectH2Connection : public OwnedH2Connection<Connector> {
        using Base = OwnedH2Connection<Connector>;

    public:
        using Base::Base;
        using Stream = typename Base::Stream;

        auto start(Clock::time_point deadline, std::size_t stream_window = 0, std::size_t connection_window = 0) {
            auto limits = make_h2_limits();
            if (stream_window) limits.stream_window = stream_window;
            if (connection_window) limits.connection_window = connection_window;
            return Base::start(deadline, limits);
        }

        auto open_connect(std::string_view authority, Profile const& profile, Clock::time_point deadline)
            -> capy::task<std::optional<std::unique_ptr<H2ClientStream<Stream>>>> {
            if (!this->usable()) co_return std::nullopt;
            auto* channel = this->channel();
            http_stream::Channel exchange;
            Output request(profile);
            if (!exchange.request(profile, 2, authority, request)) co_return std::nullopt;
            Storage<http2::FieldView, 8> scratch(request.wire_count());
            auto fields = request.wire(scratch, [](std::string_view name, std::string_view value) {
                return http2::FieldView{name, value};
            });

            std::optional<http2::StreamTicket> ticket;
            while (this->usable()) {
                auto submitted = channel->submit(fields, http2::BodyView{{}, false});
                if (submitted) {
                    ticket = *submitted;
                    break;
                }
                if (submitted.error().error != http2::ClientError::limit) co_return std::nullopt;
                if (!co_await channel->wait_change(deadline)) co_return std::nullopt;
            }
            if (!ticket) co_return std::nullopt;

            struct TicketGuard {
                typename Base::Channel& channel;
                http2::StreamTicket ticket;
                bool active = true;
                ~TicketGuard() {
                    if (!active) return;
                    auto state = channel.response(ticket);
                    if (state && !state->closed && !channel.failure())
                        (void)channel.reset(ticket);
                    channel.abandon(ticket);
                }
            } guard{*channel, *ticket};
            while (this->usable()) {
                auto state = channel->response(*ticket);
                if (!state || state->failure || state->closed) co_return std::nullopt;
                if (state->status != 0) {
                    if (!exchange.response(state->headers, 2, state->remote_end, request, state->status))
                        co_return std::nullopt;
                    auto stream = std::make_unique<H2ClientStream<Stream>>(
                        *channel, *ticket, std::move(exchange));
                    guard.active = false;
                    co_return stream;
                }
                if (!co_await channel->wait_change(deadline)) break;
            }
            co_return std::nullopt;
        }
    };
}
