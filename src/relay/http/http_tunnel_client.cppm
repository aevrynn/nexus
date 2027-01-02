module;
#include "../../../include/nexus/protocol_http_record.h"
module relay:http_tunnel_client;
import std;
import http2.client_channel;
import :http_tunnel_profile;
import capy;
import :http_record_io;

namespace relay::http_tunnel {
    template<class Channel>
    class ClientStream {
        using Clock = http_record::Clock;
        Channel& channel_;
        http2::StreamTicket ticket_;
        Profile const& profile_;
        http_record::Stream<ClientStream> records_;
        nx_http_tunnel_response response_{};
        bool canceled_ = false, read_ended_ = false, write_ended_ = false;

        auto validate(http2::ResponseView const& state) noexcept -> bool {
            if (!state.status || response_.ended) return true;
            std::array<nx_http_field, 100> scratch;
            auto accept = [&](std::span<http2::Header const> fields, bool end) {
                auto block = http_record::wire_fields(fields, scratch);
                return !block.empty() && profile_.response(response_, block, end);
            };
            if (!response_.initial && !accept(state.headers, state.headers_end)) return false;
            if (!state.remote_end || response_.ended) return true;
            if (state.trailers.empty()) return profile_.end(response_);
            return accept(state.trailers, true);
        }

    public:
        ClientStream(Channel& channel, http2::StreamTicket ticket, Profile const& profile) noexcept
            : channel_(channel), ticket_(ticket), profile_(profile), records_(*this, *profile.codec, profile.records()) {}

        ClientStream(ClientStream const&) = delete;
        auto operator=(ClientStream const&) -> ClientStream& = delete;
        ~ClientStream() { channel_.abandon(ticket_); }

        auto peek() noexcept -> std::expected<http2::InputView, http2::ClientFailure> {
            auto state = channel_.response(ticket_);
            if (!state) return std::unexpected(state.error());
            if (state->failure) return std::unexpected(*state->failure);
            if (canceled_ || !validate(*state))
                return std::unexpected(http2::ClientFailure{http2::ClientError::headers});
            return channel_.peek_segments(ticket_);
        }
        auto consume(std::size_t bytes) noexcept -> bool { return channel_.consume(ticket_, bytes).has_value(); }
        auto wait(Clock::time_point deadline) { return channel_.wait_change(deadline); }
        auto remote_end() noexcept -> std::optional<bool> {
            auto state = channel_.response(ticket_);
            if (!state || state->failure || canceled_) return std::nullopt;
            return state->remote_end;
        }
        auto read_finished() noexcept -> void { read_ended_ = true; }
        auto complete() const noexcept -> bool { return read_ended_ && write_ended_ && !canceled_; }
        auto failure() const noexcept -> std::optional<http2::ClientFailure> {
            if (canceled_) return http2::ClientFailure{http2::ClientError::canceled};
            auto state = channel_.response(ticket_);
            return state ? state->failure : std::optional{state.error()};
        }
        auto failed() const noexcept -> bool { return failure().has_value(); }
        auto cancel() noexcept -> void {
            if (complete() || std::exchange(canceled_, true)) return;
            (void)channel_.reset(ticket_);
            channel_.notify_waiters();
        }
        auto read(std::span<std::uint8_t> out, Clock::time_point deadline, bool preserve, Clock::time_point* touched) {
            return records_.read(out, deadline, preserve, touched);
        }
        auto send(std::span<std::uint8_t const> bytes, Clock::time_point deadline, Clock::time_point* touched) {
            return records_.send(bytes, deadline, touched);
        }
        auto close_output(Clock::time_point deadline) { return records_.close_output(deadline); }

        auto send_borrowed(http2::BodyView body, Clock::time_point deadline) -> capy::task<bool> {
            if (failed() || write_ended_) co_return false;
            auto accepted = channel_.provide(ticket_, body);
            if (!accepted || !*accepted) co_return false;
            struct Borrow {
                ClientStream& stream;
                bool complete = false;
                ~Borrow() { if (!complete) stream.cancel(); }
            } borrow{*this};
            for (;;) {
                auto state = channel_.response(ticket_);
                if (canceled_ || !state || state->failure || !validate(*state)) co_return false;
                if ((!body.end_stream || state->local_end) && channel_.writes_flushed(ticket_)) {
                    borrow.complete = true;
                    co_return true;
                }
                if (!co_await wait(deadline)) co_return false;
            }
        }

        auto close_record_output(Clock::time_point deadline) -> capy::task<bool> {
            if (write_ended_) co_return !failed();
            write_ended_ = co_await send_borrowed({{}, true}, deadline);
            co_return write_ended_;
        }
    };
}
