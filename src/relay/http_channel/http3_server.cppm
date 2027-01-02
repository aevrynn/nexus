module;
#include "../../../include/nexus/protocol_http.h"
module relay:http_channel_http3_server;
import std;
import :http_h3_stream_io;
import nghttp3;
import http2.client_types;
import http2.server_streams;
import http.channel.wire;
import capy;
import :types;
import :session_interface;
import :http_channel_http1;
import :http_channel_http3_streams;
import :http_channel_http3_channel;

namespace relay::http_channel {
    template<class Channel>
    class Http3Request {
        Channel& channel_;
        Session& owner_;
        std::int64_t id_;
    public:
        Http3Request(Channel& channel, Session& owner, std::int64_t id) noexcept : channel_(channel), owner_(owner), id_(id) {}
        ~Http3Request() { cancel(); }
        auto inspect() noexcept -> std::optional<http2::IncomingView> {
            auto* stream = channel_.state(id_);
            if (!stream || stream->failed || stream->retired) return {};
            return http2::IncomingView{stream->headers, stream->fin_written, stream->remote_end, stream->closed, {}};
        }
        auto failure() noexcept -> bool { return !inspect(); }
        auto wait(Deadline until = {}) { return channel_.wait(until); }
        auto cancel() noexcept -> void { channel_.release(id_); }
        auto respond(std::span<http::channel::Header const> headers,bool body) -> bool {
            std::array<h3::nghttp3_nv,9> fields;
            if (headers.size()>fields.size()) return false;
            std::size_t count=0;
            for (auto const& [name,value]:headers)
                fields[count++]=http_stream::h3_nv(http::channel::view(name),http::channel::view(value));
            return channel_.respond(id_,std::span(fields).first(count),body);
        }
        auto read(std::span<std::uint8_t> output, Deadline until = {}) -> capy::task<std::expected<std::size_t, IoError>> {
            auto result = co_await channel_.read(id_, output, until);
            if (result && *result) owner_.touched = Clock::now();
            co_return result;
        }
        auto send(std::span<std::uint8_t const> input, Deadline until = {}) -> capy::task<bool> {
            if (!channel_.body(id_, input, false)) co_return false;
            auto sent = co_await channel_.wait_sent(id_, false, until);
            if (sent) owner_.touched = Clock::now();
            co_return sent;
        }
        auto wait_sent(Deadline until = {}) { return channel_.wait_sent(id_, true, until); }
        auto close_output(Deadline until = {}) -> capy::task<bool> {
            if (!channel_.body(id_, {}, true)) co_return false;
            co_return co_await wait_sent(until);
        }
    };
}
