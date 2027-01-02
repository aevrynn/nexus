module relay:http_channel_http1;
import std;
import config;
import relay.plugin_options;
import crypto;
import http.connect;
import http.header;
import net.socket_stream;
import net.unified_stream;
import tls.byte_stream;
import tls.corosio_application;
import http.channel.config;
import http.channel.wire;
import capy;
import corosio;

namespace relay::http_channel {
    using Socket = net::UnifiedStreamSocket;
    using Deadline = net::StreamDeadline;
    using IoError = tls::detail::ByteStreamError;

    inline auto bytes(std::string_view text) noexcept -> std::span<std::uint8_t const> {
        return {reinterpret_cast<std::uint8_t const*>(text.data()), text.size()};
    }

    inline auto entropy() -> std::optional<std::uint64_t> {
        std::array<std::uint8_t, 8> data;
        if (!crypto::random_bytes(data)) return {};
        return std::bit_cast<std::uint64_t>(data);
    }

    class Lower {
        net::SocketByteStream<Socket> raw_;
        std::optional<tls::detail::ByteStream<Socket>> secure_;
    public:
        inline explicit Lower(Socket& socket) noexcept : raw_(socket) {}
        inline auto attach(tls::detail::ApplicationConnection<Socket>& connection) -> void { secure_.emplace(connection); }
        inline auto cancel() noexcept -> void { if (secure_) secure_->cancel(); else raw_.cancel(); }
        inline auto read(std::span<std::uint8_t> output, Deadline deadline = {})
            -> capy::task<std::expected<std::size_t, IoError>> {
            if (secure_) co_return co_await secure_->read(output, deadline);
            auto result = co_await raw_.read(output, deadline);
            if (!result) co_return std::unexpected(result.error() == std::errc::timed_out ? IoError::timeout : IoError::io);
            co_return *result;
        }
        inline auto send(std::span<std::uint8_t const> input, Deadline deadline = {}) {
            return secure_ ? secure_->send(input, deadline) : raw_.send(input, deadline);
        }
        inline auto close_output(Deadline deadline = {}) {
            return secure_ ? secure_->close_output(deadline) : raw_.close_output(deadline);
        }
    };

    [[nodiscard]] inline auto prepare(http::channel::Wire const& api, config::HttpChannelProfile const& cfg,
                                      bool inbound, bool authenticated) -> std::expected<http::channel::Channel, std::string> {
        plugin::Options options;
        if (auto ok = options.assign(cfg.options); !ok)
            return std::unexpected(std::move(ok.error()));
        auto channel = http::channel::bind(api, cfg, options.get(), inbound, authenticated);
        if (!channel)
            if (auto field = options.error(); !field.empty())
                return std::unexpected("invalid HTTP channel field: " + field);
        return channel;
    }

    struct RequestHead {
        std::optional<http::channel::Incoming> request;
        std::size_t consumed;
    };
    inline auto parse_request(http::channel::Wire const& wire,http::channel::Channel const& profile,
                              http::HeaderView header,bool no_body) -> RequestHead {
        http::channel::Head head{wire};
        if (!head.start(profile,header.first)) return {};
        http::HeaderFieldCursor cursor(header.field_lines);
        for (;;) {
            auto item=cursor.next();
            if (item.status==http::HeaderFieldStatus::end) break;
            if (item.status==http::HeaderFieldStatus::malformed || !head.add(item.field.name,item.field.value)) return {};
        }
        return {head.finish(profile,no_body),header.consumed};
    }

    class Response {
        http::ResponseDecoder decoder_{false, false, http::ChunkOutput::payload};
        std::array<std::uint8_t, 8192> input_;
        std::size_t begin_ = 0, end_ = 0, delivered_ = 0;
        std::string payload_;
        bool headers_ = false, complete_ = false;
        std::uint16_t last_status_ = 0;
    public:
        inline auto last_status() const noexcept -> std::uint16_t { return last_status_; }
        inline auto reusable() const noexcept -> bool { return complete_ && begin_ == end_ && decoder_.reusable(); }
        inline auto read(Lower& lower, std::span<std::uint8_t> output, Deadline deadline)
            -> capy::task<std::expected<std::size_t, IoError>> {
            if (output.empty()) co_return 0;
            for (;;) {
                if (delivered_ < payload_.size()) {
                    auto size = std::min(output.size(), payload_.size() - delivered_);
                    std::copy_n(payload_.begin() + delivered_, size, output.begin());
                    delivered_ += size;
                    if (delivered_ == payload_.size()) { payload_.clear(); delivered_ = 0; }
                    co_return size;
                }
                if (complete_) co_return 0;
                if (begin_ == end_) {
                    auto read = co_await lower.read(input_, deadline);
                    if (!read) co_return std::unexpected(read.error());
                    if (!*read) {
                        complete_ = headers_ && decoder_.finish().event == http::ResponseEvent::complete;
                        if (!complete_) co_return std::unexpected(IoError::protocol);
                        co_return 0;
                    }
                    begin_ = 0; end_ = *read;
                }
                auto step = decoder_.feed(std::string_view(reinterpret_cast<char const*>(input_.data() + begin_), end_ - begin_));
                begin_ += step.consumed;
                switch (step.event) {
                case http::ResponseEvent::header:
                    if (step.informational) break;
                    last_status_ = step.status_code;
                    if (step.status_code != 200 || !step.identity_encoding) co_return std::unexpected(IoError::protocol);
                    headers_ = true;
                    if (step.content_length == 0) complete_ = true;
                    break;
                case http::ResponseEvent::data:
                case http::ResponseEvent::complete:
                    complete_ = step.event == http::ResponseEvent::complete;
                    payload_ = std::move(step.wire);
                    delivered_ = 0;
                    break;
                case http::ResponseEvent::need_more:
                    if (step.consumed) break;
                    [[fallthrough]];
                default:
                    co_return std::unexpected(IoError::protocol);
                }
            }
        }
    };
}
