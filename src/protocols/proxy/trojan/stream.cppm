module;
#include "../../../../include/nexus/protocol_plugin.h"
export module trojan.stream;
import std;
import trojan;
import trojan.auth;
import crypto;
import tls.byte_stream;
import tls.corosio_application;
import capy;

namespace trojan::detail {
    // One attempt owns its exchange until the last asynchronous I/O returns.
    // A retry always opens a fresh exchange, even on the same physical stream.
    class Attempt {
        nx_protocol_v3 const* api_ = nullptr;
        void* state_ = nullptr;
        bool complete_ = false;
    public:
        nx_request_exchange exchange{};
        Attempt() = default;
        Attempt(Attempt const&) = delete;
        ~Attempt() {
            if (!state_) return;
            auto& t = *api_->transport;
            if (!complete_ && t.interrupt) t.interrupt(state_);
            t.destroy(state_);
        }
        auto open(nx_destination const* target, std::span<std::uint8_t const> key,
                  tls::detail::ApplicationDeadline deadline) -> bool {
            auto const& api = trojan::descriptor();
            if (!api || (deadline && std::chrono::steady_clock::now() >= *deadline)) return false;
            api_ = *api;
            exchange.key = key.data();
            exchange.key_size = key.size();
            nx_request_open_v1 config{NX_REQUEST_OPEN_ABI, sizeof(nx_request_open_v1), &exchange};
            auto limit = deadline ? static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(
                deadline->time_since_epoch()).count()) : UINT64_MAX;
            state_ = api_->transport->open(&config, target ? NX_OUTBOUND : NX_INBOUND, target, limit);
            return state_ != nullptr;
        }
        auto step(nx_destination& target, std::span<std::uint8_t> buffer,
                  std::size_t received, std::size_t& count) -> int {
            count = 0;
            return api_->handshake(state_, &target, buffer.data(), buffer.size(), received, &count);
        }
        auto complete() noexcept -> void { complete_ = true; }
    };
}

export namespace trojan::detail {
    struct AcceptedRequest { Destination target; std::size_t user; };

    template<class Stream>
    auto start(Stream& stream, std::span<std::uint8_t const> key, Destination& target,
               tls::detail::ApplicationDeadline deadline) -> capy::task<bool> {
        Attempt attempt;
        if (!attempt.open(&target, key, deadline)) co_return false;
        Header header;
        struct Erase { Header& bytes; ~Erase() { crypto::cleanse(bytes); } } erase{header};
        std::size_t count;
        if (attempt.step(target, header, 0, count) != NX_WRITE || count < sizeof(Key) || count > header.size())
            co_return false;
        if (!co_await stream.send(std::span(header).first(count), deadline)) co_return false;
        if (deadline && std::chrono::steady_clock::now() >= *deadline) co_return false;
        if (attempt.step(target, header, 0, count) != NX_READY || count) co_return false;
        attempt.complete();
        co_return true;
    }

    // Authentication and request parsing are the only protocol work. After
    // the header, the same byte stream serves TCP or a datagram framer.
    template<class Socket, class Stream = tls::detail::ByteStream<Socket>>
    class Inbound {
        Stream stream_;
        UserTable const& users_;
        std::array<std::uint8_t,4096> buffer_;
        std::size_t unread_off_=0, unread_end_=0;
        bool started_=false;
        using ReadTask = capy::task<std::expected<std::size_t,tls::detail::ByteStreamError>>;
        static auto reject_empty() -> ReadTask { co_return std::unexpected(tls::detail::ByteStreamError::state); }
        auto read_unread(std::span<std::uint8_t> bytes) -> ReadTask {
            if (bytes.empty()) co_return std::unexpected(tls::detail::ByteStreamError::state);
            auto n=std::min(bytes.size(),unread_end_-unread_off_);
            std::copy_n(buffer_.data()+unread_off_,n,bytes.begin());
            unread_off_+=n;
            if (unread_off_==unread_end_) {
                crypto::cleanse(std::span(buffer_).first(unread_end_));
                unread_off_=unread_end_=0;
            }
            co_return n;
        }
    public:
        Inbound(tls::detail::ApplicationConnection<Socket>& connection, UserTable const& table)
            requires (!std::is_reference_v<Stream>) : stream_(connection), users_(table) {}
        Inbound(Stream stream, UserTable const& table)
            requires std::is_reference_v<Stream> : stream_(stream), users_(table) {}
        ~Inbound() { crypto::cleanse(std::span(buffer_).first(unread_end_)); }
        auto stream() noexcept -> auto& { return stream_; }
        // On a rejected request the caller may replay the exact TLS prefix.
        // Its lifetime is bounded by this stream, including during backend dial.
        auto buffered_prefix() noexcept -> std::span<std::uint8_t> {
            return std::span(buffer_).subspan(unread_off_, unread_end_ - unread_off_);
        }
        auto read_request(tls::detail::ApplicationDeadline deadline={}, bool fallback=false) -> capy::task<std::optional<AcceptedRequest>> {
            if (started_) co_return std::nullopt;
            started_=true;
            struct Guard {
                Inbound& owner;
                bool done=false;
                ~Guard() {
                    if (!done) {
                        crypto::cleanse(owner.buffer_);
                        owner.unread_end_ = 0;
                        owner.stream_.cancel();
                    }
                }
            } guard{*this};
            Attempt attempt;
            if (!attempt.open(nullptr, {}, deadline)) co_return std::nullopt;
            AcceptedRequest result{};
            for (;;) {
                if (deadline && std::chrono::steady_clock::now() >= *deadline) co_return std::nullopt;
                std::size_t count;
                auto rc = attempt.step(result.target, buffer_, unread_end_, count);
                if (rc == NX_READ_PREFIX) {
                    if (count <= unread_end_ || count > buffer_.size() || unread_end_ >= sizeof(Header))
                        co_return std::nullopt;
                    auto input = std::span(buffer_).subspan(unread_end_, count - unread_end_);
                    auto received = co_await stream_.read(input, deadline);
                    if (!received || *received > input.size()) co_return std::nullopt;
                    if (!*received) break;
                    unread_end_ += *received;
                    continue;
                }
                if (rc < 0) break;
                auto const& d = result.target;
                auto const& x = attempt.exchange;
                if (rc != NX_READY || count || x.consumed > unread_end_ || x.consumed > sizeof(Header) ||
                    x.key_offset != 0 || x.consumed < sizeof(Key) ||
                    (d.network != NX_TCP && d.network != NX_UDP) || (!d.port && d.network == NX_TCP) ||
                    !(d.family == 4 ? d.length == 4 : d.family == 6 ? d.length == 16 : !d.family && d.length))
                    co_return std::nullopt;
                auto user = users_.authenticate(std::span(buffer_).first(sizeof(Key)));
                if (!user) break;
                result.user = *user;
                unread_off_ = x.consumed;
                crypto::cleanse(std::span(buffer_).first(unread_off_));
                if (unread_off_ == unread_end_) unread_off_ = unread_end_ = 0;
                attempt.complete();
                guard.done = true;
                co_return result;
            }
            guard.done = fallback && unread_end_ != 0;
            co_return std::nullopt;
        }
        auto read(std::span<std::uint8_t> bytes,tls::detail::ApplicationDeadline deadline={}) -> ReadTask {
            if (bytes.empty()) return reject_empty();
            if (unread_off_<unread_end_) return read_unread(bytes);
            return stream_.read(bytes,deadline);
        }
        auto read_sniff(std::span<std::uint8_t> bytes,tls::detail::ApplicationDeadline deadline) -> ReadTask {
            if (bytes.empty()) return reject_empty();
            if (unread_off_<unread_end_) return read_unread(bytes);
            if constexpr (requires { stream_.read(bytes,deadline,tls::detail::ReadTimeoutPolicy::preserve_connection); }) {
                return stream_.read(bytes,deadline,tls::detail::ReadTimeoutPolicy::preserve_connection);
            } else return stream_.read(bytes,deadline);
        }
        auto send(std::span<std::uint8_t const> bytes,tls::detail::ApplicationDeadline deadline={}) { return stream_.send(bytes,deadline); }
        auto close_output() { return stream_.close_output(); }
        auto cancel() noexcept -> void { stream_.cancel(); }
    };
}
