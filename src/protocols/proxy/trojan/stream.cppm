export module trojan.stream;
import std;
import trojan;
import trojan.auth;
import crypto;
import tls.byte_stream;
import tls.corosio_application;
import capy;

export namespace trojan::detail {
    struct AcceptedRequest { Request request; std::size_t user; };
    template<class Socket, class Stream = tls::detail::ByteStream<Socket>>
    class Client {
        Stream stream_;
        bool started_=false;
    public:
        explicit Client(tls::detail::ApplicationConnection<Socket>& connection)
            requires (!std::is_reference_v<Stream>) : stream_(connection) {}
        explicit Client(Stream stream) requires std::is_reference_v<Stream> : stream_(stream) {}
        auto stream() noexcept -> auto& { return stream_; }
        auto start(std::span<std::uint8_t const> key,Request const& request,tls::detail::ApplicationDeadline deadline={}) -> capy::task<bool> {
            if (started_) co_return false;
            started_=true;
            Header header;
            struct Erase { Header& bytes; ~Erase() { crypto::cleanse(bytes); } } erase{header};
            auto size=encode_request(key, request, header);
            if (!size) { stream_.cancel(); co_return false; }
            co_return co_await stream_.send(std::span(header).first(size),deadline);
        }
        auto read(std::span<std::uint8_t> bytes,tls::detail::ApplicationDeadline deadline={}) { return stream_.read(bytes,deadline); }
        auto send(std::span<std::uint8_t const> bytes,tls::detail::ApplicationDeadline deadline={}) { return stream_.send(bytes,deadline); }
        auto close_output() { return stream_.close_output(); }
        auto cancel() noexcept -> void { stream_.cancel(); }
    };
    // Authentication and request parsing are the only protocol work. After
    // the header, the same byte stream serves TCP or a datagram framer.
    template<class Socket, class Stream = tls::detail::ByteStream<Socket>>
    class Inbound {
        Stream stream_;
        std::span<PasswordKey const> users_;
        UserTable const* user_table_ = nullptr;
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
        auto read_adapted(std::span<std::uint8_t> bytes,tls::detail::ApplicationDeadline deadline) -> ReadTask {
            auto r=co_await stream_.read(bytes,deadline);
            if (!r) co_return std::unexpected(tls::detail::ByteStreamError::io);
            co_return *r;
        }
    public:
        Inbound(tls::detail::ApplicationConnection<Socket>& connection,std::span<PasswordKey const> users)
            requires (!std::is_reference_v<Stream>) : stream_(connection),users_(users) {}
        Inbound(tls::detail::ApplicationConnection<Socket>& connection,UserTable const& table)
            requires (!std::is_reference_v<Stream>) : stream_(connection),users_(table.users()),user_table_(&table) {}
        Inbound(Stream stream,std::span<PasswordKey const> users)
            requires std::is_reference_v<Stream> : stream_(stream),users_(users) {}
        Inbound(Stream stream,UserTable const& table)
            requires std::is_reference_v<Stream> : stream_(stream),users_(table.users()),user_table_(&table) {}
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
            while (unread_end_ < buffer_.size()) {
                auto received = co_await stream_.read(std::span(buffer_).subspan(unread_end_), deadline);
                if (!received || *received > buffer_.size() - unread_end_) co_return std::nullopt;
                if (!*received) break;
                unread_end_ += *received;
                auto header = parse_request(std::span(buffer_).first(unread_end_));
                if (header.status == Status::incomplete) continue;
                if (header.status != Status::accepted) break;
                auto user = user_table_ ? user_table_->authenticate(header.key) : authenticate(users_, header.key);
                if (!user) break;
                auto accepted = AcceptedRequest{header.request, *user};
                unread_off_ = header.consumed;
                crypto::cleanse(std::span(buffer_).first(header.consumed));
                if (unread_off_ == unread_end_) unread_off_ = unread_end_ = 0;
                guard.done=true;
                co_return accepted;
            }
            guard.done = fallback && unread_end_ != 0;
            co_return std::nullopt;
        }
        auto read(std::span<std::uint8_t> bytes,tls::detail::ApplicationDeadline deadline={}) -> ReadTask {
            if (bytes.empty()) return reject_empty();
            if (unread_off_<unread_end_) return read_unread(bytes);
            if constexpr (std::same_as<decltype(stream_.read(bytes,deadline)),ReadTask>) {
                return stream_.read(bytes,deadline);
            } else {
                return read_adapted(bytes,deadline);
            }
        }
        auto read_sniff(std::span<std::uint8_t> bytes,tls::detail::ApplicationDeadline deadline) -> ReadTask {
            if (bytes.empty()) return reject_empty();
            if (unread_off_<unread_end_) return read_unread(bytes);
            if constexpr (requires { stream_.read(bytes,deadline,tls::detail::ReadTimeoutPolicy::preserve_connection); }) {
                return stream_.read(bytes,deadline,tls::detail::ReadTimeoutPolicy::preserve_connection);
            } else if constexpr (std::same_as<decltype(stream_.read(bytes,deadline)),ReadTask>) {
                return stream_.read(bytes,deadline);
            } else {
                return read_adapted(bytes,deadline);
            }
        }
        auto send(std::span<std::uint8_t const> bytes,tls::detail::ApplicationDeadline deadline={}) { return stream_.send(bytes,deadline); }
        auto close_output() { return stream_.close_output(); }
        auto cancel() noexcept -> void { stream_.cancel(); }
    };
}
