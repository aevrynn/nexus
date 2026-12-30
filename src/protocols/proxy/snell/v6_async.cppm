export module snell.v6_async;
import std;
import crypto;
import snell.record;
import snell.packet;
import snell.async_record;
import snell.client_start;
import snell.v6_profile;
import snell.v6_record;
import capy;
import corosio;

export namespace snell::v6 {
    enum class RequestParseState { complete, incomplete, invalid };

    // Matches snell-server v6.0.0b4 request framing:
    // - CommandPing (0x00) carries optional client-id (id_len=0 is a 3-byte ping).
    // - CommandConnect (0x01) / CommandConnectV2 (0x05) carry client-id + host + u16be port.
    // - CommandUDP (0x06) carries client-id only.
    [[nodiscard]] inline auto inspect_request(View b) noexcept -> RequestParseState {
        if (b.size() < 3) return RequestParseState::incomplete;
        if (b[0] != 1) return RequestParseState::invalid;
        auto const cmd = b[1];
        if (cmd != 0 && cmd != 1 && cmd != 5 && cmd != 6) return RequestParseState::invalid;
        auto const id_len = static_cast<std::size_t>(b[2]);
        if (b.size() < 3 + id_len) return RequestParseState::incomplete;
        if (cmd == 0 || cmd == 6) return RequestParseState::complete;
        std::size_t pos = 3 + id_len;
        if (pos == b.size()) return RequestParseState::incomplete;
        auto const host_len = static_cast<std::size_t>(b[pos++]);
        if (host_len == 0) return RequestParseState::invalid;
        if (b.size() - pos < host_len + 2) return RequestParseState::incomplete;
        auto const port = static_cast<std::uint16_t>((static_cast<unsigned>(b[pos + host_len]) << 8) | b[pos + host_len + 1]);
        if (port == 0) return RequestParseState::invalid;
        return RequestParseState::complete;
    }

    [[nodiscard]] inline auto parse_request(View b) -> std::expected<ParsedRequest, Error> {
        if (b.size() < 3) return std::unexpected(Error::invalid_request);
        if (b[0] != 1) return std::unexpected(Error::bad_version);
        auto const cmd = b[1];
        if (cmd != 0 && cmd != 1 && cmd != 5 && cmd != 6) return std::unexpected(Error::invalid_request);
        auto const id_len = static_cast<std::size_t>(b[2]);
        if (b.size() < 3 + id_len) return std::unexpected(Error::invalid_request);
        Request req{cmd, {}, {}, 0};
        std::size_t pos = 3 + id_len;
        if (cmd == 1 || cmd == 5) {
            if (pos == b.size()) return std::unexpected(Error::invalid_request);
            auto const host_len = static_cast<std::size_t>(b[pos++]);
            if (host_len == 0 || b.size() - pos < host_len + 2) return std::unexpected(Error::invalid_request);
            req.host.assign(reinterpret_cast<char const*>(b.data() + pos), host_len);
            pos += host_len;
            req.port = static_cast<std::uint16_t>((static_cast<unsigned>(b[pos]) << 8) | b[pos + 1]);
            pos += 2;
            if (req.port == 0) return std::unexpected(Error::invalid_request);
        }
        req.client_id.assign(b.begin() + 3, b.begin() + static_cast<std::ptrdiff_t>(3 + id_len));
        return ParsedRequest{std::move(req), pos};
    }

    [[nodiscard]] inline auto parse_reply(View record) -> std::expected<Bytes, ReplyError> {
        if (record.empty()) return std::unexpected(ReplyError(IoError::record));
        if (record[0] == 2) {
            if (record.size() < 3 || record.size() != 3 + static_cast<std::size_t>(record[2]))
                return std::unexpected(ReplyError(IoError::record));
            return std::unexpected(ReplyError(RemoteError{
                record[1],
                std::string(reinterpret_cast<char const*>(record.data() + 3), record[2]),
            }));
        }
        if (record[0] != 0) return std::unexpected(ReplyError(IoError::record));
        return Bytes(record.begin() + 1, record.end());
    }

    enum class RecordIoError { timeout, transport, truncated, crypto, authentication, protocol };

    inline auto to_io_error(RecordIoError err) noexcept -> IoError {
        switch (err) {
            case RecordIoError::timeout: return IoError::timeout;
            case RecordIoError::transport: return IoError::transport;
            case RecordIoError::truncated: return IoError::truncated;
            case RecordIoError::crypto:
            case RecordIoError::authentication:
            case RecordIoError::protocol: return IoError::record;
        }
        return IoError::record;
    }

    template<class Socket>
    auto write_exact(Socket& socket, View bytes, Deadline deadline) -> capy::task<std::expected<void, IoError>> {
        struct Guard { Socket& s; bool done = false; ~Guard() { if (!done) s.cancel(); } } guard{socket};
        std::size_t off = 0;
        while (off < bytes.size()) {
            if (std::chrono::steady_clock::now() >= deadline) co_return std::unexpected(IoError::timeout);
            auto op = socket.write_some(capy::const_buffer(bytes.data() + off, bytes.size() - off));
            auto [ec, n] = co_await corosio::timeout(std::move(op), deadline);
            if (capy::is_timeout(ec) || (!ec && std::chrono::steady_clock::now() >= deadline))
                co_return std::unexpected(IoError::timeout);
            if (ec || !n || n > bytes.size() - off) co_return std::unexpected(IoError::transport);
            off += n;
        }
        guard.done = true;
        co_return std::expected<void, IoError>{};
    }

    template<class Socket>
    auto read_exact(Socket& socket, std::span<std::uint8_t> out, Deadline deadline)
        -> capy::task<std::expected<void, RecordIoError>> {
        struct Guard { Socket& s; bool done = false; ~Guard() { if (!done) s.cancel(); } } guard{socket};
        std::size_t off = 0;
        while (off < out.size()) {
            if (std::chrono::steady_clock::now() >= deadline) co_return std::unexpected(RecordIoError::timeout);
            auto op = socket.read_some(capy::mutable_buffer(out.data() + off, out.size() - off));
            auto [ec, n] = co_await corosio::timeout(std::move(op), deadline);
            if (capy::is_timeout(ec) || (!ec && std::chrono::steady_clock::now() >= deadline))
                co_return std::unexpected(RecordIoError::timeout);
            if (capy::is_eof(ec) || (!ec && !n)) co_return std::unexpected(RecordIoError::truncated);
            if (ec || n > out.size() - off) co_return std::unexpected(RecordIoError::transport);
            off += n;
        }
        guard.done = true;
        co_return std::expected<void, RecordIoError>{};
    }

    template<class Socket>
    auto send_stream(Socket& socket, RecordWriter& writer, View payload, Deadline deadline)
        -> capy::task<std::expected<void, IoError>> {
        if (std::chrono::steady_clock::now() >= deadline) co_return std::unexpected(IoError::timeout);
        Bytes wire;
        if (!writer.encode_stream(payload, current_unix_seconds(), wire))
            co_return std::unexpected(IoError::record);
        if (wire.empty()) co_return std::expected<void, IoError>{};
        co_return co_await write_exact(socket, wire, deadline);
    }

    template<class Socket>
    auto send_packet(Socket& socket, RecordWriter& writer, View datagram, Deadline deadline)
        -> capy::task<std::expected<void, IoError>> {
        if (std::chrono::steady_clock::now() >= deadline) co_return std::unexpected(IoError::timeout);
        Bytes wire;
        if (!writer.encode_packet(datagram, current_unix_seconds(), wire))
            co_return std::unexpected(IoError::record);
        co_return co_await write_exact(socket, wire, deadline);
    }

    template<class Socket>
    auto send_eof(Socket& socket, RecordWriter& writer, Deadline deadline)
        -> capy::task<std::expected<void, IoError>> {
        if (std::chrono::steady_clock::now() >= deadline) co_return std::unexpected(IoError::timeout);
        Bytes wire;
        if (!writer.encode_eof(current_unix_seconds(), wire))
            co_return std::unexpected(IoError::record);
        co_return co_await write_exact(socket, wire, deadline);
    }

    template<class Socket>
    auto receive_record_detailed(Socket& socket, RecordReader& reader, View psk, Deadline deadline)
        -> capy::task<std::expected<Bytes, RecordIoError>> {
        struct Guard { Socket& s; bool done = false; ~Guard() { if (!done) s.cancel(); } } guard{socket};
        if (!reader.initialized()) {
            std::array<std::uint8_t, max_salt_block_len> salt_buf{};
            auto const salt_sz = reader.salt_wire_size();
            if (salt_sz > salt_buf.size()) co_return std::unexpected(RecordIoError::protocol);
            auto salt_slice = std::span(salt_buf).first(salt_sz);
            if (auto r = co_await read_exact(socket, salt_slice, deadline); !r)
                co_return std::unexpected(r.error());
            auto init = reader.init_salt_block(salt_slice, psk);
            if (!init) {
                co_return std::unexpected(
                    init.error() == Error::crypto_failure ? RecordIoError::crypto : RecordIoError::protocol);
            }
        }
        std::array<std::uint8_t, 0x80 + header_cipher_len> head_buf{};
        auto const head_sz = reader.header_wire_size();
        if (head_sz > head_buf.size()) co_return std::unexpected(RecordIoError::protocol);
        auto head_slice = std::span(head_buf).first(head_sz);
        if (auto r = co_await read_exact(socket, head_slice, deadline); !r)
            co_return std::unexpected(r.error());
        auto lengths = reader.read_header(head_slice);
        if (!lengths) {
            auto const e = lengths.error();
            co_return std::unexpected(
                e == Error::crypto_failure ? RecordIoError::crypto
                : e == Error::authentication ? RecordIoError::authentication
                : RecordIoError::protocol);
        }
        if (!reader.has_pending_body()) {
            guard.done = true;
            co_return Bytes{};
        }
        Bytes body(reader.body_wire_size());
        if (auto r = co_await read_exact(socket, body, deadline); !r)
            co_return std::unexpected(r.error());
        auto plain = reader.read_body(body);
        if (!plain) {
            auto const e = plain.error();
            co_return std::unexpected(
                e == Error::crypto_failure ? RecordIoError::crypto
                : e == Error::authentication ? RecordIoError::authentication
                : RecordIoError::protocol);
        }
        // The authenticated view aliases the receive buffer. Only shaped records
        // with nonempty padding need a move to the start of the same allocation.
        if (!plain->empty() && plain->data() != body.data())
            std::memmove(body.data(), plain->data(), plain->size());
        crypto::cleanse(std::span(body).subspan(plain->size()));
        body.resize(plain->size());
        guard.done = true;
        co_return std::move(body);
    }

    template<class Socket>
    auto receive_record(Socket& socket, RecordReader& reader, View psk, Deadline deadline)
        -> capy::task<std::expected<Bytes, IoError>> {
        auto res = co_await receive_record_detailed(socket, reader, psk, deadline);
        if (!res) co_return std::unexpected(to_io_error(res.error()));
        co_return std::move(*res);
    }

    // Async Snell v6 UDP packet session (supports full 0xffff-byte v6 datagrams).
    template<class Socket> class AsyncPacket {
        Socket& socket_;
        RecordReader reader_;
        RecordWriter writer_;
        bool client_;
        bool reading_ = false;
        bool writing_ = false;
        bool closed_ = false;

    public:
        AsyncPacket(Socket& socket, RecordReader reader, RecordWriter writer, bool client)
            : socket_(socket), reader_(std::move(reader)), writer_(std::move(writer)), client_(client) {}
        AsyncPacket(AsyncPacket const&) = delete;
        auto operator=(AsyncPacket const&) -> AsyncPacket& = delete;

        auto cancel() noexcept -> void {
            if (!closed_) {
                closed_ = true;
                socket_.cancel();
            }
        }

        auto send(Packet const& packet, Deadline deadline) -> capy::task<std::expected<void, IoError>> {
            if (closed_ || writing_) co_return std::unexpected(IoError::state);
            auto frame = encode_packet(packet, client_, max_payload);
            if (!frame) co_return std::unexpected(IoError::record);
            writing_ = true;
            struct Guard { AsyncPacket& p; bool done = false; ~Guard() { p.writing_ = false; if (!done) p.cancel(); } } guard{*this};
            auto res = co_await send_packet(socket_, writer_, *frame, deadline);
            if (!res) co_return std::unexpected(res.error());
            guard.done = true;
            co_return std::expected<void, IoError>{};
        }

        auto receive(Deadline deadline) -> capy::task<std::expected<Packet, IoError>> {
            if (closed_ || reading_) co_return std::unexpected(IoError::state);
            reading_ = true;
            struct Guard { AsyncPacket& p; bool done = false; ~Guard() { p.reading_ = false; if (!done) p.cancel(); } } guard{*this};
            auto rec = co_await receive_record(socket_, reader_, {}, deadline);
            if (!rec) co_return std::unexpected(rec.error());
            if (rec->empty()) co_return std::unexpected(IoError::truncated);
            auto packet = parse_packet(*rec, !client_, max_payload);
            if (!packet) co_return std::unexpected(IoError::record);
            guard.done = true;
            co_return std::move(*packet);
        }
    };
}
