module;
#include "../../../../include/nexus/protocol_services.h"
export module cli.svc_listener_transport;
import std;
import capy;
import corosio;
import net.socket_stream;
import tls.application_io;
import tls.byte_stream;
import tls.corosio_application;
import websocket.stream;

export namespace cli::service_listener {
    using Clock = std::chrono::steady_clock;
    using Deadline = tls::detail::ApplicationDeadline;
    using Error = tls::detail::ByteStreamError;
    using Read = std::expected<std::size_t, Error>;
    using Policy = tls::detail::ReadTimeoutPolicy;
    using Bytes = std::span<std::uint8_t const>;
    using Socket = corosio::tcp_socket;

    [[nodiscard]] inline auto now() noexcept -> std::uint64_t {
        return static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(
            Clock::now().time_since_epoch()).count());
    }

    [[nodiscard]] inline auto bytes(std::string_view s) noexcept -> Bytes {
        return {reinterpret_cast<std::uint8_t const*>(s.data()), s.size()};
    }

    [[nodiscard]] inline auto view(nx_option_text s) noexcept -> std::string_view {
        return s.size ? std::string_view(s.data, s.size) : std::string_view{};
    }

    [[nodiscard]] inline auto endpoint(nx_socket_address const& addr) -> corosio::endpoint {
        if (addr.ip.family == 4) {
            corosio::ipv4_address::bytes_type ip;
            std::copy_n(addr.ip.bytes, ip.size(), ip.begin());
            return {corosio::ipv4_address(ip), addr.port};
        }
        return {corosio::ipv6_address(std::to_array(addr.ip.bytes)), addr.port};
    }

    // TLS and cleartext have the same read and send contracts after the
    // handshake. Only the synchronous switch is on the TLS fast path.
    struct Transport {
        struct Secure {
            tls::detail::ApplicationConnection<Socket> connection;
            tls::detail::ByteStream<Socket> stream;

            Secure(Socket& socket, auto& handshake)
                : connection(socket, std::move(handshake.records), std::move(handshake.unread)), stream(connection) {}
        };
        Socket& socket;
        net::SocketByteStream<Socket> tcp;
        // Cleartext and pre-handshake sockets do not carry an idle TLS
        // record engine or its 4 KiB unread suffix buffer.
        std::unique_ptr<Secure> secure;
        std::vector<std::uint8_t> prefix;
        std::size_t offset{};

        explicit Transport(Socket& sock) : socket(sock), tcp(sock) {}

        auto enable_tls(this Transport& self, auto& handshake) -> void {
            self.secure = std::make_unique<Secure>(self.socket, handshake);
        }

        auto prepend_owned(this Transport& self, std::vector<std::uint8_t>&& data) noexcept -> bool {
            if (!self.prefix.empty()) return false;
            self.prefix = std::move(data);
            return true;
        }

        auto read_prefix(this Transport& self, std::span<std::uint8_t> out) -> capy::task<Read> {
            auto n = std::min(self.prefix.size() - self.offset, out.size());
            std::copy_n(self.prefix.data() + self.offset, n, out.data());
            self.offset += n;
            if (self.offset == self.prefix.size()) {
                self.offset = 0;
                std::vector<std::uint8_t>().swap(self.prefix);
            }
            co_return n;
        }

        auto read_tcp(this Transport& self, std::span<std::uint8_t> out, Deadline deadline) -> capy::task<Read> {
            auto size = co_await self.tcp.read(out, deadline);
            if (!size) co_return std::unexpected(capy::is_timeout(size.error()) ? Error::timeout : Error::io);
            co_return *size;
        }

        auto read(this Transport& self, std::span<std::uint8_t> out, Deadline deadline = {},
                  Policy policy = Policy::cancel_connection) -> capy::task<Read> {
            if (!self.prefix.empty()) return self.read_prefix(out);
            return self.secure ? self.secure->stream.read(out, deadline, policy) : self.read_tcp(out, deadline);
        }

        auto send(this Transport& self, Bytes data, Deadline deadline = {}) -> capy::task<bool> {
            return self.secure ? self.secure->stream.send(data, deadline) : self.tcp.send(data, deadline);
        }

        auto close_output(this Transport& self, Deadline deadline) -> capy::task<bool> {
            return self.secure ? self.secure->stream.close_output(deadline) : self.tcp.close_output(deadline);
        }

        auto cancel(this Transport& self) noexcept -> void {
            if (self.secure) self.secure->stream.cancel();
            else self.tcp.cancel();
        }
    };

    struct Stream {
        Transport transport;
        std::unique_ptr<websocket::detail::BinaryFrames<Transport>> websocket;
        websocket::Frames const* frames = nullptr;

        explicit Stream(Socket& socket) : transport(socket) {}

        auto use_websocket(this Stream& self, websocket::Frames const& codec, bool text) -> void {
            self.websocket = std::make_unique<websocket::detail::BinaryFrames<Transport>>(
                self.transport, codec, false, std::vector<std::uint8_t>{}, false, text);
            self.frames = &codec;
        }

        auto read(this Stream& self, std::span<std::uint8_t> out) -> capy::task<Read> {
            return self.websocket ? self.websocket->read(out, {}, Policy::cancel_connection) :
                                    self.transport.read(out);
        }

        auto send(this Stream& self, Bytes data) -> capy::task<bool> {
            return self.websocket ? self.websocket->send_server_frame(data) : self.transport.send(data);
        }
    };

    struct Packet {
        std::unique_ptr<std::uint8_t[]> storage;
        Bytes wire;

        Packet(Bytes prefix, Bytes body, websocket::Frames const* codec, std::span<std::uint8_t> local = {}) {
            auto payload = prefix.size() + body.size();
            std::array<std::uint8_t, websocket::prefix_capacity> scratch;
            auto header = codec ? websocket::prefix(*codec, scratch, payload) : 0;
            if (codec && !header) throw std::length_error("cannot frame service message");
            auto size = header + payload;
            if (size > local.size()) {
                storage = std::make_unique_for_overwrite<std::uint8_t[]>(size);
                local = {storage.get(), size};
            }
            wire = local.first(size);
            if (header) std::memcpy(local.data(), scratch.data(), header);
            auto out = local.data() + header;
            if (!prefix.empty()) std::memcpy(out, prefix.data(), prefix.size());
            if (!body.empty()) std::memcpy(out + prefix.size(), body.data(), body.size());
        }
    };

    // One message can be sent without allocating queue blocks. Small
    // notifications also fit in the inline slot. A backlog appears only
    // if another message arrives before completion. Appending to the
    // deque never invalidates the writer's reference to its front.
    class WriteQueue {
        std::array<std::uint8_t, 80> local_;
        std::optional<Packet> first_;
        std::optional<std::deque<Packet>> more_;
        bool writing_{};
    public:
        [[nodiscard]] auto empty(this WriteQueue const& self) noexcept -> bool {
            return !self.first_ && (!self.more_ || self.more_->empty());
        }

        [[nodiscard]] auto push(this WriteQueue& self, Bytes prefix, Bytes body, websocket::Frames const* codec, std::size_t limit)
            -> bool {
            if (self.empty()) {
                self.first_.emplace(prefix, body, codec, self.local_);
                return true;
            }
            auto count = self.first_.has_value() + (self.more_ ? self.more_->size() : 0);
            if (limit && count - self.writing_ >= limit) return false;
            if (!self.more_) self.more_.emplace();
            self.more_->emplace_back(prefix, body, codec);
            return true;
        }

        auto begin_write(this WriteQueue& self) noexcept -> Bytes {
            self.writing_ = true;
            return self.first_ ? self.first_->wire : self.more_->front().wire;
        }

        auto finish_write(this WriteQueue& self) noexcept -> void {
            self.writing_ = false;
            if (self.first_) self.first_.reset();
            else self.more_->pop_front();
        }
    };

    // The client coroutine owns this connection until both directions
    // drain. The listener index only borrows it during that interval.
    struct Connection {
        Stream stream;
        WriteQueue queue;
        capy::async_event wake;
        std::stop_source* pending_request{};
        bool draining{}, closed{};

        explicit Connection(Socket& socket) : stream(socket) {}
        Connection(Connection const&) = delete;
        auto operator=(Connection const&) -> Connection& = delete;

        auto close(this Connection& self) noexcept -> void {
            if (std::exchange(self.closed, true)) return;
            if (self.pending_request) self.pending_request->request_stop();
            self.stream.transport.cancel();
            self.wake.set();
        }

        auto enqueue(this Connection& self, Bytes prefix, Bytes body, std::size_t limit, bool finish) -> int {
            if (self.closed || self.draining) return 0;
            self.draining = finish;
            if (finish && self.pending_request) self.pending_request->request_stop();
            bool idle = self.queue.empty();
            if ((!prefix.empty() || !body.empty()) &&
                !self.queue.push(prefix, body, self.stream.frames, limit)) return 0;
            if (idle) self.wake.set();
            return 1;
        }
    };
}
