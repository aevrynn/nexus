module;
#include "../../../include/nexus/protocol_packet_stream.h"
export module net.packet_channel;
import std;
import capy;
import net.datagram_frame;

export namespace net {
    enum class PacketError { closed, protocol, transport, rotate, denied };
    using PacketInput = std::span<std::uint8_t const>;
    struct PacketReply {
        ProxyAddress address;
        PacketInput payload;
    };

    [[nodiscard]] inline auto packet_destination(ProxyAddress const& address) noexcept -> nx_destination {
        nx_destination peer{.network = NX_UDP, .length = address.length, .port = address.port};
        peer.family = address.family == ProxyAddressFamily::ipv4 ? 4 :
                      address.family == ProxyAddressFamily::ipv6 ? 6 : 0;
        std::copy_n(address.bytes.data(), peer.length, peer.host);
        return peer;
    }

    [[nodiscard]] inline auto packet_address(nx_destination const& peer) noexcept -> std::optional<ProxyAddress> {
        if (peer.network != NX_UDP || (peer.family != 0 && peer.family != 4 && peer.family != 6)) return {};
        ProxyAddress result;
        result.family = peer.family == 4 ? ProxyAddressFamily::ipv4 :
                        peer.family == 6 ? ProxyAddressFamily::ipv6 : ProxyAddressFamily::domain;
        result.port = peer.port;
        result.length = peer.length;
        std::copy_n(peer.host, peer.length, result.bytes.data());
        if (!valid_proxy_address(result)) return {};
        return result;
    }

    struct PacketEvent {
        int status;
        nx_association event;
        PacketInput payload;
    };

    struct EncodedPacket {
        PacketInput wire;
        std::uint64_t transaction;
    };

    // One executor per codec. A complete frame borrows the caller's data.
    // Only fragments use the reassembly buffer, retained through delivery.
    class PacketCodec {
        nx_packet_stream_v1 const& api_;
        std::unique_ptr<void, void (*)(void*)> owner_;
        std::vector<std::uint8_t> prefix_;
        std::size_t pending_ = 0;

    public:
        PacketCodec(PacketTransport transport, void const* session, std::uint32_t role, std::size_t limit)
            : api_(*transport.codec),
              owner_(api_.open(transport.configuration, session, role, limit), api_.destroy) {}
        [[nodiscard]] auto active(this PacketCodec const& self) noexcept -> bool { return bool(self.owner_); }
        [[nodiscard]] auto at_boundary(this PacketCodec const& self) noexcept -> bool { return !self.pending_; }

        [[nodiscard]] auto receive(this PacketCodec& self, PacketInput& bytes)
            -> std::expected<std::optional<PacketEvent>, PacketError> {
            if (!self.owner_) return std::unexpected(PacketError::closed);
            if (!self.pending_) self.prefix_.clear();
            for (;;) {
                if (self.pending_) {
                    auto count = std::min(self.pending_ - self.prefix_.size(), bytes.size());
                    self.prefix_.append_range(bytes.first(count));
                    bytes = bytes.subspan(count);
                    if (self.prefix_.size() < self.pending_) return std::nullopt;
                }
                auto frame = self.pending_ ? PacketInput(self.prefix_) : bytes;
                std::size_t size{};
                nx_association event{};
                int status = self.api_.receive(self.owner_.get(), frame.data(), frame.size(), &size, &event);
                if (status == NX_READ) {
                    auto maximum = std::size_t{65535} + self.api_.headroom + self.api_.tailroom;
                    if (size <= frame.size() || size > maximum) return std::unexpected(PacketError::protocol);
                    self.pending_ = size;
                    if (size > self.prefix_.capacity()) self.prefix_.reserve(size);
                    continue;
                }
                if (status < 0 || !size || size > frame.size() || (self.pending_ && size != self.pending_) ||
                    event.payload_offset > size || event.payload_size > size - event.payload_offset ||
                    event.payload_size > 65535) return std::unexpected(PacketError::protocol);
                if (!self.pending_) bytes = bytes.subspan(size);
                self.pending_ = 0;
                return PacketEvent{status, event, frame.subspan(event.payload_offset, event.payload_size)};
            }
        }

        [[nodiscard]] auto encode(this PacketCodec& self, nx_association const& event, PacketInput payload,
                                  std::vector<std::uint8_t>& storage)
            -> std::expected<EncodedPacket, PacketError> {
            if (!self.owner_ || payload.size() > 65535) return std::unexpected(PacketError::protocol);
            auto total = self.api_.headroom + payload.size() + self.api_.tailroom;
            if (storage.size() < total) storage.resize(total);
            if (!payload.empty()) std::memcpy(storage.data() + self.api_.headroom, payload.data(), payload.size());
            return self.encode_in_place(event, storage, payload.size());
        }

        [[nodiscard]] auto encode_in_place(this PacketCodec& self, nx_association const& event,
                                            std::span<std::uint8_t> storage, std::size_t length)
            -> std::expected<EncodedPacket, PacketError> {
            auto total = self.api_.headroom + length + self.api_.tailroom;
            if (length > 65535 || total > storage.size()) return std::unexpected(PacketError::protocol);
            nx_buffer buffer{storage.data(), total, self.api_.headroom, length};
            std::uint64_t token{};
            auto result = self.api_.encode(self.owner_.get(), &event, &buffer, &token);
            if (result == NX_ASSOC_ROTATE) return std::unexpected(PacketError::rotate);
            if (result == NX_ASSOC_DENIED) return std::unexpected(PacketError::denied);
            if (result != NX_READY || buffer.base != storage.data() || buffer.capacity != total ||
                !nx_buffer_valid(&buffer) || !buffer.length) return std::unexpected(PacketError::protocol);
            return EncodedPacket{{buffer.base + buffer.offset, buffer.length}, token};
        }

        [[nodiscard]] auto finish(this PacketCodec& self, std::uint64_t token, bool written) -> bool {
            return !token || self.api_.finish(self.owner_.get(), token, written) == NX_READY;
        }
        [[nodiscard]] auto sent(this PacketCodec& self, nx_association const& event) -> bool {
            return self.api_.sent(self.owner_.get(), &event) == NX_READY;
        }
        [[nodiscard]] auto accepts(this PacketCodec& self, nx_association const& event) -> bool {
            return self.api_.accepts(self.owner_.get(), &event) == NX_READY;
        }
        [[nodiscard]] auto retire(this PacketCodec& self, std::uint64_t flow, std::uint64_t generation) -> bool {
            return self.api_.retire(self.owner_.get(), flow, generation) == NX_READY;
        }
    };

    // The socket and the loaded descriptor must outlive both directions.
    // A reader can await transport input concurrently with a write, then
    // enters the same lock before delivering a response or control message.
    template<class Stream>
    class PacketChannel {
        Stream& stream_;
        PacketCodec codec_;
        capy::async_mutex mutex_;
        std::vector<std::uint8_t> output_;
        std::array<std::uint8_t, 16384> input_;
        PacketInput unread_;
        bool closed_ = false;

        [[nodiscard]] auto transmit(this PacketChannel& self, EncodedPacket packet) -> capy::task<bool> {
            struct Transaction {
                PacketCodec& codec;
                std::uint64_t token;
                ~Transaction() { if (token) (void)codec.finish(token, false); }
            } commit{self.codec_, packet.transaction};
            auto sent = co_await self.stream_.send(packet.wire);
            bool done = sent && !self.closed_;
            if (!self.codec_.finish(std::exchange(commit.token, 0), done) || !done) {
                self.cancel();
                co_return false;
            }
            co_return true;
        }

    public:
        PacketChannel(Stream& stream, PacketTransport transport)
            : stream_(stream), codec_(transport, nullptr, NX_ASSOC_DIAL, 1) {}
        [[nodiscard]] auto active(this PacketChannel const& self) noexcept -> bool {
            return !self.closed_ && self.codec_.active();
        }
        auto cancel(this PacketChannel& self) noexcept -> void {
            if (!std::exchange(self.closed_, true)) self.stream_.cancel();
        }
        [[nodiscard]] auto send(this PacketChannel& self, ProxyAddress destination, PacketInput payload,
                                std::uint64_t handover = 0)
            -> capy::task<std::expected<void, PacketError>> {
            auto [error, guard] = co_await self.mutex_.scoped_lock();
            if (error || !self.active()) co_return std::unexpected(PacketError::closed);
            nx_association request{.handover = handover, .flags = NX_ASSOC_PAYLOAD,
                                   .peer = packet_destination(destination), .payload_size = payload.size()};
            auto packet = self.codec_.encode(request, payload, self.output_);
            if (!packet) co_return std::unexpected(packet.error());
            if (!co_await self.transmit(*packet)) co_return std::unexpected(PacketError::transport);
            co_return std::expected<void, PacketError>{};
        }
        // Borrowed until the next read or destruction, including across a
        // suspended downstream write. Caller drains the reader before release.
        [[nodiscard]] auto read(this PacketChannel& self) -> capy::task<std::optional<PacketReply>> {
            while (self.active()) {
                if (self.unread_.empty()) {
                    auto n = co_await self.stream_.read(self.input_);
                    if (!n || !*n || *n > self.input_.size() || self.closed_) break;
                    self.unread_ = PacketInput(self.input_).first(*n);
                }
                auto [error, guard] = co_await self.mutex_.scoped_lock();
                if (error || self.closed_) break;
                auto result = self.codec_.receive(self.unread_);
                if (!result) break;
                if (!*result) continue;
                auto const& frame = **result;
                if (frame.event.flags & NX_ASSOC_CONTROL) {
                    auto control = self.codec_.encode(frame.event, {}, self.output_);
                    if (!control || !co_await self.transmit(*control)) break;
                    continue;
                }
                if (frame.status == NX_ASSOC_SKIP || frame.status == NX_ASSOC_DENIED ||
                    frame.status == NX_ASSOC_UNKNOWN) continue;
                if (frame.status != NX_READY) break;
                if (!(frame.event.flags & NX_ASSOC_PAYLOAD)) continue;
                auto address = packet_address(frame.event.peer);
                if (!address) break;
                co_return PacketReply{*address, frame.payload};
            }
            self.cancel();
            co_return std::nullopt;
        }
    };
}
