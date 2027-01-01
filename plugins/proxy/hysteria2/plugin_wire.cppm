module;
#include <nexus/protocol_quic_profile.h>
export module plugin.hysteria2.wire;
import std;

export namespace hy2_plugin {
    using Byte = std::uint8_t;
    using Bytes = std::span<Byte const>;
    using Text = std::string_view;

    [[nodiscard]] inline auto view(Bytes b) noexcept -> nx_quic_bytes { return {b.data(), b.size()}; }
    [[nodiscard]] inline auto view(Text v) noexcept -> nx_quic_bytes {
        return {reinterpret_cast<Byte const*>(v.data()), v.size()};
    }
    [[nodiscard]] inline auto text(nx_quic_bytes v) noexcept -> Text {
        return {reinterpret_cast<char const*>(v.data), v.size};
    }
    [[nodiscard]] inline auto field(Text name, Text value) noexcept -> nx_h3_field {
        return {name.data(), value.data(), name.size(), value.size()};
    }

    inline constexpr std::size_t max_text = 2048;
    inline constexpr std::size_t max_padding = 4096;
    inline constexpr std::uint64_t connect_type = 0x401;
    // At most 255 host bytes, a colon and five decimal port digits.
    inline constexpr std::size_t authority_capacity = sizeof(nx_destination::host) + 6;

    // The encoder only emits integers up to 14 bits. Receivers also
    // accept legal non-minimal four- and eight-byte representations.
    [[nodiscard]] inline auto put(Byte* out, std::size_t n) noexcept -> Byte* {
        if (n >= 64) *out++ = static_cast<Byte>(0x40 | (n >> 8));
        *out++ = static_cast<Byte>(n);
        return out;
    }
    [[nodiscard]] inline auto integer(Bytes data) noexcept -> std::optional<std::uint64_t> {
        if (data.empty()) return {};
        auto length = 1u << (data.front() >> 6);
        if (data.size() < length) return {};
        std::uint64_t value = data[0] & 63;
        for (auto v : data.subspan(1, length - 1)) value = (value << 8) | v;
        return value;
    }

    [[nodiscard]] inline auto encode_header(std::span<Byte> buffer, std::uint64_t tag,
                                            Text value = {}, Bytes padding = {}) noexcept -> std::size_t {
        if ((tag != connect_type && tag > 1) || (tag == connect_type && value.empty()) ||
            value.size() > max_text || padding.size() > max_padding) return 0;
        auto length = 3 + (tag >= 64) + (value.size() >= 64) + (padding.size() >= 64) +
                      value.size() + padding.size();
        if (buffer.size() < length) return 0;
        auto* next = put(buffer.data(), tag);
        next = put(next, value.size());
        next = std::ranges::copy(value, next).out;
        next = put(next, padding.size());
        if (!padding.empty()) std::ranges::copy(padding, next);
        return length;
    }

    [[nodiscard]] inline auto write_header(nx_quic_port_v1 const& port, std::int64_t id, bool server,
                                          Text value, bool rejected = false) -> int {
        std::array<Byte, max_text + 5> buffer;
        auto size = encode_header(buffer, server ? rejected : connect_type, value);
        if (!size) return NX_QUIC_ERROR;
        std::size_t consumed{};
        return port.write(port.context, id, {buffer.data(), size}, rejected ? NX_QUIC_END : 0, &consumed);
    }

    enum class Parse { more, request, accepted, rejected, http, malformed };

    // Ownership of a stream is decided on its first octet. Never let a
    // later authentication promote an undecided pre-authentication tag.
    class Header {
        enum class Stage { type, length, text, padding, skip, done };
        Stage stage_ = Stage::type;
        std::array<Byte, 8> prefix_{};
        std::size_t used_{}, remaining_{};
        std::string text_;
        bool eligible_{}, rejected_{};

        auto read_integer(this Header& self, Bytes& data) noexcept -> std::optional<std::uint64_t> {
            // Preserve the initial type for HTTP/3 handoff. Other complete
            // varints are consumed directly from the incoming stream.
            if (!self.used_ && self.stage_ != Stage::type) {
                if (auto value = integer(data)) {
                    data = data.subspan(1u << (data.front() >> 6));
                    return value;
                }
            }
            if (!self.used_) {
                self.prefix_[self.used_++] = data.front();
                data = data.subspan(1);
            }
            auto width = 1u << (self.prefix_[0] >> 6);
            auto count = std::min(width - self.used_, data.size());
            std::ranges::copy(data.first(count), self.prefix_.begin() + self.used_);
            self.used_ += count;
            data = data.subspan(count);
            if (self.used_ != width) return {};
            return integer(self.prefix_);
        }

    public:
        [[nodiscard]] auto address(this Header const& self) noexcept -> Text { return self.text_; }
        [[nodiscard]] auto prefix(this Header const& self) noexcept -> nx_quic_bytes {
            return {self.prefix_.data(), self.used_};
        }

        // A route can consume a contiguous address inside the current
        // callback. If the padding spans callbacks, retain the address first.
        [[nodiscard]] auto feed(this Header& self, Bytes& data, bool server, bool authorized,
                                bool fin, Text* address = nullptr) -> Parse {
            Text borrowed;
            auto incomplete = [&] {
                if (fin) return Parse::malformed;
                if (!borrowed.empty()) self.text_.assign(borrowed);
                return Parse::more;
            };
            while (self.stage_ != Stage::done) {
                if (data.empty()) return incomplete();
                if (self.stage_ == Stage::type && !server) {
                    if (data[0] > 1) return Parse::malformed;
                    self.rejected_ = data.front();
                    data = data.subspan(1);
                    self.stage_ = Stage::length;
                } else if (self.stage_ == Stage::text || self.stage_ == Stage::skip) {
                    auto count = std::min(self.remaining_, data.size());
                    if (self.stage_ == Stage::text && server) {
                        Text part{reinterpret_cast<char const*>(data.data()), count};
                        if (address && self.text_.empty() && count == self.remaining_) borrowed = part;
                        else self.text_.append(part);
                    }
                    data = data.subspan(count);
                    self.remaining_ -= count;
                    if (!self.remaining_) self.stage_ = self.stage_ == Stage::text ? Stage::padding : Stage::done;
                } else {
                    if (self.stage_ == Stage::type && !self.used_) self.eligible_ = authorized;
                    auto value = self.read_integer(data);
                    if (!value) return incomplete();
                    if (self.stage_ == Stage::type) {
                        if (*value != connect_type) return Parse::http;
                        if (!self.eligible_) return Parse::malformed;
                        self.stage_ = Stage::length;
                    } else if (self.stage_ == Stage::length) {
                        if ((!*value && server) || *value > max_text) return Parse::malformed;
                        self.remaining_ = *value;
                        self.stage_ = *value ? Stage::text : Stage::padding;
                    } else {
                        if (*value > max_padding) return Parse::malformed;
                        self.remaining_ = *value;
                        self.stage_ = *value ? Stage::skip : Stage::done;
                    }
                    self.used_ = 0;
                }
            }
            if (server && address) *address = borrowed.empty() ? self.address() : borrowed;
            return server ? Parse::request : self.rejected_ ? Parse::rejected : Parse::accepted;
        }
    };

    struct Packet {
        std::uint32_t session;
        std::uint16_t packet;
        Byte index, count;
        Text address;
        Bytes payload;
    };

    inline auto write_ids(Byte* header, std::uint32_t session, std::uint16_t packet,
                          Byte index, Byte count) noexcept -> void {
        for (unsigned i = 0; i < 4; ++i) header[i] = static_cast<Byte>(session >> (24 - i * 8));
        header[4] = static_cast<Byte>(packet >> 8);
        header[5] = static_cast<Byte>(packet);
        header[6] = index;
        header[7] = count;
    }

    [[nodiscard]] inline auto encode_prefix(std::span<Byte> header, Packet const& packet) noexcept -> std::size_t {
        if (packet.address.empty() || packet.address.size() > max_text || packet.payload.size() > 65535 ||
            (packet.count != 1 && packet.index >= packet.count)) return 0;
        auto size = 9 + (packet.address.size() >= 64) + packet.address.size();
        if (header.size() < size) return 0;
        write_ids(header.data(), packet.session, packet.packet, packet.index, packet.count);
        std::ranges::copy(packet.address, put(header.data() + 8, packet.address.size()));
        return size;
    }

    [[nodiscard]] inline auto parse(Bytes bytes) noexcept -> std::optional<Packet> {
        if (bytes.size() < 10 || (bytes[7] != 1 && bytes[6] >= bytes[7])) return {};
        auto size = integer(bytes.subspan(8));
        if (!size || !*size || *size > max_text) return {};
        auto start = 8 + (1u << (bytes[8] >> 6));
        if (start + *size > bytes.size() || bytes.size() - start - *size > 65535) return {};
        std::uint32_t id{};
        for (Byte b : bytes.first(4)) id = (id << 8) | b;
        auto packet = static_cast<std::uint16_t>((bytes[4] << 8) | bytes[5]);
        return Packet{id, packet, bytes[6], bytes[7], {reinterpret_cast<char const*>(bytes.data() + start), *size},
                      bytes.subspan(start + *size)};
    }

    // One exclusive borrowed payload lease. Only the fragment index in
    // the reusable header changes after native datagram acceptance.
    template<std::size_t Capacity>
    class DatagramWriter {
        static_assert(Capacity <= max_text);
        // Start the address after two reserved varint bytes. A short
        // address shifts the fixed prefix by one, never the address.
        std::array<Byte, 10 + Capacity> header_;
        std::size_t start_{}, header_size_{}, chunk_{};
        Bytes remaining_{};
        std::uint16_t packet_{};
        nx_destination peer_{};
        std::size_t cached_{};

        [[nodiscard]] auto begin(this DatagramWriter& self, std::uint32_t id, std::size_t length,
                                 Bytes bytes, std::size_t limit) noexcept -> int {
            self.start_ = length < 64;
            auto size = 10 + length - self.start_;
            if (size > limit || (size == limit && !bytes.empty())) return NX_QUIC_ERROR;
            auto chunk = limit - size;
            auto count = bytes.size() <= chunk ? 1 : 1 + (bytes.size() - 1) / chunk;
            if (count > 255) return NX_QUIC_ERROR;
            auto* prefix = self.header_.data() + self.start_;
            write_ids(prefix, id, ++self.packet_, 0, static_cast<Byte>(count));
            (void)put(prefix + 8, length);
            self.header_size_ = size;
            self.chunk_ = chunk;
            self.remaining_ = bytes;
            return NX_QUIC_PENDING;
        }

    public:
        [[nodiscard]] auto submit(this DatagramWriter& self, std::uint32_t id, Text target,
                                  Bytes bytes, std::size_t limit) noexcept -> int {
            if (self.header_size_) return NX_QUIC_BLOCKED;
            if (bytes.size() > 65535 || target.empty() || target.size() > Capacity) return NX_QUIC_ERROR;
            self.cached_ = 0;
            std::memcpy(self.header_.data() + 10, target.data(), target.size());
            return self.begin(id, target.size(), bytes, limit);
        }

        [[nodiscard]] auto submit(this DatagramWriter& self, std::uint32_t id, nx_destination const& dst,
                                  decltype(nx_quic_forward_v1::authority) format, Bytes bytes, std::size_t limit)
            noexcept -> int {
            if (self.header_size_) return NX_QUIC_BLOCKED;
            if (bytes.size() > 65535) return NX_QUIC_ERROR;
            auto& peer = self.peer_;
            if (!self.cached_ || peer.network != dst.network || peer.family != dst.family || peer.length != dst.length ||
                peer.port != dst.port || std::memcmp(peer.host, dst.host, dst.length)) {
                auto* out = reinterpret_cast<char*>(self.header_.data() + 10);
                auto length = format(&dst, out, Capacity);
                if (!length || length > Capacity) {
                    self.cached_ = 0;
                    return NX_QUIC_ERROR;
                }
                peer.network = dst.network;
                peer.family = dst.family;
                peer.port = dst.port;
                peer.length = dst.length;
                std::memcpy(peer.host, dst.host, dst.length);
                self.cached_ = length;
            }
            return self.begin(id, self.cached_, bytes, limit);
        }

        auto cancel(this DatagramWriter& self) noexcept -> void {
            self.header_size_ = 0;
            self.remaining_ = {};
        }
        [[nodiscard]] auto pending(this DatagramWriter const& self, nx_quic_bytes& header,
                                   nx_quic_bytes& data) noexcept -> int {
            if (!self.header_size_) return NX_QUIC_ERROR;
            header = {self.header_.data() + self.start_, self.header_size_};
            data = view(self.remaining_.first(std::min(self.remaining_.size(), self.chunk_)));
            return NX_QUIC_OK;
        }
        [[nodiscard]] auto accepted(this DatagramWriter& self) noexcept -> int {
            if (!self.header_size_) return NX_QUIC_ERROR;
            if (self.remaining_.size() <= self.chunk_) {
                self.cancel();
                return NX_QUIC_OK;
            }
            self.remaining_ = self.remaining_.subspan(self.chunk_);
            ++self.header_[self.start_ + 6];
            return NX_QUIC_PENDING;
        }
    };
    using Transmitter = DatagramWriter<max_text>;
    using DestinationWriter = DatagramWriter<authority_capacity>;
}
