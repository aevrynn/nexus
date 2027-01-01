module;
#include <openssl/base64.h>
#include <openssl/mem.h>
export module plugin.ssh.wire;
import std;

export namespace ssh {
    using Byte = std::uint8_t;
    using Bytes = std::span<Byte const>;
    using Buffer = std::vector<Byte>;
    using Fingerprint = std::array<Byte, 32>;

    inline constexpr std::size_t max_packet = 262144;
    inline constexpr std::size_t data_header = 9;
    inline constexpr std::size_t max_channels = 64;
    inline constexpr std::uint32_t max_chunk = 32768;
    inline constexpr std::uint32_t window_size = 1048576;
    inline constexpr std::uint32_t window_adjust = window_size / 4;
    inline constexpr std::uint32_t packet_ceiling = 1u << 30;

    enum class Message : Byte {
        disconnect = 1, ignore = 2, unimplemented = 3, debug = 4,
        service_request = 5, service_accept = 6, extensions = 7,
        kexinit = 20, new_keys = 21, ecdh_init = 30, ecdh_reply = 31,
        auth = 50, auth_failure = 51, auth_success = 52, auth_banner = 53,
        global_request = 80, failure = 82, open = 90, confirmed = 91, refused = 92,
        adjust = 93, data = 94, extended = 95, eof = 96, close = 97
    };

    inline auto bytes_of(std::string_view text) noexcept -> Bytes {
        return {reinterpret_cast<Byte const*>(text.data()), text.size()};
    }

    inline auto cleanse(std::span<Byte> bytes) noexcept -> void {
        if (!bytes.empty()) OPENSSL_cleanse(bytes.data(), bytes.size());
    }

    struct Wipe {
        std::span<Byte> bytes;
        ~Wipe() { cleanse(bytes); }
    };

    inline auto read_be32(std::span<Byte const, 4> bytes) noexcept -> std::uint32_t {
        return (std::uint32_t{bytes[0]} << 24) | (std::uint32_t{bytes[1]} << 16) |
               (std::uint32_t{bytes[2]} << 8) | bytes[3];
    }

    inline auto write_be32(std::span<Byte, 4> bytes, std::uint32_t value) noexcept -> void {
        bytes[0] = static_cast<Byte>(value >> 24);
        bytes[1] = static_cast<Byte>(value >> 16);
        bytes[2] = static_cast<Byte>(value >> 8);
        bytes[3] = static_cast<Byte>(value);
    }

    struct Writer {
        Buffer buf;
        explicit Writer(std::size_t reserve = 0) { buf.reserve(reserve); }

        auto byte(this Writer& self, Byte v) -> Writer& {
            self.buf.push_back(v);
            return self;
        }
        auto message(this Writer& self, Message v) -> Writer& {
            return self.byte(std::to_underlying(v));
        }
        auto u32(this Writer& self, std::uint32_t value) -> Writer& {
            self.buf.resize(self.buf.size() + 4);
            write_be32(std::span(self.buf).last<4>(), value);
            return self;
        }
        auto raw(this Writer& self, Bytes bytes) -> Writer& {
            self.buf.append_range(bytes);
            return self;
        }
        auto string(this Writer& self, Bytes bytes) -> Writer& {
            return self.u32(static_cast<std::uint32_t>(bytes.size())).raw(bytes);
        }
        auto string(this Writer& self, std::string_view text) -> Writer& {
            return self.string(bytes_of(text));
        }
        auto mpint(this Writer& self, Bytes magnitude) -> Writer& {
            while (!magnitude.empty() && magnitude.front() == 0) magnitude = magnitude.subspan(1);
            if (magnitude.empty()) return self.u32(0);
            bool sign_byte = (magnitude.front() & 0x80u) != 0;
            self.u32(static_cast<std::uint32_t>(magnitude.size() + sign_byte));
            if (sign_byte) self.byte(0);
            return self.raw(magnitude);
        }
    };

    struct Reader {
        Bytes s;

        [[nodiscard]] auto empty(this Reader const& self) noexcept -> bool { return self.s.empty(); }
        [[nodiscard]] auto byte(this Reader& self) noexcept -> std::optional<Byte> {
            if (self.s.empty()) return {};
            auto result = self.s.front();
            self.s = self.s.subspan(1);
            return result;
        }
        [[nodiscard]] auto u32(this Reader& self) noexcept -> std::optional<std::uint32_t> {
            if (self.s.size() < 4) return {};
            auto result = read_be32(self.s.first<4>());
            self.s = self.s.subspan(4);
            return result;
        }
        [[nodiscard]] auto bytes(this Reader& self, std::size_t count) noexcept -> std::optional<Bytes> {
            if (self.s.size() < count) return {};
            auto chunk = self.s.first(count);
            self.s = self.s.subspan(count);
            return chunk;
        }
        [[nodiscard]] auto string(this Reader& self) noexcept -> std::optional<Bytes> {
            auto size = self.u32();
            if (!size) return {};
            return self.bytes(*size);
        }
        [[nodiscard]] auto text(this Reader& self) noexcept -> std::optional<std::string_view> {
            auto bytes = self.string();
            if (!bytes) return {};
            return std::string_view(reinterpret_cast<char const*>(bytes->data()), bytes->size());
        }
        [[nodiscard]] auto mpint(this Reader& self) noexcept -> std::optional<Bytes> {
            auto value = self.string();
            if (!value || (!value->empty() && (value->front() & 0x80u))) return {};
            while (value->size() > 1 && !value->front()) *value = value->subspan(1);
            return value;
        }
    };

    [[nodiscard]] inline auto auth_prefix(std::string_view user, std::string_view algorithm = {},
                                          Bytes key = {}, std::size_t suffix = 0) -> std::optional<Writer> {
        bool signing = !algorithm.empty();
        auto method = signing ? std::string_view{"publickey"} : std::string_view{"password"};
        constexpr std::string_view service = "ssh-connection";
        auto size = 14 + user.size() + service.size() + method.size();
        if (signing) size += 8 + algorithm.size() + key.size();
        if (size > max_packet - 4 || suffix > max_packet - size - 4) return {};
        Writer writer(size + 4 + suffix);
        writer.message(Message::auth).string(user).string(service).string(method).byte(signing);
        if (signing) writer.string(algorithm).string(key);
        return writer;
    }

    [[nodiscard]] inline auto decode_base64(std::string_view pem) -> std::optional<Buffer> {
        Buffer encoded;
        encoded.reserve(pem.size() + 3);
        for (auto c : pem)
            if (c != ' ' && c != '\t' && c != '\r' && c != '\n') encoded.push_back(static_cast<Byte>(c));
        if (!encoded.empty() && encoded.back() != '=')
            while (encoded.size() % 4) encoded.push_back('=');
        Wipe wipe{encoded};
        if (encoded.empty() || encoded.size() % 4) return {};
        Buffer output(encoded.size() / 4 * 3);
        std::size_t size = 0;
        if (!EVP_DecodeBase64(output.data(), &size, output.size(), encoded.data(), encoded.size())) {
            cleanse(output);
            return {};
        }
        output.resize(size);
        return output;
    }

    [[nodiscard]] inline auto parse_pin(std::string_view text) -> std::optional<Fingerprint> {
        Fingerprint fp{};
        if (text.starts_with("SHA256:") || text.starts_with("sha256:")) {
            if (text.find_first_of(" \t\r\n") != text.npos) return {};
            auto bytes = decode_base64(text.substr(7));
            if (!bytes || bytes->size() != fp.size()) return {};
            std::ranges::copy(*bytes, fp.begin());
            return fp;
        }
        if (text.size() != 64 && text.size() != 95) return {};
        auto stride = text.size() == 64 ? 2u : 3u;
        for (std::size_t i = 0; i < fp.size(); ++i) {
            auto begin = text.data() + i * stride;
            auto [end, ec] = std::from_chars(begin, begin + 2, fp[i], 16);
            if (ec != std::errc{} || end != begin + 2 || (stride == 3 && i + 1 < fp.size() && begin[2] != ':'))
                return {};
        }
        return fp;
    }
}
