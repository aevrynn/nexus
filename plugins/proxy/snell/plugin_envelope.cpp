module;
#include <nexus/protocol_keyed.h>
module plugin.snell.envelope;
import std;
import plugin.snell.crypto;
import plugin.snell.record;
import plugin.snell.config;

namespace snell {
    namespace {
        constexpr Byte client_cipher_suites[] = {
            0xc0, 0x2c, 0xc0, 0x30, 0x00, 0x9f, 0xcc, 0xa9, 0xcc, 0xa8, 0xcc, 0xaa, 0xc0, 0x2b, 0xc0, 0x2f,
            0x00, 0x9e, 0xc0, 0x24, 0xc0, 0x28, 0x00, 0x6b, 0xc0, 0x23, 0xc0, 0x27, 0x00, 0x67, 0xc0, 0x0a,
            0xc0, 0x14, 0x00, 0x39, 0xc0, 0x09, 0xc0, 0x13, 0x00, 0x33, 0x00, 0x9d, 0x00, 0x9c, 0x00, 0x3d,
            0x00, 0x3c, 0x00, 0x35, 0x00, 0x2f, 0x00, 0xff,
        };

        constexpr Byte client_hello_trailer[] = {
            0x00, 0x0b, 0x00, 0x04, 0x03, 0x01, 0x00, 0x02,
            0x00, 0x0a, 0x00, 0x0a, 0x00, 0x08, 0x00, 0x1d, 0x00, 0x17, 0x00, 0x19, 0x00, 0x18,
            0x00, 0x0d, 0x00, 0x20, 0x00, 0x1e, 0x06, 0x01, 0x06, 0x02, 0x06, 0x03, 0x05, 0x01,
            0x05, 0x02, 0x05, 0x03, 0x04, 0x01, 0x04, 0x02, 0x04, 0x03, 0x03, 0x01, 0x03, 0x02,
            0x03, 0x03, 0x02, 0x01, 0x02, 0x02, 0x02, 0x03,
            0x00, 0x16, 0x00, 0x00,
            0x00, 0x17, 0x00, 0x00,
        };

        constexpr Byte server_hello_suffix[] = {
            0xcc, 0xa8, 0x00,
            0x00, 0x00,
            0xff, 0x01, 0x00, 0x01, 0x00,
            0x00, 0x17, 0x00, 0x00,
            0x00, 0x0b, 0x00, 0x02, 0x01, 0x00,
            0x14, 0x03, 0x03, 0x00, 0x01, 0x01,
            0x16, 0x03, 0x03,
        };

        [[nodiscard]] auto http_header(Config const& cfg, View record, Buffer dst) -> Result<std::size_t> {
            std::array<Byte, 16> key;
            if (auto r = random_bytes(cfg.services, key); !r) return std::unexpected(r.error());
            constexpr std::string_view alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
            std::array<char, 24> encoded;
            std::size_t pos = 0;
            for (std::size_t i = 0; i < key.size(); i += 3) {
                unsigned v = (key[i] << 16) | (i + 1 < key.size() ? key[i + 1] << 8 : 0) |
                             (i + 2 < key.size() ? key[i + 2] : 0);
                encoded[pos++] = alphabet[v >> 18];
                encoded[pos++] = alphabet[(v >> 12) & 63];
                encoded[pos++] = i + 1 < key.size() ? alphabet[(v >> 6) & 63] : '=';
                encoded[pos++] = i + 2 < key.size() ? alphabet[v & 63] : '=';
            }
            auto out = dst;
            auto append = [&](std::string_view data) {
                if (data.size() > out.size()) return false;
                std::memcpy(out.data(), data.data(), data.size());
                out = out.subspan(data.size());
                return true;
            };
            if (cfg.server) {
                if (!append("HTTP/1.1 101 Switching Protocols\r\nServer: nginx\r\nUpgrade: websocket\r\n"
                            "Connection: Upgrade\r\nSec-WebSocket-Accept: ")) return std::unexpected(Error::size);
            } else {
                std::array<char, 20> digits;
                auto [end, ec] = std::to_chars(digits.data(), digits.data() + digits.size(), record.size());
                if (ec != std::errc{} || !append("GET ") ||
                    !append(cfg.uri.empty() ? std::string_view("/") : std::string_view(cfg.uri)) ||
                    !append(" HTTP/1.1\r\nHost: ") ||
                    !append(cfg.host.empty() ? std::string_view("bing.com") : std::string_view(cfg.host)) ||
                    !append("\r\nUser-Agent: Mozilla/5.0\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nContent-Length: ") ||
                    !append(std::string_view(digits.data(), end)) || !append("\r\nSec-WebSocket-Key: "))
                    return std::unexpected(Error::size);
            }
            if (!append(std::string_view(encoded.data(), encoded.size())) || !append("\r\n\r\n") || out.size() < record.size())
                return std::unexpected(Error::size);
            std::ranges::copy(record, out.begin());
            return dst.size() - out.size() + record.size();
        }
    }

    auto wrap_application(View record, Buffer out) noexcept -> Result<std::size_t> {
        auto const before = out.size();
        while (!record.empty()) {
            auto n = std::min<std::size_t>(record.size(), 16384);
            if (out.size() < n + 5) return std::unexpected(Error::size);
            out[0] = 0x17;
            out[1] = out[2] = 3;
            put16(out, 3, n);
            std::memcpy(out.data() + 5, record.data(), n);
            record = record.subspan(n);
            out = out.subspan(5 + n);
        }
        return before - out.size();
    }

    auto wrap_first(Config const& cfg, View record, Buffer out) -> Result<std::size_t> {
        if (cfg.obfs == Obfs::http) return http_header(cfg, record, out);
        auto host = cfg.host.empty() ? std::string_view("cloudfront.net") : std::string_view(cfg.host);
        auto hello = std::min<std::size_t>(record.size(), cfg.server ? 16384 : 1024);
        auto prefix = cfg.server ? 107 : 217 + host.size();
        if (out.size() < prefix + hello) return std::unexpected(Error::size);
        auto now = nx_key_wall_seconds(&cfg.services);
        if (now < 0) return std::unexpected(Error::policy);
        auto size = cfg.server ? 91 : 212 + host.size() + hello;
        out[0] = 22;
        out[1] = 3;
        out[2] = 1;
        put16(out, 3, size);
        out[5] = cfg.server ? 2 : 1;
        out[6] = 0;
        put16(out, 7, size - 4);
        out[9] = out[10] = 3;
        put16(out, 11, now >> 16);
        put16(out, 13, now);
        if (auto r = random_bytes(cfg.services, out.subspan(15, 60)); !r) return std::unexpected(r.error());
        std::memmove(out.data() + 44, out.data() + 43, 32);
        out[43] = 32;
        if (cfg.server) {
            std::ranges::copy(server_hello_suffix, out.begin() + 76);
            put16(out, 105, hello);
            std::memcpy(out.data() + 107, record.data(), hello);
        } else {
            put16(out, 76, sizeof(client_cipher_suites));
            std::ranges::copy(client_cipher_suites, out.begin() + 78);
            out[134] = 1;
            out[135] = 0;
            put16(out, 136, 0x4f + host.size() + hello);
            put16(out, 138, 0x23);
            put16(out, 140, hello);
            std::memcpy(out.data() + 142, record.data(), hello);
            auto sni = out.subspan(142 + hello);
            put16(sni, 0, 0);
            put16(sni, 2, host.size() + 5);
            put16(sni, 4, host.size() + 3);
            sni[6] = 0;
            put16(sni, 7, host.size());
            std::memcpy(sni.data() + 9, host.data(), host.size());
            std::memcpy(sni.data() + 9 + host.size(), client_hello_trailer, sizeof(client_hello_trailer));
        }
        auto rest = wrap_application(record.subspan(hello), out.subspan(prefix + hello));
        if (!rest) return std::unexpected(rest.error());
        return prefix + hello + *rest;
    }

    auto Envelope::read_header(this Envelope& self, View b) -> Result<void> {
        if (self.phase_ == Phase::hello) {
            if (b[0] != 22 || b[1] != 3 || (b[2] != 1 && b[2] != 3) || b[6] || b[9] != 3 ||
                b[10] != 3 || b[43] != 32) return std::unexpected(Error::malformed);
            auto record = get16(b, 3);
            auto handshake = get16(b, 7);
            if (record != handshake + 4) return std::unexpected(Error::malformed);
            if (self.server_) {
                auto ext = get16(b, 136);
                self.payload_ = get16(b, 140);
                if (record < 212 || record > 16384 || b[5] != 1 || get16(b, 76) != 56 ||
                    b[134] != 1 || b[135] || handshake != 0x81 + ext || get16(b, 138) != 0x23 ||
                    !self.payload_ || ext < 0x4f + self.payload_) return std::unexpected(Error::malformed);
                self.phase_ = Phase::client_tail;
                self.count_ = ext - 4;
                return {};
            }
            if (record != 91 || b[5] != 2 || std::memcmp(b.data() + 96, server_hello_suffix + 20, 9))
                return std::unexpected(Error::malformed);
            self.count_ = get16(b, 105);
        } else if (self.phase_ == Phase::client_tail) {
            // Authenticate no application bytes until the complete ClientHello,
            // including the variable SNI and fixed trailer, has been checked.
            auto sni = b.subspan(self.payload_);
            auto n = sni.size() - 9 - sizeof(client_hello_trailer);
            if (get16(sni, 0) || get16(sni, 2) != n + 5 || get16(sni, 4) != n + 3 ||
                sni[6] || get16(sni, 7) != n ||
                !std::ranges::all_of(sni.subspan(9, n), [](Byte x) { return x > 32 && x < 127; }) ||
                !std::ranges::equal(sni.subspan(9 + n), client_hello_trailer)) return std::unexpected(Error::malformed);
            self.hello_data_ = b.first(self.payload_);
            self.phase_ = Phase::application;
            self.count_ = 5;
            return {};
        } else {
            if (b[0] != 0x17 || b[1] != 3 || b[2] != 3) return std::unexpected(Error::malformed);
            self.count_ = get16(b, 3);
        }
        if (!self.count_ || self.count_ > 16384) return std::unexpected(Error::size);
        self.phase_ = Phase::data;
        return {};
    }
}
