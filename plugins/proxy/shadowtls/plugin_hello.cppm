module;
#include <nexus/protocol_keyed.h>
export module plugin.shadowtls.hello;
import std;
import plugin.shadowtls.records;

export namespace shadowtls {
    inline constexpr std::size_t hello_limit = 32768;
    inline constexpr std::size_t prefix_limit = hello_limit + 4096;

    // The host retains the complete prefix until probe returns a decision.
    // Reassemble only split handshakes, scanning every TLS header once.
    class ClientHello {
        Buffer fragments_;
        std::size_t scanned_ = 0;
    public:
        [[nodiscard]] auto consumed(this ClientHello const& self) noexcept -> std::size_t { return self.scanned_; }

        // An empty successful message means transparent relay. A missing
        // message means a full record or another handshake fragment is due.
        [[nodiscard]] auto probe(this ClientHello& self, Input prefix)
            -> std::expected<std::optional<Input>, Error> {
            if (self.scanned_ > prefix.size()) return std::unexpected(Error::length);
            auto input = prefix.subspan(self.scanned_);
            while (input.size() >= header) {
                auto length = u16(input.subspan(3));
                auto wire_size = header + length;
                if (length > record_limit || wire_size > prefix_limit - self.scanned_)
                    return std::unexpected(Error::length);
                if (input.size() < wire_size) break;
                if (input[0] != handshake || input[1] != 3 || !length ||
                    (!self.scanned_ && input[header] != 1)) {
                    if (self.scanned_) return std::unexpected(Error::length);
                    return std::optional<Input>{Input{}};
                }
                if (self.fragments_.size() + length > hello_limit) return std::unexpected(Error::length);
                self.scanned_ += wire_size;
                auto body = input.subspan(header, length);
                if (!self.fragments_.empty()) {
                    self.fragments_.append_range(body);
                    body = self.fragments_;
                }
                if (body.size() >= 4) {
                    auto message = 4 + u24(body.subspan(1));
                    if (message > hello_limit) return std::unexpected(Error::length);
                    if (message <= body.size()) return std::optional<Input>{body.first(message)};
                }
                if (self.fragments_.empty()) self.fragments_.assign_range(body);
                input = input.subspan(wire_size);
            }
            return std::nullopt;
        }
    };

    [[nodiscard]] inline auto server_name(Input hello) noexcept -> std::string_view {
        if (hello.size() < 39 || hello[38] > 32) return {};
        auto pos = 39u + hello[38];
        if (pos + 2 > hello.size()) return {};
        auto suites = u16(hello.subspan(pos));
        pos += 2;
        if (suites < 2 || (suites & 1) || pos + suites >= hello.size()) return {};
        pos += suites;
        auto compression = hello[pos++];
        if (!compression || pos + compression + 2 > hello.size()) return {};
        pos += compression;
        auto length = u16(hello.subspan(pos));
        pos += 2;
        if (length > hello.size() - pos) return {};
        auto extensions = hello.subspan(pos, length);
        while (extensions.size() >= 4) {
            auto type = u16(extensions), size = u16(extensions.subspan(2));
            if (size > extensions.size() - 4) return {};
            auto contents = extensions.subspan(4, size);
            extensions = extensions.subspan(4 + size);
            if (type) continue;
            if (size < 2 || u16(contents) > size - 2) return {};
            auto names = contents.subspan(2, u16(contents));
            while (names.size() >= 3) {
                auto n = u16(names.subspan(1));
                if (n > names.size() - 3) return {};
                if (names[0] == 0) {
                    auto value = names.subspan(3, n);
                    if (!n || n > 253 || std::ranges::any_of(value, [](Byte c) { return c < 33 || c > 126; }))
                        return {};
                    return {reinterpret_cast<char const*>(value.data()), n};
                }
                names = names.subspan(3 + n);
            }
            break;
        }
        return {};
    }

    // Only the session ID changes. A single record is stamped in place.
    // For a fragmented flight, retain the TLS record boundaries by writing
    // the changed bytes back into their original record payloads.
    [[nodiscard]] inline auto stamp(Services const& api, Input password, Output records, Output session_id)
        -> bool {
        auto parts = records;
        std::size_t size = 0;
        while (!parts.empty()) {
            if (parts.size() < header || parts[0] != handshake) return false;
            auto n = u16(parts.subspan(3));
            if (!n || n > record_limit || n > parts.size() - header) return false;
            size += n;
            if (size > 0xffffffu + 4u) return false;
            parts = parts.subspan(header + n);
        }
        if (size < 71) return false;
        Buffer assembled;
        auto body = records.subspan(header);
        if (size != body.size()) {
            assembled.reserve(size);
            for (auto rest = records; !rest.empty();) {
                auto n = u16(rest.subspan(3));
                assembled.append_range(rest.subspan(header, n));
                rest = rest.subspan(header + n);
            }
            body = assembled;
        }
        if (body[0] != 1 || u24(body.subspan(1)) != size - 4 || body[38] != 32 ||
            api.host->secure_random(body.data() + 39, 28)) return false;
        auto tag = body.subspan(67, tag_size);
        std::ranges::fill(tag, 0);
        std::array<Byte, 20> digest;
        if (api.hmac(NX_SHA1, view(password), view(body), {}, digest.data(), digest.size())) return false;
        std::copy_n(digest.data(), tag.size(), tag.data());
        std::copy_n(body.begin() + 39, 32, session_id.begin());
        if (!assembled.empty()) {
            std::size_t offset = 0;
            for (auto rest = records; offset < 71;) {
                auto n = u16(rest.subspan(3));
                auto start = std::max<std::size_t>(offset, 39);
                auto end = std::min<std::size_t>(offset + n, 71);
                if (start < end)
                    std::copy_n(body.data() + start, end - start, rest.data() + header + start - offset);
                rest = rest.subspan(header + n);
                offset += n;
            }
        }
        return true;
    }

    struct ServerHello {
        Random random;
        bool tls13 = false, retry = false;
    };

    [[nodiscard]] inline auto parse_server(Input message) -> std::expected<ServerHello, Error> {
        static constexpr Random retry_random{
            0xcf,0x21,0xad,0x74,0xe5,0x9a,0x61,0x11,0xbe,0x1d,0x8c,0x02,0x1e,0x65,0xb8,0x91,
            0xc2,0xa2,0x11,0x16,0x7a,0xbb,0x8c,0x5e,0x07,0x9e,0x09,0xe2,0xc8,0xa8,0x33,0x9c
        };
        constexpr auto malformed = std::unexpected(Error::length);
        if (message.size() < 42 || message[0] != 2 || u24(message.subspan(1)) != message.size() - 4 ||
            message[38] > 32 || message[38] > message.size() - 42) return malformed;
        ServerHello result;
        std::copy_n(message.begin() + 6, 32, result.random.begin());
        result.retry = result.random == retry_random;
        auto offset = 42u + message[38];
        if (offset == message.size()) {
            if (result.retry) return malformed;
            return result;
        }
        auto extensions = message.subspan(offset);
        if (extensions.size() < 2 || u16(extensions) != extensions.size() - 2) return malformed;
        extensions = extensions.subspan(2);
        std::bitset<64> common;
        std::optional<std::bitset<65536>> other;
        bool changed = false, invalid13 = false, key = false;
        while (!extensions.empty()) {
            if (extensions.size() < 4) return malformed;
            auto type = u16(extensions), size = u16(extensions.subspan(2));
            if (size > extensions.size() - 4) return malformed;
            auto content = extensions.subspan(4, size);
            extensions = extensions.subspan(4 + size);
            if (type < common.size()) {
                if (common[type]) return malformed;
                common.set(type);
            } else {
                if (!other) other.emplace();
                if ((*other)[type]) return malformed;
                other->set(type);
            }
            if (type == 43) {
                if (size != 2) return malformed;
                result.tls13 = u16(content) == 0x0304;
            } else if (result.retry) {
                if (type == 44) {
                    if (size < 3 || u16(content) != size - 2) return malformed;
                    changed = true;
                } else if (type == 51) {
                    if (size != 2 || !u16(content)) return malformed;
                    changed = true;
                } else if (type != 0xfe0d || size != 8) return malformed;
            } else if (type == 44) return malformed;
            else if (type == 51) {
                if (size < 5 || !u16(content) || u16(content.subspan(2)) != size - 4) invalid13 = true;
                else key = true;
            } else if (type == 41 && size == 2) key = true;
            else invalid13 = true;
        }
        if ((result.tls13 || result.retry) && (u16(message.subspan(4)) != 0x0303 || message[offset - 1]))
            return malformed;
        if (result.retry ? (!result.tls13 || !changed) : (result.tls13 && (invalid13 || !key))) return malformed;
        return result;
    }

    class ServerFlight {
        Buffer fragments_;
        bool retried_ = false;
    public:
        [[nodiscard]] auto hello(this ServerFlight& self, Input record, bool strict)
            -> std::expected<std::optional<Random>, Error> {
            auto body = record.subspan(header);
            if (body.empty()) return std::unexpected(Error::length);
            if (!self.fragments_.empty()) {
                self.fragments_.append_range(body);
                body = self.fragments_;
            }
            auto size = body.size() >= 4 ? 4 + u24(body.subspan(1)) : 4;
            if (size > 65539 || body[0] != 2) return std::unexpected(Error::length);
            if (body.size() < size) {
                if (self.fragments_.empty()) self.fragments_.assign_range(body);
                return std::nullopt;
            }
            auto hello = parse_server(body.first(size));
            if (!hello || (strict && !hello->tls13)) return std::unexpected(Error::state);
            if (hello->retry) {
                if (std::exchange(self.retried_, true)) return std::unexpected(Error::state);
                Buffer suffix(std::from_range, body.subspan(size));
                self.fragments_ = std::move(suffix);
                return std::nullopt;
            }
            Buffer{}.swap(self.fragments_);
            return std::optional<Random>{hello->random};
        }
    };
}
