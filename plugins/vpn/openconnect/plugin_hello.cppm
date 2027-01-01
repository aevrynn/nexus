module;
#include <nexus/protocol_ip.h>

export module plugin.openconnect.hello;
import std;
import plugin.openconnect.types;
import plugin.openconnect.records;

namespace openconnect {
    [[nodiscard]] auto suite_id(DtlsCipher cipher) noexcept -> std::uint16_t {
        switch (cipher) {
        case DtlsCipher::aes_128_gcm: return 0xc02f;
        case DtlsCipher::aes_256_gcm: return 0xc030;
        case DtlsCipher::chacha20_poly1305: return 0xcca8;
        }
        std::unreachable();
    }

    [[nodiscard]] auto contains16(View list, std::uint16_t value) noexcept -> bool {
        for (std::size_t i = 0; i + 1 < list.size(); i += 2)
            if (read16(list, i) == value) return true;
        return false;
    }

    [[nodiscard]] auto extensions(View data, bool client) noexcept -> bool {
        if (data.empty()) return true;
        if (data.size() < 2 || read16(data, 0) != data.size() - 2) return false;
        data = data.subspan(2);
        bool versions = false;
        while (!data.empty()) {
            if (data.size() < 4) return false;
            auto const type = read16(data, 0);
            auto const length = read16(data, 2);
            if (length > data.size() - 4) return false;
            auto const body = data.subspan(4, length);
            data = data.subspan(4 + length);
            if (type != 0x002b) continue;
            if (versions) return false;
            versions = true;
            if (client) {
                if (length < 3 || !(length & 1) || body[0] != length - 1 || !contains16(body.subspan(1), 0xfefd))
                    return false;
            } else if (length != 2 || read16(body, 0) != 0xfefd) return false;
        }
        return true;
    }

    [[nodiscard]] auto parameters(View data, bool client, std::uint16_t suite) noexcept -> bool {
        if (!client) {
            return data.size() >= 3 && read16(data, 0) == suite && data[2] == 0 && extensions(data.subspan(3), false);
        }
        if (data.empty() || data.size() < data[0] + 3u) return false;
        data = data.subspan(1u + data[0]);
        auto const size = read16(data, 0);
        if (!size || (size & 1) || data.size() < size + 3u || !contains16(data.subspan(2, size), suite))
            return false;
        data = data.subspan(size + 2);
        if (!data[0] || data.size() <= data[0] || !std::ranges::contains(data.subspan(1, data[0]), 0u))
            return false;
        return extensions(data.subspan(1u + data[0]), true);
    }
}

export namespace openconnect {
    using Random = std::array<std::uint8_t, 32>;
    using Master = std::array<std::uint8_t, 48>;
    using Verify = std::array<std::uint8_t, 12>;

    [[nodiscard]] auto equal(Keys const& keys, View first, View second) noexcept -> bool {
        return first.size() == second.size() && keys.equal(first.data(), second.data(), first.size()) == 1;
    }

    [[nodiscard]] auto plaintext_record(RecordType type, std::uint8_t sequence, View body) -> Bytes {
        Bytes out(13 + body.size());
        out[0] = static_cast<std::uint8_t>(type);
        put16(out.data() + 1, 0xfefd);
        out[10] = sequence;
        put16(out.data() + 11, body.size());
        std::ranges::copy(body, out.begin() + 13);
        return out;
    }

    [[nodiscard]] auto handshake_message(std::uint8_t kind, std::uint8_t seq, View body) -> Bytes {
        Bytes out(12 + body.size());
        out[0] = kind;
        put16(out.data() + 2, body.size());
        out[5] = seq;
        put16(out.data() + 10, body.size());
        std::ranges::copy(body, out.begin() + 12);
        return out;
    }

    [[nodiscard]] auto make_hello(DtlsCipher cipher, View id, Random const& random, bool client) -> Bytes {
        Bytes body(35 + id.size());
        put16(body.data(), 0xfefd);
        std::ranges::copy(random, body.begin() + 2);
        body[34] = static_cast<std::uint8_t>(id.size());
        std::ranges::copy(id, body.begin() + 35);
        auto const suite = suite_id(cipher);
        if (client) body.insert(body.end(), {0, 0, 2}); // Empty cookie, one cipher suite.
        body.push_back(static_cast<std::uint8_t>(suite >> 8));
        body.push_back(static_cast<std::uint8_t>(suite));
        if (client) body.push_back(1);
        body.push_back(0);
        return handshake_message(client ? 1 : 2, 0, body);
    }

    [[nodiscard]] auto parse_hello(Keys const& keys, DtlsCipher cipher, View id, View message, bool client)
        -> Result<Random> {
        if (message.size() < 47 + id.size() || message[0] != (client ? 1 : 2) ||
            read16(message, 12) != 0xfefd || message[46] != id.size() ||
            !equal(keys, message.subspan(47, id.size()), id) ||
            !parameters(message.subspan(47 + id.size()), client, suite_id(cipher)))
            return std::unexpected(Error::malformed);
        Random random;
        std::copy_n(message.begin() + 14, 32, random.begin());
        return random;
    }

    // RFC 5246 section 5. The two input slices allow A(i) and label||seed
    // to be passed to the host without constructing a new buffer each round.
    struct Secrets {
        Keys const& keys;
        DtlsCipher cipher;
        Master master{};

        Secrets(Keys const& api, DtlsCipher suite, Master const& secret) : keys(api), cipher(suite), master(secret) {}
        Secrets(Secrets const&) = delete;
        auto operator=(Secrets const&) -> Secrets& = delete;
        ~Secrets() { cleanse(keys, master); }

        [[nodiscard]] auto hash(this Secrets const& self) noexcept -> std::uint32_t {
            return self.cipher == DtlsCipher::aes_256_gcm ? NX_SHA384 : NX_SHA256;
        }

        [[nodiscard]] auto length(this Secrets const& self) noexcept -> std::size_t {
            return self.cipher == DtlsCipher::aes_256_gcm ? 48u : 32u;
        }

        [[nodiscard]] auto expand(this Secrets const& self, std::string_view label, View seed,
                                  std::span<std::uint8_t> out) -> Result<void> {
            // Labels are at most 15 bytes and the longest seed is the two randoms.
            std::array<std::uint8_t, 80> input{};
            std::ranges::copy(label, input.begin());
            std::ranges::copy(seed, input.begin() + static_cast<std::ptrdiff_t>(label.size()));
            auto const start = View(input).first(label.size() + seed.size());
            std::array<std::uint8_t, 48> a{}, b{};
            Wipe wipe_a{self.keys, a};
            Wipe wipe_b{self.keys, b};
            auto const size = self.length();
            auto hmac = [&](View first, View second, auto& dest) {
                return self.keys.hmac(self.hash(), key_view(self.master), key_view(first), key_view(second),
                                      dest.data(), size) == 0;
            };
            auto next = start;
            auto* previous = &a;
            auto* block = &b;
            while (!out.empty()) {
                if (!hmac(next, {}, *previous) || !hmac(View(*previous).first(size), start, *block))
                    return std::unexpected(Error::crypto);
                auto const count = std::min(size, out.size());
                std::copy_n(block->begin(), count, out.begin());
                out = out.subspan(count);
                next = View(*previous).first(size);
                std::swap(previous, block);
            }
            return {};
        }

        [[nodiscard]] auto derive(this Secrets const& self, Random const& client, Random const& server, bool responder)
            -> Result<std::unique_ptr<Traffic>> {
            auto const key = self.cipher == DtlsCipher::aes_128_gcm ? 16u : 32u;
            auto const iv = self.cipher == DtlsCipher::chacha20_poly1305 ? 12u : 4u;
            std::array<std::uint8_t, 64> seed;
            std::ranges::copy(server, seed.begin());
            std::ranges::copy(client, seed.begin() + 32);
            std::array<std::uint8_t, 88> material{};
            Wipe wipe{self.keys, material};
            auto const block = std::span(material).first(2 * (key + iv));
            if (auto r = self.expand("key expansion", seed, block); !r) return std::unexpected(r.error());
            return Traffic::create(self.keys, self.cipher, block, responder);
        }

        [[nodiscard]] auto verify(this Secrets const& self, View transcript, bool server) -> Result<Verify> {
            std::array<std::uint8_t, 48> hash{};
            if (self.keys.digest(self.hash(), key_view(transcript), {}, hash.data(), self.length()))
                return std::unexpected(Error::crypto);
            Verify output{};
            auto const label = server ? "server finished" : "client finished";
            if (auto r = self.expand(label, View(hash).first(self.length()), output); !r)
                return std::unexpected(r.error());
            return output;
        }
    };
}
