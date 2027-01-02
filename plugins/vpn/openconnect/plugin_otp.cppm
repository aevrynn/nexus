module;
#include <nexus/protocol_ip.h>

export module plugin.openconnect.otp;
import std;
import plugin.openconnect.types;

namespace openconnect {
    [[nodiscard]] auto decode_secret(Keys const& keys, std::string_view input, Bytes& secret) -> Result<void> {
        cleanse(keys, secret);
        secret.clear();
        auto const text = trim(input);
        if (equals(text.substr(0, 4), "hex:")) {
            auto const hex = trim(text.substr(4));
            secret.resize(hex.size() / 2);
            if (secret.empty() || !decode_hex_exact(hex, secret)) return std::unexpected(Error::secret);
            return {};
        }

        // RFC 4648 section 6. Separator whitespace and hyphens are permitted.
        std::uint32_t accumulator{};
        unsigned bits = 0;
        std::size_t count = 0, padding = 0;
        secret.reserve(text.size() * 5 / 8 + 1);
        for (auto ch : text) {
            if (space(ch) || ch == '-') continue;
            if (ch == '=') {
                ++padding;
                continue;
            }
            if (padding) return std::unexpected(Error::secret);
            std::uint32_t value;
            if (lower(ch) >= 'a' && lower(ch) <= 'z') value = static_cast<std::uint32_t>(lower(ch) - 'a');
            else if (ch >= '2' && ch <= '7') value = static_cast<std::uint32_t>(ch - '2' + 26);
            else return std::unexpected(Error::secret);
            ++count;
            accumulator = (accumulator << 5) | value;
            bits += 5;
            if (bits >= 8) {
                bits -= 8;
                secret.push_back(static_cast<std::uint8_t>(accumulator >> bits));
            }
        }
        auto const rem = count % 8;
        if (secret.empty() || rem == 1 || rem == 3 || rem == 6 ||
            (padding && (!rem || padding != 8 - rem)) || (accumulator & ((1u << bits) - 1u)))
            return std::unexpected(Error::secret);
        return {};
    }

    auto url_decode(std::string_view text, std::string& output) -> void {
        output.reserve(text.size());
        while (!text.empty()) {
            if (text.front() == '%' && text.size() >= 3) {
                if (auto const byte = number<std::uint8_t>(text.substr(1, 2), 16)) {
                    output.push_back(static_cast<char>(*byte));
                    text.remove_prefix(3);
                    continue;
                }
            }
            output.push_back(text.front());
            text.remove_prefix(1);
        }
    }
}

export namespace openconnect {
    // The counter lease serializes increments across workers and processes.
    // Contention is retried on the owning worker's normal timer.
    class Token {
        Keys const& keys_;
        Bytes secret_;
        std::uint32_t hash_ = NX_SHA1;
        std::uint32_t digits_ = 6, period_ = 30;
        std::uint64_t initial_{};
        nx_counter_v1 counter_{};

        [[nodiscard]] auto parameter(this Token& self, std::string_view name, std::string_view text)
            -> Result<bool> {
            auto const key = trim(name);
            auto const value = trim(text);
            if (equals(key, "secret")) {
                if (auto r = decode_secret(self.keys_, value, self.secret_); !r) return std::unexpected(r.error());
            } else if (equals(key, "algorithm") || equals(key, "hash")) {
                if (equals(value, "sha1") || equals(value, "sha-1")) self.hash_ = NX_SHA1;
                else if (equals(value, "sha256") || equals(value, "sha-256")) self.hash_ = NX_SHA256;
                else if (equals(value, "sha512") || equals(value, "sha-512")) self.hash_ = NX_SHA512;
                else return std::unexpected(Error::invalid_options);
            } else if (equals(key, "digits")) {
                auto count = number<std::uint32_t>(value);
                if (!count || *count < 6 || *count > 8) return std::unexpected(Error::invalid_options);
                self.digits_ = *count;
            } else if (equals(key, "period")) {
                auto period = number<std::uint32_t>(value);
                if (!period || !*period || *period > 3600) return std::unexpected(Error::invalid_options);
                self.period_ = *period;
            } else if (equals(key, "counter")) {
                auto start = number<std::uint64_t>(value);
                if (!start || *start == std::numeric_limits<std::uint64_t>::max())
                    return std::unexpected(Error::invalid_options);
                self.initial_ = *start;
            } else return false;
            return true;
        }

        [[nodiscard]] auto parse(this Token& self, std::string_view text, std::string_view mode) -> Result<void> {
            text = trim(text);
            if (text.empty()) return std::unexpected(Error::secret);
            if (equals(text.substr(0, 10), "otpauth://")) {
                text.remove_prefix(10);
                auto identity = take(text, '?');
                if (!equals(take(identity, '/'), mode) || text.empty()) return std::unexpected(Error::secret);
                while (!text.empty()) {
                    auto pair = take(text, '&');
                    if (!pair.contains('=')) continue;
                    auto const name = take(pair, '=');
                    std::string value;
                    Wipe wipe{self.keys_, value};
                    url_decode(pair, value);
                    if (auto r = self.parameter(name, value); !r) return std::unexpected(r.error());
                }
            } else {
                auto lines = text;
                bool assigned = false;
                while (!lines.empty()) {
                    auto line = trim(take(lines, '\n'));
                    if (line.starts_with('#') || !line.contains('=')) continue;
                    auto name = take(line, '=');
                    auto r = self.parameter(name, line);
                    if (!r) return std::unexpected(r.error());
                    assigned |= *r;
                }
                if (!assigned) return decode_secret(self.keys_, text, self.secret_);
            }
            if (self.secret_.empty()) return std::unexpected(Error::secret);
            return {};
        }

    public:
        explicit Token(Keys const& keys) : keys_(keys) {}
        Token(Token const&) = delete;
        auto operator=(Token const&) -> Token& = delete;
        ~Token() {
            if (counter_.release) counter_.release(counter_.context);
            cleanse(keys_, secret_);
        }

        [[nodiscard]] auto configure(this Token& self, nx_options_v1 const& options, nx_option_value const& file,
                                     std::string_view mode) -> Result<void> {
            if (mode != "hotp" && mode != "totp") return std::unexpected(Error::invalid_options);
            nx_option_text text{};
            if (nx_options_file(&options, &file, &text) || !text.size) return std::unexpected(Error::secret);
            if (auto r = self.parse({text.data, text.size}, mode); !r) return r;
            if (mode == "hotp") {
                nx_counter_v1 lease{};
                if (nx_options_counter(&options, &file, "hotp", self.initial_, &lease))
                    return std::unexpected(Error::secret);
                self.counter_ = lease;
                if (lease.version != NX_COUNTER_ABI || lease.size < sizeof(lease) || !lease.release || !lease.try_next)
                    return std::unexpected(Error::invalid_options);
            }
            return {};
        }

        [[nodiscard]] auto active(this Token const& self) noexcept -> bool { return !self.secret_.empty(); }

        // RFC 4226 / RFC 6238. Return an empty view only for a busy counter.
        [[nodiscard]] auto generate(this Token const& self, std::array<char, 8>& code) -> Result<std::string_view> {
            std::uint64_t counter{};
            if (self.counter_.try_next) {
                auto status = self.counter_.try_next(self.counter_.context, &counter);
                if (status == 1) return std::string_view{};
                if (status != 0) return std::unexpected(Error::secret);
            } else {
                auto const now = nx_key_wall_seconds(&self.keys_);
                if (now < 0) return std::unexpected(Error::secret);
                counter = static_cast<std::uint64_t>(now) / self.period_;
            }
            std::array<std::uint8_t, 8> message{};
            for (auto& byte : std::views::reverse(message)) {
                byte = static_cast<std::uint8_t>(counter);
                counter >>= 8;
            }
            std::array<std::uint8_t, 64> mac{};
            Wipe wipe{self.keys_, mac};
            auto const length = self.hash_ == NX_SHA1 ? 20u : self.hash_ == NX_SHA256 ? 32u : 64u;
            if (self.keys_.hmac(self.hash_, key_view(self.secret_), key_view(message), {}, mac.data(), length))
                return std::unexpected(Error::crypto);
            auto const offset = mac[length - 1] & 0x0fu;
            std::uint32_t value{};
            for (auto byte : std::span(mac).subspan(offset, 4)) value = (value << 8) | byte;
            value &= 0x7fffffffu;
            for (auto& digit : std::views::reverse(std::span(code).first(self.digits_))) {
                digit = static_cast<char>('0' + value % 10);
                value /= 10;
            }
            return std::string_view(code.data(), self.digits_);
        }
    };
}
