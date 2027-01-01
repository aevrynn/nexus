module;
#include <nexus/protocol_ip.h>

export module plugin.openconnect.types;
import std;

export namespace openconnect {
    using Keys = nx_key_services_v1;
    using Bytes = std::vector<std::uint8_t>;
    using View = std::span<std::uint8_t const>;
    using Flight = std::vector<Bytes>;

    enum class CstpType : std::uint8_t {
        data = 0, dpd_req = 3, dpd_resp = 4, disconnect = 5, keepalive = 7, compressed = 8,
    };
    enum class DtlsCipher : std::uint8_t { aes_128_gcm, aes_256_gcm, chacha20_poly1305 };
    enum class AuthStep : std::uint8_t { init, username, primary, otp, challenge };
    enum class Error : std::uint8_t {
        invalid_options, rejected, malformed, incomplete, oversized, unknown_frame, secret, crypto, replay, closed,
    };

    template<class T>
    using Result = std::expected<T, Error>;

    [[nodiscard]] constexpr auto valid_type(std::uint8_t type) noexcept -> bool {
        switch (static_cast<CstpType>(type)) {
        case CstpType::data: case CstpType::dpd_req: case CstpType::dpd_resp:
        case CstpType::disconnect: case CstpType::keepalive: case CstpType::compressed:
            return true;
        }
        return false;
    }

    [[nodiscard]] constexpr auto key_view(View bytes) noexcept -> nx_key_view {
        return {bytes.data(), bytes.size()};
    }

    [[nodiscard]] inline auto bytes(std::string_view text) noexcept -> View {
        return {reinterpret_cast<std::uint8_t const*>(text.data()), text.size()};
    }

    inline auto cleanse(Keys const& keys, auto& buffer) noexcept -> void {
        static_assert(sizeof(*buffer.data()) == 1);
        if (!buffer.empty()) keys.host->crypto->cleanse(reinterpret_cast<std::uint8_t*>(buffer.data()), buffer.size());
    }

    template<class Buffer>
    struct Wipe {
        Keys const& keys;
        Buffer& buffer;
        ~Wipe() { cleanse(keys, buffer); }
    };

    [[nodiscard]] constexpr auto space(char ch) noexcept -> bool {
        return ch == ' ' || ch == '\r' || ch == '\n' || ch == '\t';
    }

    [[nodiscard]] constexpr auto trim(std::string_view text) noexcept -> std::string_view {
        while (!text.empty() && space(text.front())) text.remove_prefix(1);
        while (!text.empty() && space(text.back())) text.remove_suffix(1);
        return text;
    }

    [[nodiscard]] constexpr auto lower(char ch) noexcept -> char {
        return ch >= 'A' && ch <= 'Z' ? static_cast<char>(ch + 'a' - 'A') : ch;
    }

    [[nodiscard]] constexpr auto equals(std::string_view text, std::string_view name) noexcept -> bool {
        return std::ranges::equal(text, name, std::ranges::equal_to{}, lower, lower);
    }

    [[nodiscard]] constexpr auto take(std::string_view& text, char delimiter) noexcept -> std::string_view {
        auto const end = text.find(delimiter);
        auto const head = text.substr(0, end);
        text.remove_prefix(head.size() + (end != text.npos));
        return head;
    }

    [[nodiscard]] constexpr auto ok_status(std::string_view status) noexcept -> bool {
        if (status.ends_with('\r')) status.remove_suffix(1);
        return (status.size() == 12 || (status.size() > 12 && status[12] == ' ')) &&
               (status.starts_with("HTTP/1.1 200") || status.starts_with("HTTP/1.0 200"));
    }

    [[nodiscard]] inline auto safe_text(std::string_view value, bool spaces = false) noexcept -> bool {
        return std::ranges::all_of(value, [spaces](unsigned char c) {
            return (c > 32 && c != 127) || (spaces && (c == ' ' || c == '\t'));
        });
    }

    template<std::unsigned_integral Number>
    [[nodiscard]] constexpr auto number(std::string_view text, int base = 10) noexcept -> std::optional<Number> {
        if (text.empty()) return {};
        Number result{};
        auto const [end, ec] = std::from_chars(text.data(), text.data() + text.size(), result, base);
        if (ec != std::errc{} || end != text.data() + text.size()) return {};
        return result;
    }

    [[nodiscard]] inline auto decode_hex(std::string_view input, std::span<std::uint8_t> output) noexcept -> bool {
        if (input.size() != output.size() * 2) return false;
        for (auto& byte : output) {
            auto const value = number<std::uint8_t>(input.substr(0, 2), 16);
            if (!value) return false;
            byte = *value;
            input.remove_prefix(2);
        }
        return true;
    }

    inline auto append_hex(std::string& out, View input) -> void {
        constexpr std::string_view digits = "0123456789abcdef";
        for (auto byte : input) {
            out.push_back(digits[byte >> 4]);
            out.push_back(digits[byte & 0xf]);
        }
    }

    [[nodiscard]] constexpr auto deadline(std::uint64_t now, std::uint64_t interval) noexcept -> std::uint64_t {
        constexpr auto infinity = std::numeric_limits<std::uint64_t>::max();
        return interval && interval <= infinity - now ? now + interval : infinity;
    }

    [[nodiscard]] inline auto parse_ip(Keys const& keys, std::string_view text) noexcept -> nx_ip_address {
        nx_ip_address result{};
        auto family = keys.parse_ip(text.data(), text.size(), result.bytes);
        if (family == 4 || family == 6) result.family = static_cast<std::uint8_t>(family);
        return result;
    }

    [[nodiscard]] inline auto address_size(std::uint8_t family) noexcept -> std::size_t {
        return family == 4 ? 4u : 16u;
    }

    [[nodiscard]] inline auto mask_length(Keys const& keys, std::string_view mask) -> std::optional<std::uint8_t> {
        auto const v4 = parse_ip(keys, mask);
        if (v4.family != 4) return {};
        std::uint32_t bits = 0;
        for (auto byte : std::span(v4.bytes).first<4>()) bits = (bits << 8) | byte;
        if ((~bits & (~bits + 1u)) != 0) return {};
        return static_cast<std::uint8_t>(std::countl_one(bits));
    }

    enum class PrefixKind { local, route };

    [[nodiscard]] inline auto prefix(Keys const& keys, std::string_view text, PrefixKind kind)
        -> std::optional<nx_ip_prefix> {
        bool const route = kind == PrefixKind::route;
        auto const slash = text.find('/');
        auto const ip = text.substr(0, slash);
        auto const address = parse_ip(keys, route ? trim(ip) : ip);
        if (!address.family) return {};
        auto const size = static_cast<std::uint8_t>(8 * address_size(address.family));
        if (slash == text.npos) {
            if (route) return {};
            return nx_ip_prefix{address, size};
        }
        auto mask = text.substr(slash + 1);
        if (route) mask = trim(mask);
        auto bits = number<std::uint8_t>(mask);
        if (!bits && route && address.family == 4) bits = mask_length(keys, mask);
        if (!bits || *bits > size || (!route && !*bits)) return {};
        return nx_ip_prefix{address, *bits};
    }

    // RFC 6265 cookie-octet. Only an individual value can enter a Cookie header.
    [[nodiscard]] inline auto cookie_value(std::string_view value) noexcept -> bool {
        return std::ranges::all_of(value, [](unsigned char c) {
            return c >= 0x21 && c <= 0x7e && c != '"' && c != ',' && c != ';' && c != '\\';
        });
    }

    struct AuthCookies {
        std::string_view context, session;
    };

    struct Hints {
        bool password{}, secondary{}, answer{}, otp{}, username{};
    };

    struct Authentication {
        Keys const& keys;
        std::string cookie, context, opaque, banner;
        Hints hints;
        bool certificate_accepted{};
        unsigned rounds{};
        bool sent_primary{};

        explicit Authentication(Keys const& services) : keys(services) {}
        Authentication(Authentication const&) = delete;
        auto operator=(Authentication const&) -> Authentication& = delete;
        ~Authentication() {
            cleanse(keys, cookie);
            cleanse(keys, context);
            cleanse(keys, opaque);
        }

        [[nodiscard]] auto next(this Authentication& self, bool password, bool otp) noexcept -> Result<AuthStep> {
            if (self.rounds >= 4) return std::unexpected(Error::rejected);
            if (!self.rounds++) return AuthStep::init;
            auto const challenge = self.hints.secondary || self.hints.answer;
            if (self.hints.username && !self.hints.password && !challenge) {
                if (self.rounds != 2) return std::unexpected(Error::rejected);
                return AuthStep::username;
            }
            if (otp && !challenge && (!password || self.hints.otp || self.sent_primary)) return AuthStep::otp;
            if (self.sent_primary && !challenge) return std::unexpected(Error::rejected);
            if (password) self.sent_primary = true;
            return otp && challenge ? AuthStep::challenge : AuthStep::primary;
        }
    };
}
