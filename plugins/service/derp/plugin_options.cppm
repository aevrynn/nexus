module;
#include <nexus/protocol_keyed.h>
#include <nexus/protocol_services.h>
export module plugin.derp.options;
import std;
export import plugin.derp.frames;

export namespace derp {
    inline auto decode_hex(std::string_view input, Key& key) noexcept -> bool {
        if (input.size() != key.size() * 2) return false;
        for (auto& byte : key) {
            auto [end, error] = std::from_chars(input.data(), input.data() + 2, byte, 16);
            if (error != std::errc{} || end != input.data() + 2) return false;
            input.remove_prefix(2);
        }
        return true;
    }

    inline auto encode_hex(Key const& key, std::span<char, 64> output) noexcept -> void {
        constexpr std::string_view alphabet = "0123456789abcdef";
        for (std::size_t i = 0; i != key.size(); ++i) {
            output[2 * i] = alphabet[key[i] >> 4];
            output[2 * i + 1] = alphabet[key[i] & 15];
        }
    }

    [[nodiscard]] inline auto node_key(std::string_view input) noexcept -> std::optional<Key> {
        if (input.starts_with("nodekey:")) input.remove_prefix(8);
        Key key;
        if (decode_hex(input, key)) return key;
        // RFC 4648 encoding of exactly 32 octets, including canonical padding.
        if (input.size() != 44 || input.back() != '=') return std::nullopt;
        constexpr std::string_view alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        std::uint32_t word = 0;
        unsigned bits = 0;
        std::size_t written = 0;
        for (char c : input.substr(0, 43)) {
            auto digit = alphabet.find(c);
            if (digit == alphabet.npos) return std::nullopt;
            word = (word << 6) | static_cast<unsigned>(digit);
            bits += 6;
            if (bits >= 8) {
                bits -= 8;
                key[written++] = static_cast<std::uint8_t>(word >> bits);
            }
        }
        if (word & 3u) return std::nullopt;
        return key;
    }

    struct Options {
        nx_socket_address stream{.ip = {4, {127, 0, 0, 1}}};
        nx_socket_address stun{.ip = {4, {127, 0, 0, 1}}, .port = 3478};
        bool stun_enabled{};
        std::string certificate, private_key, state_file;
        std::size_t limit{1024};
        std::uint32_t interval{60000}, idle{120000};
        std::vector<Key> allowed;
        std::vector<std::string> endpoints, urls;

        [[nodiscard]] auto plan(this Options const& self, std::span<nx_option_text const> urls) noexcept -> nx_service_plan {
            auto streams = std::max<std::size_t>(self.limit, 64);
            return {
                .stream = self.stream, .datagram = self.stun_enabled ? self.stun : nx_socket_address{},
                .certificate = text(self.certificate), .private_key = text(self.private_key),
                .state_file = text(self.state_file), .upgrade = text("DERP"), .subprotocol = text("derp"),
                .max_pending = self.limit ? std::clamp<std::size_t>(self.limit, 16, 256) : 256,
                .max_streams = self.limit && streams <= SIZE_MAX / 2 ? streams * 2 : 0,
                .queue_limit = 256, .urls = urls.data(), .url_count = urls.size(),
                .flags = NX_SERVICE_WEBSOCKET | NX_SERVICE_TEXT_FRAMES |
                    (self.endpoints.empty() ? 0u : NX_SERVICE_PEER_DIRECTORY),
                .handshake_ms = 5000, .timer_ms = self.interval,
                .datagram_bytes = static_cast<std::uint16_t>(self.stun_enabled ? 1500 : 0)
            };
        }
    };

    namespace detail {
        [[nodiscard]] inline auto string(nx_option_value const& value) noexcept -> std::string_view {
            if (value.kind != NX_OPTION_STRING || value.tag.data || !value.text.data) return {};
            auto s = view(value.text);
            return s.contains('\0') ? std::string_view{} : s;
        }

        template<std::unsigned_integral T>
        [[nodiscard]] auto integer(nx_option_value const& value, T& out,
                                   std::uint64_t limit = std::numeric_limits<T>::max()) noexcept -> bool {
            if (value.tag.data) return false;
            std::uint64_t n;
            if (value.kind == NX_OPTION_UINT) n = value.u64;
            else if (value.kind == NX_OPTION_INT && value.i64 >= 0) n = static_cast<std::uint64_t>(value.i64);
            else return false;
            if (n > limit) return false;
            out = static_cast<T>(n);
            return true;
        }

        [[nodiscard]] inline auto property(nx_key_services_v1 const& keys, Options& out,
                                          std::string_view name, nx_option_value const& value) -> bool {
            if (name == "max-peers") return integer(value, out.limit);
            if (name == "listen-port") return integer(value, out.stream.port);
            if (name == "stun-port") return integer(value, out.stun.port);
            if (name == "keepalive-interval-ms") return integer(value, out.interval, 3600000);
            if (name == "keepalive-timeout-ms") return integer(value, out.idle, 7200000);
            if (name == "stun-enabled") {
                if (value.tag.data || value.kind != NX_OPTION_BOOL) return false;
                out.stun_enabled = value.boolean != 0;
                return true;
            }
            auto s = string(value);
            if (s.empty()) return false;
            if (name == "listen-host" || name == "stun-host") {
                auto& address = name == "listen-host" ? out.stream.ip : out.stun.ip;
                auto family = keys.parse_ip(s.data(), s.size(), address.bytes);
                if (family != 4 && family != 6) return false;
                address.family = static_cast<std::uint8_t>(family);
                return true;
            }
            if (!std::filesystem::path(s).is_absolute()) return false;
            if (name == "cert-file") out.certificate = s;
            else if (name == "key-file") out.private_key = s;
            else if (name == "config-path") out.state_file = s;
            else return false;
            return true;
        }

        [[nodiscard]] inline auto verifier(Options& out, nx_option_node const& node) -> bool {
            if (node.tag.data || node.argument_count != 1 || !node.arguments ||
                node.property_count || node.child_count) return false;
            auto s = string(*node.arguments);
            if (s.empty()) return false;
            auto name = view(node.name);
            if (name == "verify-client-key") {
                auto key = node_key(s);
                if (!key) return false;
                out.allowed.push_back(*key);
            } else if (name == "verify-client-endpoint") {
                out.endpoints.emplace_back(s);
            } else if (name == "verify-client-url") {
                if (!s.starts_with("http://") && !s.starts_with("https://")) return false;
                auto authority = s.substr(s.find("://") + 3);
                if (authority.empty() || authority.front() == '/' || s.contains('#') ||
                    std::ranges::any_of(s, [](unsigned char c) { return c <= 32 || c == 127; })) return false;
                out.urls.emplace_back(s);
            } else return false;
            return true;
        }
    }

    [[nodiscard]] inline auto parse(nx_key_services_v1 const& keys, nx_options_v1 const& input)
        -> std::expected<Options, std::string_view> {
        if (input.count != 1) return std::unexpected("derp-server");
        auto const& root = input.nodes[0];
        if (view(root.name) != "derp-server" || root.tag.data || root.argument_count ||
            (root.property_count && !root.properties) || (root.child_count && !root.children))
            return std::unexpected("derp-server");
        Options result;
        auto properties = std::span(root.properties, root.property_count);
        for (std::size_t i = 0; i < properties.size(); ++i) {
            auto name = view(properties[i].name);
            if (std::ranges::any_of(properties.first(i), [name](auto const& p) { return view(p.name) == name; }) ||
                !detail::property(keys, result, name, properties[i].value)) return std::unexpected(name);
        }
        if (result.certificate.empty() != result.private_key.empty())
            return std::unexpected(result.certificate.empty() ? "cert-file" : "key-file");
        for (auto const& node : std::span(root.children, root.child_count))
            if (!detail::verifier(result, node)) return std::unexpected(view(node.name));
        return result;
    }
}
