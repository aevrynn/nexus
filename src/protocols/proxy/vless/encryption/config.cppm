export module vless.encryption_config;
import std;
import crypto;
import encoding.base64;

export namespace vless::encryption {
    enum class XorMode : std::uint8_t { native = 0, xorpub = 1, random = 2 };

    struct PaddingSpec {
        int probability = 0;
        int min_value = 0;
        int max_value = 0;
    };

    struct PaddingPolicy {
        std::vector<PaddingSpec> lens;
        std::vector<PaddingSpec> gaps;
    };

    struct ClientConfig {
        XorMode xor_mode = XorMode::native;
        bool zero_rtt = false;
        PaddingPolicy padding;
        std::vector<std::vector<std::uint8_t>> nfs_public_keys;
    };

    struct ServerConfig {
        XorMode xor_mode = XorMode::native;
        std::int64_t seconds_from = 0;
        std::int64_t seconds_to = 0;
        PaddingPolicy padding;
        std::vector<std::vector<std::uint8_t>> nfs_private_keys;
        ServerConfig() = default;
        ServerConfig(ServerConfig const&) = default;
        ServerConfig(ServerConfig&&) noexcept = default;
        auto operator=(ServerConfig const& other) -> ServerConfig& {
            if (this != &other) {
                cleanse_keys();
                xor_mode = other.xor_mode; seconds_from = other.seconds_from; seconds_to = other.seconds_to;
                padding = other.padding; nfs_private_keys = other.nfs_private_keys;
            }
            return *this;
        }
        auto operator=(ServerConfig&& other) noexcept -> ServerConfig& {
            if (this != &other) {
                cleanse_keys();
                xor_mode = other.xor_mode; seconds_from = other.seconds_from; seconds_to = other.seconds_to;
                padding = std::move(other.padding); nfs_private_keys = std::move(other.nfs_private_keys);
            }
            return *this;
        }
        ~ServerConfig() { cleanse_keys(); }
    private:
        auto cleanse_keys() noexcept -> void {
            for (auto& key : nfs_private_keys) crypto::cleanse(key);
        }
    };

    namespace detail {
        inline auto parse_int(std::string_view s) noexcept -> std::optional<int> {
            if (s.empty()) return std::nullopt;
            int value = 0;
            auto [ptr, ec] = std::from_chars(s.data(), s.data() + s.size(), value);
            if (ec != std::errc{} || ptr != s.data() + s.size()) return std::nullopt;
            return value;
        }

        inline auto parse_padding_policy(std::string_view padding) -> std::expected<PaddingPolicy, std::string> {
            PaddingPolicy out;
            if (padding.empty()) return out;
            std::int64_t max_len = 0;
            constexpr std::int64_t kMaxTotalPadding = 18 + 65535;
            std::size_t seg_idx = 0;
            std::size_t pos = 0;
            while (pos <= padding.size()) {
                auto dot = padding.find('.', pos);
                auto seg = dot == std::string_view::npos ? padding.substr(pos) : padding.substr(pos, dot - pos);
                auto d1 = seg.find('-');
                auto d2 = d1 == std::string_view::npos ? std::string_view::npos : seg.find('-', d1 + 1);
                if (d1 == std::string_view::npos || d2 == std::string_view::npos)
                    return std::unexpected("invalid VLESS encryption padding segment");
                auto p0 = parse_int(seg.substr(0, d1));
                auto p1 = parse_int(seg.substr(d1 + 1, d2 - d1 - 1));
                auto p2 = parse_int(seg.substr(d2 + 1));
                if (!p0 || !p1 || !p2 || *p0 < 0 || *p1 < 0 || *p2 < 0)
                    return std::unexpected("invalid VLESS encryption padding values");
                if (seg_idx == 0 && (*p0 < 100 || *p1 < 35 || *p2 < 35))
                    return std::unexpected("VLESS encryption first padding length must be >= 35 with probability >= 100");
                PaddingSpec spec{*p0, *p1, *p2};
                if ((seg_idx % 2) == 0) {
                    out.lens.push_back(spec);
                    auto const seg_max = static_cast<std::int64_t>(std::max(spec.min_value, spec.max_value));
                    if (seg_max > kMaxTotalPadding - max_len)
                        return std::unexpected("VLESS encryption total padding length exceeds 65553");
                    max_len += seg_max;
                } else {
                    out.gaps.push_back(spec);
                }
                ++seg_idx;
                if (dot == std::string_view::npos) break;
                pos = dot + 1;
            }
            return out;
        }

        inline auto parse_xor_mode(std::string_view s) -> std::optional<XorMode> {
            if (s == "native") return XorMode::native;
            if (s == "xorpub") return XorMode::xorpub;
            if (s == "random") return XorMode::random;
            return std::nullopt;
        }

        inline auto split_dots(std::string_view raw) -> std::vector<std::string_view> {
            std::vector<std::string_view> out;
            std::size_t pos = 0;
            while (pos <= raw.size()) {
                auto dot = raw.find('.', pos);
                if (dot == std::string_view::npos) {
                    out.push_back(raw.substr(pos));
                    break;
                }
                out.push_back(raw.substr(pos, dot - pos));
                pos = dot + 1;
            }
            return out;
        }
    }

    // Parses Xray-core's canonical outbound VLESS `encryption` string:
    //   "none" | "mlkem768x25519plus.<native|xorpub|random>.<1rtt|0rtt>[.<padding>].<key1>[.<key2>...]"
    [[nodiscard]] inline auto parse_client_config(std::string_view raw)
        -> std::expected<std::optional<ClientConfig>, std::string> {
        if (raw.empty() || raw == "none") return std::optional<ClientConfig>{};
        auto parts = detail::split_dots(raw);
        if (parts.size() < 4 || parts[0] != "mlkem768x25519plus")
            return std::unexpected("unsupported VLESS encryption format");
        auto mode = detail::parse_xor_mode(parts[1]);
        if (!mode) return std::unexpected("unsupported VLESS encryption xor mode");
        ClientConfig out;
        out.xor_mode = *mode;
        if (parts[2] == "1rtt") out.zero_rtt = false;
        else if (parts[2] == "0rtt") out.zero_rtt = true;
        else return std::unexpected("VLESS encryption rtt must be 1rtt or 0rtt");

        std::string padding_str;
        std::size_t key_start = parts.size();
        for (std::size_t i = 3; i < parts.size(); ++i) {
            if (parts[i].size() < 20) {
                if (!padding_str.empty()) padding_str.push_back('.');
                padding_str.append(parts[i]);
                continue;
            }
            key_start = i;
            break;
        }
        if (key_start >= parts.size()) return std::unexpected("VLESS encryption missing key segment");
        auto pad = detail::parse_padding_policy(padding_str);
        if (!pad) return std::unexpected(pad.error());
        out.padding = std::move(*pad);

        for (std::size_t i = key_start; i < parts.size(); ++i) {
            auto decoded = encoding::decode_base64url(parts[i], false, 1184);
            if (!decoded || (decoded->size() != 32 && decoded->size() != 1184))
                return std::unexpected("invalid VLESS encryption public key segment");
            out.nfs_public_keys.push_back(std::move(*decoded));
        }
        return std::optional<ClientConfig>{std::move(out)};
    }

    // Parses Xray-core's canonical inbound VLESS `decryption` string:
    //   "none" | "mlkem768x25519plus.<native|xorpub|random>.<sec[-secTo]s>[.<padding>].<key1>[.<key2>...]"
    [[nodiscard]] inline auto parse_server_config(std::string_view raw)
        -> std::expected<std::optional<ServerConfig>, std::string> {
        if (raw.empty() || raw == "none") return std::optional<ServerConfig>{};
        auto parts = detail::split_dots(raw);
        if (parts.size() < 4 || parts[0] != "mlkem768x25519plus")
            return std::unexpected("unsupported VLESS decryption format");
        auto mode = detail::parse_xor_mode(parts[1]);
        if (!mode) return std::unexpected("unsupported VLESS decryption xor mode");
        ServerConfig out;
        out.xor_mode = *mode;

        auto sec_token = parts[2];
        if (sec_token.ends_with('s')) sec_token.remove_suffix(1);
        auto dash = sec_token.find('-');
        auto s_from = detail::parse_int(dash == std::string_view::npos ? sec_token : sec_token.substr(0, dash));
        if (!s_from || *s_from < 0) return std::unexpected("invalid VLESS decryption ticket seconds");
        out.seconds_from = *s_from;
        if (dash != std::string_view::npos) {
            auto s_to = detail::parse_int(sec_token.substr(dash + 1));
            if (!s_to || *s_to < 0) return std::unexpected("invalid VLESS decryption ticket seconds range");
            out.seconds_to = *s_to;
        }

        std::string padding_str;
        std::size_t key_start = parts.size();
        for (std::size_t i = 3; i < parts.size(); ++i) {
            if (parts[i].size() < 20) {
                if (!padding_str.empty()) padding_str.push_back('.');
                padding_str.append(parts[i]);
                continue;
            }
            key_start = i;
            break;
        }
        if (key_start >= parts.size()) return std::unexpected("VLESS decryption missing key segment");
        auto pad = detail::parse_padding_policy(padding_str);
        if (!pad) return std::unexpected(pad.error());
        out.padding = std::move(*pad);

        for (std::size_t i = key_start; i < parts.size(); ++i) {
            auto decoded = encoding::decode_base64url(parts[i], false, 64);
            if (!decoded || (decoded->size() != 32 && decoded->size() != 64)) {
                if (decoded) crypto::cleanse(*decoded);
                return std::unexpected("invalid VLESS decryption private key segment");
            }
            out.nfs_private_keys.push_back(std::move(*decoded));
        }
        return std::optional<ServerConfig>{std::move(out)};
    }
}
