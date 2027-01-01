module config;
import std;
import crypto.spki;
import encoding.base64;
import config.kdl_common;
import glaze;
namespace config {
    auto parse_quic_spki_der(std::string_view input) -> std::expected<std::vector<std::uint8_t>, std::string> {
        using namespace config::kdl;
        constexpr std::size_t max_spki_bytes = 16384;
        constexpr std::string_view begin = "-----BEGIN PUBLIC KEY-----";
        constexpr std::string_view end = "-----END PUBLIC KEY-----";
        if (input.empty() || input.size() > max_spki_bytes || input.find('\0') != std::string_view::npos)
            return error("invalid remote-public-key size or encoding");
        auto is_ws = [](char c) noexcept { return c == ' ' || c == '\t' || c == '\r' || c == '\n'; };
        while (!input.empty() && is_ws(input.front())) input.remove_prefix(1);
        while (!input.empty() && is_ws(input.back())) input.remove_suffix(1);
        if (input.empty()) return error("empty remote-public-key");
        std::vector<std::uint8_t> der;
        if (input.find("-----") != std::string_view::npos) {
            if (!input.starts_with(begin)) return error("remote-public-key PEM must be PUBLIC KEY");
            auto end_pos = input.find(end, begin.size());
            if (end_pos == std::string_view::npos || end_pos + end.size() != input.size())
                return error("invalid remote-public-key PEM framing");
            auto body = input.substr(begin.size(), end_pos - begin.size());
            while (!body.empty() && (body.front() == ' ' || body.front() == '\t')) body.remove_prefix(1);
            if (body.empty() || (body.front() != '\n' && body.front() != '\r') ||
                (body.back() != '\n' && body.back() != '\r'))
                return error("invalid remote-public-key PEM line breaks");
            std::string compact;
            compact.reserve(body.size());
            for (char c : body) if (!is_ws(c)) compact.push_back(c);
            if (!encoding::decode_base64_strict(compact, der)) return error("invalid remote-public-key PEM base64");
        } else if (!encoding::decode_base64_strict(input, der)) {
            return error("invalid remote-public-key base64");
        }
        if (auto ok = crypto::validate_spki_der_scheme(der); !ok)
            return error("invalid, unsupported, weak, or non-canonical remote-public-key SPKI DER");
        return der;
    }
}
