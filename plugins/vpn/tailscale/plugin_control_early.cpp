module plugin.tailscale.control_early;
import std;
import plugin.tailscale.services;
import plugin.tailscale.control;
import plugin.tailscale.control_http;
import plugin.tailscale.json;

namespace tailscale::control_early {
    // One narrow EarlyNoise schema. The public challenge is a hint for a
    // future node-key proof, never an authorization result. Unknown/duplicate
    // or escaped identity fields are a stricter local rejection than Go JSON.
    auto parse(std::span<std::uint8_t const> input) -> std::expected<Info,Error> {
        if (input.size()>control_http::max_early_payload) return std::unexpected(Error::capacity);
        std::string_view json(reinterpret_cast<char const*>(input.data()),input.size());
        tailscale::json::Fields fields;
        if (!tailscale::json::read(fields,json) || fields.size()>1) return std::unexpected(Error::json);
        Info result;
        if (fields.empty()) return result;
        if (fields[0].first!="nodeKeyChallenge") return std::unexpected(Error::schema);
        std::string_view text;
        if (!tailscale::json::read(text,fields[0].second.str)) return std::unexpected(Error::json);
        constexpr std::string_view prefix="chalpub:";
        if (text.size()!=prefix.size()+64 || !text.starts_with(prefix)) return std::unexpected(Error::identity);
        control::KeyBytes bytes{};
        for (unsigned i=0;i<32;++i) {auto a=nibble(text[prefix.size()+i*2]),b=nibble(text[prefix.size()+i*2+1]);
            if (a<0 || b<0) return std::unexpected(Error::identity);bytes[i]=static_cast<std::uint8_t>(a*16+b);}
        auto key=ChallengePublic::from_bytes(bytes);if (!key) return std::unexpected(Error::identity);
        result.challenge=*key;result.present=true;return result;
    }
}
