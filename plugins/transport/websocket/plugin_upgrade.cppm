module;
#include <nexus/protocol_websocket_upgrade.h>
export module plugin.websocket.upgrade;
import std;
import plugin.sdk.bytes;
import plugin.sdk.http_fields;
import plugin.websocket.profile;

namespace {
    using namespace nexus::upgrade_wire;
    using nexus::bytes::encode_base64;

    struct Output {
        std::string header;
        std::vector<std::uint8_t> early;
        auto publish(nx_websocket_upgrade_output& result, bool stream_fin) noexcept -> void {
            result = {{header.data(), header.size()}, early.data(), early.size(), this, std::uint8_t(stream_fin)};
        }
    };

    auto view(nx_http_text value) noexcept -> std::string_view {
        return value.data ? std::string_view(value.data, value.size) : std::string_view{};
    }

    auto proof(nx_websocket_digest digest, nx_http_text key, char* output) noexcept -> int {
        constexpr std::string_view guid = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
        if (!output || !digest || !key.data || key.size != 24) return -1;
        std::array<std::uint8_t, 16> decoded;
        if (!nexus::bytes::decode_base64_exact(view(key), decoded)) return -1;
        std::array<std::uint8_t, 24 + guid.size()> input;
        std::memcpy(input.data(), key.data, key.size);
        std::memcpy(input.data() + key.size, guid.data(), guid.size());
        std::array<std::uint8_t, 20> hash;
        if (digest(input.data(), input.size(), hash.data())) return -1;
        try {
            auto text = encode_base64(hash);
            std::ranges::copy(text, output);
            return 0;
        } catch (...) { return -1; }
    }

    auto encode_early(std::span<std::uint8_t const> bytes) -> std::string {
        auto output = encode_base64(bytes);
        for (auto& ch : output) {
            if (ch == '+') ch = '-';
            else if (ch == '/') ch = '_';
        }
        while (!output.empty() && output.back() == '=') output.pop_back();
        return output;
    }

    auto decode_early(std::string_view header, std::size_t limit)
        -> std::optional<std::vector<std::uint8_t>> {
        auto padding = header.find('=');
        auto text = header.substr(0, padding);
        if (padding != header.npos && (!std::ranges::all_of(header.substr(padding), [](char c) { return c == '='; }) ||
            header.size() % 4 || header.size() - padding > 2)) return {};
        if (text.empty() || text.size() % 4 == 1 || text.size() * 6 / 8 > limit) return {};
        std::vector<std::uint8_t> bytes;
        bytes.reserve(text.size() * 6 / 8);
        std::uint32_t value = 0;
        unsigned bits = 0;
        for (char c : text) {
            auto digit = c == '-' ? std::size_t{62} : c == '_' ? std::size_t{63} :
                (c == '+' || c == '/' ? std::string_view::npos : nexus::bytes::alphabet.find(c));
            if (digit == std::string_view::npos) return {};
            value = (value << 6) | static_cast<std::uint32_t>(digit);
            bits += 6;
            if (bits >= 8) { bits -= 8; bytes.push_back(static_cast<std::uint8_t>(value >> bits)); }
        }
        if (value & ((std::uint32_t{1} << bits) - 1)) return {};
        return bytes;
    }

    inline constexpr std::string_view fin_header = "X-Stream-Fin";
    inline constexpr std::string_view fin_offer = "X-Stream-Fin: offer-v1\r\n";
    inline constexpr std::string_view fin_accept = "X-Stream-Fin: accept-v1\r\n";

    struct ValidationResult {
        std::string_view token;
        std::optional<std::string_view> early_header_value;
        bool stream_fin = false;
    };

    inline auto validation(std::string_view wire,bool client,std::string_view expected,
        std::string_view early_header_name={}) -> std::optional<ValidationResult> {
        using nexus::upgrade_wire::detail::equal_ci;
        std::optional<std::string_view> token;
        std::optional<std::string_view> early_val;
        bool version=false, fin_seen=false, stream_fin=false;
        std::string_view remaining=http::inspect_header(wire).field_lines;
        std::size_t count=0;
        for (;;) {
            auto entry=nexus::upgrade_wire::detail::next_ws_header(remaining,count,client ? std::string_view{} : early_header_name);
            if (entry.status==http::HeaderFieldStatus::end) break;
            if (entry.status!=http::HeaderFieldStatus::field) return {};
            auto [name,value]=entry.field;
            if (equal_ci(name,client ? "sec-websocket-accept" : "sec-websocket-key")) {
                if (token) return {};
                token=value;
            } else if (!client && equal_ci(name,"sec-websocket-version")) {
                if (version || value!="13") return {};
                version=true;
            } else if (!client && !early_header_name.empty() && equal_ci(name,early_header_name)) {
                if (early_val) return {};
                early_val=value;
            } else if (equal_ci(name,fin_header)) {
                if (fin_seen) return {};
                fin_seen=true;
                stream_fin=value==(client ? "accept-v1" : "offer-v1");
            } else if (client && name.size()>=14 && equal_ci(name.substr(0,14),"sec-websocket-") &&
                       !equal_ci(name,"sec-websocket-protocol") && !equal_ci(name,"sec-websocket-extensions")) {
                return {};
            }
        }
        if (!token) return {};
        if (client) return *token==expected ? std::optional<ValidationResult>{{*token,{},stream_fin}} : std::nullopt;
        std::array<std::uint8_t,16> decoded;
        if (!version || !nexus::bytes::decode_base64_exact(*token, decoded)) return {};
        return ValidationResult{*token,early_val,stream_fin};
    }


    auto prepare(nx_http_upgrade_options const* options, std::uint32_t* max_early) noexcept -> void* {
        if (!options || !max_early) return nullptr;
        try {
            std::optional<std::uint32_t> early;
            std::string_view early_header;
            auto fields = http::upgrade_fields(*options, [&](std::string_view name, std::span<nx_option_value const> args) {
                if (args.size() != 1 || args.front().tag.data) return false;
                auto const& arg = args.front();
                if (name == "max-early-data" && !early) {
                    if (arg.kind == NX_OPTION_UINT && arg.u64 <= max_ws_early_data_bytes)
                        early = static_cast<std::uint32_t>(arg.u64);
                    else if (arg.kind == NX_OPTION_INT && arg.i64 >= 0 && arg.i64 <= max_ws_early_data_bytes)
                        early = static_cast<std::uint32_t>(arg.i64);
                    return early.has_value();
                }
                if (name != "early-data-header-name" || !early_header.empty() || arg.kind != NX_OPTION_STRING ||
                    !arg.text.data || !arg.text.size) return false;
                early_header = {arg.text.data, arg.text.size};
                return true;
            });
            if (!fields) return nullptr;
            auto prepare_profile = options->client ? Profile::client : Profile::server;
            auto profile = prepare_profile(fields->authority, fields->path, fields->headers, true, early, early_header);
            if (!profile) {
                if (profile.error() == Status::path) nx_options_error(options->options, "path");
                if (profile.error() == Status::host) nx_options_error(options->options, "host");
                return nullptr;
            }
            auto result = std::make_unique<Profile>(std::move(*profile));
            constexpr std::size_t key_header_overhead = 80;
            auto header_name = result->effective_early_data_header();
            auto base = result->wire().size() + key_header_overhead + header_name.size() + 4;
            auto space = base < http::max_header_bytes ? http::max_header_bytes - base : 0;
            space = std::min(space, max_ws_early_header_line_bytes - header_name.size() - 4);
            *max_early = std::min(result->max_early_data(), static_cast<std::uint32_t>(space * 3 / 4));
            return result.release();
        } catch (...) { return nullptr; }
    }

    auto release(void* instance) noexcept -> void { delete static_cast<Profile*>(instance); }
    auto release_output(void* owner) noexcept -> void { delete static_cast<Output*>(owner); }

    auto compose(std::string& header, std::string_view base, std::string_view fields) -> bool {
        if (fields.size() > http::max_header_bytes - base.size()) return false;
        header.assign(base.substr(0, base.size() - 2)).append(fields).append("\r\n");
        return true;
    }

    auto offer(void const* instance, nx_websocket_digest digest, std::uint8_t const* random,
        std::uint8_t const* early, std::size_t size, nx_websocket_offer* offer_state,
        nx_websocket_upgrade_output* result) noexcept -> int {
        if (!instance || !random || (!early && size) || !offer_state || !result) return -1;
        auto const& profile = *static_cast<Profile const*>(instance);
        if (!profile.is_client() || size > profile.max_early_data()) return -1;
        try {
            auto key = encode_base64({random, 16});
            if (proof(digest, {key.data(), key.size()}, offer_state->proof)) return -1;
            auto fields = "Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: " + key + "\r\n";
            if (size) fields.append(profile.effective_early_data_header()).append(": ")
                .append(encode_early({early, size})).append("\r\n");
            bool fin = profile.wire().size() + fields.size() + fin_offer.size() <= http::max_header_bytes;
            if (fin) fields.append(fin_offer);
            auto owned = std::make_unique<Output>();
            if (!compose(owned->header, profile.wire(), fields)) return -1;
            offer_state->stream_fin = fin;
            owned.release()->publish(*result, false);
            return 0;
        } catch (...) { return -1; }
    }

    auto accept(void const* instance, nx_websocket_digest digest, nx_websocket_offer const* offer_state,
        nx_http_text payload, nx_websocket_upgrade_output* output) noexcept -> int {
        if (!instance || !output || !payload.data || !payload.size) return -1;
        auto const& profile = *static_cast<Profile const*>(instance);
        bool client = profile.is_client();
        if (client != bool(offer_state)) return -1;
        auto wire = view(payload);
        auto parsed = client ? parse_response(wire, true) : parse_request(wire, profile, true);
        if (parsed.status != Status::accepted || parsed.consumed != wire.size()) return -1;
        auto early_header = profile.effective_early_data_header();
        auto expected = offer_state ? std::string_view(offer_state->proof, NX_WEBSOCKET_PROOF_BYTES) : std::string_view{};
        auto state = validation(wire, client, expected, early_header);
        if (!state) return -1;
        bool fin = state->stream_fin && (!client || offer_state->stream_fin);
        if (client) {
            *output = {.stream_fin = std::uint8_t(fin)};
            return 0;
        }
        try {
            auto owned = std::make_unique<Output>();
            if (state->early_header_value && !state->early_header_value->empty()) {
                auto limit = profile.max_early_data() ? profile.max_early_data() : max_ws_early_data_bytes;
                auto decoded = decode_early(*state->early_header_value, limit);
                if (decoded) owned->early = std::move(*decoded);
                else if (profile.max_early_data() || !profile.early_data_header_name().empty()) return -1;
            }
            std::array<char, NX_WEBSOCKET_PROOF_BYTES> token;
            if (proof(digest, {state->token.data(), state->token.size()}, token.data())) return -1;
            std::string fields = "Sec-WebSocket-Accept: ";
            fields.append(token.data(), token.size()).append("\r\n");
            fin = fin && profile.wire().size() + fields.size() + fin_accept.size() <= http::max_header_bytes;
            if (fin) fields.append(fin_accept);
            if (!compose(owned->header, profile.wire(), fields)) return -1;
            owned.release()->publish(*output, fin);
            return 0;
        } catch (...) { return -1; }
    }

    auto service(nx_websocket_digest digest, nx_http_field const* fields, std::size_t count,
        nx_http_text selection, nx_websocket_upgrade_output* output) noexcept -> int {
        if (!output || (!fields && count) || count > http::max_header_fields) return 400;
        std::optional<std::string_view> key, version;
        bool subprotocol = false;
        auto selected = view(selection);
        for (auto const& field : std::span(fields, count)) {
            auto name = view(field.name);
            auto value = view(field.value);
            using http::ascii_equal_ci;
            if (ascii_equal_ci(name, "sec-websocket-key")) {
                if (key) return 400;
                key = value;
            } else if (ascii_equal_ci(name, "sec-websocket-version")) {
                if (version) return 400;
                version = value;
            } else if (!selected.empty() && ascii_equal_ci(name, "sec-websocket-protocol")) {
                auto tokens = value | std::views::split(',');
                subprotocol |= std::ranges::any_of(tokens, [&](auto token) {
                    auto name = std::string_view(token.begin(), token.end());
                    return ascii_equal_ci(http::trim_header_ows(name), selected);
                });
            }
        }
        if (!version) return 400;
        if (*version != "13") return 426;
        if (!key) return 400;
        std::array<char, NX_WEBSOCKET_PROOF_BYTES> token;
        if (proof(digest, {key->data(), key->size()}, token.data())) return 400;
        try {
            auto result = std::make_unique<Output>();
            result->header = "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\n"
                             "Upgrade: websocket\r\nSec-WebSocket-Accept: ";
            result->header.append(token.data(), token.size()).append("\r\n");
            if (subprotocol) result->header.append("Sec-WebSocket-Protocol: ").append(selected).append("\r\n");
            result->header.append("\r\n");
            if (result->header.size() > http::max_header_bytes) return 400;
            result.release()->publish(*output, false);
            return 101;
        } catch (...) { return 503; }
    }
}

export namespace nexus::websocket_wire {
    extern nx_websocket_upgrade_v2 const upgrade;
}

module :private;

namespace nexus::websocket_wire {
    nx_websocket_upgrade_v2 const upgrade{NX_WEBSOCKET_UPGRADE_ABI, sizeof(nx_websocket_upgrade_v2),
        prepare, release, offer, accept, release_output, service};
}
