module;
#include "../../../include/nexus/protocol_websocket.h"
#include "../../../include/nexus/protocol_websocket_upgrade.h"
module control_api.http_ws;

import std;
import control_api.http_format;
import http.header;
import relay.module_loader;
import websocket.frame;

namespace control_api::http_detail {
    auto prepare_ws_upgrade(std::string_view headers, bool authenticated) -> WsUpgradeResult {
        constexpr std::string_view field_error = "invalid Sec-WebSocket headers";
        auto malformed = [&] {
            return WsUpgradeResult{false, false, false,
                json_error(400, "Bad Request", "invalid-websocket-handshake", field_error)};
        };
        std::array<nx_http_field, http::max_header_fields> fields;
        std::size_t count = 0;
        while (!headers.empty()) {
            auto end = headers.find("\r\n");
            auto field = http::split_header_field(headers.substr(0, end));
            if (!field || count == fields.size() || !http::valid_header_field_value(field->value))
                return malformed();
            auto value = http::trim_header_ows(field->value);
            fields[count++] = {{field->name.data(), field->name.size()}, {value.data(), value.size()}};
            headers = end == headers.npos ? std::string_view{} : headers.substr(end + 2);
        }
        auto unavailable = [] {
            return WsUpgradeResult{false, false, false,
                json_error(503, "Service Unavailable", "ws-unavailable", "WebSocket transport is unavailable")};
        };
        auto module = relay::plugin_descriptor("module:websocket", {}, NX_TRANSPORT);
        if (!module) return unavailable();
        auto* frames = nx_protocol_websocket(*module);
        auto* upgrade = nx_protocol_websocket_upgrade(*module);
        if (!nx_websocket_valid(frames) || !nx_websocket_upgrade_valid(upgrade)) return unavailable();
        nx_websocket_upgrade_output output{};
        auto result = upgrade->service(websocket::sha1, fields.data(), count, {}, &output);
        std::unique_ptr<void, decltype(upgrade->release_output)> owner(output.owner, upgrade->release_output);
        if (result == 503) return unavailable();
        if (result != 101 || !output.header.data || !output.header.size || output.header.size > http::max_header_bytes)
            return malformed();
        return {true, authenticated, false, std::string(output.header.data, output.header.size), frames};
    }

    auto decode_ws_client_frame(websocket::Frames const& frames, std::span<char> in, bool fragmented,
                                WsDecodedFrame& out) noexcept -> WsDecodeStatus {
        if (in.empty()) return WsDecodeStatus::need_more;
        auto bytes = std::span(reinterpret_cast<std::uint8_t*>(in.data()), in.size());
        auto flags = NX_WEBSOCKET_ACCEPT_TEXT | (fragmented ? NX_WEBSOCKET_FRAGMENTED : 0u);
        nx_websocket_frame frame{};
        auto status = frames.inspect(bytes.data(), bytes.size(), flags, kMaxWsFrameBytes, &frame);
        if (status == 1) return WsDecodeStatus::need_more;
        if (status == -2 || frame.payload > kMaxWsFrameBytes) return WsDecodeStatus::too_large;
        if (status || !frame.prefix || frame.prefix > bytes.size() || frame.prefix > NX_WEBSOCKET_PREFIX || !frame.masked)
            return WsDecodeStatus::protocol_error;
        auto size = static_cast<std::size_t>(frame.payload);
        if (size > bytes.size() - frame.prefix) return WsDecodeStatus::need_more;
        auto payload = bytes.subspan(frame.prefix, size);
        if (size) frames.mask(payload.data(), payload.data(), size, frame.mask, 0);
        out = {frame.action, frame.opcode, frame.final != 0,
               {in.data() + frame.prefix, size}, frame.prefix + size};
        return WsDecodeStatus::frame;
    }

    auto queue_ws_frame(WsPeer& peer, std::uint8_t opcode, std::string_view data,
                        std::string_view prefix, std::string_view suffix) -> bool {
        std::array<std::uint8_t, NX_WEBSOCKET_PREFIX> header;
        auto size = prefix.size() + data.size() + suffix.size();
        auto header_size = peer.frames->prefix(opcode, size, nullptr, header.data());
        if (!header_size || header_size > header.size() ||
            (opcode != NX_WEBSOCKET_CLOSE && peer.max_out_bytes &&
             peer.out.size() - peer.out_offset + size + header_size > peer.max_out_bytes)) {
            peer.closing = true;
            return false;
        }
        peer.out.append(reinterpret_cast<char const*>(header.data()), header_size);
        peer.out.append(prefix).append(data).append(suffix);
        return true;
    }

    auto queue_ws_close(WsPeer& peer, std::uint16_t code, std::string_view reason) -> void {
        if (peer.closing) return;
        peer.closing = true;
        std::array<char, 2> status{static_cast<char>(code >> 8), static_cast<char>(code & 0xffu)};
        (void)queue_ws_frame(peer, NX_WEBSOCKET_CLOSE, reason.substr(0, 123), {status.data(), status.size()});
    }
}
