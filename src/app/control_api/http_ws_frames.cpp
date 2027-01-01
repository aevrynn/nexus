// WebSocket frame encoding and in-place client frame decoding.
module control_api.http_ws;

import std;

namespace control_api::http_detail {
    auto ws_frame_header(std::uint8_t opcode, std::size_t size) -> std::string {
        std::string out;
        out.push_back(static_cast<char>(0x80u | (opcode & 0x0fu)));
        if (size < 126) {
            out.push_back(static_cast<char>(size));
        } else if (size <= 0xffffu) {
            out.push_back(static_cast<char>(126));
            out.push_back(static_cast<char>((size >> 8) & 0xffu));
            out.push_back(static_cast<char>(size & 0xffu));
        } else {
            out.push_back(static_cast<char>(127));
            std::uint64_t n = static_cast<std::uint64_t>(size);
            for (int shift = 56; shift >= 0; shift -= 8) out.push_back(static_cast<char>((n >> shift) & 0xffu));
        }
        return out;
    }

    auto encode_ws_frame(std::uint8_t opcode, std::string_view payload) -> std::string {
        auto out = ws_frame_header(opcode, payload.size());
        out.append(payload);
        return out;
    }

    auto encode_ws_close_frame(std::uint16_t code, std::string_view reason) -> std::string {
        if (reason.size() > 123) reason = reason.substr(0, 123);
        std::string body; body.reserve(2 + reason.size());
        body.push_back(static_cast<char>((code >> 8) & 0xffu));
        body.push_back(static_cast<char>(code & 0xffu));
        body.append(reason);
        return encode_ws_frame(0x8, body);
    }

    auto decode_ws_client_frame(std::span<char> in, WsDecodedFrame& out) noexcept -> WsDecodeStatus {
        if (in.size() < 2) return WsDecodeStatus::need_more;
        auto b0 = static_cast<std::uint8_t>(in[0]), b1 = static_cast<std::uint8_t>(in[1]);
        if ((b0 & 0x70u) != 0 || (b1 & 0x80u) == 0) return WsDecodeStatus::protocol_error;
        bool fin = (b0 & 0x80u) != 0;
        std::uint8_t op = b0 & 0x0fu;
        if (op != 0x0 && op != 0x1 && op != 0x2 && op != 0x8 && op != 0x9 && op != 0xA)
            return WsDecodeStatus::protocol_error;
        std::uint64_t len = b1 & 0x7fu;
        std::size_t hdr = 2;
        if (op >= 0x8 && (!fin || len >= 126)) return WsDecodeStatus::protocol_error;
        if (len == 126) {
            if (in.size() < 4) return WsDecodeStatus::need_more;
            len = (std::uint64_t{static_cast<std::uint8_t>(in[2])} << 8) | static_cast<std::uint8_t>(in[3]);
            hdr = 4;
        } else if (len == 127) {
            if (in.size() < 10) return WsDecodeStatus::need_more;
            if ((static_cast<std::uint8_t>(in[2]) & 0x80u) != 0) return WsDecodeStatus::protocol_error;
            len = 0;
            for (std::size_t i = 0; i < 8; ++i) len = (len << 8) | static_cast<std::uint8_t>(in[2 + i]);
            hdr = 10;
        }
        if (len > kMaxWsFrameBytes) return WsDecodeStatus::too_large;
        std::size_t total = hdr + 4 + static_cast<std::size_t>(len);
        if (in.size() < total) return WsDecodeStatus::need_more;
        auto mask = in.subspan(hdr, 4);
        auto payload = in.subspan(hdr + 4, static_cast<std::size_t>(len));
        for (std::size_t i = 0; i < payload.size(); ++i)
            payload[i] = static_cast<char>(static_cast<std::uint8_t>(payload[i]) ^
                                          static_cast<std::uint8_t>(mask[i & 3u]));
        out = {op, fin, {payload.data(), payload.size()}, total};
        return WsDecodeStatus::frame;
    }
}
