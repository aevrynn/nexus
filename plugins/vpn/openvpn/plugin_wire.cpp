module;
#include <nexus/protocol_keyed.h>
module plugin.openvpn.wire;
import std;

namespace ovpn {
    namespace {
        [[nodiscard]] auto trim_ascii_wire(std::string_view s) noexcept -> std::string_view {
            while (!s.empty() && (s.front() == ' ' || s.front() == '\t' || s.front() == '\r' || s.front() == '\n'))
                s.remove_prefix(1);
            while (!s.empty() && (s.back() == ' ' || s.back() == '\t' || s.back() == '\r' || s.back() == '\n'))
                s.remove_suffix(1);
            return s;
        }

        [[nodiscard]] auto valid_control_opcode(std::uint8_t raw) noexcept -> std::optional<Opcode> {
            switch (raw) {
            case 3: return Opcode::control_soft_reset_v1;
            case 4: return Opcode::control_v1;
            case 5: return Opcode::ack_v1;
            case 7: return Opcode::control_hard_reset_client_v2;
            case 8: return Opcode::control_hard_reset_server_v2;
            case 10: return Opcode::control_hard_reset_client_v3;
            case 11: return Opcode::control_wkc_v1;
            default: return std::nullopt;
            }
        }

        auto write_km_string(std::vector<std::uint8_t>& out, std::string_view s) -> std::expected<void, std::string> {
            if (s.empty()) { append_be(out, std::uint16_t{}); return {}; }
            if (s.size() > 65534) return std::unexpected("OpenVPN key-method2 string exceeds 65534 bytes");
            append_be(out, static_cast<std::uint16_t>(s.size() + 1));
            out.insert(out.end(), s.begin(), s.end());
            out.push_back(0);
            return {};
        }

        auto read_km_string(std::span<std::uint8_t const> wire, std::size_t& off) -> std::expected<std::string, std::string> {
            if (wire.size() - off < 2) return std::unexpected("truncated OpenVPN key-method2 string length");
            std::size_t n = read_be<std::uint16_t>(wire.subspan(off, 2));
            off += 2;
            if (wire.size() - off < n) return std::unexpected("truncated OpenVPN key-method2 string payload");
            std::string s(reinterpret_cast<char const*>(wire.data() + off), n);
            off += n;
            while (!s.empty() && s.back() == '\0') s.pop_back();
            return s;
        }

        [[nodiscard]] auto extract_options_cipher(std::string_view opts) noexcept -> std::optional<Cipher> {
            std::size_t pos = 0;
            while (pos < opts.size()) {
                auto comma = opts.find(',', pos);
                auto item = trim_ascii_wire(comma == std::string_view::npos ? opts.substr(pos) : opts.substr(pos, comma - pos));
                pos = comma == std::string_view::npos ? opts.size() : comma + 1;
                if (item.starts_with("cipher ")) {
                    return parse_cipher(trim_ascii_wire(item.substr(7)));
                }
            }
            return std::nullopt;
        }

        [[nodiscard]] auto has_ncp_v2(std::span<Cipher const> ciphers) noexcept -> bool {
            bool has128 = false, has256 = false;
            for (auto c : ciphers) {
                if (c == Cipher::aes_128_gcm) has128 = true;
                if (c == Cipher::aes_256_gcm) has256 = true;
            }
            return has128 && has256;
        }

        auto append_ciphers(std::string& out, std::span<Cipher const> list) -> void {
            for (std::size_t i = 0; i < list.size(); ++i) {
                if (i) out.push_back(':');
                out += cipher_name(list[i]);
            }
        }
    }

    auto ReplayWindow::check_and_accept(std::uint32_t packet_id) noexcept -> bool {
        if (packet_id == 0) return false;
        if (packet_id > highest_) {
            auto diff = packet_id - highest_;
            bitmap_ = (diff >= 64) ? 1ull : ((bitmap_ << diff) | 1ull);
            highest_ = packet_id;
            return true;
        }
        auto diff = highest_ - packet_id;
        if (diff >= 64) return false;
        auto mask = 1ull << diff;
        if ((bitmap_ & mask) != 0) return false;
        bitmap_ |= mask;
        return true;
    }

    auto encode_control_packet(ControlPacket const& pkt) -> std::expected<std::vector<std::uint8_t>, std::string> {
        if (!valid_control_opcode(std::to_underlying(pkt.opcode))) return std::unexpected("unsupported OpenVPN control opcode");
        if (pkt.key_id > 7) return std::unexpected("invalid OpenVPN key_id");
        if (pkt.acks.size() > 255) return std::unexpected("too many OpenVPN ACKs");
        if (pkt.opcode != Opcode::ack_v1 && !pkt.packet_id.has_value())
            return std::unexpected("control packet requires packet_id");
        std::vector<std::uint8_t> out;
        out.reserve(14 + pkt.acks.size() * 4 + (pkt.acks.empty() ? 0 : 8) + pkt.payload.size());
        out.push_back(static_cast<std::uint8_t>((static_cast<std::uint8_t>(pkt.opcode) << 3) | (pkt.key_id & 0x07)));
        append_be(out, pkt.session_id);
        out.push_back(static_cast<std::uint8_t>(pkt.acks.size()));
        for (auto ack : pkt.acks) append_be(out, ack);
        if (!pkt.acks.empty()) append_be(out, pkt.remote_session_id);
        if (pkt.opcode != Opcode::ack_v1) {
            append_be(out, *pkt.packet_id);
            out.insert(out.end(), pkt.payload.begin(), pkt.payload.end());
        }
        return out;
    }

    auto decode_control_packet(std::span<std::uint8_t const> wire) -> std::expected<ControlPacket, std::string> {
        if (wire.size() < 10) return std::unexpected("truncated OpenVPN packet");
        auto op = valid_control_opcode(static_cast<std::uint8_t>((wire[0] >> 3) & 0x1f));
        if (!op) return std::unexpected("unsupported OpenVPN control opcode");
        ControlPacket pkt{.opcode = *op, .key_id = static_cast<std::uint8_t>(wire[0] & 0x07), .session_id = read_be<std::uint64_t>(wire.subspan(1, 8))};
        std::size_t const ack_count = wire[9];
        std::size_t off = 10;
        if (wire.size() < off + ack_count * 4 + (ack_count > 0 ? 8 : 0))
            return std::unexpected("truncated OpenVPN ACK block");
        pkt.acks.reserve(ack_count);
        for (std::size_t i = 0; i < ack_count; ++i, off += 4) pkt.acks.push_back(read_be<std::uint32_t>(wire.subspan(off, 4)));
        if (ack_count > 0) { pkt.remote_session_id = read_be<std::uint64_t>(wire.subspan(off, 8)); off += 8; }
        if (*op == Opcode::ack_v1) {
            if (off != wire.size()) return std::unexpected("unexpected trailing bytes in ack_v1");
            return pkt;
        }
        if (wire.size() < off + 4) return std::unexpected("missing control message packet_id");
        pkt.packet_id = read_be<std::uint32_t>(wire.subspan(off, 4));
        pkt.payload.assign(wire.begin() + static_cast<std::ptrdiff_t>(off + 4), wire.end());
        return pkt;
    }

    auto encode_tcp_frame(std::span<std::uint8_t const> packet) -> std::expected<std::vector<std::uint8_t>, std::string> {
        if (packet.empty() || packet.size() > 65535) return std::unexpected("invalid OpenVPN TCP packet length");
        std::vector<std::uint8_t> out;
        out.reserve(2 + packet.size());
        append_be(out, static_cast<std::uint16_t>(packet.size()));
        out.insert(out.end(), packet.begin(), packet.end());
        return out;
    }

    auto decode_tcp_frame(std::span<std::uint8_t const> stream)
        -> std::expected<std::optional<Packet>, std::string> {
        if (stream.size() < 2) return std::nullopt;
        std::size_t len = read_be<std::uint16_t>(stream.first(2));
        if (len == 0) return std::unexpected("zero-length OpenVPN TCP frame");
        if (stream.size() - 2 < len) return std::nullopt;
        return stream.subspan(2, len);
    }

    auto encode_key_method2_client(KeyMethod2Client const& km) -> std::expected<std::vector<std::uint8_t>, std::string> {
        std::vector<std::uint8_t> out{0, 0, 0, 0, 2};
        out.reserve(129 + km.options.size() + km.username.size() + km.password.size() + km.peer_info.size());
        out.insert(out.end(), km.pre_master.begin(), km.pre_master.end());
        out.insert(out.end(), km.random1.begin(), km.random1.end());
        out.insert(out.end(), km.random2.begin(), km.random2.end());
        for (std::string_view s : {std::string_view(km.options), std::string_view(km.username),
                                   std::string_view(km.password), std::string_view(km.peer_info)}) {
            if (auto ok = write_km_string(out, s); !ok) { cleanse(out); return std::unexpected(ok.error()); }
        }
        return out;
    }

    auto decode_key_method2_client(Packet wire, std::size_t& consumed) -> std::expected<KeyMethod2Client, std::string> {
        if (wire.size() < 5 + 48 + 32 + 32) return std::unexpected("truncated OpenVPN key-method2 client packet");
        if ((wire[4] & 0x0fu) != 2) return std::unexpected("unsupported OpenVPN key method");
        KeyMethod2Client km;
        std::size_t off = 5;
        std::copy_n(wire.begin() + off, 48, km.pre_master.begin()); off += 48;
        std::copy_n(wire.begin() + off, 32, km.random1.begin()); off += 32;
        std::copy_n(wire.begin() + off, 32, km.random2.begin()); off += 32;
        for (auto* dst : {&km.options, &km.username, &km.password, &km.peer_info}) {
            auto s = read_km_string(wire, off);
            if (!s) return std::unexpected(s.error());
            *dst = std::move(*s);
        }
        consumed = off;
        return km;
    }

    auto encode_key_method2_server(KeyMethod2Server const& km) -> std::expected<std::vector<std::uint8_t>, std::string> {
        std::vector<std::uint8_t> out{0, 0, 0, 0, 2};
        out.insert(out.end(), km.random1.begin(), km.random1.end());
        out.insert(out.end(), km.random2.begin(), km.random2.end());
        if (auto ok = write_km_string(out, km.options); !ok) return std::unexpected(ok.error());
        append_be(out, std::uint16_t{});
        append_be(out, std::uint16_t{});
        if (!km.peer_info.empty()) {
            if (auto ok = write_km_string(out, km.peer_info); !ok) return std::unexpected(ok.error());
        }
        return out;
    }

    auto decode_key_method2_server(std::span<std::uint8_t const> wire, std::size_t* consumed) -> std::expected<KeyMethod2Server, std::string> {
        if (wire.size() < 5 + 32 + 32) return std::unexpected("truncated OpenVPN key-method2 server packet");
        if ((wire[4] & 0x0fu) != 2) return std::unexpected("unsupported OpenVPN key method");
        KeyMethod2Server km;
        std::size_t off = 5;
        std::copy_n(wire.begin() + off, 32, km.random1.begin()); off += 32;
        std::copy_n(wire.begin() + off, 32, km.random2.begin()); off += 32;
        auto opts = read_km_string(wire, off);
        if (!opts) return std::unexpected(opts.error());
        km.options = std::move(*opts);
        std::string unused_u, unused_p;
        for (auto* dst : {&unused_u, &unused_p, &km.peer_info}) {
            if (off == wire.size()) break;
            auto const rem = std::string_view(reinterpret_cast<char const*>(wire.data() + off), wire.size() - off);
            if (rem.starts_with("PUSH_REPLY") || rem.starts_with("AUTH_FAILED") ||
                rem.starts_with("AUTH_PENDING") || rem.starts_with("RESTART") || rem.starts_with("HALT")) break;
            auto saved = off;
            auto s = read_km_string(wire, off);
            if (!s) { off = saved; break; }
            *dst = std::move(*s);
        }
        if (consumed) *consumed = off;
        return km;
    }

    auto derive_key_method2_keys(Services const& api,
        std::span<std::uint8_t const, 48> pre_master,
        std::span<std::uint8_t const, 32> client_random1, std::span<std::uint8_t const, 32> server_random1,
        std::span<std::uint8_t const, 32> client_random2, std::span<std::uint8_t const, 32> server_random2,
        std::uint64_t client_session_id, std::uint64_t server_session_id, bool server_role)
        -> std::expected<KeyMaterial, std::string> {
        // Key method 2 uses the TLS 1.0 PRF even inside a TLS 1.3 control channel.
        std::array<std::uint8_t, 64> first;
        std::array<std::uint8_t, 80> second;
        std::ranges::copy(client_random1, first.begin());
        std::ranges::copy(server_random1, first.begin() + 32);
        std::ranges::copy(client_random2, second.begin());
        std::ranges::copy(server_random2, second.begin() + 32);
        write_be(std::span(second).last<16>(), client_session_id);
        write_be(std::span(second).last<8>(), server_session_id);
        std::array<std::uint8_t, 48> master;
        std::array<std::uint8_t, 256> keys;
        Wipe w1{master}, w2{keys};
        if (api.tls10_prf(view(pre_master), view(bytes("OpenVPN master secret")), view(first), master.data(), master.size()) ||
            api.tls10_prf(view(master), view(bytes("OpenVPN key expansion")), view(second), keys.data(), keys.size()))
            return std::unexpected("OpenVPN key expansion failed");
        KeyMaterial material;
        auto tx = keys.begin() + (server_role ? 128 : 0);
        auto rx = keys.begin() + (server_role ? 0 : 128);
        std::copy_n(tx, 32, material.tx_key.begin());
        std::copy_n(rx, 32, material.rx_key.begin());
        std::copy_n(tx + 64, 8, material.tx_iv.begin());
        std::copy_n(rx + 64, 8, material.rx_iv.begin());
        return material;
    }

    auto format_iv_ciphers(std::span<Cipher const> ciphers) -> std::string {
        static constexpr std::array defaults{Cipher::aes_256_gcm, Cipher::aes_128_gcm, Cipher::chacha20_poly1305};
        auto list = ciphers.empty() ? std::span<Cipher const>(defaults) : ciphers;
        std::string out;
        append_ciphers(out, list);
        return out;
    }

    auto parse_peer_info_ciphers(std::string_view peer_info) -> std::pair<std::vector<Cipher>, bool> {
        std::vector<Cipher> out;
        bool has_iv_ciphers = false;
        int ncp_ver = 0;
        std::size_t pos = 0;
        while (pos < peer_info.size()) {
            auto nl = peer_info.find('\n', pos);
            auto line = trim_ascii_wire(nl == std::string_view::npos ? peer_info.substr(pos) : peer_info.substr(pos, nl - pos));
            pos = nl == std::string_view::npos ? peer_info.size() : nl + 1;
            if (line.starts_with("IV_CIPHERS=")) {
                has_iv_ciphers = true;
                auto val = line.substr(11);
                std::size_t cpos = 0;
                while (cpos < val.size()) {
                    auto colon = val.find(':', cpos);
                    auto tok = trim_ascii_wire(colon == std::string_view::npos ? val.substr(cpos) : val.substr(cpos, colon - cpos));
                    cpos = colon == std::string_view::npos ? val.size() : colon + 1;
                    if (auto c = parse_cipher(tok)) {
                        if (!std::ranges::contains(out, *c)) out.push_back(*c);
                    }
                }
            } else if (line.starts_with("IV_NCP=")) {
                auto val = trim_ascii_wire(line.substr(7));
                int v = 0;
                auto [end, ec] = std::from_chars(val.data(), val.data() + val.size(), v);
                if (ec == std::errc{} && end == val.data() + val.size()) ncp_ver = v;
            }
        }
        if (has_iv_ciphers) return {std::move(out), true};
        if (ncp_ver >= 2) return {{Cipher::aes_256_gcm, Cipher::aes_128_gcm}, true};
        return {{}, false};
    }

    auto negotiate_cipher(std::span<Cipher const> local_ciphers,
                          std::string_view peer_info,
                          std::string_view peer_options) -> std::expected<Cipher, std::string> {
        static constexpr std::array defaults{Cipher::aes_256_gcm, Cipher::aes_128_gcm, Cipher::chacha20_poly1305};
        auto allowed = local_ciphers.empty() ? std::span<Cipher const>(defaults) : local_ciphers;
        auto [peer_ciphers, peer_listed] = parse_peer_info_ciphers(peer_info);
        if (peer_listed) {
            for (auto lc : allowed) {
                if (std::ranges::contains(peer_ciphers, lc)) return lc;
            }
            return std::unexpected("no shared AEAD data cipher in IV_CIPHERS");
        }
        if (auto opt_c = extract_options_cipher(peer_options)) {
            if (std::ranges::contains(allowed, *opt_c)) return *opt_c;
        }
        return std::unexpected("peer does not advertise a supported AEAD cipher");
    }

    auto validate_pushed_cipher(std::span<Cipher const> allowed_ciphers, Cipher pushed) noexcept -> bool {
        if (allowed_ciphers.empty()) return true;
        return std::ranges::contains(allowed_ciphers, pushed);
    }

    auto build_client_peer_info(std::span<Cipher const> ciphers, std::uint16_t mtu, bool request_push) -> std::string {
        static constexpr std::array defaults{Cipher::aes_256_gcm, Cipher::aes_128_gcm, Cipher::chacha20_poly1305};
        auto list = ciphers.empty() ? std::span<Cipher const>(defaults) : ciphers;
        // IV_PROTO bits: DATA_V2 (1<<1) | REQUEST_PUSH (1<<2) | AUTH_PENDING_KW (1<<4) | CC_EXIT_NOTIFY (1<<7) | AUTH_FAIL_TEMP (1<<8)
        std::uint32_t iv_proto = (1u << 1) | (1u << 7);
        if (request_push) iv_proto |= (1u << 2) | (1u << 4) | (1u << 8);
        else iv_proto |= (1u << 5); // NCP_P2P
        std::string out;
        out.reserve(128);
        out += "IV_VER=2.6.14\nIV_PLAT=linux\n";
        if (has_ncp_v2(list)) out += "IV_NCP=2\n";
        out += "IV_CIPHERS=";
        append_ciphers(out, list);
        append_decimal(out, "\nIV_PROTO=", iv_proto);
        if (request_push && mtu > 0) append_decimal(out, "\nIV_MTU=", mtu);
        out += "\nIV_TCPNL=1\n";
        return out;
    }

    auto build_server_peer_info(std::span<Cipher const> ciphers) -> std::string {
        static constexpr std::array defaults{Cipher::aes_256_gcm, Cipher::aes_128_gcm, Cipher::chacha20_poly1305};
        auto list = ciphers.empty() ? std::span<Cipher const>(defaults) : ciphers;
        std::uint32_t iv_proto = (1u << 1) | (1u << 7);
        std::string out;
        out.reserve(80);
        append_decimal(out, "IV_PROTO=", iv_proto);
        if (has_ncp_v2(list)) out += "\nIV_NCP=2";
        out += "\nIV_CIPHERS=";
        append_ciphers(out, list);
        out += '\n';
        return out;
    }

    auto build_options_string(Transport transport, Cipher cipher, std::uint16_t tun_mtu,
                              bool server_role, bool tls_auth_enabled) -> std::string {
        std::uint16_t mtu = tun_mtu == 0 ? 1500u : tun_mtu;
        std::string_view proto = transport == Transport::tcp
            ? (server_role ? "TCPv4_SERVER" : "TCPv4_CLIENT")
            : "UDPv4";
        std::string out;
        out.reserve(144);
        append_decimal(out, "V4,dev-type tun,link-mtu ", static_cast<unsigned>(mtu) + 50u);
        append_decimal(out, ",tun-mtu ", mtu);
        out.append(",proto ").append(proto).append(",cipher ").append(cipher_name(cipher));
        append_decimal(out, ",keysize ", cipher_key_bits(cipher));
        if (tls_auth_enabled) out += ",tls-auth";
        out += ",key-method 2,";
        out += server_role ? "tls-server" : "tls-client";
        return out;
    }

    auto encode_control_message(std::string_view msg) -> std::vector<std::uint8_t> {
        std::vector<std::uint8_t> out;
        out.reserve(msg.size() + 1);
        out.insert(out.end(), msg.begin(), msg.end());
        out.push_back(0);
        return out;
    }
}
