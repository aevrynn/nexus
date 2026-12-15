export module cli.svc_derp_support;
import std;
import boringssl;
import capy;
import corosio;
import crypto;
import encoding.base64;
import glaze;
import http.header;
import net.udp_socket;
import platform.ip_address;
import platform.os_fs;
import rulefile;
import tailscale.stun;
import tls.profiles;
import tls.corosio_client;
import tls.corosio_application;

export namespace cli::derp_detail {
    using Clock = std::chrono::steady_clock;

    inline auto lower_ascii(std::string_view s) -> std::string {
        std::string out(s);
        for (char& c : out) if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
        return out;
    }

    inline auto has_http_token_ci(std::string_view value, std::string_view wanted) noexcept -> bool {
        while (!value.empty()) {
            auto comma = value.find(',');
            auto part = http::trim_header_ows(comma == value.npos ? value : value.substr(0, comma));
            if (part.size() == wanted.size() && std::ranges::equal(part, wanted, [](char a, char b) noexcept {
                    return ((a >= 'A' && a <= 'Z') ? static_cast<char>(a - 'A' + 'a') : a) == b; })) return true;
            if (comma == value.npos) break;
            value.remove_prefix(comma + 1);
        }
        return false;
    }

    inline auto hex_nibble(char c) noexcept -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    }

    inline auto hex_encode(std::span<std::uint8_t const> bytes) -> std::string {
        static constexpr char kHex[] = "0123456789abcdef";
        std::string out;
        out.reserve(bytes.size() * 2);
        for (auto b : bytes) {
            out.push_back(kHex[b >> 4]);
            out.push_back(kHex[b & 0x0fu]);
        }
        return out;
    }

    inline auto hex_decode_32(std::string_view hex) noexcept -> std::optional<std::array<std::uint8_t, 32>> {
        if (hex.size() != 64) return std::nullopt;
        std::array<std::uint8_t, 32> out{};
        for (std::size_t i = 0; i < 32; ++i) {
            int hi = hex_nibble(hex[i * 2]), lo = hex_nibble(hex[i * 2 + 1]);
            if (hi < 0 || lo < 0) return std::nullopt;
            out[i] = static_cast<std::uint8_t>((hi << 4) | lo);
        }
        return out;
    }

    inline auto parse_derp_node_key(std::string_view text) noexcept -> std::optional<std::array<std::uint8_t, 32>> {
        if (text.starts_with("nodekey:")) text.remove_prefix(8);
        if (auto h = hex_decode_32(text)) return h;
        std::array<std::uint8_t, 32> out{};
        if (encoding::decode_base64_exact(text, out)) return out;
        return std::nullopt;
    }

    struct DerpKeyFileWire {
        std::string privateKey;
    };

    inline auto load_or_create_derp_key(std::string_view config_path)
        -> std::expected<crypto::X25519Private, std::string> {
        if (config_path.empty()) {
            auto gen = crypto::X25519Private::generate();
            if (!gen) return std::unexpected("failed to generate DERP server key");
            return std::move(*gen);
        }
        if (auto existing = rulefile::read_private_file(config_path); existing) {
            std::string_view view(existing->bytes().data(), existing->bytes().size());
            while (!view.empty() && (view.back() == '\n' || view.back() == '\r' || view.back() == ' '))
                view.remove_suffix(1);
            std::string key_str;
            struct WipeStr {
                std::string& s;
                ~WipeStr() {
                    if (!s.empty())
                        crypto::cleanse({reinterpret_cast<std::uint8_t*>(s.data()), s.size()});
                }
            } wipe_str{key_str};
            if (!view.empty() && view.front() == '{') {
                DerpKeyFileWire wire{};
                auto err = glaze::read<glaze::opts{.error_on_unknown_keys = false}>(wire, view);
                key_str = std::move(wire.privateKey);
                if (err) return std::unexpected("derp-server: malformed config-path JSON");
            } else {
                key_str.assign(view);
            }
            std::string_view kv(key_str);
            if (kv.starts_with("privkey:")) kv.remove_prefix(8);
            auto raw = hex_decode_32(kv);
            if (!raw) return std::unexpected("derp-server: invalid privateKey in config-path");
            struct WipeArr {
                std::array<std::uint8_t, 32>& a;
                ~WipeArr() { crypto::cleanse(a); }
            } wipe_arr{*raw};
            auto loaded = crypto::X25519Private::from_bytes(*raw);
            if (!loaded) return std::unexpected("derp-server: invalid X25519 private key in config-path");
            return std::move(*loaded);
        }
        std::array<std::uint8_t, 32> raw{};
        struct WipeArr {
            std::array<std::uint8_t, 32>& a;
            ~WipeArr() { crypto::cleanse(a); }
        } wipe_arr{raw};
        if (!crypto::random_bytes(raw)) return std::unexpected("derp-server: RNG failure generating server key");
        auto key = crypto::X25519Private::from_bytes(raw);
        if (!key) return std::unexpected("derp-server: invalid generated X25519 key");
        std::filesystem::path p(config_path);
        if (auto parent = p.parent_path(); !parent.empty()) {
            if (auto ok = platform::ensure_private_directory(parent); !ok)
                return std::unexpected("derp-server: cannot create config-path parent dir: " + ok.error());
        }
        std::string json = std::format("{{\"privateKey\":\"privkey:{}\"}}\n", hex_encode(raw));
        struct WipeStr {
            std::string& s;
            ~WipeStr() {
                if (!s.empty())
                    crypto::cleanse({reinterpret_cast<std::uint8_t*>(s.data()), s.size()});
            }
        } wipe_json{json};
        if (auto saved = rulefile::replace_file(config_path, json); !saved)
            return std::unexpected("derp-server: cannot persist config-path key: " + saved.error());
        return std::move(*key);
    }

    inline auto ws_accept(std::string_view key) -> std::optional<std::string> {
        constexpr std::string_view guid = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
        std::array<std::uint8_t, 16> decoded{};
        if (key.size() != 24 || !encoding::decode_base64_exact({key.data(), key.size()}, decoded)) return std::nullopt;
        std::string in;
        in.reserve(24 + guid.size());
        in.append(key);
        in.append(guid);
        std::array<std::uint8_t, 20> sha{};
        unsigned len = 0;
        if (!boringssl::EVP_Digest(in.data(), in.size(), sha.data(), &len, boringssl::EVP_sha1(), nullptr) || len != 20)
            return std::nullopt;
        return encoding::encode_base64(sha);
    }

    inline auto encode_ws_frame(std::uint8_t opcode, std::span<std::uint8_t const> payload) -> std::vector<std::uint8_t> {
        std::vector<std::uint8_t> out;
        out.reserve(10 + payload.size());
        out.push_back(static_cast<std::uint8_t>(0x80u | (opcode & 0x0fu)));
        if (payload.size() < 126) {
            out.push_back(static_cast<std::uint8_t>(payload.size()));
        } else if (payload.size() <= 65535) {
            out.push_back(126);
            out.push_back(static_cast<std::uint8_t>((payload.size() >> 8) & 0xff));
            out.push_back(static_cast<std::uint8_t>(payload.size() & 0xff));
        } else {
            out.push_back(127);
            for (int i = 7; i >= 0; --i) out.push_back(static_cast<std::uint8_t>((payload.size() >> (i * 8)) & 0xff));
        }
        out.insert(out.end(), payload.begin(), payload.end());
        return out;
    }

    struct DerpTransport {
        corosio::tcp_socket& sock;
        std::optional<tls::detail::ApplicationConnection<corosio::tcp_socket>> tls_app;
        std::optional<tls::detail::ApplicationStreamReader<corosio::tcp_socket>> tls_reader;

        auto read_some(std::span<std::uint8_t> dst, std::optional<Clock::time_point> deadline = {}) -> capy::task<std::size_t> {
            if (tls_reader) {
                for (;;) {
                    auto r = co_await tls_reader->read_some(dst, deadline);
                    if (!r || r->kind == tls::detail::AsyncStreamReadKind::eof) co_return 0;
                    if (r->kind == tls::detail::AsyncStreamReadKind::backpressure) {
                        if (!co_await tls_app->flush(deadline)) co_return 0;
                        continue;
                    }
                    if (r->kind == tls::detail::AsyncStreamReadKind::event) {
                        if (r->event->kind == tls::ApplicationEventKind::close_notify) co_return 0;
                        continue;
                    }
                    co_return r->size;
                }
            }
            if (deadline && Clock::now() >= *deadline) co_return 0;
            auto [ec, n] = deadline
                ? co_await corosio::timeout(sock.read_some(capy::mutable_buffer(dst.data(), dst.size())), *deadline)
                : co_await sock.read_some(capy::mutable_buffer(dst.data(), dst.size()));
            co_return ec ? 0 : n;
        }

        auto write_all(std::span<std::uint8_t const> data, std::optional<Clock::time_point> deadline = {}) -> capy::task<bool> {
            if (tls_app) co_return (co_await tls_app->send_all(data, deadline)).has_value();
            if (data.empty()) co_return true;
            if (deadline && Clock::now() >= *deadline) co_return false;
            auto [ec, n] = deadline
                ? co_await corosio::timeout(capy::write(sock, capy::const_buffer(data.data(), data.size())), *deadline)
                : co_await capy::write(sock, capy::const_buffer(data.data(), data.size()));
            co_return !ec && n == data.size();
        }
    };

    struct VerifyUrlParts {
        bool tls = false;
        std::string host;
        std::uint16_t port = 0;
        std::string target;
    };

    inline auto parse_verify_url(std::string_view url) -> std::optional<VerifyUrlParts> {
        VerifyUrlParts out{};
        if (url.starts_with("https://")) { out.tls = true; out.port = 443; url.remove_prefix(8); }
        else if (url.starts_with("http://")) { out.tls = false; out.port = 80; url.remove_prefix(7); }
        else return std::nullopt;
        auto slash = url.find('/');
        auto auth = slash == url.npos ? url : url.substr(0, slash);
        out.target = slash == url.npos ? std::string("/") : std::string(url.substr(slash));
        if (auth.empty()) return std::nullopt;
        if (auth.front() == '[') {
            auto rb = auth.find(']');
            if (rb == auth.npos || rb <= 1) return std::nullopt;
            out.host = std::string(auth.substr(1, rb - 1));
            if (rb + 1 < auth.size()) {
                if (auth[rb + 1] != ':') return std::nullopt;
                unsigned p = 0;
                auto ps = auth.substr(rb + 2);
                auto [e, ec] = std::from_chars(ps.data(), ps.data() + ps.size(), p);
                if (ec != std::errc{} || e != ps.data() + ps.size() || !p || p > 65535) return std::nullopt;
                out.port = static_cast<std::uint16_t>(p);
            }
        } else {
            auto colon = auth.rfind(':');
            if (colon != auth.npos) {
                out.host = std::string(auth.substr(0, colon));
                unsigned p = 0;
                auto ps = auth.substr(colon + 1);
                auto [e, ec] = std::from_chars(ps.data(), ps.data() + ps.size(), p);
                if (ec != std::errc{} || e != ps.data() + ps.size() || !p || p > 65535) return std::nullopt;
                out.port = static_cast<std::uint16_t>(p);
            } else {
                out.host = std::string(auth);
            }
        }
        return out.host.empty() ? std::nullopt : std::optional(std::move(out));
    }

    struct VerifyReplyWire {
        std::optional<bool> allow;
        std::optional<bool> Allow;
    };

    inline auto verify_derp_client_url(corosio::io_context& io, std::string_view url,
                                       std::array<std::uint8_t, 32> const& key, Clock::time_point deadline)
        -> capy::task<bool> {
        auto parsed = parse_verify_url(url);
        if (!parsed) co_return false;
        std::vector<corosio::endpoint> eps;
        if (auto ip = platform::parse_ip_address(parsed->host); ip) {
            if (ip->size == 4) {
                corosio::ipv4_address::bytes_type b{};
                std::copy_n(ip->bytes.begin(), 4, b.begin());
                eps.emplace_back(corosio::ipv4_address(b), parsed->port);
            } else {
                eps.emplace_back(corosio::ipv6_address(ip->bytes), parsed->port);
            }
        } else {
            corosio::resolver res(io);
            auto [ec, results] = co_await corosio::timeout(res.resolve(parsed->host, std::to_string(parsed->port)), deadline);
            if (ec) co_return false;
            for (auto const& e : results) eps.push_back(e);
        }
        if (eps.empty()) co_return false;

        corosio::tcp_socket sock(io);
        bool connected = false;
        for (auto const& ep : eps) {
            if (Clock::now() >= deadline) break;
            sock.close();
            if (sock.open(ep.address().family())) continue;
            auto [ec] = co_await corosio::timeout(sock.connect(ep), deadline);
            if (!ec) { connected = true; break; }
        }
        if (!connected) co_return false;

        DerpTransport tr{sock};
        if (parsed->tls) {
            constexpr std::array<std::string_view, 1> alpn{"http/1.1"};
            auto prof = tls::ClientProfile::load(parsed->host, {}, 0x001d, false, alpn);
            if (!prof) co_return false;
            auto now_ms = static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(
                Clock::now().time_since_epoch()).count());
            auto epoch = std::chrono::duration_cast<std::chrono::seconds>(
                std::chrono::system_clock::now().time_since_epoch()).count();
            auto hs = prof->handshake(now_ms, now_ms + 5000, epoch);
            if (!hs) co_return false;
            auto r = co_await tls::detail::corosio_handshake(sock, *hs);
            if (!r) co_return false;
            tr.tls_app.emplace(sock, std::move(r->records), std::move(r->unread));
            tr.tls_reader.emplace(*tr.tls_app);
        }

        std::string body = std::format("{{\"nodePublic\":\"nodekey:{}\"}}", hex_encode(key));
        std::string host_hdr = (parsed->host.contains(':') && !parsed->host.starts_with('['))
            ? std::format("[{}]:{}", parsed->host, parsed->port)
            : std::format("{}:{}", parsed->host, parsed->port);
        std::string req = std::format(
            "POST {} HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            parsed->target, host_hdr, body.size(), body);
        if (!co_await tr.write_all({reinterpret_cast<std::uint8_t const*>(req.data()), req.size()}, deadline))
            co_return false;

        std::string resp;
        std::array<std::uint8_t, 2048> buf{};
        bool truncated = false;
        while (Clock::now() < deadline) {
            auto n = co_await tr.read_some(buf, deadline);
            if (n == 0) break;
            if (resp.size() + n > 8192) { truncated = true; break; }
            resp.append(reinterpret_cast<char const*>(buf.data()), n);
        }
        if (truncated) co_return false;
        auto hdr = http::inspect_header(resp);
        if (hdr.status != http::HeaderStatus::complete) co_return false;
        if (!hdr.first.starts_with("HTTP/1.1 200") && !hdr.first.starts_with("HTTP/1.0 200")) co_return false;
        bool is_chunked = false;
        auto const hdr_block = std::string_view(resp).substr(0, hdr.consumed);
        std::size_t hpos = hdr_block.find("\r\n");
        while (hpos != std::string_view::npos && hpos + 2 < hdr_block.size()) {
            auto next = hdr_block.find("\r\n", hpos + 2);
            auto line = hdr_block.substr(hpos + 2, next == std::string_view::npos ? std::string_view::npos : next - (hpos + 2));
            if (line.empty()) break;
            if (auto colon = line.find(':'); colon != std::string_view::npos) {
                auto k = lower_ascii(http::trim_header_ows(line.substr(0, colon)));
                if (k == "transfer-encoding" && has_http_token_ci(line.substr(colon + 1), "chunked")) is_chunked = true;
            }
            hpos = next;
        }
        std::string decoded_body;
        std::string_view reply_body = std::string_view(resp).substr(hdr.consumed);
        if (is_chunked) {
            std::string_view rem = reply_body;
            bool finished = false;
            while (!rem.empty()) {
                auto crlf = rem.find("\r\n");
                if (crlf == std::string_view::npos) co_return false;
                auto sz_tok = http::trim_header_ows(rem.substr(0, crlf));
                if (auto semi = sz_tok.find(';'); semi != std::string_view::npos) sz_tok = http::trim_header_ows(sz_tok.substr(0, semi));
                if (sz_tok.empty()) co_return false;
                std::size_t chunk_len = 0;
                auto [end, ec] = std::from_chars(sz_tok.data(), sz_tok.data() + sz_tok.size(), chunk_len, 16);
                if (ec != std::errc{} || end != sz_tok.data() + sz_tok.size()) co_return false;
                rem.remove_prefix(crlf + 2);
                if (chunk_len == 0) { finished = true; break; }
                if (chunk_len > rem.size() || rem.size() - chunk_len < 2 || rem[chunk_len] != '\r' || rem[chunk_len + 1] != '\n') co_return false;
                decoded_body.append(rem.data(), chunk_len);
                rem.remove_prefix(chunk_len + 2);
            }
            if (!finished) co_return false;
            reply_body = decoded_body;
        }
        while (!reply_body.empty() && (reply_body.front() == ' ' || reply_body.front() == '\r' || reply_body.front() == '\n' || reply_body.front() == '\t'))
            reply_body.remove_prefix(1);
        if (!reply_body.empty()) {
            VerifyReplyWire wire{};
            if (glaze::read<glaze::opts{.error_on_unknown_keys = false}>(wire, reply_body)) co_return false;
            if (wire.allow && !*wire.allow) co_return false;
            if (wire.Allow && !*wire.Allow) co_return false;
            if (!wire.allow && !wire.Allow) co_return false;
        }
        co_return true;
    }

    inline auto run_derp_stun_loop(corosio::udp_socket& sock, std::atomic_bool const& stopping) -> capy::task<> {
        std::array<std::uint8_t, 1500> rx{};
        while (!stopping.load(std::memory_order_acquire)) {
            corosio::endpoint remote;
            auto [ec, n] = co_await sock.recv_from(capy::mutable_buffer(rx.data(), rx.size()), remote);
            if (ec) break;
            if (n < tailscale::stun::header_size) continue;
            auto tx = tailscale::stun::parse_rfc5389_binding_request(std::span(rx).first(n));
            if (!tx) continue;
            net::UdpEndpoint peer{};
            peer.port = remote.port();
            if (remote.address().is_v4()) {
                peer.family = 4;
                auto b = remote.address().to_v4().to_bytes();
                std::ranges::copy(b, peer.address.begin());
            } else {
                peer.family = 6;
                auto b = remote.address().to_v6().to_bytes();
                std::ranges::copy(b, peer.address.begin());
            }
            auto encoded = tailscale::stun::encode_response(*tx, peer);
            if (!encoded) continue;
            auto view = encoded->view();
            (void)co_await sock.send_to(capy::const_buffer(view.data(), view.size()), remote);
        }
    }
}
