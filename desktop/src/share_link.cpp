module desktop.share_link;

import std;
import provider.types;

namespace desktop {
    namespace {
        auto hex_val(char c) noexcept -> int {
            if (c >= '0' && c <= '9') return c - '0';
            if (c >= 'a' && c <= 'f') return c - 'a' + 10;
            if (c >= 'A' && c <= 'F') return c - 'A' + 10;
            return -1;
        }

        auto percent_decode(std::string_view in) -> std::string {
            std::string out;
            out.reserve(in.size());
            for (std::size_t i = 0; i < in.size(); ++i) {
                if (in[i] == '%' && i + 2 < in.size()) {
                    int hi = hex_val(in[i + 1]);
                    int lo = hex_val(in[i + 2]);
                    if (hi >= 0 && lo >= 0) {
                        out.push_back(static_cast<char>((hi << 4) | lo));
                        i += 2;
                        continue;
                    }
                }
                out.push_back(in[i]);
            }
            return out;
        }

        auto base64_decode(std::string_view in) -> std::optional<std::string> {
            static constexpr std::string_view kTable =
                "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
            std::string out;
            std::uint32_t acc = 0;
            int bits = 0;
            for (char ch : in) {
                if (ch == '=' || ch == ' ' || ch == '\r' || ch == '\n') continue;
                char mapped = ch == '-' ? '+' : (ch == '_' ? '/' : ch);
                auto pos = kTable.find(mapped);
                if (pos == std::string_view::npos) return std::nullopt;
                acc = (acc << 6) | static_cast<std::uint32_t>(pos);
                bits += 6;
                if (bits >= 8) {
                    bits -= 8;
                    out.push_back(static_cast<char>((acc >> bits) & 0xffu));
                }
            }
            return out;
        }

        auto filter_tag_chars(std::string_view raw) -> std::string {
            std::string out;
            for (unsigned char c : raw) {
                if (std::isalnum(c) || c == '-' || c == '_') out.push_back(static_cast<char>(c));
                else if (c == ' ' || c == '.' || c == '+') out.push_back('-');
            }
            while (!out.empty() && out.front() == '-') out.erase(out.begin());
            if (out.size() > 48) out.resize(48);
            return out;
        }

        auto sanitize_tag(std::string_view raw, std::string_view fallback) -> std::string {
            if (auto out = filter_tag_chars(raw); !out.empty()) return out;
            if (auto fb = filter_tag_chars(fallback); !fb.empty()) return fb;
            return "node";
        }

        auto split_host_port(std::string_view hostport)
            -> std::expected<std::pair<std::string, std::uint16_t>, std::string> {
            bool bracketed = hostport.starts_with('[');
            std::string_view host, port_str;
            if (bracketed) {
                auto end = hostport.find(']');
                if (end == std::string_view::npos || end + 2 > hostport.size() || hostport[end + 1] != ':')
                    return std::unexpected("invalid IPv6 host:port");
                host = hostport.substr(1, end - 1);
                port_str = hostport.substr(end + 2);
            } else {
                auto colon = hostport.rfind(':');
                if (colon == std::string_view::npos) return std::unexpected("missing port");
                host = hostport.substr(0, colon);
                port_str = hostport.substr(colon + 1);
            }
            if (host.empty() || host.size() > 253) return std::unexpected("invalid server host");
            for (unsigned char c : host) {
                bool valid = std::isalnum(c) || c == '.' || c == '-' || c == '_' || (bracketed && (c == ':' || c == '%'));
                if (!valid) return std::unexpected("invalid character in server host");
            }
            std::uint16_t port = 0;
            auto [ptr, ec] = std::from_chars(port_str.data(), port_str.data() + port_str.size(), port);
            if (ec != std::errc{} || ptr != port_str.data() + port_str.size() || port == 0)
                return std::unexpected("invalid server port");
            return std::pair{std::string(host), port};
        }

        auto lower_ascii(std::string_view sv) -> std::string {
            std::string out;
            out.reserve(sv.size());
            for (unsigned char c : sv) out.push_back(static_cast<char>(std::tolower(c)));
            return out;
        }

        auto is_truthy(std::string_view v) -> bool {
            auto l = lower_ascii(v);
            return l == "1" || l == "true" || l == "yes";
        }

        auto is_ss2022_method(std::string_view m) noexcept -> bool {
            return m == "2022-blake3-aes-128-gcm" || m == "2022-blake3-aes-256-gcm" ||
                   m == "2022-blake3-chacha20-poly1305";
        }

        using Query = std::vector<std::pair<std::string, std::string>>;

        auto parse_query(std::string_view query) -> Query {
            Query kv;
            while (!query.empty()) {
                auto amp = query.find('&');
                auto pair = amp == std::string_view::npos ? query : query.substr(0, amp);
                auto eq = pair.find('=');
                auto key = lower_ascii(percent_decode(pair.substr(0, eq)));
                if (eq != std::string_view::npos)
                    kv.emplace_back(std::move(key), percent_decode(pair.substr(eq + 1)));
                else if (provider::GrpcImport::multi_key(key))
                    kv.emplace_back(std::move(key), std::string{});
                if (amp == std::string_view::npos) break;
                query.remove_prefix(amp + 1);
            }
            return kv;
        }
    }

    auto parse_share_link(std::string_view uri) -> std::expected<ParsedOutbound, std::string> {
        while (!uri.empty() && std::isspace(static_cast<unsigned char>(uri.front()))) uri.remove_prefix(1);
        while (!uri.empty() && std::isspace(static_cast<unsigned char>(uri.back()))) uri.remove_suffix(1);
        auto sep = uri.find("://");
        if (sep == std::string_view::npos) return std::unexpected("missing URI scheme");

        auto scheme_str = uri.substr(0, sep);
        auto rest = uri.substr(sep + 3);
        ParsedOutbound out{};
        if (scheme_str == "vless") out.scheme = OutboundScheme::vless;
        else if (scheme_str == "trojan") out.scheme = OutboundScheme::trojan;
        else if (scheme_str == "anytls") out.scheme = OutboundScheme::anytls;
        else if (scheme_str == "hy2" || scheme_str == "hysteria2") out.scheme = OutboundScheme::hysteria2;
        else if (scheme_str == "tuic") out.scheme = OutboundScheme::tuic;
        else if (scheme_str == "snell") { out.scheme = OutboundScheme::snell; out.tls_enabled = false; }
        else if (scheme_str == "ss") { out.scheme = OutboundScheme::shadowsocks; out.tls_enabled = false; }
        else if (scheme_str == "shadowtls" || scheme_str == "stls") out.scheme = OutboundScheme::shadowtls;
        else if (scheme_str == "ssh") { out.scheme = OutboundScheme::ssh; out.tls_enabled = false; }
        else if (scheme_str == "tor") { out.scheme = OutboundScheme::tor; out.tls_enabled = false; }
        else if (scheme_str == "naive+https" || scheme_str == "naive+h2") {
            out.scheme = OutboundScheme::naive;
            out.protocol = "h2";
        } else if (scheme_str == "naive+quic" || scheme_str == "naive+h3") {
            out.scheme = OutboundScheme::naive;
            out.protocol = "h3";
        } else if (scheme_str == "https") {
            out.scheme = OutboundScheme::http_connect;
        } else return std::unexpected("unsupported URI scheme");

        std::string fragment;
        if (auto hash = rest.find('#'); hash != std::string_view::npos) {
            fragment = percent_decode(rest.substr(hash + 1));
            rest = rest.substr(0, hash);
        }
        Query query;
        if (auto q = rest.find('?'); q != std::string_view::npos) {
            query = parse_query(rest.substr(q + 1));
            rest = rest.substr(0, q);
        }

        // Strip /path before finding '@' for non-SS URIs (SS SIP002 Base64 userinfo may contain '/').
        if (out.scheme != OutboundScheme::shadowsocks) {
            if (auto slash = rest.find('/'); slash != std::string_view::npos) rest = rest.substr(0, slash);
        }
        auto at = rest.rfind('@');
        bool const allow_anonymous =
            out.scheme == OutboundScheme::http_connect || out.scheme == OutboundScheme::tor;
        if (at == std::string_view::npos && !allow_anonymous)
            return std::unexpected("missing userinfo@host:port");
        std::string userinfo = at != std::string_view::npos ? percent_decode(rest.substr(0, at)) : std::string{};
        auto hostport = at != std::string_view::npos ? rest.substr(at + 1) : rest;
        if (auto slash = hostport.find('/'); slash != std::string_view::npos) hostport = hostport.substr(0, slash);
        if (hostport.empty() && out.scheme == OutboundScheme::tor) {
            out.host = "127.0.0.1";
            out.port = 9050;
        } else {
            auto hp = split_host_port(hostport);
            if (!hp) return std::unexpected(hp.error());
            out.host = std::move(hp->first);
            out.port = hp->second;
        }
        out.tag = sanitize_tag(fragment, std::format("{}-{}", scheme_str, out.host));

        if (out.scheme == OutboundScheme::shadowsocks) {
            auto decoded = userinfo.contains(':') ? std::optional(userinfo) : base64_decode(userinfo);
            if (!decoded) return std::unexpected("invalid ss:// base64 userinfo");
            auto colon = decoded->find(':');
            if (colon == std::string::npos || colon == 0 || colon + 1 >= decoded->size())
                return std::unexpected("invalid ss:// method:password");
            auto method = lower_ascii(decoded->substr(0, colon));
            if (!is_ss2022_method(method))
                return std::unexpected("unsupported Shadowsocks cipher (expected SS-2022)");
            out.method = std::move(method);
            out.secret = decoded->substr(colon + 1);
            out.tls_enabled = false;
            return out;
        }

        if (userinfo.empty() && !allow_anonymous)
            return std::unexpected("empty credential in share link");
        if (out.scheme == OutboundScheme::tuic || out.scheme == OutboundScheme::naive) {
            if (auto colon = userinfo.find(':'); colon != std::string::npos) {
                out.username = userinfo.substr(0, colon);
                out.secret = userinfo.substr(colon + 1);
                if (out.username.empty() || out.secret.empty())
                    return std::unexpected("invalid user:password credential");
            } else if (out.scheme == OutboundScheme::naive) {
                return std::unexpected("naive:// requires user:password");
            } else {
                out.secret = std::move(userinfo);
            }
        } else if (out.scheme == OutboundScheme::ssh || out.scheme == OutboundScheme::http_connect) {
            if (!userinfo.empty()) {
                if (auto colon = userinfo.find(':'); colon != std::string::npos) {
                    out.username = userinfo.substr(0, colon);
                    out.secret = userinfo.substr(colon + 1);
                } else {
                    out.username = std::move(userinfo);
                }
                if (out.scheme == OutboundScheme::ssh && out.username.empty())
                    return std::unexpected("invalid ssh:// username");
            }
        } else {
            out.secret = std::move(userinfo);
        }
        auto qget = [&](std::initializer_list<char const*> keys) -> std::string {
            for (auto* k : keys) {
                for (auto const& [name, value] : query | std::views::reverse) {
                    if (name != k) continue;
                    if (!value.empty()) return value;
                    break;
                }
            }
            return {};
        };
        bool const non_tls_scheme =
            out.scheme == OutboundScheme::snell || out.scheme == OutboundScheme::ssh || out.scheme == OutboundScheme::tor;
        bool const inherent_tls =
            out.scheme == OutboundScheme::trojan || out.scheme == OutboundScheme::anytls ||
            out.scheme == OutboundScheme::hysteria2 || out.scheme == OutboundScheme::tuic ||
            out.scheme == OutboundScheme::naive || out.scheme == OutboundScheme::shadowtls;
        auto sec = lower_ascii(qget({"security"}));
        if (non_tls_scheme) {
            out.tls_enabled = false;
        } else if (sec == "none" && !inherent_tls) {
            out.tls_enabled = false;
        } else if (sec == "tls" || sec == "reality" || is_truthy(qget({"tls"}))) {
            out.tls_enabled = true;
        }
        out.sni = out.tls_enabled ? qget({"sni", "peer"}) : std::string{};
        if (out.tls_enabled && out.sni.empty()) out.sni = out.host;
        out.fingerprint = out.tls_enabled ? qget({"fp"}) : std::string{};
        if (out.scheme == OutboundScheme::ssh) {
            out.ssh_host_key_sha256 = qget({"host-key-sha256", "host_key_sha256"});
        } else {
            out.certificate_sha256 = qget({
                "certificate-sha256", "certificate_sha256", "certificate-public-key-sha256",
                "certificate_public_key_sha256", "pinsha256", "pcs"
            });
        }
        out.flow = qget({"flow"});
        auto enc = qget({"encryption"});
        if (!enc.empty() && lower_ascii(enc) != "none") out.vless_encryption = std::move(enc);
        out.reality_public_key = out.tls_enabled ? qget({"pbk"}) : std::string{};
        out.reality_short_id = out.tls_enabled ? qget({"sid"}) : std::string{};
        out.reality_mldsa65_verify = out.tls_enabled ? qget({"pqv", "mldsa65verify", "mldsa65-verify", "mldsa65_verify"}) : std::string{};
        out.finalmask_type = qget({"finalmask", "finalmask-type", "finalmask_type", "fm"});
        out.finalmask_param = qget({"finalmask-param", "finalmask_param", "fm-param", "fm_param"});
        if (provider::GrpcImport::is_grpc(query)) {
            provider::GrpcImport grpc;
            if (auto ok = grpc.accept(query); !ok) return std::unexpected(std::move(ok.error()));
            out.transport = "grpc";
            out.path = std::move(grpc.service_name);
        } else {
            auto raw_t = lower_ascii(qget({"type"}));
            if (raw_t == "ws") out.transport = "websocket";
            else if (raw_t == "splithttp") out.transport = "xhttp";
            else out.transport = std::move(raw_t);
            out.path = qget({"path", "servicename", "service-name"});
            out.xhttp_mode = qget({"mode"});
        }
        out.host_header = qget({"host", "authority"});
        if (out.scheme == OutboundScheme::snell) {
            auto ver = qget({"version", "v"});
            if (ver.empty() || ver == "4") out.snell_version = 4;
            else if (ver == "6") out.snell_version = 6;
            else return std::unexpected("unsupported Snell version (expected 4 or 6)");
            out.snell_mode = qget({"mode"});
            out.snell_userkey = qget({"userkey", "user-key", "user_key"});
            out.obfs = qget({"obfs", "obfs-mode", "obfs_mode"});
            out.obfs_host = qget({"obfs-host", "obfs_host"});
        }
        if (out.scheme == OutboundScheme::shadowtls) {
            auto st = qget({"strict-tls13", "strict_tls13"});
            if (st == "0" || st == "false" || st == "off") out.strict_tls13 = false;
        }
        if (out.scheme == OutboundScheme::ssh) {
            out.method = qget({"cipher"});
            // Reject untrusted filesystem private-key-file paths embedded in ssh:// share links.
            out.private_key_file.clear();
        }
        if (out.scheme == OutboundScheme::naive) {
            auto pad = qget({"padding"});
            if (pad == "0" || pad == "false" || pad == "off") out.padding = false;
        }
        if (out.scheme == OutboundScheme::http_connect) {
            auto hv = qget({"http-version", "ver"});
            auto h3v = qget({"h3"});
            auto h2v = qget({"h2"});
            auto udpv = qget({"udp"});
            if (hv == "h3" || hv == "3" || h3v == "1" || h3v == "true") out.http_version = "h3";
            else if (hv == "h2" || hv == "2" || h2v == "1" || h2v == "true") out.http_version = "h2";
            else if (hv == "h1" || hv == "1.1") out.http_version = "h1";
            else out.http_version = "auto";
            out.udp = (udpv == "1" || udpv == "true") && out.http_version == "h3";
        }
        if (out.scheme == OutboundScheme::tuic) {
            out.congestion_control = qget({"congestion_control", "congestion-control", "cc"});
            out.udp_relay_mode = qget({"udp_relay_mode", "udp-relay-mode"});
        }
        return out;
    }

}
