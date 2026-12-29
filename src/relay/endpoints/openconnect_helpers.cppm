// OpenConnect TLS connector adapters and secret/credential loader.
export module relay:openconnect_helpers;
import std;
import net.udp_socket;
import config;
import platform.ip_address;
import :raw_l3_host;
import crypto;
import encoding.hex;
import rulefile;
import tls.profiles;
import tls.fingerprint;
import tls.byte_stream;
import tls.connector;
import openconnect.types;
import openconnect.auth;
import capy;
import corosio;
import relay.endpoints.openconnect_otp;
import relay.endpoints.vpn_dns_registry;
import :types;
import :tunnel_facade;
import :route_interface;
import :session_interface;
import :internal_decls;
import :tls_dial;
import :openconnect_dtls;

export namespace relay::oc_detail {
    inline auto extract_cstp_split_routes(std::string_view raw_hdrs, endpoints::RawRouteHints& hints) -> void {
        auto trim = [](std::string_view s) {
            while (!s.empty() && (s.front() == ' ' || s.front() == '\t')) s.remove_prefix(1);
            while (!s.empty() && (s.back() == ' ' || s.back() == '\t' || s.back() == '\r')) s.remove_suffix(1);
            return s;
        };
        auto ieq = [](std::string_view a, std::string_view b) noexcept {
            return a.size() == b.size() && std::ranges::equal(a, b, [](unsigned char x, unsigned char y) {
                return (x >= 'A' && x <= 'Z' ? x + 32 : x) == (y >= 'A' && y <= 'Z' ? y + 32 : y);
            });
        };
        auto parse_net_mask = [&](std::string_view val) -> std::string {
            val = trim(val);
            auto slash = val.find('/');
            if (slash == val.npos) return {};
            auto addr = platform::parse_ip_address(val.substr(0, slash));
            if (!addr) return {};
            auto tail = trim(val.substr(slash + 1));
            std::uint8_t pfx = 0;
            if (auto m = platform::parse_ip_address(tail); m && addr->size == 4 && m->size == 4) {
                auto prefix = raw_l3_detail::prefix_from_netmask(m->view());
                if (!prefix) return {};
                pfx = *prefix;
            } else {
                unsigned p = 0;
                auto [end, ec] = std::from_chars(tail.data(), tail.data() + tail.size(), p);
                std::uint8_t const max_p = addr->size == 4 ? 32u : 128u;
                if (ec != std::errc{} || end != tail.data() + tail.size() || p > max_p) return {};
                pfx = static_cast<std::uint8_t>(p);
            }
            auto masked = addr->bytes;
            std::size_t const total_bytes = addr->size;
            std::size_t const keep_full = pfx / 8u;
            std::size_t const rem_bits = pfx % 8u;
            if (keep_full < total_bytes) {
                if (rem_bits) masked[keep_full] &= static_cast<std::uint8_t>(0xffu << (8u - rem_bits));
                for (std::size_t i = keep_full + (rem_bits ? 1u : 0u); i < total_bytes; ++i) masked[i] = 0;
            }
            return raw_l3_detail::cidr(std::span(masked).first(total_bytes), pfx);
        };
        std::size_t pos = 0;
        while (pos < raw_hdrs.size()) {
            auto nl = raw_hdrs.find('\n', pos);
            auto line = raw_hdrs.substr(pos, nl == raw_hdrs.npos ? raw_hdrs.size() - pos : nl - pos);
            pos = nl == raw_hdrs.npos ? raw_hdrs.size() : nl + 1;
            auto col = line.find(':');
            if (col == line.npos) continue;
            auto k = trim(line.substr(0, col));
            auto v = trim(line.substr(col + 1));
            if (ieq(k, "x-cstp-split-include") || ieq(k, "x-cstp-split-include-ip6") || ieq(k, "x-cstp-split-include-ipv6")) {
                if (auto cidr = parse_net_mask(v); !cidr.empty())
                    hints.include.push_back(std::move(cidr));
            } else if (ieq(k, "x-cstp-split-exclude") || ieq(k, "x-cstp-split-exclude-ip6") || ieq(k, "x-cstp-split-exclude-ipv6")) {
                if (auto cidr = parse_net_mask(v); !cidr.empty()) hints.exclude.push_back(std::move(cidr));
            }
        }
    }

    struct StrWipe {
        std::string& s;
        ~StrWipe() {
            if (!s.empty()) {
                crypto::cleanse(std::span<std::uint8_t>(
                    reinterpret_cast<std::uint8_t*>(s.data()), s.size()));
            }
        }
    };

    using OcConnector = tls_dial::Connector;
    using OcTlsStream = tls::detail::ByteStream<typename OcConnector::Socket>;

    struct AuthStepOutput {
        openconnect::AuthResult parsed;
        endpoints::AuthFormHints hints;
    };

    struct OpenConnectLoadedSecrets {
        tls::ShapedClientProfile tls;
        std::string password;
        std::string cookie;
        std::string client_cert_fp_hex;
        bool has_client_cert = false;
        std::optional<endpoints::OtpConfig> otp;
    };

    inline auto load_openconnect_secrets(config::OpenConnectEndpoint const& cfg)
        -> std::expected<OpenConnectLoadedSecrets, std::string> {
        if (cfg.host.empty() || !cfg.port || !cfg.connect_timeout_ms ||
            cfg.connect_timeout_ms > 3600000 || !cfg.tcp_options.valid()) {
            return std::unexpected("invalid OpenConnect outbound options");
        }
        if (cfg.client_cert_file.has_value() != cfg.client_key_file.has_value()) {
            return std::unexpected("OpenConnect client-cert-file and client-key-file must be set together");
        }
        if ((cfg.token_mode != config::OpenConnectTokenMode::none) != cfg.token_secret_file.has_value()) {
            return std::unexpected("OpenConnect token-mode and token-secret-file must be set together");
        }

        std::string pw, cookie;
        if (cfg.password_file) {
            auto f = rulefile::read_password_file(*cfg.password_file);
            if (!f) return std::unexpected("OpenConnect password-file: " + f.error());
            pw = std::move(*f);
            endpoints::trim_crlf(pw);
        }
        if (cfg.cookie_file) {
            auto f = rulefile::read_private_file(*cfg.cookie_file);
            if (!f) return std::unexpected("OpenConnect cookie-file: " + f.error());
            cookie.assign(f->bytes().data(), f->bytes().size());
            endpoints::trim_crlf(cookie);
            if (cookie.empty()) return std::unexpected("OpenConnect cookie-file is empty");
        }
        std::optional<endpoints::OtpConfig> otp_cfg;
        if (cfg.token_mode != config::OpenConnectTokenMode::none && cfg.token_secret_file) {
            auto f = rulefile::read_private_file(*cfg.token_secret_file);
            if (!f) return std::unexpected("OpenConnect token-secret-file: " + f.error());
            auto parsed_otp = endpoints::parse_otp_secret_file(
                std::string_view(f->bytes().data(), f->bytes().size()), cfg.token_mode);
            if (!parsed_otp) return std::unexpected("OpenConnect token-secret-file: " + parsed_otp.error());
            if (cfg.token_mode == config::OpenConnectTokenMode::hotp) {
                auto counter_path = endpoints::hotp_counter_file_path(*cfg.token_secret_file);
                auto persisted = endpoints::load_hotp_counter(counter_path);
                if (!persisted) return std::unexpected("OpenConnect HOTP counter file: " + persisted.error());
                if (*persisted && **persisted > parsed_otp->counter) parsed_otp->counter = **persisted;
                parsed_otp->counter_file = std::move(counter_path);
            }
            otp_cfg.emplace(std::move(*parsed_otp));
        }
        std::uint16_t kx = cfg.key_exchange == config::TlsKeyExchange::x25519 ? 0x001d : 0x11ec;
        constexpr std::array<std::string_view, 1> default_alpn{"http/1.1"};
        std::vector<std::string_view> custom_alpn;
        for (auto const& a : cfg.alpn) custom_alpn.push_back(a);
        std::span<std::string_view const> alpn_span = custom_alpn.empty()
            ? std::span<std::string_view const>(default_alpn)
            : std::span<std::string_view const>(custom_alpn);
        std::string_view sni = cfg.server_name.empty() ? std::string_view(cfg.host) : std::string_view(cfg.server_name);
        auto tls_id = tls::ClientProfile::load(
            sni, cfg.ca_file, kx,
            cfg.key_exchange == config::TlsKeyExchange::x25519_mlkem768_only, alpn_span);
        if (!tls_id) return std::unexpected(tls_id.error());
        tls_id->certificate_pins = cfg.certificate_sha256;
        tls_id->tls_fragment = {
            .enabled = cfg.tls_fragment.enabled,
            .record_fragment = cfg.tls_fragment.record_fragment,
            .min_bytes = cfg.tls_fragment.min_bytes,
            .max_bytes = cfg.tls_fragment.max_bytes,
            .fallback_delay_ms = cfg.tls_fragment.fallback_delay_ms,
        };
        std::string cert_fp_hex;
        bool has_cert = false;
        if (cfg.client_cert_file && cfg.client_key_file) {
            auto cred = tls::load_client_credential(*cfg.client_cert_file, *cfg.client_key_file);
            if (!cred) return std::unexpected("OpenConnect TLS client credential: " + cred.error());
            if (auto dg = crypto::digest(crypto::Hash::sha256, cred->certificate())) {
                cert_fp_hex = encoding::hex_encode(*dg);
            }
            tls_id->client_credential = tls::make_shared_client_credential(std::move(*cred));
            has_cert = true;
        }
        auto shaped = tls::ShapedClientProfile::create(std::move(*tls_id), cfg.fingerprint);
        if (!shaped) return std::unexpected(shaped.error());
        return OpenConnectLoadedSecrets{
            std::move(*shaped), std::move(pw), std::move(cookie),
            std::move(cert_fp_hex), has_cert, std::move(otp_cfg)};
    }

    inline auto open_oc_tls(
        io::io_context& context, Session& parent, tls::ShapedClientProfile const& tls_profile,
        platform::TcpSocketOptions const& options, TunnelFactory const* via,
        config::OpenConnectEndpoint const& cfg, net::UdpEndpoint& connected_peer,
        std::unique_ptr<Session>& sess, std::unique_ptr<OcConnector>& c,
        std::unique_ptr<OcTlsStream>& stream, Clock::time_point dl,
        std::vector<net::UdpEndpoint>* connected_peers = nullptr) -> capy::task<bool> {
        sess = std::make_unique<Session>(context);
        sess->dns = parent.dns;
        sess->local_dns = parent.local_dns;
        sess->route_snapshot = parent.route_snapshot;
        sess->tunnel_factories = parent.tunnel_factories;
        sess->direct_tcp_options = parent.direct_tcp_options;
        sess->physical_peer = &connected_peer;
        sess->physical_peers = connected_peers;
        c = via
            ? std::make_unique<OcConnector>(context, tls_profile, std::in_place, *sess, context, *via,
                  cfg.host, cfg.port, cfg.bootstrap_index)
            : std::make_unique<OcConnector>(tls::detail::TransportMode::physical, context,
                  tls_dial::Resolver{*sess, context, cfg.host, cfg.port, cfg.bootstrap_index},
                  tls_profile, options);
        if (co_await c->start(dl) != tls::detail::ConnectResult::connected || !c->application()) co_return false;
        stream = std::make_unique<OcTlsStream>(*c->application());
        co_return true;
    }

    struct HttpBodyFraming {
        std::optional<std::size_t> content_length;
        bool chunked = false;
    };

    inline auto parse_http_body_framing(std::string_view hdrs) -> std::expected<HttpBodyFraming, std::string> {
        auto trim_ows = [](std::string_view s) noexcept {
            while (!s.empty() && (s.front() == ' ' || s.front() == '\t')) s.remove_prefix(1);
            while (!s.empty() && (s.back() == ' ' || s.back() == '\t' || s.back() == '\r')) s.remove_suffix(1);
            return s;
        };
        auto eq_ci = [](std::string_view a, std::string_view b) noexcept {
            if (a.size() != b.size()) return false;
            for (std::size_t i = 0; i < a.size(); ++i) {
                auto ca = static_cast<unsigned char>(a[i]), cb = static_cast<unsigned char>(b[i]);
                if (ca >= 'A' && ca <= 'Z') ca = static_cast<unsigned char>(ca - 'A' + 'a');
                if (cb >= 'A' && cb <= 'Z') cb = static_cast<unsigned char>(cb - 'A' + 'a');
                if (ca != cb) return false;
            }
            return true;
        };
        HttpBodyFraming out{};
        std::vector<std::string_view> te_codings;
        bool saw_te = false;
        std::size_t pos = 0;
        if (auto first_nl = hdrs.find('\n'); first_nl != hdrs.npos) pos = first_nl + 1;
        else pos = hdrs.size();
        while (pos < hdrs.size()) {
            auto nl = hdrs.find('\n', pos);
            auto line = (nl == hdrs.npos) ? hdrs.substr(pos) : hdrs.substr(pos, nl - pos);
            pos = (nl == hdrs.npos) ? hdrs.size() : nl + 1;
            auto colon = line.find(':');
            if (colon == line.npos) continue;
            auto k = trim_ows(line.substr(0, colon));
            auto v = trim_ows(line.substr(colon + 1));
            if (eq_ci(k, "content-length")) {
                if (v.empty() || !std::ranges::all_of(v, [](char c) { return c >= '0' && c <= '9'; }))
                    return std::unexpected("invalid Content-Length header");
                std::size_t len = 0;
                auto [end, ec] = std::from_chars(v.data(), v.data() + v.size(), len);
                if (ec != std::errc{} || end != v.data() + v.size())
                    return std::unexpected("Content-Length overflow");
                if (out.content_length && *out.content_length != len)
                    return std::unexpected("conflicting Content-Length headers");
                out.content_length = len;
            } else if (eq_ci(k, "transfer-encoding")) {
                saw_te = true;
                std::size_t tp = 0;
                bool any_tok = false;
                while (tp <= v.size()) {
                    auto comma = v.find(',', tp);
                    auto tok = trim_ows(comma == v.npos ? v.substr(tp) : v.substr(tp, comma - tp));
                    if (!tok.empty()) { any_tok = true; te_codings.push_back(tok); }
                    if (comma == v.npos) break;
                    tp = comma + 1;
                }
                if (!any_tok) return std::unexpected("invalid Transfer-Encoding header");
            }
        }
        if (saw_te) {
            if (out.content_length)
                return std::unexpected("conflicting Content-Length and Transfer-Encoding headers");
            if (te_codings.size() == 1u && eq_ci(te_codings[0], "chunked")) {
                out.chunked = true;
            } else {
                return std::unexpected("unsupported HTTP Transfer-Encoding");
            }
        }
        return out;
    }

    enum class ChunkDecodeState : std::uint8_t { incomplete, complete, error };
    struct ChunkDecodeResult {
        ChunkDecodeState state = ChunkDecodeState::incomplete;
        std::string body;
        std::string error;
    };

    inline auto try_decode_chunked_body(std::string_view raw, std::size_t max_bytes) -> ChunkDecodeResult {
        ChunkDecodeResult res{};
        std::size_t pos = 0;
        for (;;) {
            auto crlf = raw.find("\r\n", pos);
            if (crlf == raw.npos) {
                if (raw.size() - pos > 1024u) return {ChunkDecodeState::error, {}, "HTTP chunk header too long"};
                return {ChunkDecodeState::incomplete, {}, {}};
            }
            auto size_line = raw.substr(pos, crlf - pos);
            auto semi = size_line.find(';');
            auto size_hex = (semi == size_line.npos) ? size_line : size_line.substr(0, semi);
            while (!size_hex.empty() && (size_hex.back() == ' ' || size_hex.back() == '\t')) size_hex.remove_suffix(1);
            if (size_hex.empty() || size_hex.size() > 16u ||
                !std::ranges::all_of(size_hex, [](char c) {
                    return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
                })) {
                return {ChunkDecodeState::error, {}, "invalid HTTP chunk size"};
            }
            if (semi != size_line.npos && size_line.substr(semi).find('\0') != size_line.npos)
                return {ChunkDecodeState::error, {}, "invalid HTTP chunk extension"};
            std::size_t chunk_len = 0;
            auto [end, ec] = std::from_chars(size_hex.data(), size_hex.data() + size_hex.size(), chunk_len, 16);
            if (ec != std::errc{} || end != size_hex.data() + size_hex.size())
                return {ChunkDecodeState::error, {}, "HTTP chunk size overflow"};
            pos = crlf + 2u;
            if (chunk_len == 0u) {
                for (;;) {
                    auto t_end = raw.find("\r\n", pos);
                    if (t_end == raw.npos) {
                        if (raw.size() - pos > 4096u) return {ChunkDecodeState::error, {}, "HTTP chunk trailer too long"};
                        return {ChunkDecodeState::incomplete, {}, {}};
                    }
                    if (t_end == pos) { res.state = ChunkDecodeState::complete; return res; }
                    if (raw.substr(pos, t_end - pos).find('\0') != raw.npos)
                        return {ChunkDecodeState::error, {}, "invalid HTTP chunk trailer"};
                    pos = t_end + 2u;
                }
            }
            if (chunk_len > max_bytes || res.body.size() > max_bytes - chunk_len)
                return {ChunkDecodeState::error, {}, "OpenConnect chunked HTTP auth response exceeds size limit"};
            if (raw.size() - pos < chunk_len + 2u) return {ChunkDecodeState::incomplete, {}, {}};
            res.body.append(raw.data() + pos, chunk_len);
            pos += chunk_len;
            if (raw[pos] != '\r' || raw[pos + 1] != '\n')
                return {ChunkDecodeState::error, {}, "missing CRLF after HTTP chunk payload"};
            pos += 2u;
        }
    }

    inline auto oc_authenticate_wire(
        io::io_context& context, Session& parent, tls::ShapedClientProfile const& tls_profile,
        platform::TcpSocketOptions const& options, TunnelFactory const* via,
        config::OpenConnectEndpoint const& cfg, net::UdpEndpoint& connected_peer,
        std::string const& wire_req, Clock::time_point dl,
        std::vector<net::UdpEndpoint>* connected_peers = nullptr)
        -> capy::task<std::expected<AuthStepOutput, std::string>> {
        if (wire_req.empty()) co_return std::unexpected("OpenConnect auth request build failed");
        std::unique_ptr<Session> sess;
        std::unique_ptr<OcConnector> c;
        std::unique_ptr<OcTlsStream> stream;
        if (!co_await open_oc_tls(context, parent, tls_profile, options, via, cfg, connected_peer, sess, c, stream, dl, connected_peers)) {
            co_return std::unexpected("OpenConnect auth TLS connect failed");
        }
        auto req_span = std::span(reinterpret_cast<std::uint8_t const*>(wire_req.data()), wire_req.size());
        if (!co_await stream->send(req_span, dl)) co_return std::unexpected("OpenConnect auth request send failed");
        constexpr std::size_t kMaxAuthResponseBytes = 131072u;
        std::string acc, decoded_chunked;
        StrWipe acc_wipe{acc}, chunked_wipe{decoded_chunked};
        std::array<std::uint8_t, 4096> buf{};
        std::optional<std::size_t> hdr_end;
        HttpBodyFraming framing{};
        bool eof = false, chunked_done = false;
        while (acc.size() < kMaxAuthResponseBytes) {
            auto const room = std::min(buf.size(), kMaxAuthResponseBytes - acc.size());
            auto r = co_await stream->read(std::span(buf).first(room), dl);
            if (!r) co_return std::unexpected("OpenConnect auth read failed");
            if (*r == 0) { eof = true; break; }
            acc.append(reinterpret_cast<char const*>(buf.data()), *r);
            if (!hdr_end) {
                if (auto p = acc.find("\r\n\r\n"); p != acc.npos) {
                    hdr_end = p + 4;
                    auto fr = parse_http_body_framing(std::string_view(acc).substr(0, p));
                    if (!fr) { stream->cancel(); co_return std::unexpected(fr.error()); }
                    framing = *fr;
                    if (framing.content_length && *framing.content_length > kMaxAuthResponseBytes - *hdr_end) {
                        stream->cancel();
                        co_return std::unexpected("OpenConnect HTTP auth response exceeds size limit");
                    }
                }
            }
            if (hdr_end) {
                if (framing.chunked) {
                    auto dec = try_decode_chunked_body(std::string_view(acc).substr(*hdr_end), kMaxAuthResponseBytes);
                    if (dec.state == ChunkDecodeState::error) {
                        stream->cancel();
                        co_return std::unexpected(dec.error);
                    }
                    if (dec.state == ChunkDecodeState::complete) {
                        decoded_chunked = std::move(dec.body);
                        chunked_done = true;
                        break;
                    }
                } else if (framing.content_length && (acc.size() - *hdr_end) >= *framing.content_length) {
                    break;
                }
            }
        }
        stream->cancel();
        if (!hdr_end) co_return std::unexpected("malformed OpenConnect HTTP auth response");
        if (framing.chunked) {
            if (!chunked_done) co_return std::unexpected("truncated chunked OpenConnect HTTP auth response");
        } else if (framing.content_length && (acc.size() - *hdr_end) < *framing.content_length) {
            co_return std::unexpected("truncated OpenConnect HTTP auth response");
        } else if (!framing.content_length && !eof && acc.size() >= kMaxAuthResponseBytes) {
            co_return std::unexpected("OpenConnect HTTP auth response exceeds size limit");
        }
        auto hdrs_sv = std::string_view(acc).substr(0, *hdr_end);
        auto first_nl = hdrs_sv.find('\n');
        auto status_line = (first_nl == hdrs_sv.npos) ? hdrs_sv : hdrs_sv.substr(0, first_nl);
        if (!status_line.empty() && status_line.back() == '\r') status_line.remove_suffix(1);
        if (!((status_line.starts_with("HTTP/1.1 200") || status_line.starts_with("HTTP/1.0 200")) &&
              (status_line.size() == 12 || status_line[12] == ' '))) {
            co_return std::unexpected("OpenConnect HTTP auth rejected");
        }
        std::string_view body = framing.chunked
            ? std::string_view(decoded_chunked)
            : (framing.content_length ? std::string_view(acc).substr(*hdr_end, *framing.content_length)
                                      : std::string_view(acc).substr(*hdr_end));
        auto parsed = openconnect::parse_config_auth_response(body);
        if (!parsed) co_return std::unexpected(parsed.error());
        auto hints = parsed->needs_auth_reply ? endpoints::analyze_auth_form(body) : endpoints::AuthFormHints{};
        co_return AuthStepOutput{std::move(*parsed), hints};
    }
}
