// Direct OpenVPN (.ovpn) profile import backed by openvpn::parse_ovpn.
module provider;
import std;
import openvpn.ovpn_parser;
import platform.ip_address;
import provider.secret_file;
import :detail;

namespace provider::detail {
    namespace {
        auto ovpn_cipher_kdl(openvpn::Cipher c) noexcept -> std::string_view {
            switch (c) {
            case openvpn::Cipher::aes_256_gcm: return "aes-256-gcm";
            case openvpn::Cipher::aes_128_gcm: return "aes-128-gcm";
            case openvpn::Cipher::chacha20_poly1305: return "chacha20-poly1305";
            }
            return "aes-256-gcm";
        }

        auto ovpn_wrap_kdl(openvpn::OvpnTlsWrapMode m) noexcept -> std::string_view {
            switch (m) {
            case openvpn::OvpnTlsWrapMode::none: return {};
            case openvpn::OvpnTlsWrapMode::tls_auth: return "tls-auth";
            case openvpn::OvpnTlsWrapMode::tls_crypt: return "tls-crypt";
            case openvpn::OvpnTlsWrapMode::tls_crypt_v2: return "tls-crypt-v2";
            }
            return {};
        }

        auto ovpn_pull_action_kdl(openvpn::PullFilterAction a) noexcept -> std::string_view {
            switch (a) {
            case openvpn::PullFilterAction::accept: return "accept";
            case openvpn::PullFilterAction::ignore: return "ignore";
            case openvpn::PullFilterAction::reject: return "reject";
            }
            return "ignore";
        }
    }

    auto looks_like_ovpn(std::string_view body) noexcept -> bool {
        bool has_remote = false;
        bool has_marker = false;
        std::size_t scanned = 0;
        for (std::size_t pos = 0; pos < body.size() && scanned < 256; ++scanned) {
            auto nl = body.find('\n', pos);
            auto line = trim(nl == std::string_view::npos ? body.substr(pos) : body.substr(pos, nl - pos));
            pos = nl == std::string_view::npos ? body.size() : nl + 1;
            if (line.empty() || line.front() == '#' || line.front() == ';') continue;
            auto low = lower_ascii(line);
            if (low.starts_with("remote ") || low.starts_with("remote\t")) has_remote = true;
            if (low == "client" || low.starts_with("dev ") || low.starts_with("dev\t") ||
                low.starts_with("proto ") || low.starts_with("proto\t") ||
                low == "<ca>" || low == "<cert>" || low == "<key>" ||
                low == "<tls-auth>" || low == "<tls-crypt>" || low == "<tls-crypt-v2>" ||
                low.starts_with("tls-client") || low.starts_with("data-ciphers "))
                has_marker = true;
            if (has_remote && has_marker) return true;
        }
        return false;
    }

    auto parse_ovpn_document(std::string_view body, bool allow_external_files) -> std::expected<ParsedDocument, std::string> {
        auto parsed = openvpn::parse_ovpn(body);
        if (!parsed) return std::unexpected(parsed.error());
        auto const& cfg = *parsed;
        if (cfg.remotes.empty())
            return provider_error(".ovpn profile requires at least one 'remote' directive");

        auto check_ext = [&](std::string_view directive, std::string_view block_name,
                             std::string_view ext_path, std::string_view inline_pem) -> std::expected<void, std::string> {
            if (ext_path.empty()) return {};
            if (!allow_external_files) {
                return std::unexpected(".ovpn external file directive '" + std::string(directive) +
                                       "' is rejected by default; embed inline <" + std::string(block_name) +
                                       "> or explicitly enable local allow-external-files");
            }
            if (inline_pem.empty() && !is_host_absolute_path(ext_path)) {
                return std::unexpected(".ovpn external '" + std::string(directive) +
                                       "' path must be an absolute local path: " + std::string(ext_path));
            }
            return {};
        };
        auto inline_wrap = [&]() -> std::string_view {
            if (cfg.tls_wrap_mode == openvpn::OvpnTlsWrapMode::tls_auth) return cfg.inline_tls_auth;
            if (cfg.tls_wrap_mode == openvpn::OvpnTlsWrapMode::tls_crypt) return cfg.inline_tls_crypt;
            if (cfg.tls_wrap_mode == openvpn::OvpnTlsWrapMode::tls_crypt_v2) return cfg.inline_tls_crypt_v2;
            return {};
        }();
        auto wrap_name = ovpn_wrap_kdl(cfg.tls_wrap_mode);
        if (auto ok = check_ext("ca", "ca", cfg.ca_file, cfg.inline_ca); !ok) return std::unexpected(ok.error());
        if (auto ok = check_ext("cert", "cert", cfg.cert_file, cfg.inline_cert); !ok) return std::unexpected(ok.error());
        if (auto ok = check_ext("key", "key", cfg.key_file, cfg.inline_key); !ok) return std::unexpected(ok.error());
        if (auto ok = check_ext(wrap_name.empty() ? "tls-auth" : wrap_name,
                                wrap_name.empty() ? "tls-auth" : wrap_name,
                                cfg.tls_wrap_file, inline_wrap); !ok)
            return std::unexpected(ok.error());
        if (!cfg.auth_user_pass_file.empty()) {
            if (!allow_external_files) {
                return std::unexpected(".ovpn external file directive 'auth-user-pass' is rejected by default; "
                                       "embed inline <auth-user-pass> or explicitly enable local allow-external-files");
            }
            if (cfg.inline_username.empty() || cfg.inline_password.empty()) {
                return std::unexpected(".ovpn external 'auth-user-pass' file cannot be imported directly because "
                                       "Nexus requires separate username and single-line password-file; embed inline "
                                       "<auth-user-pass> or configure authentication manually");
            }
        }

        if (!cfg.verify_x509_name.empty()) {
            if (cfg.verify_x509_type != "name") {
                return std::unexpected(".ovpn verify-x509-name mode '" + cfg.verify_x509_type +
                                       "' cannot be faithfully enforced by TLS server-name; migrate to exact hostname "
                                       "'verify-x509-name <host> name' or pin 'peer-fingerprint'");
            }
            if (!is_domain_hostname(cfg.verify_x509_name) && !platform::parse_ip_address(cfg.verify_x509_name)) {
                return std::unexpected(".ovpn verify-x509-name '" + cfg.verify_x509_name +
                                       "' is not a valid DNS hostname or IP literal for TLS server-name; "
                                       "migrate to exact hostname/IP or pin 'peer-fingerprint'");
            }
        }

        ParsedDocument doc{};
        doc.detected_format = ProviderFormat::ovpn;
        for (auto const& w : cfg.warnings) {
            if (allow_external_files && w.starts_with("external file directive '")) continue;
            doc.warnings.push_back(w);
        }

        ParsedProxy p{};
        p.protocol = ProxyProtocol::openvpn_client;
        p.tls_enabled = true;
        p.host = cfg.remotes.front().host;
        p.port = cfg.remotes.front().port;
        p.tag = sanitize_tag("ovpn-" + p.host, "ovpn-client");
        p.display_name = "OpenVPN (" + p.host + ")";

        p.ovpn_transport = (cfg.proto == openvpn::Transport::tcp) ? std::string("tcp") : std::string("udp");

        for (auto const& r : cfg.remotes) {
            ParsedOvpnRemote rem{.host = r.host, .port = r.port};
            if (r.transport) rem.transport = (*r.transport == openvpn::Transport::tcp) ? "tcp" : "udp";
            p.ovpn_remotes.push_back(std::move(rem));
        }
        p.ovpn_remote_random = cfg.remote_random;

        auto eff_ciphers = cfg.effective_data_ciphers();
        if (!eff_ciphers.empty()) {
            p.ovpn_cipher = std::string(ovpn_cipher_kdl(eff_ciphers.front()));
            for (auto c : eff_ciphers) p.ovpn_data_ciphers.emplace_back(ovpn_cipher_kdl(c));
        }

        if (!cfg.verify_x509_name.empty()) p.sni = cfg.verify_x509_name;
        else p.sni = p.host;
        p.certificate_sha256 = cfg.peer_fingerprints;

        p.ca_file = cfg.ca_file;
        p.ca_pem = cfg.inline_ca;
        p.client_cert_file = cfg.cert_file;
        p.client_cert_pem = cfg.inline_cert;
        p.client_key_file = cfg.key_file;
        p.client_key_pem = cfg.inline_key;

        p.ovpn_tls_auth_mode = std::string(ovpn_wrap_kdl(cfg.tls_wrap_mode));
        p.ovpn_static_key_file = cfg.tls_wrap_file;
        if (cfg.tls_wrap_mode == openvpn::OvpnTlsWrapMode::tls_auth) p.ovpn_static_key_pem = cfg.inline_tls_auth;
        else if (cfg.tls_wrap_mode == openvpn::OvpnTlsWrapMode::tls_crypt) p.ovpn_static_key_pem = cfg.inline_tls_crypt;
        else if (cfg.tls_wrap_mode == openvpn::OvpnTlsWrapMode::tls_crypt_v2) p.ovpn_static_key_pem = cfg.inline_tls_crypt_v2;
        if (cfg.key_direction) p.ovpn_key_direction = static_cast<int>(*cfg.key_direction);
        if (cfg.auth == "SHA1") p.ovpn_tls_auth_sha1 = true;

        if (!cfg.inline_username.empty() || !cfg.inline_password.empty()) {
            if (cfg.inline_username.empty() || cfg.inline_password.empty())
                return provider_error(".ovpn inline <auth-user-pass> requires both non-empty username and password");
            p.username = cfg.inline_username;
            p.secret = cfg.inline_password;
        } else if (cfg.auth_user_pass) {
            doc.warnings.push_back(".ovpn auth-user-pass has no inline credentials; configure authentication username and password-file manually");
        }

        if (cfg.tun_mtu >= 576 && cfg.tun_mtu <= 1500) p.ovpn_mtu = cfg.tun_mtu;
        else if (cfg.tun_mtu > 1500) {
            p.ovpn_mtu = 1500;
            doc.warnings.push_back(".ovpn tun-mtu clamped to 1500");
        }
        if (cfg.mssfix && *cfg.mssfix >= 576 && *cfg.mssfix <= 1500) p.ovpn_mss_fix = *cfg.mssfix;
        if (cfg.ping_s) p.ovpn_keepalive_s = static_cast<std::uint16_t>(std::min<std::uint16_t>(*cfg.ping_s, 3600));
        if (cfg.ping_restart_s) p.ovpn_keepalive_timeout_s = cfg.ping_restart_s.value();
        if (cfg.reneg_sec) p.ovpn_reneg_sec = std::min<std::uint32_t>(*cfg.reneg_sec, 86400);
        if (cfg.reneg_bytes) p.ovpn_reneg_bytes = *cfg.reneg_bytes;
        if (cfg.reneg_pkts) p.ovpn_reneg_pkts = *cfg.reneg_pkts;
        if (cfg.explicit_exit_notify)
            p.ovpn_explicit_exit_notify = static_cast<std::uint8_t>(std::min<std::uint16_t>(*cfg.explicit_exit_notify, 10));
        p.ovpn_route_no_pull = cfg.route_nopull;
        for (auto const& pf : cfg.pull_filters) {
            if (pf.prefix.empty())
                return provider_error(".ovpn pull-filter requires non-empty prefix");
            p.ovpn_pull_filters.push_back({std::string(ovpn_pull_action_kdl(pf.action)), pf.prefix});
        }

        doc.default_outbound = p.tag;
        doc.default_outbound_raw = p.tag;
        doc.proxies.push_back(std::move(p));
        return doc;
    }
}
