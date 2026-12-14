// OpenVPN client cipher/filter helpers, endpoint utilities, remote ordering, and renegotiation state.
export module relay:openvpn_rekey;
import std;
import config;
import crypto;
import rulefile;
import platform.linux_random;
import relay.endpoints.vpn_dns_registry;
import tls.profiles;
import tls.fingerprint;
import tls.client_handshake_io;
import tls.application_io;
import openvpn.types;
import openvpn.wire;
import openvpn.control;
import openvpn.tls_crypt;
import corosio;

export namespace relay::ovpn_detail {
    namespace io = ::corosio;

    [[nodiscard]] inline auto to_openvpn_cipher(config::OpenVpnCipher c) noexcept -> openvpn::Cipher {
        switch (c) {
        case config::OpenVpnCipher::aes_128_gcm: return openvpn::Cipher::aes_128_gcm;
        case config::OpenVpnCipher::chacha20_poly1305: return openvpn::Cipher::chacha20_poly1305;
        case config::OpenVpnCipher::aes_256_gcm: return openvpn::Cipher::aes_256_gcm;
        }
        return openvpn::Cipher::aes_256_gcm;
    }

    [[nodiscard]] inline auto build_allowed_ciphers(config::OpenVpnClientEndpoint const& cfg) -> std::vector<openvpn::Cipher> {
        std::vector<openvpn::Cipher> out;
        if (!cfg.data_ciphers.empty()) {
            out.reserve(cfg.data_ciphers.size());
            for (auto c : cfg.data_ciphers) {
                auto oc = to_openvpn_cipher(c);
                if (!std::ranges::contains(out, oc)) out.push_back(oc);
            }
            return out;
        }
        auto primary = to_openvpn_cipher(cfg.cipher);
        out.push_back(primary);
        for (auto c : openvpn::default_data_ciphers()) {
            if (!std::ranges::contains(out, c)) out.push_back(c);
        }
        return out;
    }

    [[nodiscard]] inline auto to_pull_filters(std::span<config::OpenVpnPullFilter const> filters) -> std::vector<openvpn::PullFilter> {
        std::vector<openvpn::PullFilter> out;
        out.reserve(filters.size());
        for (auto const& f : filters) {
            auto act = openvpn::PullFilterAction::accept;
            if (f.action == config::OpenVpnPullFilterAction::ignore) act = openvpn::PullFilterAction::ignore;
            else if (f.action == config::OpenVpnPullFilterAction::reject) act = openvpn::PullFilterAction::reject;
            out.push_back({act, f.prefix});
        }
        return out;
    }

    [[nodiscard]] inline auto effective_mss_v4_cap(std::uint16_t mss_fix) noexcept -> std::uint16_t {
        if (mss_fix == 0) return 0;
        return mss_fix > 576 ? static_cast<std::uint16_t>(mss_fix - 40u) : std::uint16_t{536};
    }

    [[nodiscard]] inline auto make_occ_exit_payload() noexcept -> std::array<std::uint8_t, 17> {
        std::array<std::uint8_t, 17> buf{};
        std::ranges::copy(openvpn::occ_magic, buf.begin());
        buf[16] = 5u;
        return buf;
    }

    [[nodiscard]] inline auto normalize_v4_bytes(io::endpoint const& ep) noexcept -> std::optional<std::array<std::uint8_t, 4>> {
        if (ep.address().is_v4()) {
            auto b = ep.address().to_v4().to_bytes();
            return std::array<std::uint8_t, 4>{b[0], b[1], b[2], b[3]};
        }
        auto b6 = ep.address().to_v6().to_bytes();
        bool mapped = true;
        for (std::size_t i = 0; i < 10; ++i) if (b6[i] != 0) { mapped = false; break; }
        if (mapped && b6[10] == 0xff && b6[11] == 0xff) {
            return std::array<std::uint8_t, 4>{b6[12], b6[13], b6[14], b6[15]};
        }
        return std::nullopt;
    }

    [[nodiscard]] inline auto endpoints_match(io::endpoint const& a, io::endpoint const& b) noexcept -> bool {
        if (a.port() != b.port()) return false;
        if (a == b) return true;
        auto a4 = normalize_v4_bytes(a);
        auto b4 = normalize_v4_bytes(b);
        return a4 && b4 && *a4 == *b4;
    }

    [[nodiscard]] inline auto build_remote_candidates(config::OpenVpnClientEndpoint const& cfg, std::size_t cursor)
        -> std::vector<config::OpenVpnRemote> {
        std::vector<config::OpenVpnRemote> remotes;
        if (!cfg.servers.empty()) remotes = cfg.servers;
        else remotes.push_back({cfg.host, cfg.port, cfg.transport});
        if (remotes.size() > 1) {
            if (cfg.remote_random) {
                for (std::size_t i = remotes.size() - 1; i > 0; --i) {
                    std::uint64_t r = 0;
                    if (platform::secure_random(std::as_writable_bytes(std::span(&r, 1)))) {
                        std::swap(remotes[i], remotes[static_cast<std::size_t>(r % (i + 1))]);
                    }
                }
            } else {
                std::size_t const rot = cursor % remotes.size();
                std::rotate(remotes.begin(), remotes.begin() + static_cast<std::ptrdiff_t>(rot), remotes.end());
            }
        }
        return remotes;
    }

    struct LoadedClientSecrets {
        tls::ShapedClientProfile tls;
        std::string password;
        std::optional<std::array<std::uint8_t, 256>> static_key;
        std::optional<openvpn::TlsCryptV2ClientKey> v2_key;
    };

    [[nodiscard]] inline auto load_openvpn_client_secrets(config::OpenVpnClientEndpoint const& cfg)
        -> std::expected<LoadedClientSecrets, std::string> {
        bool const has_single = !cfg.host.empty() && cfg.port != 0;
        bool const has_list = !cfg.servers.empty() &&
            std::ranges::all_of(cfg.servers, [](auto const& r) { return !r.host.empty() && r.port != 0; });
        if ((!has_single && !has_list) || !cfg.connect_timeout_ms || cfg.connect_timeout_ms > 3600000 || !cfg.tcp_options.valid())
            return std::unexpected("invalid OpenVPN outbound options");
        if (cfg.client_cert_file.has_value() != cfg.client_key_file.has_value())
            return std::unexpected("OpenVPN client-cert-file and client-key-file must be set together");

        std::string pw;
        if (cfg.password_file) {
            auto f = rulefile::read_password_file(*cfg.password_file);
            if (!f) return std::unexpected("OpenVPN password-file: " + f.error());
            pw = std::move(*f); endpoints::trim_crlf(pw);
        }
        std::optional<std::array<std::uint8_t, 256>> static_key;
        std::optional<openvpn::TlsCryptV2ClientKey> v2_key;
        if (cfg.tls_auth_mode == config::OpenVpnTlsAuthMode::tls_crypt_v2) {
            if (!cfg.static_key_file) return std::unexpected("OpenVPN tls-crypt-v2 requires static-key-file");
            auto f = rulefile::read_private_file(*cfg.static_key_file);
            if (!f) return std::unexpected("OpenVPN tls-crypt-v2 key file: " + f.error());
            auto parsed = openvpn::parse_tls_crypt_v2_client_key(std::string_view(f->bytes().data(), f->bytes().size()));
            if (!parsed) return std::unexpected("OpenVPN tls-crypt-v2 key file: " + parsed.error());
            v2_key.emplace(std::move(*parsed));
        } else if (cfg.static_key_file) {
            auto f = rulefile::read_private_file(*cfg.static_key_file);
            if (!f) return std::unexpected("OpenVPN static-key-file: " + f.error());
            auto parsed = openvpn::parse_static_key_v1(std::string_view(f->bytes().data(), f->bytes().size()));
            if (!parsed) return std::unexpected("OpenVPN static-key-file: " + parsed.error());
            struct KeyWipe { std::array<std::uint8_t, 256>& k; ~KeyWipe() { crypto::cleanse(k); } } wipe{*parsed};
            static_key = *parsed;
        }
        if ((cfg.tls_auth_mode == config::OpenVpnTlsAuthMode::tls_auth ||
             cfg.tls_auth_mode == config::OpenVpnTlsAuthMode::tls_crypt) && !static_key)
            return std::unexpected("OpenVPN tls-auth-mode requires static-key-file");

        auto fp = tls::parse_fingerprint(config::tls_fingerprint_name(cfg.fingerprint));
        if (!fp) return std::unexpected("invalid OpenVPN TLS fingerprint");
        std::uint16_t kx = cfg.key_exchange == config::TlsKeyExchange::x25519 ? 0x001d : 0x11ec;
        std::vector<std::string_view> alpn_views;
        alpn_views.reserve(cfg.alpn.size());
        for (auto const& a : cfg.alpn) alpn_views.push_back(a);
        std::string_view sni = !cfg.server_name.empty() ? std::string_view(cfg.server_name)
            : (!cfg.host.empty() ? std::string_view(cfg.host) : std::string_view(cfg.servers.front().host));
        auto tls_id = tls::ClientProfile::load(sni, cfg.ca_file, kx,
            cfg.key_exchange == config::TlsKeyExchange::x25519_mlkem768_only, alpn_views);
        if (!tls_id) return std::unexpected(tls_id.error());
        tls_id->certificate_pins = cfg.certificate_sha256;
        tls_id->tls_fragment = {
            .enabled = cfg.tls_fragment.enabled,
            .record_fragment = cfg.tls_fragment.record_fragment,
            .min_bytes = cfg.tls_fragment.min_bytes,
            .max_bytes = cfg.tls_fragment.max_bytes,
            .fallback_delay_ms = cfg.tls_fragment.fallback_delay_ms,
        };
        if (cfg.client_cert_file && cfg.client_key_file) {
            auto cred = tls::load_client_credential(*cfg.client_cert_file, *cfg.client_key_file);
            if (!cred) return std::unexpected("OpenVPN TLS client credential: " + cred.error());
            tls_id->client_credential = tls::make_shared_client_credential(std::move(*cred));
        }
        auto shaped = tls::ShapedClientProfile::create(std::move(*tls_id), *fp);
        if (!shaped) return std::unexpected(shaped.error());
        return LoadedClientSecrets{std::move(*shaped), std::move(pw), std::move(static_key), std::move(v2_key)};
    }

    inline auto merge_push_config(openvpn::PushConfig& dst, openvpn::PushConfig const& src) -> void {
        if (src.local_v4) dst.local_v4 = src.local_v4;
        if (src.local_v6) { dst.local_v6 = src.local_v6; dst.prefix_v6 = src.prefix_v6; }
        if (src.peer_id) dst.peer_id = src.peer_id;
        if (src.cipher) dst.cipher = src.cipher;
        if (src.mtu) dst.mtu = src.mtu;
        if (src.ping_s) dst.ping_s = src.ping_s;
        if (src.ping_restart_s) dst.ping_restart_s = src.ping_restart_s;
        if (src.netmask_v4) dst.netmask_v4 = src.netmask_v4;
        if (src.gateway_v4) dst.gateway_v4 = src.gateway_v4;
        if (src.gateway_v6) dst.gateway_v6 = src.gateway_v6;
        dst.routes_v4.insert(dst.routes_v4.end(), src.routes_v4.begin(), src.routes_v4.end());
        dst.routes_v6.insert(dst.routes_v6.end(), src.routes_v6.begin(), src.routes_v6.end());
        dst.dns_servers.insert(dst.dns_servers.end(), src.dns_servers.begin(), src.dns_servers.end());
        dst.search_domains.insert(dst.search_domains.end(), src.search_domains.begin(), src.search_domains.end());
        dst.dns_servers_v2.insert(dst.dns_servers_v2.end(), src.dns_servers_v2.begin(), src.dns_servers_v2.end());
        dst.dns_search_domains_v2.insert(dst.dns_search_domains_v2.end(), src.dns_search_domains_v2.begin(), src.dns_search_domains_v2.end());
        dst.redirect_gateway = dst.redirect_gateway || src.redirect_gateway;
        dst.redirect_gateway_v6 = dst.redirect_gateway_v6 || src.redirect_gateway_v6;
        dst.topology_subnet = dst.topology_subnet || src.topology_subnet;
        if (src.auth_token) dst.auth_token = src.auth_token;
        if (src.auth_token_user) dst.auth_token_user = src.auth_token_user;
        dst.auth_nocache = dst.auth_nocache || src.auth_nocache;
        dst.block_outside_dns = dst.block_outside_dns || src.block_outside_dns;
        if (src.explicit_exit_notify) dst.explicit_exit_notify = src.explicit_exit_notify;
        dst.push_continuation = src.push_continuation;
    }

    struct RenegState {
        enum class Phase : std::uint8_t { idle, wait_reset_reply, tls_handshake, key_method2 };
        Phase phase = Phase::idle;
        std::uint8_t new_key_id = 0;
        std::uint64_t started_ms = 0;
        std::uint64_t deadline_ms = 0;
        std::optional<tls::ClientHandshakeIo> hs;
        std::optional<tls::ApplicationIo> app;
        std::vector<std::uint8_t> tls_rx;
        std::vector<std::uint8_t> app_plain;
        openvpn::KeyMethod2Client km_cli{};
        bool initiated_by_peer = false;

        ~RenegState() { reset(); }

        auto reset() noexcept -> void {
            phase = Phase::idle;
            new_key_id = 0;
            started_ms = 0;
            deadline_ms = 0;
            hs.reset();
            app.reset();
            crypto::cleanse(tls_rx);
            tls_rx.clear();
            crypto::cleanse(app_plain);
            app_plain.clear();
            crypto::cleanse(km_cli.pre_master);
            crypto::cleanse(km_cli.random1);
            crypto::cleanse(km_cli.random2);
            if (!km_cli.password.empty()) {
                crypto::cleanse(std::span<std::uint8_t>(
                    reinterpret_cast<std::uint8_t*>(km_cli.password.data()), km_cli.password.size()));
            }
            km_cli.username.clear();
            km_cli.password.clear();
            km_cli.options.clear();
            km_cli.peer_info.clear();
            initiated_by_peer = false;
        }
    };
}
