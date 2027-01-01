#pragma once

namespace {
    auto test_ovpn_direct_import_and_validation(TempDir const& tmp) -> void {
        constexpr std::string_view kOvpn = R"ovpn(
client
dev tun
proto udp
remote vpn1.corp.example 1194 udp
remote vpn2.corp.example 443 tcp
remote-random
data-ciphers AES-256-GCM:CHACHA20-POLY1305
tun-mtu 1400
mssfix 1360
keepalive 10 86400
reneg-sec 3600
pull-filter ignore "redirect-gateway"
explicit-exit-notify 2
verify-x509-name vpn.corp.example name
peer-fingerprint 01:23:45:67:89:ab:cd:ef:01:23:45:67:89:ab:cd:ef:01:23:45:67:89:ab:cd:ef:01:23:45:67:89:ab:cd:ef
<ca>
-----BEGIN CERTIFICATE-----
MIIBCgKCAQEAtestCA
-----END CERTIFICATE-----
</ca>
<cert>
-----BEGIN CERTIFICATE-----
MIIBCgKCAQEAtestCert
-----END CERTIFICATE-----
</cert>
<key>
-----BEGIN PRIVATE KEY-----
MIIEvgIBADANtestKey
-----END PRIVATE KEY-----
</key>
<tls-crypt-v2>
-----BEGIN OpenVPN tls-crypt-v2 client key-----
AAAA
-----END OpenVPN tls-crypt-v2 client key-----
</tls-crypt-v2>
<auth-user-pass>
corp-user
corp-secret-pass
</auth-user-pass>
)ovpn";

        auto auto_doc = provider::parse_subscription(kOvpn, provider::ProviderFormat::auto_detect);
        check(auto_doc.has_value() && auto_doc->detected_format == provider::ProviderFormat::ovpn,
              auto_doc ? ".ovpn auto-detected cleanly" : ".ovpn auto-detect failed: " + auto_doc.error());

        auto sec_dir = tmp.path / "ovpn-sec";
        provider::ConvertOptions opts{};
        opts.format = provider::ProviderFormat::ovpn;
        opts.secrets_dir = sec_dir.string();
        auto conv = provider::convert_config_to_kdl(kOvpn, opts);
        check(conv.has_value(), conv ? ".ovpn converted to KDL" : ".ovpn convert failed: " + conv.error());
        if (!conv) return;
        assert_no_legacy_kdl(conv->first, "ovpn import");
        check(conv->first.contains("endpoints {") && conv->first.contains("type=\"openvpn-client\""),
              ".ovpn emits openvpn-client inside endpoints {}");
        check(conv->first.contains("tls-auth-mode \"tls-crypt-v2\""), ".ovpn preserves tls-crypt-v2");
        check(conv->first.contains("pull-filter \"ignore\" \"redirect-gateway\""), ".ovpn preserves pull-filter");

#if !defined(_WIN32)
        std::size_t secret_count = 0;
        for (auto const& ent : std::filesystem::directory_iterator(sec_dir)) {
            if (!ent.is_regular_file()) continue;
            struct stat st{};
            check(::stat(ent.path().c_str(), &st) == 0 && (st.st_mode & 0777) == 0600,
                  ".ovpn secret file has atomic mode 0600: " + ent.path().string());
            if (ent.path().filename() != ".nexus-secret.lock") ++secret_count;
        }
        check(secret_count == 5, ".ovpn wrote 5 secret files (ca, cert, key, tls-crypt-v2, password)");
#endif

        auto parsed = config::parse_kdl(conv->first);
        check(parsed.has_value(), parsed ? ".ovpn KDL passes config::parse_kdl" : ".ovpn parse_kdl failed: " + parsed.error());
        if (parsed && !parsed->endpoints.empty()) {
            auto const* ov = std::get_if<config::TlsIpEndpoint>(&parsed->endpoints[0].config);
            check(ov && ov->application.library == "module:openvpn", "endpoint[0] selects OpenVPN");
            if (ov) {
                endpoint_options::Profile cfg(ov->application);
                check(cfg.remote_count() == 2 && cfg.enabled("remote-random"), "OpenVPN multi-remote + remote-random preserved");
                check(cfg.text("tls-auth-mode") == "tls-crypt-v2", "tls-crypt-v2 parsed");
                auto auth = cfg.child("authentication");
                check(auth.text("username") == "corp-user" && !auth.text("password-file").empty(), "auth-user-pass parsed");
                check(cfg.number("keepalive") == 10 && cfg.number("keepalive", 1) == 86400, ".ovpn 24h timeout preserved in KDL");
                check(cfg.number("mss-fix") == 1360 && cfg.number("reneg-sec") == 3600 &&
                      cfg.number("explicit-exit-notify") == 2, "mssfix/reneg/exit-notify parsed");
                check(cfg.count("pull-filter") == 1 && cfg.text("pull-filter", 1) == "redirect-gateway", "pull-filter parsed");
            }
        }

        // Legacy/insecure .ovpn directives MUST be rejected
        for (std::string_view bad : {
                 "client\ndev tap\nremote vpn.test 1194\n",
                 "client\ndev tun\nremote vpn.test 1194\ncomp-lzo yes\n",
                 "client\ndev tun\nremote vpn.test 1194\ncipher AES-256-CBC\n"}) {
            auto r = provider::parse_subscription(bad, provider::ProviderFormat::ovpn);
            check(!r.has_value(), "legacy .ovpn directive rejected");
        }
    }
}
