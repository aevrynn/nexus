#if !defined(_WIN32)
#include <sys/stat.h>
#endif

import std;
import config;
import glaze;
import provider;
import provider.kdl_escape;
import provider.secret_file;
import provider.workspace_compose;

namespace {
    int g_failures = 0;

    auto check(bool cond, std::string_view msg) -> void {
        if (!cond) {
            std::cerr << "FAIL: " << msg << '\n';
            ++g_failures;
        }
    }

    struct TempDir {
        std::filesystem::path path;
        explicit TempDir(std::string_view prefix) {
            auto stamp = std::chrono::steady_clock::now().time_since_epoch().count();
            path = std::filesystem::temp_directory_path() / (std::string(prefix) + "-" + std::to_string(stamp));
            std::filesystem::create_directories(path);
        }
        ~TempDir() {
            std::error_code ec;
            std::filesystem::remove_all(path, ec);
        }
    };

    auto assert_no_legacy_kdl(std::string_view kdl, std::string_view label) -> void {
        for (std::string_view forbidden : {
                 "endpoint-independent-nat", "independent-cache", "connect-ip-outbound",
                 "type=\"wireguard\"", "type=\"tailscale\"", "type=\"openvpn\"", "type=\"openconnect\""}) {
            if (forbidden.starts_with("type=")) {
                auto bad_ob = "outbound \"";
                std::size_t pos = 0;
                while ((pos = kdl.find(bad_ob, pos)) != std::string_view::npos) {
                    auto nl = kdl.find('\n', pos);
                    auto line = kdl.substr(pos, nl == std::string_view::npos ? kdl.size() - pos : nl - pos);
                    check(!line.contains(forbidden), std::string(label) + ": forbidden legacy outbound " + std::string(forbidden));
                    pos += 9;
                }
            } else {
                check(!kdl.contains(forbidden), std::string(label) + ": forbidden legacy KDL field " + std::string(forbidden));
            }
        }
        check(!kdl.contains("\n    gso ") && !kdl.contains("\n  gso "), std::string(label) + ": forbidden legacy gso");
    }

    auto test_deprecated_singbox_fields_rejected() -> void {
        struct Case { std::string_view name; std::string_view json; };
        constexpr std::string_view kMinValid = R"({"type":"direct","tag":"direct"})";
        std::vector<Case> cases = {
            {"outbound.wireguard", R"({"outbounds":[{"type":"wireguard","tag":"wg","server":"1.1.1.1","server_port":51820}]})"},
            {"wireguard.allowed_ips", R"({"endpoints":[{"type":"wireguard","tag":"wg","peers":[{"allowed_ips":[]}]}]})"},
            {"naive.legacy_window", R"({"outbounds":[{"type":"naive","server":"example.test","server_port":443,"quic_session_receive_window":"1MB"}]})"},
            {"outbound.dns", R"({"outbounds":[{"type":"dns","tag":"dns-out"}]})"},
            {"outbound.shadowsocksr", R"({"outbounds":[{"type":"shadowsocksr","tag":"ssr"}]})"},
            {"outbound.vmess", R"({"outbounds":[{"type":"vmess","tag":"vm"}]})"},
            {"outbound.hysteria", R"({"outbounds":[{"type":"hysteria","tag":"hy1"}]})"},
            {"direct.override_address", R"({"outbounds":[{"type":"direct","tag":"d","override_address":"1.2.3.4"}]})"},
            {"direct.override_port", R"({"outbounds":[{"type":"direct","tag":"d","override_port":443}]})"},
            {"outbound.domain_strategy", R"({"outbounds":[{"type":"direct","tag":"d","domain_strategy":"ipv4_only"}]})"},
            {"outbound.numeric_fallback_delay", R"({"outbounds":[{"type":"direct","tag":"d","fallback_delay":300}]})"},
            {"outbound.proxy_protocol", R"({"outbounds":[{"type":"direct","tag":"d","proxy_protocol":1}]})"},
            {"tls.acme", R"({"outbounds":[{"type":"vless","tag":"v","server":"a.test","server_port":443,"uuid":"u","tls":{"enabled":true,"acme":{"domain":["a.test"]}}}]})"},
            {"tls.boolean_fragment", R"({"outbounds":[{"type":"trojan","tag":"t","server":"a.test","server_port":443,"password":"pw","tls":{"enabled":true,"fragment":true}}]})"},
            {"tls.record_fragment", R"({"outbounds":[{"type":"trojan","tag":"t","server":"a.test","server_port":443,"password":"pw","tls":{"enabled":true,"record_fragment":false}}]})"},
            {"tls.fragment.disorder", R"({"outbounds":[{"type":"trojan","tag":"t","server":"a.test","server_port":443,"password":"pw","tls":{"enabled":true,"fragment":"disorder"}}]})"},
            {"tls.fragment_fallback_delay", R"({"outbounds":[{"type":"trojan","tag":"t","server":"a.test","server_port":443,"password":"pw","tls":{"enabled":true,"fragment":"segment","fragment_fallback_delay":"50ms"}}]})"},
            {"ech.pq_signature_schemes_enabled", R"({"outbounds":[{"type":"vless","tag":"v","server":"a.test","server_port":443,"uuid":"u","tls":{"enabled":true,"ech":{"enabled":true,"pq_signature_schemes_enabled":true}}}]})"},
            {"ech.dynamic_record_sizing_disabled", R"({"outbounds":[{"type":"vless","tag":"v","server":"a.test","server_port":443,"uuid":"u","tls":{"enabled":true,"ech":{"enabled":true,"dynamic_record_sizing_disabled":true}}}]})"},
            {"inbound.sniff", R"({"inbounds":[{"type":"mixed","listen_port":7890,"sniff":true}],"outbounds":[{"type":"direct","tag":"d"}]})"},
            {"inbound.domain_strategy", R"({"inbounds":[{"type":"mixed","listen_port":7890,"domain_strategy":"ipv4_only"}],"outbounds":[{"type":"direct","tag":"d"}]})"},
            {"tun.stack", R"({"inbounds":[{"type":"tun","stack":"gvisor"}],"outbounds":[{"type":"direct","tag":"d"}]})"},
            {"tun.gso", R"({"inbounds":[{"type":"tun","gso":true}],"outbounds":[{"type":"direct","tag":"d"}]})"},
            {"tun.endpoint_independent_nat", R"({"inbounds":[{"type":"tun","endpoint_independent_nat":true}],"outbounds":[{"type":"direct","tag":"d"}]})"},
            {"tun.inet4_address", R"({"inbounds":[{"type":"tun","inet4_address":"172.19.0.1/30"}],"outbounds":[{"type":"direct","tag":"d"}]})"},
            {"tun.inet6_address", R"({"inbounds":[{"type":"tun","inet6_address":"fdfe::1/126"}],"outbounds":[{"type":"direct","tag":"d"}]})"},
            {"tun.inet4_route_address", R"({"inbounds":[{"type":"tun","inet4_route_address":["0.0.0.0/0"]}],"outbounds":[{"type":"direct","tag":"d"}]})"},
            {"route.geoip", R"({"outbounds":[{"type":"direct","tag":"d"}],"route":{"geoip":{"path":"geoip.db"}}})"},
            {"route.geosite", R"({"outbounds":[{"type":"direct","tag":"d"}],"route":{"geosite":{"path":"geosite.db"}}})"},
            {"route.rule_set.download_detour", R"({"outbounds":[{"type":"direct","tag":"d"}],"route":{"rule_set":[{"tag":"r","type":"remote","format":"binary","url":"https://a.test/r.srs","download_detour":"d"}]}})"},
            {"route.rules.geoip", R"({"outbounds":[{"type":"direct","tag":"d"}],"route":{"rules":[{"geoip":["cn"],"outbound":"d"}]}})"},
            {"route.rules.boolean_tls_fragment", R"({"outbounds":[{"type":"direct","tag":"d"}],"route":{"rules":[{"domain":"a.test","outbound":"d","tls_fragment":false}]}})"},
            {"route.rules.tls_record_fragment", R"({"outbounds":[{"type":"direct","tag":"d"}],"route":{"rules":[{"domain":"a.test","outbound":"d","tls_record_fragment":true}]}})"},
            {"route.rules.tls_fragment.segment", R"({"outbounds":[{"type":"direct","tag":"d"}],"route":{"rules":[{"domain":"a.test","outbound":"d","tls_fragment":"segment"}]}})"},
            {"route.rules.tls_fragment.disorder", R"({"outbounds":[{"type":"direct","tag":"d"}],"route":{"rules":[{"domain":"a.test","outbound":"d","tls_fragment":"disorder"}]}})"},
            {"route.rules.tls_fragment.reject", R"({"outbounds":[{"type":"direct","tag":"d"}],"route":{"rules":[{"domain":"a.test","action":"reject","tls_fragment":"record"}]}})"},
            {"route.rules.tls_fragment_fallback_delay", R"({"outbounds":[{"type":"direct","tag":"d"}],"route":{"rules":[{"domain":"a.test","outbound":"d","tls_fragment":"record","tls_fragment_fallback_delay":"50ms"}]}})"},
            {"route.rules.geosite", R"({"outbounds":[{"type":"direct","tag":"d"}],"route":{"rules":[{"geosite":["cn"],"outbound":"d"}]}})"},
            {"route.rules.source_geoip", R"({"outbounds":[{"type":"direct","tag":"d"}],"route":{"rules":[{"source_geoip":["cn"],"outbound":"d"}]}})"},
            {"route.rules.rule_set_ipcidr_match_source", R"({"outbounds":[{"type":"direct","tag":"d"}],"route":{"rules":[{"rule_set":["r"],"rule_set_ipcidr_match_source":true,"outbound":"d"}]}})"},
            {"route.rules.rule_set_ip_cidr_accept_empty", R"({"outbounds":[{"type":"direct","tag":"d"}],"route":{"rules":[{"rule_set":["r"],"rule_set_ip_cidr_accept_empty":true,"outbound":"d"}]}})"},
            {"dns.independent_cache", R"({"outbounds":[{"type":"direct","tag":"d"}],"dns":{"independent_cache":true,"servers":[{"type":"local","tag":"l"}]}})"},
            {"dns.fakeip", R"({"outbounds":[{"type":"direct","tag":"d"}],"dns":{"fakeip":{"enabled":true},"servers":[{"type":"local","tag":"l"}]}})"},
            {"dns.servers.legacy_address", R"({"outbounds":[{"type":"direct","tag":"d"}],"dns":{"servers":[{"tag":"cf","address":"https://1.1.1.1/dns-query"}]}})"},
            {"dns.rules.outbound", R"({"outbounds":[{"type":"direct","tag":"d"}],"dns":{"servers":[{"type":"local","tag":"l"}],"rules":[{"outbound":["any"],"server":"l"}]}})"},
            {"experimental.cache_file.store_rdrc", R"({"outbounds":[{"type":"direct","tag":"d"}],"experimental":{"cache_file":{"enabled":true,"store_rdrc":true}}})"},
        };
        (void)kMinValid;
        for (auto const& tc : cases) {
            auto r = provider::parse_subscription(tc.json, provider::ProviderFormat::singbox_json);
            check(!r.has_value(), std::string("deprecated sing-box field MUST be rejected: ") + std::string(tc.name));
            if (!r) check(!r.error().empty(), std::string("diagnostic error non-empty for ") + std::string(tc.name));
        }
    }

    auto test_singbox_full_conversion(TempDir const& tmp) -> void {
        constexpr std::string_view kModern = R"json({
          "dns": {
            "servers": [
              {"tag": "local-dns", "type": "local"},
              {"tag": "cf-udp", "type": "udp", "server": "1.1.1.1", "server_port": 53},
              {"tag": "doh-dns", "type": "https", "server": "dns.google", "server_port": 443, "path": "/dns-query", "domain_resolver": "cf-udp"},
              {"tag": "ts-dns", "type": "tailscale", "endpoint": "ts-ep", "accept_default_resolvers": true, "accept_search_domain": true}
            ]
          },
          "http_clients": [
            {"tag": "ruleset-http", "detour": "direct", "domain_resolver": "cf-udp"}
          ],
          "endpoints": [
            {
              "type": "wireguard", "tag": "wg-multi", "listen_port": 51821, "mtu": 1380,
              "private_key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
              "address": ["10.9.0.2/32", "fd09::2/128"],
              "peers": [
                {"tag": "primary", "address": "198.51.100.10", "port": 51820, "public_key": "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=",
                 "persistent_keepalive_interval": 25, "reserved": [1, 2, 3]}
              ]
            },
            {
              "type": "tailscale", "tag": "ts-ep", "control_url": "https://controlplane.tailscale.com",
              "auth_key": "tskey-auth-test-1234", "state_directory": "/var/lib/nexus/ts",
              "hostname": "nexus-box", "ephemeral": true, "accept_routes": true,
              "advertise_routes": ["10.20.0.0/24"], "exit_node": "100.64.0.1", "exit_node_allow_lan_access": true
            },
            {
              "type": "openvpn-client", "tag": "ovpn-ep", "transport": "udp", "mtu": 1400, "mss_fix": 1360,
              "servers": [
                {"server": "vpn1.example.test", "server_port": 1194, "transport": "udp"},
                {"server": "vpn2.example.test", "server_port": 443, "transport": "tcp"}
              ],
              "data_ciphers": ["aes-256-gcm", "chacha20-poly1305"],
              "username": "alice", "password": "secret-password",
              "tls_auth_mode": "tls-crypt",
              "static_key": "-----BEGIN OpenVPN Static key V1-----\n00112233\n-----END OpenVPN Static key V1-----\n",
              "tls": {
                "server_name": "vpn.example.test",
                "certificate": "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n",
                "client_certificate": "-----BEGIN CERTIFICATE-----\nMIIC\n-----END CERTIFICATE-----\n",
                "client_key": "-----BEGIN PRIVATE KEY-----\nMIIE\n-----END PRIVATE KEY-----\n"
              }
            },
            {
              "type": "openconnect", "tag": "oc-ep", "server": "oc.example.test", "server_port": 443,
              "username": "bob", "password": "oc-password", "group": "engineering",
              "token_mode": "totp", "token_secret": "JBSWY3DPEHPK3PXP", "dtls": false, "user_agent": "AnyConnect",
              "tls": {"server_name": "oc.example.test"}
            },
            {
              "type": "masque-client", "tag": "masque-ep", "server": "masque.example.test", "server_port": 443,
              "authority": "masque.example.test", "version": 3, "path": "/.well-known/masque/ip/*/*/",
              "bearer": "masque-token-xyz", "address": ["10.77.0.2/32"], "advertise_routes": ["10.77.0.0/24"], "mtu": 1350,
              "tls": {"server_name": "masque.example.test", "alpn": ["h3"]}
            }
          ],
          "outbounds": [
            {"type": "direct", "tag": "direct"},
            {
              "type": "shadowtls", "tag": "stls-v3", "version": 3, "server": "stls.example.test", "server_port": 443,
              "password": "stls-password", "domain_resolver": "cf-udp",
              "tls": {"enabled": true, "server_name": "cdn.example.test", "utls": {"fingerprint": "chrome"}}
            },
            {
              "type": "snell", "tag": "snell-v4", "server": "127.0.0.1", "server_port": 8388,
              "version": 4, "psk": "snell-v4-psk", "obfs_mode": "tls", "obfs_host": "obfs.example.test",
              "detour": "stls-v3", "reuse": true
            },
            {
              "type": "snell", "tag": "snell-v6", "server": "snell6.example.test", "server_port": 9443,
              "version": 6, "psk": "snell-v6-psk", "mode": "unshaped", "userkey": "user-secret-key",
              "domain_resolver": "cf-udp"
            },
            {"type": "tor", "tag": "tor-out", "torrc": {"SocksPort": 9150}},
            {
              "type": "vless", "tag": "vl-ws", "server": "ws.example.test", "server_port": 443,
              "uuid": "11111111-2222-3333-4444-555555555555", "domain_resolver": "cf-udp",
              "tls": {"enabled": true, "server_name": "ws.example.test", "fragment": "record", "alpn": ["http/1.1"]},
              "transport": {"type": "ws", "path": "/ws", "headers": {"Host": "ws.example.test"},
                            "max_early_data": 2048, "early_data_header_name": "Sec-WebSocket-Protocol"}
            },
            {
              "type": "trojan", "tag": "tr-grpc", "server": "grpc.example.test", "server_port": 443,
              "password": "tr-pw",
              "tls": {"enabled": true, "server_name": "grpc.example.test", "fragment": "segment"},
              "transport": {"type": "grpc", "service_name": "tun", "idle_timeout": "15s", "ping_timeout": "5s", "permit_without_stream": true}
            },
            {"type": "selector", "tag": "main-sel", "outbounds": ["vl-ws", "snell-v4", "snell-v6", "wg-multi", "ts-ep", "ovpn-ep", "oc-ep", "masque-ep", "tor-out", "direct"]}
          ],
          "route": {
            "default_domain_resolver": "cf-udp",
            "default_http_client": "ruleset-http",
            "rule_set": [
              {"tag": "ads-srs", "type": "remote", "format": "binary", "url": "https://rules.example.test/ads.srs", "http_client": "ruleset-http"}
            ],
            "rules": [
              {"action": "sniff", "sniffer": "tls", "timeout": "300ms", "override_destination": true},
              {"protocol": "dns", "action": "hijack-dns"},
              {"domain_suffix": ["resolve.example.test"], "action": "resolve", "server": "cf-udp", "strategy": "prefer_ipv4"},
              {"domain_suffix": ["frag.example.test"], "action": "route-options", "tls_fragment": "record", "udp_timeout": "30s", "fallback_delay": "200ms"},
              {"domain_suffix": ["lan.example.test"], "action": "bypass", "outbound": "direct"},
              {"rule_set": ["ads-srs"], "action": "reject", "method": "drop"},
              {"dns_server_address": {"ts-dns": "100.100.100.100"}, "dns_search_domain": ["corp.ts.net"], "outbound": "ts-ep"}
            ],
            "final": "main-sel"
          }
        })json";

        provider::ConvertOptions opts{};
        opts.secrets_dir = (tmp.path / "sb-modern-sec").string();
        opts.ca_file = "/etc/ssl/certs/ca-certificates.crt";
        auto conv = provider::convert_config_to_kdl(kModern, opts);
        check(conv.has_value(), conv ? "sing-box converted" : "sing-box convert failed: " + conv.error());
        if (!conv) return;
        assert_no_legacy_kdl(conv->first, "modern sing-box");
        check(conv->first.contains("endpoints {"), "modern sing-box emits top-level endpoints {}");
        check(conv->first.contains("endpoint \"wg-multi\" type=\"wireguard\""), "emits wg-multi endpoint");
        check(conv->first.contains("endpoint \"ts-ep\" type=\"tailscale\""), "emits ts-ep endpoint");
        check(conv->first.contains("endpoint \"ovpn-ep\" type=\"openvpn-client\""), "emits ovpn-ep endpoint");
        check(conv->first.contains("endpoint \"oc-ep\" type=\"openconnect\""), "emits oc-ep endpoint");
        check(conv->first.contains("endpoint \"masque-ep\" type=\"masque-client\""), "emits masque-ep endpoint");
        check(conv->first.contains("outbound \"stls-v3\" type=\"shadowtls\""), "emits shadowtls outbound");
        check(conv->first.contains("outbound \"snell-v4\" type=\"snell\"") && conv->first.contains("obfs-mode \"tls\""), "emits snell v4 tls obfs");
        check(conv->first.contains("outbound \"snell-v6\" type=\"snell\"") && conv->first.contains("mode \"unshaped\"") && conv->first.contains("user-file "), "emits snell v6 unshaped + user-file");
        check(conv->first.contains("outbound \"tor-out\" type=\"socks5\"") && conv->first.contains("port=9150"), "emits tor as TCP-only socks5");
        check(conv->first.contains("action=\"hijack-dns\"") && conv->first.contains("action=\"route-options\"") &&
              conv->first.contains("action=\"bypass\"") && conv->first.contains("action=\"reject\" method=\"drop\"") &&
              conv->first.contains("action=\"sniff\"") && conv->first.contains("action=\"resolve\""),
              "emits all sing-box route rule actions");
        check(conv->first.contains("dns-server-address \"ts-dns=100.100.100.100\"") &&
              conv->first.contains("dns-search-domain \"corp.ts.net\""),
              "emits dns-server-address and dns-search-domain predicates");

        auto parsed = config::parse_kdl(conv->first);
        check(parsed.has_value(), parsed ? "modern sing-box KDL passes config::parse_kdl" : "parse_kdl failed: " + parsed.error());
        if (!parsed) return;
        check(parsed->endpoints.size() == 5, "parsed 5 L3 endpoints");
        check(parsed->shadowtls_outbounds.size() == 1, "parsed 1 shadowtls outbound");
        check(parsed->vless_outbounds.size() == 1 && !parsed->vless_outbounds[0].config.effective_tls_fragment().enabled &&
              parsed->vless_outbounds[0].config.effective_tls_fragment().record_fragment, "VLESS record fragmentation only");
        check(parsed->trojan_outbounds.size() == 1 && parsed->trojan_outbounds[0].config.tls_fragment.enabled &&
              !parsed->trojan_outbounds[0].config.tls_fragment.record_fragment, "Trojan TCP segmentation only");
        check(conv->first.contains("tls-record-fragment=#true"), "route-options preserves TLS record fragmentation");
        check(parsed->snell_outbounds.size() == 2, "parsed 2 snell outbounds (v4 + v6)");
        check(parsed->tcp_proxy_outbounds.size() == 1 && !parsed->tcp_proxy_outbounds[0].config.udp, "tor outbound is TCP-only socks5");
    }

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
            auto const* ov = std::get_if<config::OpenVpnClientEndpoint>(&parsed->endpoints[0].config);
            check(ov != nullptr, "endpoint[0] is OpenVpnClientEndpoint");
            if (ov) {
                check(ov->servers.size() == 2 && ov->remote_random, "OpenVPN multi-remote + remote-random preserved");
                check(ov->tls_auth_mode == config::OpenVpnTlsAuthMode::tls_crypt_v2, "tls-crypt-v2 parsed");
                check(ov->username == "corp-user" && ov->password_file.has_value(), "auth-user-pass parsed");
                check(ov->keepalive_s == 10 && ov->keepalive_timeout_s == 86400, ".ovpn 24h timeout preserved in KDL");
                check(ov->mss_fix == 1360 && ov->reneg_sec == 3600 && ov->explicit_exit_notify == 2, "mssfix/reneg/exit-notify parsed");
                check(ov->pull_filters.size() == 1 && ov->pull_filters[0].prefix == "redirect-gateway", "pull-filter parsed");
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

    auto test_workspace_v2_endpoints_and_roundtrip(TempDir const& tmp) -> void {
        constexpr std::string_view kHost = R"json({
          "schema_version": 2, "platform": "desktop-linux",
          "inbounds": [
            {"tag": "local-mixed", "type": "mixed", "listen": "127.0.0.1:7890"},
            {"tag": "tun-in", "type": "tun", "interface_name": "nx0", "mtu": 1480,
             "inet4_address": "198.18.0.1/30", "udp_mapping": "endpoint-independent", "udp_filtering": "address-dependent"}
          ]
        })json";
        constexpr std::string_view kWs = R"json({
          "schema_version": 2,
          "outbounds": [
            {"id":"ob_wg","tag":"ob_wg","name":"WG","kind":"protocol","node":{
              "protocol":"wireguard","server":"198.51.100.1","port":51820,"password":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
              "extra":{"wg_peer_public_key":"BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=","wg_local_addresses":["10.8.0.2/32"],"wg_mtu":1400,"endpoint_on_demand":true}
            }},
            {"id":"ob_ts","tag":"ob_ts","name":"TS","kind":"protocol","node":{
              "protocol":"tailscale","extra":{"ts_control_url":"https://controlplane.tailscale.com","ts_auth_key":"tskey-1","ts_hostname":"box1","ts_ephemeral":true,"ts_accept_routes":true}
            }},
            {"id":"ob_ov","tag":"ob_ov","name":"OVPN","kind":"protocol","node":{
              "protocol":"openvpn-client","server":"vpn.example.test","port":1194,"username":"u1","password":"p1",
              "tls":{"enabled":true,"sni":"vpn.example.test","ca_pem":"-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n","client_cert_pem":"-----BEGIN CERTIFICATE-----\nMIIC\n-----END CERTIFICATE-----\n","client_key_pem":"-----BEGIN PRIVATE KEY-----\nMIIE\n-----END PRIVATE KEY-----\n"},
              "extra":{"ovpn_transport":"udp","ovpn_data_ciphers":["aes-256-gcm"],"ovpn_tls_auth_mode":"tls-crypt","ovpn_static_key_pem":"-----BEGIN OpenVPN Static key V1-----\n00\n-----END OpenVPN Static key V1-----\n","ovpn_mss_fix":1380}
            }},
            {"id":"ob_oc","tag":"ob_oc","name":"OC","kind":"protocol","node":{
              "protocol":"openconnect","server":"oc.example.test","port":443,"username":"u2","password":"p2",
              "tls":{"enabled":true,"sni":"oc.example.test"},"extra":{"oc_group":"corp","oc_dtls":false}
            }},
            {"id":"ob_mq","tag":"ob_mq","name":"MQ","kind":"protocol","node":{
              "protocol":"masque-client","server":"mq.example.test","port":443,"password":"tok",
              "tls":{"enabled":true,"sni":"mq.example.test","alpn":["h3"]},
              "extra":{"masque_authority":"mq.example.test","masque_version":3,"masque_path":"/ip","masque_local_addresses":["10.90.0.2/32"],"masque_mtu":1350}
            }},
            {"id":"ob_sn6","tag":"ob_sn6","name":"Snell6","kind":"protocol","node":{
              "protocol":"snell","server":"sn6.example.test","port":9443,"password":"psk",
              "extra":{"snell_version":6,"snell_mode":"unshaped","snell_userkey":"uk"}
            }},
            {"id":"ob_stls","tag":"ob_stls","name":"STLS","kind":"protocol","node":{
              "protocol":"shadowtls","server":"stls.example.test","port":443,"password":"pw",
              "tls":{"enabled":true,"sni":"cdn.example.test"},"extra":{"shadowtls_strict_tls13":true}
            }},
            {"id":"ob_tor","tag":"ob_tor","name":"Tor","kind":"protocol","node":{"protocol":"tor"}},
            {"id":"ob_cust","tag":"ob_cust","name":"CustomEP","kind":"custom_kdl",
             "custom_kdl":"endpoint \"{{tag}}\" type=\"tailscale\" {\n  hostname \"cust-ts\"\n}\n"}
          ],
          "groups": [{"id":"grp_proxy","tag":"proxy","name":"Proxy","mode":"selector","filters":[{"subscription_id":"*"}]}]
        })json";

        provider::WorkspaceComposeOptions copts{};
        copts.secrets_dir = (tmp.path / "ws-sec").string();
        auto res = provider::compose_workspace(kWs, kHost, copts);
        check(res.ok, res.ok ? "Workspace v2 multi-endpoint compose succeeded" : "compose failed: " + (res.errors.empty() ? "" : res.errors.front()));
        if (res.ok) {
            assert_no_legacy_kdl(res.kdl, "workspace v2 compose");
            check(res.kdl.contains("udp-mapping \"endpoint-independent\"") && res.kdl.contains("udp-filtering \"address-dependent\""),
                  "TUN emits modern udp-mapping & udp-filtering");
            check(res.kdl.contains("endpoint \"ob_wg\" type=\"wireguard\"") &&
                  res.kdl.contains("endpoint \"ob_ts\" type=\"tailscale\"") &&
                  res.kdl.contains("endpoint \"ob_ov\" type=\"openvpn-client\"") &&
                  res.kdl.contains("endpoint \"ob_oc\" type=\"openconnect\"") &&
                  res.kdl.contains("endpoint \"ob_mq\" type=\"masque-client\"") &&
                  res.kdl.contains("endpoint \"ob_cust\" type=\"tailscale\""),
                  "all 6 workspace endpoints emitted into top-level endpoints {}");
            check(res.kdl.contains("outbound \"ob_sn6\" type=\"snell\"") && res.kdl.contains("mode \"unshaped\""),
                  "workspace Snell v6 emitted cleanly");
            check(res.kdl.contains("outbound \"ob_tor\" type=\"socks5\""), "workspace Tor emitted as socks5");
        }

        // Verify share bundle export + import round-trip preserves endpoint extra fields
        auto exp = provider::export_workspace_share(kWs, {"ob_ov", "ob_ts", "ob_sn6"});
        check(exp.ok && exp.exported_count == 3, "share export of endpoints + Snell v6 succeeded");
        if (exp.ok) {
            constexpr std::string_view kEmptyWs = R"json({"schema_version":2,"outbounds":[],"groups":[]})json";
            auto imp = provider::import_workspace_share(kEmptyWs, exp.uri);
            check(imp.ok && imp.imported_ids.size() == 3, "share import round-trip succeeded");
            if (imp.ok) {
                auto re = provider::compose_workspace(imp.workspace_json, kHost, copts);
                check(re.ok && re.kdl.contains("type=\"openvpn-client\"") && re.kdl.contains("type=\"tailscale\"") &&
                      re.kdl.contains("mode \"unshaped\""),
                      "share round-tripped endpoints + Snell v6 re-compose cleanly");
            }
        }

        auto frag = provider::refresh_workspace_subscription(
            R"({"schema_version":2,"subscriptions":[{"id":"sb","name":"SB","kind":"full_config"}]})",
            R"({"outbounds":[{"type":"trojan","tag":"t","server":"a.test","server_port":443,"password":"pw","tls":{"enabled":true,"fragment":""}},
                {"type":"direct","tag":"d"}],"route":{"rules":[{"domain":"a.test","outbound":"d","tls_fragment":"record"}],"final":"t"}})",
            {.subscription_id = "sb", .format = provider::ProviderFormat::singbox_json});
        check(frag.ok && frag.workspace_json.contains("\"tls_fragment\":true"), "workspace refresh preserves TLS record fragmentation");

        // Verify workspace refresh-subscription --format ovpn imports structured openvpn-client node
        constexpr std::string_view kSubWs = R"json({
          "schema_version": 2,
          "subscriptions": [{"id":"sub_ovpn","name":"CorpVPN","kind":"node_list"}]
        })json";
        constexpr std::string_view kSimpleOvpn =
            "client\ndev tun\nproto udp\nremote ov.corp.test 1194\n"
            "<ca>\n-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n</ca>\n";
        auto ref = provider::refresh_workspace_subscription(
            kSubWs, kSimpleOvpn, {.subscription_id = "sub_ovpn", .format = provider::ProviderFormat::ovpn});
        check(ref.ok && ref.added_nodes == 1, ref.ok ? "refresh .ovpn succeeded" : "refresh .ovpn failed: " + (ref.errors.empty() ? "" : ref.errors.front()));
        if (ref.ok) {
            auto comp = provider::compose_workspace(ref.workspace_json, kHost, copts);
            check(comp.ok && comp.kdl.contains("type=\"openvpn-client\""),
                  comp.ok ? "refreshed .ovpn workspace composes to openvpn-client endpoint"
                          : "refreshed .ovpn compose failed: " + (comp.errors.empty() ? "" : comp.errors.front()));
        }
    }
}

#include "provider_security_audit_tests.hpp"
#include "provider_edge_audit_tests.hpp"
#include "provider_regression_audit_tests.hpp"

int main() {
    TempDir tmp("nexus-provider-sb-ovpn");
    test_deprecated_singbox_fields_rejected();
    test_singbox_full_conversion(tmp);
    test_ovpn_direct_import_and_validation(tmp);
    test_workspace_v2_endpoints_and_roundtrip(tmp);
    test_c1_secret_files_and_abs_paths(tmp);
    test_c1_ovpn_hardening(tmp);
    test_c1_singbox_and_kdl_escape(tmp);
    test_r2_secret_files_and_content_addressing(tmp);
    test_r2_singbox_routes_http_clients_and_json(tmp);
    test_r2_ovpn_and_l3_import(tmp);
    test_r3_c1_fixes(tmp);
    if (g_failures != 0) {
        std::cerr << g_failures << " test(s) failed\n";
        return 1;
    }
    std::cout << "PASS: provider_singbox_ovpn_unit\n";
    return 0;
}
