#pragma once
#include "endpoint_options.hpp"
// Pass C1 Codex Audit regression tests (C-H1..C-H6, C-M2, C-M3, C-M6, C-M8, C-M9, C-M11..C-M13, C-M18).

namespace {
    auto test_c1_secret_files_and_abs_paths(TempDir const& tmp) -> void {
        // C-H6: Platform-aware absolute path validation (Windows drive, UNC, extended, POSIX)
        check(provider::is_windows_absolute_path("C:\\nexus\\sec.pem"), "win drive backslash abs");
        check(provider::is_windows_absolute_path("d:/nexus/sec.pem"), "win drive slash abs");
        check(provider::is_windows_absolute_path("\\\\server\\share\\sec.pem"), "win UNC backslash abs");
        check(!provider::is_windows_absolute_path("//server/share/sec.pem"), "win reject slash UNC (matches kdl_common)");
        check(provider::is_windows_absolute_path("\\\\?\\C:\\nexus\\sec.pem"), "win extended drive abs");
        check(provider::is_windows_absolute_path("\\\\?\\UNC\\srv\\sh\\sec.pem"), "win extended UNC abs");
        check(!provider::is_windows_absolute_path(""), "win reject empty");
        check(!provider::is_windows_absolute_path("rel\\sec.pem"), "win reject relative");
        check(!provider::is_windows_absolute_path("C:rel.pem"), "win reject drive-relative");
        check(!provider::is_windows_absolute_path("C:"), "win reject bare drive");
        check(!provider::is_windows_absolute_path("\\\\server"), "win reject UNC without share");
        check(!provider::is_windows_absolute_path("\\\\"), "win reject bare UNC");
        check(!provider::is_windows_absolute_path("/etc/ca.pem"), "win reject POSIX path");
        std::string nul_win("C:\\a"); nul_win.push_back('\0'); nul_win += "b";
        check(!provider::is_windows_absolute_path(nul_win), "win reject NUL");
        check(provider::is_posix_absolute_path("/etc/ca.pem"), "posix abs");
        check(!provider::is_posix_absolute_path("rel/ca.pem"), "posix reject relative");
        check(!provider::is_posix_absolute_path("C:\\a"), "posix reject win drive");
        check(provider::is_host_absolute_path("/etc/ca.pem") && !provider::is_host_absolute_path("ca.pem"), "host abs check");

        // C-H1: Hardened secret file batch + memoized writer (0600, O_NOFOLLOW, inode/mtime preservation)
        auto sdir = tmp.path / "c1-sec-dir";
        std::array<provider::SecretFileWrite, 2> batch{{
            {"a.secret", "secret-alpha", (sdir / "a.secret").string()},
            {"b.secret", "secret-beta", (sdir / "b.secret").string()},
        }};
        auto bw = provider::write_secret_files_batch(sdir, batch);
        check(bw.has_value(), bw ? "batch secret write ok" : "batch write failed: " + bw.error());
#if !defined(_WIN32)
        struct stat st{};
        check(::stat((sdir / "a.secret").c_str(), &st) == 0 && (st.st_mode & 0777) == 0600, "batch secret mode 0600");
        check(::stat(sdir.c_str(), &st) == 0 && (st.st_mode & 0777) == 0700, "secret dir mode 0700");
#endif
        std::array<provider::SecretFileWrite, 1> bad_name{{{"../escape.secret", "x", "x"}}};
        check(!provider::write_secret_files_batch(sdir, bad_name).has_value(), "reject traversal filename");

        auto mw1 = provider::write_secret_file_memoized(sdir, "memo.secret", "val-1");
        check(mw1.has_value() && mw1->created, "memoized first write creates file");
#if !defined(_WIN32)
        struct stat st1{}, st2{};
        check(::stat((sdir / "memo.secret").c_str(), &st1) == 0 && (st1.st_mode & 0777) == 0600, "memoized mode 0600");
        auto mw2 = provider::write_secret_file_memoized(sdir, "memo.secret", "val-1");
        check(mw2.has_value() && !mw2->created, "memoized hit skips create");
        check(::stat((sdir / "memo.secret").c_str(), &st2) == 0 && st1.st_ino == st2.st_ino, "memoized hit preserves inode");
        auto sym_dir = tmp.path / "c1-sec-sym";
        std::filesystem::create_directory_symlink(sdir, sym_dir);
        check(!provider::write_secret_file_memoized(sym_dir, "x.secret", "v").has_value(), "reject symlink secrets_dir");
#endif
    }

    auto test_c1_ovpn_hardening(TempDir const& tmp) -> void {
        // C-H2: Reject external local file path directives by default
        constexpr std::array<std::pair<std::string_view, std::string_view>, 8> kExtCases{{
            {"external ca", "client\ndev tun\nremote vpn.test 1194\nca /etc/passwd\n"},
            {"external cert", "client\ndev tun\nremote vpn.test 1194\ncert /etc/c.pem\n"},
            {"external key", "client\ndev tun\nremote vpn.test 1194\nkey /etc/k.pem\n"},
            {"external tls-auth", "client\ndev tun\nremote vpn.test 1194\ntls-auth /etc/ta.key 1\n"},
            {"external tls-crypt", "client\ndev tun\nremote vpn.test 1194\ntls-crypt /etc/tc.key\n"},
            {"external tls-crypt-v2", "client\ndev tun\nremote vpn.test 1194\ntls-crypt-v2 /etc/tc2.key\n"},
            {"external auth-user-pass", "client\ndev tun\nremote vpn.test 1194\nauth-user-pass /etc/creds\n"},
            {"mixed external+inline ca", "client\ndev tun\nremote vpn.test 1194\nca /etc/passwd\n<ca>\n-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n</ca>\n"},
        }};
        for (auto const& [label, body] : kExtCases) {
            auto r = provider::parse_subscription(body, provider::ProviderFormat::ovpn);
            check(!r.has_value(), std::string("C-H2 default reject: ") + std::string(label));
        }

        // Explicit local opt-in allows absolute external CA, still rejects relative CA & auth-user-pass file
        provider::ConvertOptions opt_ext{};
        opt_ext.secrets_dir = (tmp.path / "c1-ovpn-ext").string();
        opt_ext.allow_external_files = true;
        auto ok_ext = provider::convert_config_to_kdl(
            "client\ndev tun\nremote vpn.test 1194\nca /etc/ssl/certs/ca-certificates.crt\n", opt_ext);
        check(ok_ext.has_value() && ok_ext->first.contains("ca-file \"/etc/ssl/certs/ca-certificates.crt\""),
              "C-H2 allow_external_files accepts absolute external ca");
        auto bad_rel = provider::convert_config_to_kdl(
            "client\ndev tun\nremote vpn.test 1194\nca relative/ca.pem\n", opt_ext);
        check(!bad_rel.has_value(), "C-H3 allow_external_files still rejects relative ca (never falls back to system CA)");
        auto bad_aup = provider::convert_config_to_kdl(
            "client\ndev tun\nremote vpn.test 1194\nauth-user-pass /etc/creds\n", opt_ext);
        check(!bad_aup.has_value(), "C-H2 rejects external auth-user-pass file without inline creds");

        // C-H3: Unfulfilled [inline] ca, empty <ca>, and emit_outbound_kdl relative ca_file all fail closed
        check(!provider::parse_subscription("client\ndev tun\nremote vpn.test 1194\nca [inline]\n",
                                            provider::ProviderFormat::ovpn).has_value(), "C-H3 reject missing <ca>");
        check(!provider::parse_subscription("client\ndev tun\nremote vpn.test 1194\n<ca>\n   \n</ca>\n",
                                            provider::ProviderFormat::ovpn).has_value(), "C-H3 reject empty <ca>");
        provider::SecretWriter dummy_writer = [](std::string_view, std::string_view) -> std::expected<std::string, std::string> {
            return std::string("/tmp/dummy.sec");
        };
        provider::ParsedProxy rel_ca_ovpn{};
        rel_ca_ovpn.protocol = provider::ProxyProtocol::openvpn_client;
        rel_ca_ovpn.tag = "ov-rel"; rel_ca_ovpn.host = "vpn.test"; rel_ca_ovpn.port = 1194;
        rel_ca_ovpn.ca_file = "relative-ca.pem";
        check(!provider::emit_outbound_kdl(rel_ca_ovpn, dummy_writer, "/etc/ssl/certs/ca-certificates.crt").has_value(),
              "C-H3 emit_outbound_kdl endpoint fails closed on relative ca_file");
        provider::ParsedProxy rel_ca_tr{};
        rel_ca_tr.protocol = provider::ProxyProtocol::trojan;
        rel_ca_tr.tag = "tr-rel"; rel_ca_tr.host = "tr.test"; rel_ca_tr.port = 443; rel_ca_tr.secret = "pw";
        rel_ca_tr.ca_file = "relative-ca.pem";
        check(!provider::emit_outbound_kdl(rel_ca_tr, dummy_writer, "/etc/ssl/certs/ca-certificates.crt").has_value(),
              "C-H3 emit_outbound_kdl outbound fails closed on relative ca_file");

        // C-M2: Profile-wide proto stays default; per-remote override applies only to that remote
        provider::ConvertOptions opts{};
        opts.secrets_dir = (tmp.path / "c1-ovpn-proto").string();
        constexpr std::string_view kMultiProto =
            "client\ndev tun\nproto udp\nremote a.vpn.test 443 tcp\nremote b.vpn.test 1194\n"
            "<ca>\n-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n</ca>\n";
        auto mp = provider::convert_config_to_kdl(kMultiProto, opts);
        check(mp.has_value(), mp ? "C-M2 multi-remote convert ok" : "C-M2 failed: " + mp.error());
        if (mp) {
            auto parsed = config::parse_kdl(mp->first);
            check(parsed.has_value() && parsed->endpoints.size() == 1, "C-M2 multi-remote KDL valid");
            if (parsed && !parsed->endpoints.empty()) {
                auto const* ov = std::get_if<config::TlsIpEndpoint>(&parsed->endpoints[0].config);
                check(ov && ov->application.library == "module:openvpn", "multi-remote endpoint type");
                if (ov) {
                    endpoint_options::Profile cfg(ov->application);
                    check(cfg.text("transport") == "udp" && cfg.remote_count() == 2 &&
                          cfg.remote_transport(0) == "tcp" && cfg.remote_transport(1).empty() &&
                          cfg.child("servers").property("server", "host", 1) == "b.vpn.test",
                          "C-M2 remote[0]=tcp, remote[1]=default(udp), endpoint transport=udp");
                }
            }
        }
        constexpr std::string_view kSingleProto =
            "client\ndev tun\nproto udp\nremote solo.vpn.test 443 tcp\n"
            "<ca>\n-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n</ca>\n";
        auto sp = provider::convert_config_to_kdl(kSingleProto, opts);
        check(sp.has_value(), "C-M2 single-remote override convert ok");
        if (sp) {
            auto parsed = config::parse_kdl(sp->first);
            auto const* ov = (parsed && !parsed->endpoints.empty())
                ? std::get_if<config::TlsIpEndpoint>(&parsed->endpoints[0].config) : nullptr;
            check(ov && ov->application.library == "module:openvpn", "single-remote endpoint type");
            if (ov) {
                endpoint_options::Profile cfg(ov->application);
                check(cfg.text("transport") == "udp" && cfg.remote_count() == 1 && cfg.remote_transport(0) == "tcp",
                      "C-M2 single-remote preserves profile udp default while applying per-remote tcp override");
            }
        }

        // C-M3: Reject non-exact-hostname verify-x509-name modes cleanly
        constexpr std::array<std::string_view, 5> kBadVerify{
            "client\ndev tun\nremote vpn.test 1194\nverify-x509-name \"C=US, CN=vpn.test\" subject\n",
            "client\ndev tun\nremote vpn.test 1194\nverify-x509-name vpn.test\n",
            "client\ndev tun\nremote vpn.test 1194\nverify-x509-name vpn- name-prefix\n",
            "client\ndev tun\nremote vpn.test 1194\nverify-x509-name \"CN=vpn.test\" name\n",
            "client\ndev tun\nremote vpn.test 1194\nverify-x509-name vpn.test unknown-mode\n",
        };
        for (auto body : kBadVerify) {
            auto r = provider::parse_subscription(body, provider::ProviderFormat::ovpn);
            check(!r.has_value(), "C-M3 reject unsupported verify-x509-name");
        }
        auto ok_v = provider::parse_subscription(
            "client\ndev tun\nremote vpn.test 1194\nverify-x509-name edge.vpn.test name\n",
            provider::ProviderFormat::ovpn);
        check(ok_v.has_value() && ok_v->proxies[0].sni == "edge.vpn.test", "C-M3 accept exact hostname verify-x509-name");

        // C-M18: convert_config_to_nodes_json preserves structured node for standard inline .ovpn and custom_kdl otherwise
        constexpr std::string_view kInlineOvpn =
            "client\ndev tun\nproto udp\nremote inline.vpn.test 1194\n"
            "<ca>\n-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n</ca>\n"
            "<cert>\n-----BEGIN CERTIFICATE-----\nMIIC\n-----END CERTIFICATE-----\n</cert>\n"
            "<key>\n-----BEGIN PRIVATE KEY-----\nMIIE\n-----END PRIVATE KEY-----\n</key>\n"
            "<tls-crypt>\n-----BEGIN OpenVPN Static key V1-----\n0011\n-----END OpenVPN Static key V1-----\n</tls-crypt>\n"
            "<auth-user-pass>\nalice\nsecretpw\n</auth-user-pass>\n";
        auto nj1 = provider::convert_config_to_nodes_json(kInlineOvpn, opts);
        check(nj1.has_value() && nj1->first.contains("\"kind\":\"protocol\"") &&
              nj1->first.contains("\"node\":{") && nj1->first.contains("\"ca_pem\":") &&
              nj1->first.contains("\"ovpn_static_key_pem\":") && nj1->first.contains("\"username\":\"alice\""),
              "C-M18 inline .ovpn emits structured kind=protocol + node");
        constexpr std::string_view kAdvOvpn =
            "client\ndev tun\nproto udp\nremote a.vpn.test 1194\nremote b.vpn.test 443 tcp\n"
            "remote-random\npull-filter ignore \"redirect-gateway\"\n"
            "<ca>\n-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n</ca>\n";
        auto nj2 = provider::convert_config_to_nodes_json(kAdvOvpn, opts);
        check(nj2.has_value() && nj2->first.contains("\"kind\":\"custom_kdl\"") &&
              !nj2->first.contains("\"node\":") && nj2->first.contains("pull-filter") &&
              nj2->first.contains("remote-random #true"),
              "C-M18 advanced .ovpn emits kind=custom_kdl with full KDL");
    }

    auto test_c1_singbox_and_kdl_escape(TempDir const& tmp) -> void {
        provider::ConvertOptions opts{};
        opts.secrets_dir = (tmp.path / "c1-sb").string();
        opts.ca_file = "/etc/ssl/certs/ca-certificates.crt";

        // C-M8: KDL 2.0 string escaping handles C0 controls, DEL, U+2028/2029, U+FEFF, bidi, invalid UTF-8
        std::string nasty = "a\"b\\c\x01\t\n\r\x1b\x7f";
        nasty += "\xe2\x80\xa8\xe2\x80\xa9\xef\xbb\xbf\xe2\x80\xae";
        nasty += "\xff\xfe";
        auto q = provider::kdl_quote_v2(nasty);
        check(q.contains("\\u{1}") && q.contains("\\u{1b}") && q.contains("\\u{7f}") &&
              q.contains("\\u{2028}") && q.contains("\\u{2029}") && q.contains("\\u{feff}") &&
              q.contains("\\u{202e}") && q.contains("\xef\xbf\xbd"),
              "C-M8 kdl_quote_v2 escapes all forbidden chars & sanitizes invalid UTF-8");
        auto kdl_doc = glaze::read_kdl_document("node " + q + "\n");
        check(kdl_doc.has_value() && kdl_doc->size() == 1, "C-M8 quoted string parses as valid KDL 2.0");

        // C-M9: JSON trailing token & RFC 8259 number grammar
        constexpr std::array<std::string_view, 8> kBadJson{
            R"({"outbounds":[]} trailing)",
            R"({"outbounds":[{"type":"socks","tag":"s","server":"1.1.1.1","server_port":01}]})",
            R"({"outbounds":[{"type":"socks","tag":"s","server":"1.1.1.1","server_port":-01}]})",
            R"({"outbounds":[{"type":"socks","tag":"s","server":"1.1.1.1","server_port":-}]})",
            R"({"outbounds":[{"type":"socks","tag":"s","server":"1.1.1.1","server_port":1.}]})",
            R"({"outbounds":[{"type":"socks","tag":"s","server":"1.1.1.1","server_port":1e}]})",
            R"({"outbounds":[{"type":"socks","tag":"s","server":"1.1.1.1","server_port":1e+}]})",
            R"({"outbounds":[{"type":"socks","tag":"s","server":"1.1.1.1","server_port":1.2.3}]})",
        };
        for (auto j : kBadJson) {
            check(!provider::parse_subscription(j, provider::ProviderFormat::singbox_json).has_value(),
                  "C-M9 reject malformed sing-box JSON");
        }

        // C-M11: WireGuard reserved strict [0..255] x 3 validation
        constexpr std::array<std::string_view, 6> kBadRes{
            "[1,2]", "[1,2,3,4]", "[256,0,0]", "[-1,0,0]", "[\"1\",2,3]", "[1.5,2,3]"
        };
        for (auto res_tok : kBadRes) {
            std::string js = std::format(R"({{"endpoints":[{{"type":"wireguard","tag":"wg","private_key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=","address":["10.0.0.2/32"],"peers":[{{"address":"198.51.100.1","port":51820,"public_key":"BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=","reserved":{}}}]}}]}})", res_tok);
            check(!provider::parse_subscription(js, provider::ProviderFormat::singbox_json).has_value(),
                  std::string("C-M11 reject bad WireGuard reserved: ") + std::string(res_tok));
        }

        // C-M12: Deprecated fields in http_clients[] rejected
        constexpr std::array<std::string_view, 5> kBadHc{
            R"({"http_clients":[{"tag":"hc","domain_strategy":"ipv4_only"}],"outbounds":[{"type":"direct","tag":"direct"}]})",
            R"({"http_clients":[{"tag":"hc","fallback_delay":300}],"outbounds":[{"type":"direct","tag":"direct"}]})",
            R"({"http_clients":[{"tag":"hc","proxy_protocol":true}],"outbounds":[{"type":"direct","tag":"direct"}]})",
            R"({"http_clients":[{"tag":"hc","tls":{"acme":{"domain":["a.test"]}}}],"outbounds":[{"type":"direct","tag":"direct"}]})",
            R"({"http_clients":[{"tag":"hc","tls":{"ech":{"pq_signature_schemes_enabled":true}}}],"outbounds":[{"type":"direct","tag":"direct"}]})",
        };
        for (auto j : kBadHc) {
            check(!provider::parse_subscription(j, provider::ProviderFormat::singbox_json).has_value(),
                  "C-M12 reject deprecated field in http_clients[]");
        }

        // C-H4: Preserve inbound predicate; fail closed on unknown predicate key (never widen bypass/reject/route)
        constexpr std::string_view kSbInbound = R"json({
          "inbounds": [{"type": "mixed", "tag": "lan-in", "listen_port": 7890}],
          "outbounds": [
            {"type": "direct", "tag": "direct-out"},
            {"type": "trojan", "tag": "tr1", "server": "tr.test", "server_port": 443, "password": "pw", "tls": {"enabled": true}},
            {"type": "selector", "tag": "sel", "outbounds": ["tr1", "direct-out"], "default": "direct-out"},
            {"type": "urltest", "tag": "auto", "outbounds": ["tr1", "direct-out"]}
          ],
          "dns": {"servers": [{"tag": "cf", "type": "udp", "server": "1.1.1.1", "detour": "direct-out"}]},
          "http_clients": [{"tag": "hc-proxy", "detour": "sel", "domain_resolver": "cf"},
                           {"tag": "hc-dir", "detour": "direct-out", "domain_resolver": "cf"}],
          "endpoints": [{"type": "tailscale", "tag": "ts-nolan", "hostname": "box", "exit_node_allow_lan_access": false}],
          "route": {
            "default_http_client": "hc-proxy",
            "rule_set": [{"tag": "rs1", "type": "remote", "format": "binary", "url": "https://rules.test/a.srs", "http_client": "hc-proxy"}],
            "rules": [
              {"inbound": "lan-in", "action": "bypass", "outbound": "direct-out"},
              {"rule_set": ["rs1"], "outbound": "tr1"}
            ],
            "final": "direct-out"
          }
        })json";
        auto conv_ok = provider::convert_config_to_kdl(kSbInbound, opts);
        check(conv_ok.has_value(), conv_ok ? "C-H4/C-H5/C-M6/C-M13 sing-box ok" : "failed: " + conv_ok.error());
        if (conv_ok) {
            check(conv_ok->first.contains("inbound \"lan-in\"") &&
                  conv_ok->first.contains("outbound \"sel\"") &&
                  conv_ok->first.contains("exit-node-allow-lan-access #false"),
                  "C-H4 inbound, C-H5 http-client selector detour, C-M6 tailscale allow-lan #false emitted");
            auto parsed = config::parse_kdl(conv_ok->first);
            check(parsed.has_value(), parsed ? "C-H4/C-H5/C-M6/C-M13 KDL valid" : "parse_kdl failed: " + parsed.error());
            if (parsed && !parsed->endpoints.empty()) {
                auto const* ts = std::get_if<config::MeshEndpoint>(&parsed->endpoints[0].config);
                check(ts && !ts->exit_node_allow_lan_access, "C-M6 parsed tailscale exit_node_allow_lan_access == false");
            }
        }
        constexpr std::array<std::string_view, 4> kBadPreds{
            R"({"outbounds":[{"type":"direct","tag":"direct"}],"route":{"rules":[{"unknown_pred":"x","action":"bypass","outbound":"direct"}]}})",
            R"({"outbounds":[{"type":"direct","tag":"direct"}],"route":{"rules":[{"domain_suffix":["a.test"],"bogus_flag":true,"action":"reject"}]}})",
            R"({"outbounds":[{"type":"direct","tag":"direct"}],"route":{"rules":[{"type":"logical","mode":"and","rules":[{"domain":["a.test"]},{"unsupported_k":"v"}],"action":"bypass","outbound":"direct"}]}})",
            R"({"outbounds":[{"type":"direct","tag":"direct"}],"route":{"rules":[{"domain":[],"action":"reject"}]}})",
        };
        for (auto j : kBadPreds) {
            check(!provider::parse_subscription(j, provider::ProviderFormat::singbox_json).has_value(),
                  "C-H4 fail closed on unknown/empty sing-box rule predicate");
        }

        // C-H5: Fail closed on unresolvable/block/non-manual-group http_client detour & undefined rule_set http_client
        constexpr std::array<std::string_view, 4> kBadHcDetour{
            R"({"outbounds":[{"type":"trojan","tag":"tr1","server":"tr.test","server_port":443,"password":"pw","tls":{"enabled":true}}],"http_clients":[{"tag":"hc","detour":"missing-out"}]})",
            R"({"outbounds":[{"type":"trojan","tag":"tr1","server":"tr.test","server_port":443,"password":"pw","tls":{"enabled":true}}],"http_clients":[{"tag":"hc","detour":"block"}]})",
            R"({"outbounds":[{"type":"trojan","tag":"tr1","server":"tr.test","server_port":443,"password":"pw","tls":{"enabled":true}},{"type":"urltest","tag":"auto","outbounds":["tr1"]}],"http_clients":[{"tag":"hc","detour":"auto"}]})",
            R"({"outbounds":[{"type":"trojan","tag":"tr1","server":"tr.test","server_port":443,"password":"pw","tls":{"enabled":true}}],"route":{"rule_set":[{"tag":"rs","type":"remote","format":"binary","url":"https://rules.test/a.srs","http_client":"undef-hc"}],"rules":[{"rule_set":["rs"],"outbound":"tr1"}]}})",
        };
        for (auto j : kBadHcDetour) {
            check(!provider::convert_config_to_kdl(j, opts).has_value(),
                  "C-H5 fail closed on invalid http_client detour or undefined rule_set http_client");
        }
    }
}
