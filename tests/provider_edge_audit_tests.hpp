#pragma once
// Round-2 Codex Audit regression tests (C-H1, C-H2, C-H4, C-H5, C-H6, C-H10,
// C-M2, C-M4, C-M8/C-M9, C-M11..C-M14, C-M18, and r2c2 L-2).

namespace {
    auto test_r2_secret_files_and_content_addressing(TempDir const& tmp) -> void {
        // C-H6: Strict Windows path classification (reject drive-relative, bad extended/UNC)
        for (std::string_view bad_win : {
                 "/foo", "\\foo", "\\\\?\\C:/foo", "\\\\?\\UNC\\a/b\\c",
                 "\\\\?\\UNC\\srv\\a/b", "\\\\.\\pipe\\x", "\\\\srv\\.", "\\\\srv\\..",
                 "\\\\?\\UNC\\srv\\", "//srv//f"}) {
            check(!provider::is_windows_absolute_path(bad_win),
                  "C-H6 reject invalid Windows path: " + std::string(bad_win));
        }

        // C-H1: Parent symlink bypass rejected on batch, memoized, and convert_config_to_kdl
#if !defined(_WIN32)
        auto real_parent = tmp.path / "r2-real-parent";
        std::filesystem::create_directories(real_parent);
        auto sym_parent = tmp.path / "r2-sym-parent";
        std::filesystem::create_directory_symlink(real_parent, sym_parent);
        auto under_sym = sym_parent / "sub";
        std::array<provider::SecretFileWrite, 1> one{{{"k.secret", "val", (under_sym / "k.secret").string()}}};
        check(!provider::write_secret_files_batch(under_sym, one).has_value(),
              "C-H1 write_secret_files_batch rejects symlinked parent directory");
        check(!provider::write_secret_file_memoized(under_sym, "k.secret", "val").has_value(),
              "C-H1 write_secret_file_memoized rejects symlinked parent directory");
        check(!provider::convert_config_to_kdl(
                  "trojan://pw@198.51.100.1:443?sni=a.test#edge\n",
                  {.secrets_dir = under_sym.string()}).has_value(),
              "C-H1 convert_config_to_kdl rejects symlinked parent secrets_dir");

        // C-H1: POSIX O_NONBLOCK probe immediately rejects FIFO without blocking + (dev,ino) identity revalidation
        auto sdir = tmp.path / "r2-sec-posix";
        std::filesystem::create_directories(sdir);
        auto fifo_p = sdir / "fifo.secret";
        check(::mkfifo(fifo_p.c_str(), 0600) == 0, "mkfifo created");
        check(!provider::write_secret_file_memoized(sdir, "fifo.secret", "x").has_value(),
              "C-H1 write_secret_file_memoized rejects FIFO via O_NONBLOCK without hanging");

        auto id_r = provider::write_secret_file_memoized(sdir, "id.secret", "v1");
        check(id_r.has_value() && id_r->identity.valid, "C-H1 memoized returns valid (dev,ino) identity");
        if (id_r) {
            check(provider::verify_secret_file_identity(sdir, "id.secret", id_r->identity),
                  "C-H1 verify_secret_file_identity matches live inode");
            std::filesystem::remove(sdir / "id.secret");
            auto id_r2 = provider::write_secret_file_memoized(sdir, "id.secret", "v1");
            check(id_r2.has_value() && id_r2->created, "recreated file succeeds");
            // On some filesystems inode could be recycled; create a decoy first if needed
            if (id_r2 && id_r2->identity == id_r->identity) {
                auto hold = provider::write_secret_file_memoized(sdir, "hold.secret", "h");
                (void)hold;
                std::filesystem::remove(sdir / "id.secret");
                auto hold2 = provider::write_secret_file_memoized(sdir, "hold2.secret", "h2");
                (void)hold2;
                id_r2 = provider::write_secret_file_memoized(sdir, "id.secret", "v1");
            }
            if (id_r2 && !(id_r2->identity == id_r->identity)) {
                check(!provider::verify_secret_file_identity(sdir, "id.secret", id_r->identity),
                      "C-H1 verify_secret_file_identity detects replaced inode");
            }
        }
#endif

        // C-H1: Batch rollback unlinks newly installed files while preserving pre-existing content-addressed hits
        auto rb_dir = tmp.path / "r2-sec-rb";
        auto pre_keep = provider::write_secret_file_memoized(rb_dir, "keep.secret", "same-content");
        auto pre_conf = provider::write_secret_file_memoized(rb_dir, "conflict.secret", "old-content");
        check(pre_keep.has_value() && pre_conf.has_value(), "batch rollback preconditions written");
        std::array<provider::SecretFileWrite, 3> fail_batch{{
            {"keep.secret", "same-content", (rb_dir / "keep.secret").string()},
            {"fresh.secret", "brand-new", (rb_dir / "fresh.secret").string()},
            {"conflict.secret", "different-content", (rb_dir / "conflict.secret").string()},
        }};
        check(!provider::write_secret_files_batch(rb_dir, fail_batch).has_value(),
              "C-H1 batch fails on conflicting existing secret");
        check(!std::filesystem::exists(rb_dir / "fresh.secret"),
              "C-H1 batch rollback removes newly created fresh.secret");
        check(std::filesystem::is_regular_file(rb_dir / "keep.secret") &&
              std::filesystem::is_regular_file(rb_dir / "conflict.secret"),
              "C-H1 batch rollback preserves pre-existing files");

        // Also test late install failure rollback (fresh1 installs, then dir-collision at item 2 fails)
        auto late_dir = tmp.path / "r2-sec-rb-late";
        std::filesystem::create_directories(late_dir / "dir_slot.secret");
        std::array<provider::SecretFileWrite, 2> late_batch{{
            {"fresh1.secret", "v1", (late_dir / "fresh1.secret").string()},
            {"dir_slot.secret", "v2", (late_dir / "dir_slot.secret").string()},
        }};
        check(!provider::write_secret_files_batch(late_dir, late_batch).has_value(),
              "C-H1 late batch fails on directory collision");
        check(!std::filesystem::exists(late_dir / "fresh1.secret"),
              "C-H1 late batch rollback removes fresh1.secret");

        // C-H10: Two separate conversions sharing secrets_dir with identical tag must NOT clobber each other
        auto ca_dir = tmp.path / "r2-ca-secrets";
        auto c1 = provider::convert_config_to_kdl(
            "vless://11111111-1111-1111-1111-111111111111@198.51.100.1:443?security=tls&sni=a.test#edge\n",
            {.secrets_dir = ca_dir.string()});
        auto c2 = provider::convert_config_to_kdl(
            "vless://22222222-2222-2222-2222-222222222222@198.51.100.2:443?security=tls&sni=b.test#edge\n",
            {.secrets_dir = ca_dir.string()});
        check(c1.has_value() && c2.has_value(), "C-H10 both conversions succeed");
        if (c1 && c2) {
            auto p1 = config::parse_kdl(c1->first);
            auto p2 = config::parse_kdl(c2->first);
            auto uuid_file = [](config::Config const& cfg) -> std::string {
                if (cfg.tcp_proxy_outbounds.size() != 1) return {};
                auto const& proxy = cfg.tcp_proxy_outbounds.front().config;
                if (!proxy.plugin || proxy.plugin->library != "builtin:vless") return {};
                endpoint_options::Profile options(*proxy.plugin);
                return std::string(options.child("authentication").text("uuid-file"));
            };
            check(p1 && p2, "C-H10 both converted configs parse");
            if (p1 && p2) {
                auto f1 = uuid_file(*p1);
                auto f2 = uuid_file(*p2);
                check(!f1.empty() && !f2.empty(), "C-H10 both VLESS plugins reference UUID files");
                check(f1 != f2, "C-H10 distinct secrets produce distinct content-addressed filenames");
                auto b1 = provider::read_safe_secret_file(ca_dir, std::filesystem::path(f1).filename());
                auto b2 = provider::read_safe_secret_file(ca_dir, std::filesystem::path(f2).filename());
                check(b1 && *b1 == "11111111-1111-1111-1111-111111111111" &&
                      b2 && *b2 == "22222222-2222-2222-2222-222222222222",
                      "C-H10 both secrets remain intact on disk without overwrite");
            }
        }
    }

    auto test_r2_singbox_routes_http_clients_and_json(TempDir const& tmp) -> void {
        provider::ConvertOptions opts{};
        opts.secrets_dir = (tmp.path / "r2-sb").string();
        opts.ca_file = "/etc/ssl/certs/ca-certificates.crt";

        // C-H4 #1: Unknown null keys, logical parent extra keys, non-bool invert, null predicates
        constexpr std::array<std::string_view, 9> kBadRouteShapes{
            R"({"outbounds":[{"type":"direct","tag":"direct"}],"route":{"rules":[{"domain":"a.test","unknown_k":null,"outbound":"direct"}]}})",
            R"({"outbounds":[{"type":"direct","tag":"direct"}],"route":{"rules":[{"type":"logical","mode":"and","domain":"a.test","rules":[{"port":443}],"outbound":"direct"}]}})",
            R"({"outbounds":[{"type":"direct","tag":"direct"}],"route":{"rules":[{"type":"logical","mode":"and","extra_null":null,"rules":[{"port":443}],"outbound":"direct"}]}})",
            R"({"outbounds":[{"type":"direct","tag":"direct"}],"route":{"rules":[{"invert":"true","domain":"a.test","outbound":"direct"}]}})",
            R"({"outbounds":[{"type":"direct","tag":"direct"}],"route":{"rules":[{"invert":1,"domain":"a.test","outbound":"direct"}]}})",
            R"({"outbounds":[{"type":"direct","tag":"direct"}],"route":{"rules":[{"invert":null,"domain":"a.test","outbound":"direct"}]}})",
            R"({"outbounds":[{"type":"direct","tag":"direct"}],"route":{"rules":[{"type":"logical","mode":"and","rules":[{"invert":"false","port":443}],"outbound":"direct"}]}})",
            R"({"outbounds":[{"type":"direct","tag":"direct"}],"route":{"rules":[{"type":"logical","mode":"and","rules":[{"port":443,"unknown_sub":null}],"outbound":"direct"}]}})",
            R"({"outbounds":[{"type":"direct","tag":"direct"}],"route":{"rules":[{"domain":null,"outbound":"direct"}]}})",
        };
        for (auto j : kBadRouteShapes) {
            check(!provider::parse_subscription(j, provider::ProviderFormat::singbox_json).has_value(),
                  "C-H4 #1 reject malformed route rule shape / null unknown / non-bool invert");
        }

        // C-H4 #3: Standalone inverted rule must NEVER drop unresolved rule-set and emit broadened not{}
        constexpr std::string_view kInvPartial = R"json({
          "outbounds": [
            {"type": "direct", "tag": "direct"},
            {"type": "socks", "tag": "s1", "server": "198.51.100.1", "server_port": 1080}
          ],
          "route": {
            "rule_set": [{"tag": "good-rs", "type": "local", "format": "binary", "path": "/tmp/good.srs"}],
            "rules": [{"invert": true, "rule_set": ["good-rs", "missing-rs"], "outbound": "direct"}],
            "final": "s1"
          }
        })json";
        auto inv_r = provider::convert_config_to_kdl(kInvPartial, opts);
        check(inv_r.has_value(), inv_r ? "C-H4 #3 partial inverted rule converts safely" : inv_r.error());
        if (inv_r) {
            check(!inv_r->first.contains("not {") && !inv_r->first.contains("rule-set \"good-rs\""),
                  "C-H4 #3 entire inverted rule skipped instead of emitting broadened subset");
            check(!inv_r->second.empty(), "C-H4 #3 warning emitted for skipped inverted rule");
        }

        // C-H5 #1: Explicit undefined http_client must NOT inherit implicit generated "ruleset-http"
        constexpr std::array<std::string_view, 4> kBadExplicitHc{
            R"({"outbounds":[{"type":"direct","tag":"direct"}],"route":{"rule_set":[{"tag":"rs1","type":"remote","format":"binary","url":"https://a.test/1.srs"},{"tag":"rs2","type":"remote","format":"binary","url":"https://a.test/2.srs","http_client":"ruleset-http"}],"rules":[{"rule_set":["rs1"],"outbound":"direct"},{"rule_set":["rs2"],"outbound":"direct"}]}})",
            R"({"outbounds":[{"type":"direct","tag":"direct"}],"route":{"default_http_client":"ruleset-http","rule_set":[{"tag":"rs1","type":"remote","format":"binary","url":"https://a.test/1.srs"}],"rules":[{"rule_set":["rs1"],"outbound":"direct"}]}})",
            R"({"outbounds":[{"type":"direct","tag":"direct"}],"route":{"rule_set":[{"tag":"rs1","type":"remote","format":"binary","url":"https://a.test/1.srs","http_client":"bad name!"}],"rules":[{"rule_set":["rs1"],"outbound":"direct"}]}})",
            R"({"outbounds":[{"type":"direct","tag":"direct"}],"http_clients":[{"tag":"hc","detour":"direct","domain_resolver":"missing-dns"}]})",
        };
        for (auto j : kBadExplicitHc) {
            check(!provider::convert_config_to_kdl(j, opts).has_value(),
                  "C-H5 #1 fail closed on undefined/invalid explicit http_client or domain_resolver");
        }

        // C-M13: Direct alias resolution MUST match exact raw tag BEFORE tag sanitization
        constexpr std::string_view kAliasCollide = R"json({
          "outbounds": [
            {"type": "direct", "tag": "my direct"},
            {"type": "trojan", "tag": "my-direct", "server": "tr.example.test", "server_port": 443,
             "password": "pw", "tls": {"enabled": true, "server_name": "tr.example.test"}},
            {"type": "socks", "tag": "chain", "server": "198.51.100.5", "server_port": 1080, "detour": "my-direct"}
          ],
          "route": {
            "rules": [
              {"domain": "via-proxy.test", "outbound": "my-direct"},
              {"domain": "via-direct.test", "outbound": "my direct"}
            ],
            "final": "my-direct"
          }
        })json";
        auto ac_r = provider::convert_config_to_kdl(kAliasCollide, opts);
        check(ac_r.has_value(), ac_r ? "C-M13 alias collision converts" : ac_r.error());
        if (ac_r) {
            check(ac_r->first.contains("detour \"my-direct\""), "C-M13 exact my-direct detour NOT rewritten to direct");
            check(ac_r->first.contains("domain \"via-proxy.test\"") && ac_r->first.contains("to=\"my-direct\""),
                  "C-M13 route to my-direct preserved");
            check(ac_r->first.contains("domain \"via-direct.test\"") && ac_r->first.contains("to=\"direct\""),
                  "C-M13 exact raw 'my direct' resolved to direct");
        }

        // C-M8/C-M9: Strict raw UTF-8, UTF-16 surrogate pairs, and RFC 8259 whitespace
        std::string bad_utf8_ff = "{\"outbounds\":[{\"type\":\"socks\",\"tag\":\"a";
        bad_utf8_ff.push_back('\xff');
        bad_utf8_ff += "\",\"server\":\"1.1.1.1\",\"server_port\":1080}]}";
        std::string bad_utf8_overlong = "{\"outbounds\":[{\"type\":\"socks\",\"tag\":\"\xc0\x80\",\"server\":\"1.1.1.1\",\"server_port\":1080}]}";
        std::string bad_utf8_surr = "{\"outbounds\":[{\"type\":\"socks\",\"tag\":\"\xed\xa0\x80\",\"server\":\"1.1.1.1\",\"server_port\":1080}]}";
        std::string bad_ws_vt = "\x0b{\"outbounds\":[{\"type\":\"direct\",\"tag\":\"direct\"}]}";
        std::string bad_ws_ff = "{\"outbounds\":[{\"type\":\"direct\",\"tag\":\"direct\"}]}\x0c";
        for (std::string_view bad_j : {
                 std::string_view(bad_utf8_ff), std::string_view(bad_utf8_overlong),
                 std::string_view(bad_utf8_surr), std::string_view(bad_ws_vt), std::string_view(bad_ws_ff),
                 std::string_view(R"({"outbounds":[{"type":"socks","tag":"\uD800","server":"1.1.1.1","server_port":1080}]})"),
                 std::string_view(R"({"outbounds":[{"type":"socks","tag":"\uDC00","server":"1.1.1.1","server_port":1080}]})"),
                 std::string_view(R"({"outbounds":[{"type":"socks","tag":"\uDC00\uD800","server":"1.1.1.1","server_port":1080}]})")}) {
            check(!provider::parse_subscription(bad_j, provider::ProviderFormat::singbox_json).has_value(),
                  "C-M8/C-M9 reject invalid UTF-8 / unpaired surrogate / non-RFC8259 whitespace");
        }
        std::string bom_surr = "\xEF\xBB\xBF{\"outbounds\":[{\"type\":\"socks\",\"tag\":\"\\uD83D\\uDE00\",\"server\":\"1.1.1.1\",\"server_port\":1080}]}";
        auto ok_surr = provider::parse_subscription(bom_surr, provider::ProviderFormat::singbox_json);
        check(ok_surr.has_value() && ok_surr->proxies.size() == 1 &&
              ok_surr->proxies[0].display_name == "\xF0\x9F\x98\x80",
              "C-M8/C-M9 accepts BOM + valid UTF-16 surrogate pair");

        // C-M11: WireGuard explicit reserved: null rejected
        constexpr std::string_view kWgNullRes = R"json({
          "endpoints":[{"type":"wireguard","tag":"wg","private_key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            "address":["10.0.0.2/32"],
            "peers":[{"address":"198.51.100.1","port":51820,"public_key":"BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=","reserved":null}]}]
        })json";
        check(!provider::parse_subscription(kWgNullRes, provider::ProviderFormat::singbox_json).has_value(),
              "C-M11 reject explicit reserved: null");

        // C-M12: Deprecated proxy_protocol* on dns.servers[] rejected
        constexpr std::array<std::string_view, 2> kBadDnsPp{
            R"({"outbounds":[{"type":"direct","tag":"direct"}],"dns":{"servers":[{"tag":"d","type":"udp","server":"1.1.1.1","proxy_protocol":1}]}})",
            R"({"outbounds":[{"type":"direct","tag":"direct"}],"dns":{"servers":[{"tag":"d","type":"udp","server":"1.1.1.1","proxy_protocol_accept_no_header":true}]}})",
        };
        for (auto j : kBadDnsPp) {
            check(!provider::parse_subscription(j, provider::ProviderFormat::singbox_json).has_value(),
                  "C-M12 reject deprecated proxy_protocol* on dns.servers[]");
        }
    }

    auto test_r2_ovpn_and_l3_import(TempDir const& tmp) -> void {
        // C-M4: Empty-prefix pull-filter rejected on .ovpn import & emit_outbound_kdl
        for (std::string_view bad_pf : {
                 "client\ndev tun\nremote vpn.test 1194\npull-filter ignore \"\"\n",
                 "client\ndev tun\nremote vpn.test 1194\npull-filter accept \"\"\n"}) {
            check(!provider::parse_subscription(bad_pf, provider::ProviderFormat::ovpn).has_value(),
                  "C-M4 reject empty-prefix pull-filter on .ovpn import");
        }
        provider::SecretWriter dummy_w = [](std::string_view, std::string_view) -> std::expected<std::string, std::string> {
            return std::string("/tmp/dummy.secret");
        };
        provider::ParsedProxy empty_pf{};
        empty_pf.protocol = provider::ProxyProtocol::openvpn_client;
        empty_pf.tag = "ov"; empty_pf.host = "vpn.test"; empty_pf.port = 1194;
        empty_pf.ovpn_pull_filters.push_back({"ignore", ""});
        check(!provider::emit_outbound_kdl(empty_pf, dummy_w, {}).has_value(),
              "C-M4 emit_outbound_kdl rejects empty-prefix pull-filter");

        // C-H2: Inline <auth-user-pass> MUST provide BOTH non-empty username AND password
        for (std::string_view bad_aup : {
                 "client\ndev tun\nremote vpn.test 1194\n<auth-user-pass>\nalice\n</auth-user-pass>\n",
                 "client\ndev tun\nremote vpn.test 1194\n<auth-user-pass>\nalice\n   \n</auth-user-pass>\n",
                 "client\ndev tun\nremote vpn.test 1194\n<auth-user-pass>\n\n</auth-user-pass>\n"}) {
            check(!provider::parse_subscription(bad_aup, provider::ProviderFormat::ovpn).has_value(),
                  "C-H2 reject incomplete inline <auth-user-pass> missing password");
        }

        // C-M18: Explicit fallback --ca-file on .ovpn without <ca> forces kind=custom_kdl (never loses trust anchor)
        provider::ConvertOptions ca_opts{};
        ca_opts.secrets_dir = (tmp.path / "r2-ovpn-ca").string();
        ca_opts.ca_file = "/etc/ssl/certs/ca-certificates.crt";
        constexpr std::string_view kNoCaOvpn = "client\ndev tun\nproto udp\nremote noca.vpn.test 1194\n";
        auto nj_ca = provider::convert_config_to_nodes_json(kNoCaOvpn, ca_opts);
        check(nj_ca.has_value() && nj_ca->first.contains("\"kind\":\"custom_kdl\"") &&
              !nj_ca->first.contains("\"node\":") &&
              nj_ca->first.contains("ca-file \\\"/etc/ssl/certs/ca-certificates.crt\\\""),
              "C-M18 .ovpn with explicit fallback --ca-file emits custom_kdl preserving ca-file");

        // r2c2 L-2: Structured kind=protocol --emit-nodes-json writes ZERO unused files into secrets_dir
        auto zero_sec = tmp.path / "r2-zero-sec";
        provider::ConvertOptions struct_opts{};
        struct_opts.secrets_dir = zero_sec.string();
        constexpr std::string_view kStructOvpn =
            "client\ndev tun\nproto udp\nremote s.vpn.test 1194\n"
            "<ca>\n-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n</ca>\n"
            "<auth-user-pass>\nalice\nsecretpw\n</auth-user-pass>\n";
        auto nj_st = provider::convert_config_to_nodes_json(kStructOvpn, struct_opts);
        check(nj_st.has_value() && nj_st->first.contains("\"kind\":\"protocol\"") &&
              nj_st->first.contains("\"secret_files\":[]"),
              "r2c2 L-2 structured node emits empty secret_files");
        check(!std::filesystem::exists(zero_sec) || std::filesystem::is_empty(zero_sec),
              "r2c2 L-2 structured-only nodes_json leaves ZERO unused files in secrets_dir");

        // C-M14: l3_idle_timeout_s wired through sing-box -> ParsedProxy -> KDL & Workspace v2
        constexpr std::string_view kWgL3 = R"json({
          "endpoints": [{
            "type": "wireguard", "tag": "wg-l3",
            "private_key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            "address": ["10.9.0.2/32"],
            "on_demand": true,
            "udp_mapping": "address-dependent",
            "idle_timeout_s": 240,
            "peers": [{"address": "198.51.100.9", "port": 51820,
                       "public_key": "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB="}]
          }]
        })json";
        auto doc_l3 = provider::parse_subscription(kWgL3, provider::ProviderFormat::singbox_json);
        check(doc_l3.has_value() && doc_l3->proxies.size() == 1 &&
              doc_l3->proxies[0].ep_on_demand &&
              doc_l3->proxies[0].l3_idle_timeout_s == 240u,
              "C-M14 ParsedProxy captures l3_idle_timeout_s");
        auto kdl_l3 = provider::convert_config_to_kdl(kWgL3, {.secrets_dir = (tmp.path / "r2-l3").string()});
        check(kdl_l3.has_value() && !kdl_l3->first.contains("udp-mapping") &&
              kdl_l3->first.contains("idle-timeout-s 240"),
              "C-M14 endpoint KDL keeps the timer without unused NAT fields");
        if (kdl_l3) check(config::parse_kdl(kdl_l3->first).has_value(), "C-M14 standalone KDL parses cleanly");
        auto ref_l3 = provider::refresh_workspace_subscription(
            R"({"schema_version":2,"subscriptions":[{"id":"s_l3","name":"L3","kind":"node_list"}]})",
            kWgL3, {.subscription_id = "s_l3", .format = provider::ProviderFormat::singbox_json});
        check(ref_l3.ok && !ref_l3.workspace_json.contains("\"l3_udp_mapping\"") &&
              ref_l3.workspace_json.contains("\"l3_idle_timeout_s\":240"),
              "C-M14 node_convert propagates l3_idle_timeout_s into Workspace v2");
    }
}
