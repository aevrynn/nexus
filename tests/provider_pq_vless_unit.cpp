// Provider import, Workspace v2 conversion, and KDL emission tests for
// REALITY ML-DSA-65 (`pqv` / `mldsa65-verify`) and VLESS Encryption (`encryption`).
import std;
import config;
import config.kdl_common;
import crypto;
import crypto.mldsa;
import crypto.mlkem;
import encoding.base64;
import glaze;
import provider;
import provider.node_convert;
import provider.types;
import provider.workspace_compose;
import provider.workspace_types;

#include "endpoint_options.hpp"

namespace {
    int g_failures = 0;
    auto check(bool ok, std::string_view msg) -> void {
        if (!ok) {
            ++g_failures;
            std::cerr << "FAIL: " << msg << '\n';
        }
    }

    struct TempDir {
        std::filesystem::path path;
        explicit TempDir(std::string_view stem) {
            auto tick = static_cast<std::uint64_t>(std::chrono::steady_clock::now().time_since_epoch().count());
            path = std::filesystem::temp_directory_path() / std::format("{}-{}", stem, tick);
            std::error_code ec;
            std::filesystem::remove_all(path, ec);
            std::filesystem::create_directories(path);
        }
        ~TempDir() {
            std::error_code ec;
            std::filesystem::remove_all(path, ec);
        }
    };
}

auto main() -> int {
    TempDir tmp("nexus-provider-pq-vless");
    auto sec_dir = tmp.path / "secrets";

    // Generate genuine ML-DSA-65, X25519, and ML-KEM-768 public parameters.
    auto dsa = crypto::Mldsa65Private::generate();
    check(bool(dsa), "generate ML-DSA-65 keypair");
    if (!dsa) return 1;
    auto pqv_b64 = encoding::encode_base64url(dsa->public_key, false);

    std::array<std::uint8_t, 32> x_raw{};
    check(bool(crypto::random_bytes(x_raw)), "random X25519 bytes");
    auto x_priv = crypto::X25519Private::from_bytes(x_raw);
    check(bool(x_priv), "create X25519 private");
    if (!x_priv) return 1;
    auto x_pub = x_priv->public_key();
    check(bool(x_pub), "derive X25519 pubkey");
    if (!x_pub) return 1;
    auto pbk_b64 = encoding::encode_base64url(*x_pub, false);

    std::array<std::uint8_t, 64> mlkem_seed{};
    auto mlkem_pub = crypto::Mlkem768Private::generate_seed(mlkem_seed);
    check(bool(mlkem_pub), "generate ML-KEM-768 pubkey");
    if (!mlkem_pub) return 1;
    auto mlkem_b64 = encoding::encode_base64url(*mlkem_pub, false);
    auto vless_enc = std::format("mlkem768x25519plus.native.0rtt.{}.{}", pbk_b64, mlkem_b64);

    // 1. VLESS share URI: REALITY + ML-DSA-65 (`pqv`) + zero-TLS VLESS Encryption (`encryption`).
    auto uris = std::format(
        "vless://11111111-1111-1111-1111-111111111111@198.51.100.10:443?security=reality&sni=edge.example&fp=chrome&pbk={}&sid=a1b2&pqv={}#pq-reality\n"
        "vless://22222222-2222-2222-2222-222222222222@198.51.100.11:8443?security=none&encryption={}#pq-enc-notls\n",
        pbk_b64, pqv_b64, vless_enc);

    auto kdl = provider::convert_config_to_kdl(uris, {.secrets_dir = sec_dir.string()});
    check(bool(kdl), kdl ? "URI convert_config_to_kdl ok" : kdl.error());
    if (kdl) {
        auto parsed = config::parse_kdl(kdl->first);
        check(bool(parsed), parsed ? "URI KDL parse ok" : parsed.error());
        if (parsed) {
            check(parsed->tcp_proxy_outbounds.size() == 2, "parsed 2 VLESS outbounds");
            if (parsed->tcp_proxy_outbounds.size() == 2) {
                auto const& r = *parsed->tcp_proxy_outbounds[0].config.tls;
                check(r.reality && !r.reality->mldsa65_verify.empty(), "REALITY mldsa65_verify preserved");
                if (r.reality)
                    check(std::ranges::equal(r.reality->mldsa65_verify, dsa->public_key), "REALITY mldsa65_verify bytes match");
                auto const& e = parsed->tcp_proxy_outbounds[1].config;
                check(endpoint_options::Profile(*e.plugin).text("encryption") == vless_enc, "zero-TLS VLESS encryption preserved");
                check(!e.tls, "zero-TLS VLESS has no TLS block");
            }
        }
    }

    auto preserves_proof = [&](config::TcpProxyTls const& tls) {
        return tls.authentication && std::ranges::any_of(tls.authentication->options.nodes(), [&](auto const& node) {
            auto value = config::kdl::scalar(node);
            return node.name == "mldsa65-verify" && value && *value == pqv_b64;
        });
    };

    // 2. Clash YAML import with reality-opts.mldsa65-verify + zero-TLS encryption.
    auto clash = std::format(
        "proxies:\n"
        "  - name: clash-pq\n"
        "    type: vless\n"
        "    server: 198.51.100.20\n"
        "    port: 443\n"
        "    uuid: 33333333-3333-3333-3333-333333333333\n"
        "    tls: true\n"
        "    servername: clash.example\n"
        "    reality-opts:\n"
        "      public-key: {}\n"
        "      short-id: \"a1b2\"\n"
        "      mldsa65-verify: {}\n"
        "  - name: clash-enc\n"
        "    type: vless\n"
        "    server: 198.51.100.21\n"
        "    port: 8443\n"
        "    uuid: 44444444-4444-4444-4444-444444444444\n"
        "    tls: false\n"
        "    encryption: {}\n",
        pbk_b64, pqv_b64, vless_enc);
    auto clash_kdl = provider::convert_config_to_kdl(clash, {.secrets_dir = (sec_dir / "clash").string()});
    check(bool(clash_kdl), clash_kdl ? "Clash convert ok" : clash_kdl.error());
    if (clash_kdl) {
        auto parsed = config::parse_kdl(clash_kdl->first);
        check(bool(parsed) && parsed->tcp_proxy_outbounds.size() == 2,
              parsed ? "Clash KDL parse ok" : ("Clash KDL parse: " + parsed.error()));
        if (parsed && parsed->tcp_proxy_outbounds.size() == 2) {
            check(preserves_proof(*parsed->tcp_proxy_outbounds[0].config.tls),
                  "Clash REALITY mldsa65-verify preserved");
            check(endpoint_options::Profile(*parsed->tcp_proxy_outbounds[1].config.plugin).text("encryption") == vless_enc && !parsed->tcp_proxy_outbounds[1].config.tls,
                  "Clash zero-TLS encryption preserved");
        }
    }

    // 3. sing-box JSON import with reality.mldsa65_verify + encryption.
    auto sb = std::format(
        R"({{"outbounds":[
          {{"type":"vless","tag":"sb-pq","server":"198.51.100.30","server_port":443,"uuid":"55555555-5555-5555-5555-555555555555",
            "tls":{{"enabled":true,"server_name":"sb.example","reality":{{"enabled":true,"public_key":"{}","short_id":"beef","mldsa65_verify":"{}"}}}}}},
          {{"type":"vless","tag":"sb-enc","server":"198.51.100.31","server_port":8443,"uuid":"66666666-6666-6666-6666-666666666666","encryption":"{}"}}
        ]}})",
        pbk_b64, pqv_b64, vless_enc);
    auto sb_kdl = provider::convert_config_to_kdl(sb, {.secrets_dir = (sec_dir / "sb").string()});
    check(bool(sb_kdl), sb_kdl ? "sing-box convert ok" : sb_kdl.error());
    if (sb_kdl) {
        auto parsed = config::parse_kdl(sb_kdl->first);
        check(bool(parsed) && parsed->tcp_proxy_outbounds.size() == 2, "sing-box KDL parse ok");
        if (parsed && parsed->tcp_proxy_outbounds.size() == 2) {
            check(preserves_proof(*parsed->tcp_proxy_outbounds[0].config.tls),
                  "sing-box REALITY mldsa65_verify preserved");
            check(endpoint_options::Profile(*parsed->tcp_proxy_outbounds[1].config.plugin).text("encryption") == vless_enc, "sing-box VLESS encryption preserved");
        }
    }

    // 4. Workspace v2 JSON serialization + compose_workspace KDL round-trip.
    auto parsed_list = provider::parse_subscription(uris);
    check(bool(parsed_list) && parsed_list->proxies.size() == 2, "parse_subscription 2 PQ nodes");
    if (parsed_list && parsed_list->proxies.size() == 2) {
        provider::Workspace ws{};
        ws.schema_version = 2;
        for (std::size_t i = 0; i < parsed_list->proxies.size(); ++i) {
            provider::WorkspaceOutbound ob{};
            ob.id = std::format("ob_{}", i);
            ob.tag = parsed_list->proxies[i].tag;
            ob.name = parsed_list->proxies[i].display_name;
            ob.node = provider::convert_parsed_proxy_to_workspace_node(parsed_list->proxies[i]);
            ws.outbounds.push_back(std::move(ob));
        }
        std::string ws_json;
        check(!glaze::write_json(ws, ws_json), "workspace v2 serialize JSON");
        std::string host_json = R"({"schema_version":2,"platform":"desktop-linux","inbounds":[{"tag":"m","type":"mixed","listen":"127.0.0.1:7890"}]})";
        auto composed = provider::compose_workspace(ws_json, host_json, {.secrets_dir = (sec_dir / "ws").string()});
        check(composed.ok, composed.ok ? "workspace compose ok" : (composed.errors.empty() ? "workspace compose failed" : composed.errors[0]));
        if (composed.ok) {
            auto parsed = config::parse_kdl(composed.kdl);
            check(bool(parsed) && parsed->tcp_proxy_outbounds.size() == 2, "workspace composed KDL parses");
            if (parsed && parsed->tcp_proxy_outbounds.size() == 2) {
                check(preserves_proof(*parsed->tcp_proxy_outbounds[0].config.tls),
                      "workspace REALITY mldsa65-verify preserved");
                check(endpoint_options::Profile(*parsed->tcp_proxy_outbounds[1].config.plugin).text("encryption") == vless_enc && !parsed->tcp_proxy_outbounds[1].config.tls,
                      "workspace zero-TLS encryption preserved");
            }
        }
    }

    // 5. Workspace v2 FinalMask emission (TCP http/fragment on VLESS/Trojan + UDP salamander/dtls on TUIC).
    {
        provider::Workspace ws{};
        ws.schema_version = 2;

        provider::WorkspaceOutbound ob_vless{};
        ob_vless.id = "ob_fm_vless"; ob_vless.tag = "fm-vless"; ob_vless.name = "FM VLESS";
        ob_vless.node.protocol = "vless"; ob_vless.node.server = "198.51.100.40"; ob_vless.node.port = 443;
        ob_vless.node.password = "11111111-1111-1111-1111-111111111111";
        ob_vless.node.tls.enabled = true; ob_vless.node.tls.sni = "fm.example";
        ob_vless.node.extra.finalmask_type = "http"; ob_vless.node.extra.finalmask_param = "cdn.example";
        ws.outbounds.push_back(std::move(ob_vless));

        provider::WorkspaceOutbound ob_trojan{};
        ob_trojan.id = "ob_fm_trojan"; ob_trojan.tag = "fm-trojan"; ob_trojan.name = "FM Trojan";
        ob_trojan.node.protocol = "trojan"; ob_trojan.node.server = "198.51.100.41"; ob_trojan.node.port = 443;
        ob_trojan.node.password = "trojan-pass";
        ob_trojan.node.tls.enabled = true; ob_trojan.node.tls.sni = "tj.example";
        ob_trojan.node.extra.finalmask_type = "fragment"; ob_trojan.node.extra.finalmask_param = "40-80";
        ws.outbounds.push_back(std::move(ob_trojan));

        provider::WorkspaceOutbound ob_tuic{};
        ob_tuic.id = "ob_fm_tuic"; ob_tuic.tag = "fm-tuic"; ob_tuic.name = "FM TUIC";
        ob_tuic.node.protocol = "tuic"; ob_tuic.node.server = "198.51.100.42"; ob_tuic.node.port = 443;
        ob_tuic.node.username = "22222222-2222-2222-2222-222222222222"; ob_tuic.node.password = "tuic-pass";
        ob_tuic.node.tls.enabled = true; ob_tuic.node.tls.sni = "tuic.example";
        ob_tuic.node.extra.finalmask_type = "salamander"; ob_tuic.node.extra.finalmask_param = "salamander-secret-key";
        ws.outbounds.push_back(std::move(ob_tuic));

        std::string ws_json;
        check(!glaze::write_json(ws, ws_json), "workspace FinalMask JSON write");
        std::string host_json = R"({"schema_version":2,"platform":"desktop-linux","inbounds":[{"tag":"m","type":"mixed","listen":"127.0.0.1:7890"}]})";
        auto composed = provider::compose_workspace(ws_json, host_json, {.secrets_dir = (sec_dir / "fm").string()});
        check(composed.ok, composed.ok ? "workspace FinalMask compose ok" : (composed.errors.empty() ? "fm compose failed" : composed.errors[0]));
        if (composed.ok) {
            auto parsed = config::parse_kdl(composed.kdl);
            check(bool(parsed), parsed ? "workspace FinalMask KDL parse ok" : parsed.error());
            if (parsed) {
                check(parsed->tcp_proxy_outbounds.size() == 2 && parsed->tcp_proxy_outbounds[0].config.finalmask.has_value() &&
                      parsed->tcp_proxy_outbounds[0].config.finalmask->has_tcp(), "VLESS FinalMask TCP http emitted & parsed");
                check(parsed->tcp_proxy_outbounds.size() == 2 && parsed->tcp_proxy_outbounds[1].config.finalmask.has_value() &&
                      parsed->tcp_proxy_outbounds[1].config.finalmask->has_tcp(), "Trojan FinalMask TCP fragment emitted & parsed");
                check(parsed->quic_app_outbounds.size() == 1 && parsed->quic_app_outbounds[0].config.finalmask.has_value() &&
                      parsed->quic_app_outbounds[0].config.finalmask->has_udp(), "TUIC FinalMask UDP salamander emitted & parsed");
            }
        }
    }

    // 6. Hysteria2 URI IPv6 port-hopping, bracketed IPv6 default port, and percent-decoded userinfo (#3610, #3575, #1743).
    {
        auto hop = provider::parse_share_uri("hysteria2://letmein@[2001:db8::1]:443,5000-6000/?sni=example.com#hop");
        check(hop && hop->host == "2001:db8::1" && hop->port == 443 && hop->hy2_ports == "443,5000-6000",
              "hy2 IPv6 port-hopping list parsed");
        auto rng = provider::parse_share_uri("hysteria2://letmein@[2001:db8::1]:5000-6000/?sni=example.com#range");
        check(rng && rng->host == "2001:db8::1" && rng->port == 5000 && rng->hy2_ports == "5000-6000",
              "hy2 IPv6 port-hopping range parsed");
        auto zone = provider::parse_share_uri("hysteria2://letmein@[fe80::1%25eth0]:443,5000-6000/?sni=example.com#zone");
        check(zone && zone->host == "fe80::1%eth0" && zone->port == 443 && zone->hy2_ports == "443,5000-6000",
              "hy2 IPv6 zone + port-hopping parsed");
        auto def443 = provider::parse_share_uri("hysteria2://letmein@[2001:db8::1]/?sni=example.com#def443");
        check(def443 && def443->host == "2001:db8::1" && def443->port == 443,
              "hy2 bracketed IPv6 without port defaults to 443");
        auto esc = provider::parse_share_uri("hysteria2://test%20%2B%2F%3A%40%23%3F%25@192.0.2.1:443/#hy2");
        check(esc && esc->secret == "test +/:@#?%", "hy2 percent-decoded userinfo preserved");
        auto plus = provider::parse_share_uri("hy2://test+value@192.0.2.1:443/#hy2");
        check(plus && plus->secret == "test+value", "hy2 literal plus in userinfo preserved");
    }

    if (g_failures > 0) {
        std::cerr << g_failures << " failure(s)\n";
        return 1;
    }
    std::cout << "PASS: provider_pq_vless_unit\n";
    return 0;
}
