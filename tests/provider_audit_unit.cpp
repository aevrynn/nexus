// Round 3 provider/importer/expansion audit regression tests:
// - R3 P1-1: failed import must never overwrite or delete pre-existing secret files
// - R3 P1-3: multi-provider same-named nodes must preserve provider ownership for `use`
// - R3 P1-4: forward-referenced sub-groups in Clash YAML / sing-box JSON must not expand to all nodes
// - R3 P2-3: `use` and explicit `member`/`members` must deduplicate regardless of declaration order
#if !defined(_WIN32)
#include <sys/stat.h>
#include <unistd.h>
#endif

import std;
#ifndef MCPP_FEATURE_RUNTIME_ONLY
import cli.proxy_providers;
#endif
import config;
import config.kdl_common;
import encoding.base64;
import glaze;
import provider;
import provider.node_convert;
import provider.workspace_types;
import rulefile;

#include "endpoint_options.hpp"

namespace {
#ifndef MCPP_FEATURE_RUNTIME_ONLY
#include "support/provider_publish.hpp"
#endif
    int g_failures = 0;

    auto check(bool ok, std::string_view msg) -> void {
        if (!ok) {
            ++g_failures;
            std::cerr << "FAIL: " << msg << '\n';
        }
    }

#include "provider_snell_hysteria2.hpp"

    struct TempDir {
        std::filesystem::path path;
        explicit TempDir(std::string_view stem) {
#if !defined(_WIN32)
            auto pid = static_cast<std::uint64_t>(::getpid());
#else
            auto pid = std::uint64_t{0};
#endif
            auto tick = static_cast<std::uint64_t>(std::chrono::steady_clock::now().time_since_epoch().count());
            path = std::filesystem::temp_directory_path() / std::format("{}-{}-{}", stem, pid, tick);
            std::error_code ec;
            std::filesystem::remove_all(path, ec);
            std::filesystem::create_directories(path);
        }
        ~TempDir() {
            std::error_code ec;
            std::filesystem::remove_all(path, ec);
        }
    };

    auto write_text(std::filesystem::path const& p, std::string_view content) -> void {
        std::ofstream f(p, std::ios::out | std::ios::binary | std::ios::trunc);
        f.write(content.data(), static_cast<std::streamsize>(content.size()));
    }

    auto find_selector(config::Config const& cfg, std::string_view name) -> config::OutboundSelector const* {
        auto it = std::ranges::find(cfg.selectors, name, &config::OutboundSelector::name);
        return it == cfg.selectors.end() ? nullptr : &*it;
    }

    auto find_socks5_port(config::Config const& cfg, std::string_view name) -> std::uint16_t {
        auto it = std::ranges::find(cfg.tcp_proxy_outbounds, name, &config::NamedTcpProxyOutbound::name);
        return it == cfg.tcp_proxy_outbounds.end() ? 0 : it->config.port;
    }

    auto test_r3_p1_1_failed_import_preserves_existing_secret(TempDir const& tmp) -> void {
        auto sec_dir = tmp.path / "secrets";
        constexpr std::string_view valid_uri =
            "vless://11111111-1111-1111-1111-111111111111@198.51.100.10:443?security=tls&sni=edge.test#edge\n";
        constexpr std::string_view bad_reality_uri =
            "vless://22222222-2222-2222-2222-222222222222@198.51.100.10:443?security=reality&sni=edge.test&pbk=NOT-VALID-KEY!!!#edge\n";

        auto first = provider::convert_config_to_kdl(valid_uri, {.secrets_dir = sec_dir.string()});
        check(bool(first), first ? "first valid import succeeds" : first.error());
        auto first_parsed = first ? config::parse_kdl(first->first) : std::unexpected(std::string("no kdl"));
        check(bool(first_parsed) && first_parsed->tcp_proxy_outbounds.size() == 1, "first import parsed vless outbound");
        std::filesystem::path secret_file = first_parsed && !first_parsed->tcp_proxy_outbounds.empty()
            ? std::filesystem::path(endpoint_options::Profile(*first_parsed->tcp_proxy_outbounds[0].config.plugin).child("authentication").text("uuid-file")) : std::filesystem::path{};
        check(secret_file.filename().string().starts_with("edge-uuid-") &&
              secret_file.filename().string().ends_with(".secret"),
              "C-H10: provider secret uses content-addressed filename");
        auto orig = rulefile::read_regular_file(secret_file.string());
        check(orig && *orig == "11111111-1111-1111-1111-111111111111", "initial secret file written with exact UUID");
#if !defined(_WIN32)
        struct stat st{};
        check(::stat(secret_file.c_str(), &st) == 0 && (st.st_mode & 0777) == 0600, "initial secret file mode 0600");
#endif

        auto second = provider::convert_config_to_kdl(bad_reality_uri, {.secrets_dir = sec_dir.string()});
        check(!second, "second invalid-only Reality import fails closed instead of generating direct config");
        auto after_kdl = rulefile::read_regular_file(secret_file.string());
        check(after_kdl && *after_kdl == "11111111-1111-1111-1111-111111111111",
              "R3 P1-1: failed convert_config_to_kdl must not delete or overwrite existing secret");

        auto third = provider::convert_config_to_nodes_json(bad_reality_uri, {.secrets_dir = sec_dir.string()});
        check(!third, "invalid-only nodes-json import fails");
        auto after_json = rulefile::read_regular_file(secret_file.string());
        check(after_json && *after_json == "11111111-1111-1111-1111-111111111111",
              "R3 P1-1: failed convert_config_to_nodes_json must not delete or overwrite existing secret");

        bool has_tmp = false;
        for (auto const& ent : std::filesystem::directory_iterator(sec_dir)) {
            if (ent.path().filename().string().contains(".tmp.")) has_tmp = true;
        }
        check(!has_tmp, "R3 P1-1: no leftover temp secret files after failed imports");

#ifndef MCPP_FEATURE_RUNTIME_ONLY
        // A broken subscription must not replace a previously published credential.
        auto sub = tmp.path / "p1_sub.txt";
        auto pcache = tmp.path / "p1_cache";
        auto cfg_path = tmp.path / "p1.kdl";
        write_text(sub, valid_uri);
        auto raw_cfg = std::format(R"kdl(
proxy-providers {{
  provider "sub" {{ type "file"; path "{}"; cache-dir "{}"; ca-file "{}"; }}
}}
inbounds {{ inbound "in" type="socks5" {{ listen "127.0.0.1:1080"; authentication "none"; }} }}
outbounds {{ direct; selector "proxy" {{ use "sub"; }}; }}
routing {{ final "proxy"; }}
)kdl", sub.string(), pcache.string(), (tmp.path / "ca.pem").string());
        write_text(cfg_path, raw_cfg);
        auto exp = publish_provider(raw_cfg, cfg_path.string());
        check(bool(exp), exp ? "provider initial load succeeds" : exp.error());
        auto parsed_exp = exp ? config::parse_kdl(exp->expanded_kdl) : std::unexpected(std::string("no expanded kdl"));
        check(bool(parsed_exp) && parsed_exp->tcp_proxy_outbounds.size() == 1,
              parsed_exp ? "provider expanded VLESS outbound parsed" : parsed_exp.error());
        std::filesystem::path prov_sec = parsed_exp && !parsed_exp->tcp_proxy_outbounds.empty()
            ? std::filesystem::path(endpoint_options::Profile(*parsed_exp->tcp_proxy_outbounds[0].config.plugin).child("authentication").text("uuid-file")) : std::filesystem::path{};
        auto prov_before = rulefile::read_regular_file(prov_sec.string());
        check(prov_before && *prov_before == "11111111-1111-1111-1111-111111111111", "provider secret created");

        write_text(sub, bad_reality_uri);
        auto exp2 = publish_provider(raw_cfg, cfg_path.string());
        check(!exp2, "broken provider subscription rejected");
        auto prov_after = rulefile::read_regular_file(prov_sec.string());
        check(prov_after && *prov_after == "11111111-1111-1111-1111-111111111111",
              "R3 P1-1: failed provider load must preserve existing provider secret file");
#endif
    }

#ifndef MCPP_FEATURE_RUNTIME_ONLY
#include "support/provider_cli_tests.hpp"
#endif
    auto test_r3_p1_4_forward_referenced_subgroups(TempDir const& tmp) -> void {
        constexpr std::string_view clash_yaml = R"yaml(
proxies:
  - {name: "edgeA", type: trojan, server: 198.51.100.1, port: 443, password: "pwA", sni: "a.test"}
  - {name: "edgeB", type: trojan, server: 198.51.100.2, port: 443, password: "pwB", sni: "b.test"}
proxy-groups:
  - name: grandparent
    type: select
    proxies: [parent]
  - name: parent
    type: select
    proxies: [child]
  - name: child
    type: select
    proxies: [edgeB]
  - name: fallback-unknown
    type: select
    proxies: [nonexistent-group]
rules:
  - MATCH,grandparent
)yaml";
        auto converted = provider::convert_config_to_kdl(clash_yaml, {.secrets_dir = (tmp.path / "fg_sec").string()});
        check(bool(converted), converted ? "forward-group Clash YAML converts" : converted.error());
        if (converted) {
            auto parsed = config::parse_kdl(converted->first);
            check(bool(parsed), parsed ? "forward-group Clash KDL parses" : parsed.error());
            if (parsed) {
                auto const* gp = find_selector(*parsed, "grandparent");
                auto const* pa = find_selector(*parsed, "parent");
                auto const* ch = find_selector(*parsed, "child");
                auto const* unk = find_selector(*parsed, "fallback-unknown");
                check(gp && gp->members == std::vector<std::string>{"parent"},
                      "R3 P1-4: grandparent must reference forward-declared parent");
                check(pa && pa->members == std::vector<std::string>{"child"},
                      "R3 P1-4: parent must reference forward-declared child (not [edgeA, edgeB])");
                check(ch && ch->members == std::vector<std::string>{"edgeB"},
                      "R3 P1-4: child must reference only edgeB");
                check(unk && unk->members == std::vector<std::string>{"edgeA", "edgeB"},
                      "R3 P1-4: truly unknown group still falls back to all emitted nodes");
            }
        }

        constexpr std::string_view sb_json = R"json({
  "outbounds": [
    {"type": "direct", "tag": "direct"},
    {"type": "selector", "tag": "parent", "outbounds": ["child"]},
    {"type": "selector", "tag": "child", "outbounds": ["edgeB"]},
    {"type": "trojan", "tag": "edgeA", "server": "198.51.100.3", "server_port": 443, "password": "pwA", "tls": {"enabled": true, "server_name": "a.test"}},
    {"type": "trojan", "tag": "edgeB", "server": "198.51.100.4", "server_port": 443, "password": "pwB", "tls": {"enabled": true, "server_name": "b.test"}}
  ],
  "route": {"final": "parent"}
})json";
        auto sb_conv = provider::convert_config_to_kdl(sb_json, {.secrets_dir = (tmp.path / "sb_fg_sec").string()});
        check(bool(sb_conv), sb_conv ? "forward-group sing-box JSON converts" : sb_conv.error());
        if (sb_conv) {
            auto parsed = config::parse_kdl(sb_conv->first);
            check(bool(parsed), parsed ? "forward-group sing-box KDL parses" : parsed.error());
            if (parsed) {
                auto const* pa = find_selector(*parsed, "parent");
                auto const* ch = find_selector(*parsed, "child");
                check(pa && pa->members == std::vector<std::string>{"child"},
                      "R3 P1-4: sing-box parent must reference forward-declared child");
                check(ch && ch->members == std::vector<std::string>{"edgeB"},
                      "R3 P1-4: sing-box child must reference edgeB");
            }
        }
    }

    auto test_singbox_json_import(TempDir const& tmp) -> void {
        constexpr std::string_view kJson = R"({
          "endpoints": [
            { "type": "wireguard", "tag": "wg-ep", "private_key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
              "address": ["10.9.0.2/32", "fd09::2/128"], "mtu": 1380,
              "peers": [{ "address": "198.51.100.7", "port": 51820, "public_key": "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=" }] }
          ],
          "outbounds": [
            { "type": "vless", "tag": "vl-ech", "server": "edge.example", "server_port": 443,
              "uuid": "11111111-1111-4111-8111-111111111111",
              "tls": { "enabled": true, "server_name": "edge.example",
                "certificate_sha256": ["0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"],
                "alpn": ["h2", "http/1.1"],
                "ech": { "enabled": true, "query_server_name": "ech.example" } },
              "multiplex": { "enabled": true, "protocol": "h2mux", "max_connections": 4, "min_streams": 8, "padding": true, "only_tcp": true } },
            { "type": "hysteria2", "tag": "hy2-hop", "server": "hy2.example", "server_port": 443, "password": "pw",
              "server_ports": ["20000:20010", "30000"], "hop_interval": "30s", "up_mbps": 50, "down_mbps": 200,
              "tls": { "enabled": true, "server_name": "hy2.example",
                "certificate_public_key_sha256": "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789" } },
            { "type": "snell", "tag": "snell-v4", "server": "sn.example", "server_port": 8388, "psk": "audit-psk", "version": 4,
              "userkey": "audit-userkey", "reuse": true, "network": "tcp" },
            { "type": "selector", "tag": "auto", "outbounds": ["vl-ech", "vl-ech", "wg-ep", "direct", "direct"] }
          ],
          "dns": { "servers": [
            { "type": "https", "server": "dns.google", "server_port": 443, "path": "/dns-query", "domain_resolver": "1" },
            { "type": "udp", "server": "1.1.1.1", "server_port": 53 },
            { "type": "local" }
          ] },
          "route": {"default_domain_resolver": "1"}
        })";
        auto doc = provider::parse_subscription(kJson, provider::ProviderFormat::singbox_json);
        check(doc.has_value(), doc ? "sing-box JSON parsed" : "sing-box JSON failed: " + doc.error());
        if (!doc) return;
        check(doc->proxies.size() == 4, "4 proxies imported (3 outbounds + 1 endpoint)");
        if (doc->proxies.size() != 4) return;
        check(doc->proxies[0].tag == "vl-ech" &&
              doc->proxies[0].certificate_sha256 == std::vector<std::string>{"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"} &&
              doc->proxies[0].alpn == std::vector<std::string>{"h2", "http/1.1"} &&
              doc->proxies[0].ech_dns && doc->proxies[0].ech_query_server_name == "ech.example" &&
              doc->proxies[0].mux_enabled && doc->proxies[0].mux_max_connections == 4 &&
              doc->proxies[0].mux_min_streams == 8 && doc->proxies[0].mux_padding && doc->proxies[0].mux_only_tcp,
              "VLESS cert_sha256 + alpn + ech + multiplex imported");
        check(doc->proxies[1].tag == "hy2-hop" && doc->proxies[1].hy2_ports == "20000:20010,30000" &&
              doc->proxies[1].hy2_hop_interval_ms == 30000 && doc->proxies[1].hy2_up_mbps == 50 &&
              doc->proxies[1].hy2_down_mbps == 200 &&
              doc->proxies[1].certificate_sha256 == std::vector<std::string>{"abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"},
              "Hysteria2 ports/hop/bps + pk_sha256 imported");
        auto const& snell = doc->proxies[2];
        check(snell.protocol == provider::ProxyProtocol::snell && snell.snell_version == 4 &&
              snell.secret == "audit-psk" && snell.snell_userkey == "audit-userkey" &&
              snell.snell_reuse == true && !snell.udp, "Snell v4 imports userkey, reuse and TCP-only policy");
        check(doc->proxies[3].protocol == provider::ProxyProtocol::wireguard && doc->proxies[3].tag == "wg-ep" &&
              doc->proxies[3].wg_mtu == 1380 && doc->proxies[3].port == 51820, "WireGuard endpoint imported");
        check(doc->groups.size() == 1 &&
              doc->groups[0].members == std::vector<std::string>{"vl-ech", "wg-ep", "direct"},
              "Selector duplicate members deduplicated");
        provider::ConvertOptions opts{};
        opts.secrets_dir = (tmp.path / "sb-json-sec").string();
        opts.ca_file = "/etc/ssl/certs/ca-certificates.crt";
        auto kdl = provider::convert_config_to_kdl(kJson, opts);
        check(kdl.has_value() && kdl->first.contains("ech-dns #true") && kdl->first.contains("ech-query-server-name \"ech.example\"") &&
              kdl->first.contains("alpn \"h2\" \"http/1.1\"") && kdl->first.contains("max-connections 4"),
              "KDL emission includes ECH, ALPN, and multiplex options");
        check(kdl && kdl->first.contains(R"(outbound "snell-v4" type="snell")") &&
              kdl->first.contains("user-file ") && kdl->first.contains("reuse #true") &&
              kdl->first.contains("udp #false") && !kdl->first.contains("audit-psk") &&
              !kdl->first.contains("audit-userkey"), "Snell v4 emits two file references and preserves transport options");
    }

    auto test_tls_pin_base64_rotation_and_fail_closed(TempDir const& tmp) -> void {
        constexpr std::string_view kPin1Hex = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
        constexpr std::string_view kPin2Hex = "0101010101010101010101010101010101010101010101010101010101010101";
        constexpr std::string_view kGoodJson = R"({
          "outbounds": [
            { "type": "vless", "tag": "pin-b64", "server": "pin.example", "server_port": 443,
              "uuid": "11111111-1111-4111-8111-111111111111",
              "tls": { "enabled": true, "server_name": "pin.example",
                "certificate_public_key_sha256": [
                  "47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=",
                  "sha256/AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE",
                  "47DEQpj8HBSa-_TImW-5JCeuQeRkm5NMpJWZG3hSuFU"
                ] } }
          ]
        })";
        provider::ConvertOptions opts{};
        opts.secrets_dir = (tmp.path / "pin-sec").string();
        opts.ca_file = "/etc/ssl/certs/ca-certificates.crt";
        auto conv = provider::convert_config_to_kdl(kGoodJson, opts);
        check(conv.has_value(), conv ? "Base64 pin array converted" : "Base64 pin array failed: " + conv.error());
        if (conv) {
            auto expected = std::format("certificate-sha256 \"{}\" \"{}\"", kPin1Hex, kPin2Hex);
            check(conv->first.contains(expected), "Base64 rotation pins emitted as canonical hex in order");
            auto parsed = config::parse_kdl(conv->first);
            check(parsed.has_value() && parsed->tcp_proxy_outbounds.size() == 1 &&
                  parsed->tcp_proxy_outbounds[0].config.tls->certificate_sha256.size() == 2,
                  "emitted multi-pin KDL parses cleanly into 2 certificate pins");
        }
        for (auto [label, bad_pin] : std::array<std::pair<std::string_view, std::string_view>, 3>{{
                {"malformed", "not-a-valid-sha256"},
                {"bad-padding-bits", "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQF="},
                {"short-b64", "AQEBAQEBAQEBAQEBAQEBAQ=="}}}) {
            auto bad_json = std::format(R"({{"outbounds":[{{"type":"vless","tag":"bad","server":"pin.example","server_port":443,"uuid":"11111111-1111-4111-8111-111111111111","tls":{{"enabled":true,"server_name":"pin.example","certificate_public_key_sha256":"{}"}}}}],"route":{{"final":"bad"}}}})", bad_pin);
            check(!provider::convert_config_to_kdl(bad_json, opts).has_value(),
                  std::format("invalid sole-proxy pin ({}) fails closed without falling back to final direct", label));
            check(!provider::convert_config_to_nodes_json(bad_json, opts).has_value(),
                  std::format("invalid pin ({}) rejected by convert_config_to_nodes_json", label));
        }
        constexpr std::string_view kBadFinalWithBackup = R"({"outbounds":[
          {"type":"vless","tag":"edge","server":"pin.example","server_port":443,"uuid":"11111111-1111-4111-8111-111111111111",
           "tls":{"enabled":true,"server_name":"pin.example","certificate_public_key_sha256":"BADPIN"}},
          {"type":"socks","tag":"ok","server":"198.51.100.2","server_port":1080}
        ],"route":{"final":"edge"}})";
        check(!provider::convert_config_to_kdl(kBadFinalWithBackup, opts).has_value(),
              "route.final pointing to dropped bad-pin proxy fails closed");
        constexpr std::string_view kClashTlsSocks =
            "proxies:\n  - name: s-tls\n    type: socks5\n    server: 198.51.100.3\n    port: 1080\n    username: u\n    password: p\n    tls: true\n"
            "proxy-groups:\n  - name: Proxy\n    type: select\n    proxies: [s-tls, DIRECT]\nrules:\n  - MATCH,Proxy\n";
        check(!provider::convert_config_to_kdl(kClashTlsSocks, opts).has_value(),
              "Clash TLS SOCKS5 fails closed instead of downgrading to plaintext SOCKS5");
        check(!provider::convert_config_to_kdl(R"({"outbounds":[{"type":"socks","tag":"s","server":"198.51.100.3","server_port":1080,"tls":{"enabled":true}}]})", opts).has_value() &&
              !provider::convert_config_to_kdl(R"({"outbounds":[{"type":"http","tag":"h","server":"198.51.100.3","server_port":443,"tls":true}]})", opts).has_value() &&
              !provider::parse_share_uri("socks5://u:p@198.51.100.3:1080/?security=tls#s").has_value(),
              "TLS SOCKS5 and non-object HTTP tls rejected across sing-box and URI parsers");
        auto uri = provider::parse_share_uri(
            "hy2://pw@pin.example:443/?sni=pin.example&pinSHA256=47DEQpj8HBSa%2B%2FTImW%2B5JCeuQeRkm5NMpJWZG3hSuFU%3D,AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE%3D#hy-pin");
        check(uri.has_value() && uri->certificate_sha256.size() == 2, "URI comma-separated Base64 pins preserved");
    }

    auto test_unknown_provider_use_rejected() -> void {
        constexpr std::string_view kTypoKdl =
            "proxy-providers { file \"work\" { path \"/tmp/work.txt\"; } }\n"
            "inbounds { inbound \"in\" type=\"socks5\" { listen host=\"127.0.0.1\" port=1080; authentication \"none\"; } }\n"
            "outbounds { direct \"direct\"; block \"block\"; selector \"auto\" { use \"work\"; use \"bakcup\"; } }\nrouting { final \"auto\"; }\n";
        auto manifest = config::parse_provider_manifest(kTypoKdl);
        check(!manifest.has_value() && manifest.error().contains("bakcup"),
              "parse_provider_manifest rejects typo provider alongside valid use");
        std::map<std::string, std::vector<std::pair<std::string, std::string>>> pmap;
        pmap["work"] = {{"edge", "  outbound \"edge\" type=\"socks5\" {\n    server host=\"198.51.100.1\" port=1080\n  }\n"}};
        constexpr std::string_view local = "outbounds { direct; }";
        decltype(pmap) injected;
        for (auto entry : {R"(plugin "edge" { library "/tmp/edge.so"; })",
                           R"(outbound "edge" type="plugin" { library "/tmp/edge.so"; })"}) {
            injected["work"] = {{"edge", entry}};
            auto blocked = provider::expand_providers_in_kdl(local, injected);
            check(!blocked && blocked.error().contains("plugin"), "provider cannot install native code");
        }
        constexpr std::string_view with_library = R"(libraries { library "demo" builtin="local"; }
outbounds { direct; demo "native"; })";
        injected["work"] = {{"edge", R"(demo.other "edge")"}};
        check(!provider::expand_providers_in_kdl(with_library, injected), "provider cannot select local plugin");
        auto local_plugin = provider::expand_providers_in_kdl(with_library, pmap);
        check(local_plugin && local_plugin->contains("native"), "local plugin retained during provider expansion");
        auto remote = provider::parse_subscription(R"({"outbounds":[{"type":"direct"},{"type":"plugin"}]})",
                                                   provider::ProviderFormat::singbox_json);
        check(!remote && remote.error().contains("plugin"), "mixed subscription rejects native plugin");
        auto lines = provider::parse_subscription("trojan://pw@proxy.example:443\nplugin://native",
                                                  provider::ProviderFormat::uri_list);
        check(!lines && lines.error().contains("plugin"), "mixed URI list rejects native plugin");
        auto expanded = provider::expand_providers_in_kdl(kTypoKdl, pmap);
        check(!expanded.has_value() && expanded.error().contains("bakcup"),
              "expand_providers_in_kdl fails closed on unknown provider use");
        constexpr std::string_view kPluralTypoKdl =
            "proxy-providers { file \"work\" { path \"/tmp/work.txt\"; } }\n"
            "inbounds { inbound \"in\" type=\"socks5\" { listen host=\"127.0.0.1\" port=1080; authentication \"none\"; } }\n"
            "outbounds { direct \"direct\"; block \"block\"; selector \"auto\" { use \"work\" \"bakcup\"; } }\nrouting { final \"auto\"; }\n";
        check(!config::parse_provider_manifest(kPluralTypoKdl).has_value() &&
              !provider::expand_providers_in_kdl(kPluralTypoKdl, pmap).has_value(),
              "plural use containing unknown provider rejected in manifest and expansion");
    }
}

int main() {
    TempDir tmp("nexus-w34-prov");
    test_r3_p1_1_failed_import_preserves_existing_secret(tmp);
#ifndef MCPP_FEATURE_RUNTIME_ONLY
    test_provider_manifest_fast_path(tmp);
    test_r3_p1_3_multi_provider_collision(tmp);
    test_r3_p2_3_use_and_member_order_independence(tmp);
#endif
    test_r3_p1_4_forward_referenced_subgroups(tmp);
    test_singbox_json_import(tmp);
    test_snell_provider_imports();
    test_hysteria2_provider_imports();
    test_tls_pin_base64_rotation_and_fail_closed(tmp);
    test_unknown_provider_use_rejected();
    if (g_failures == 0) std::cout << "WAVE 34 PROVIDER AUDIT TESTS PASSED\n";
    return g_failures == 0 ? 0 : 1;
}
