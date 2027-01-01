#pragma once

// Included by provider_audit_unit.cpp after check().
auto test_snell_provider_imports() -> void {
    // A valid first node distinguishes a rejected document from an importer
    // that merely warns and discards the malformed second outbound.
    auto singbox = [](std::string_view fields) {
        std::string input = R"({"outbounds":[
            {"type":"snell","tag":"first","server":"192.0.2.1","server_port":80,"psk":"first-key","version":4},
            {"type":"snell","tag":"next","server":"192.0.2.2","server_port":443,)";
        input.append(fields).append("}]}");
        return provider::parse_subscription(input, provider::ProviderFormat::singbox_json);
    };
    for (std::string_view fields : {
             R"("version":5,"password":"old")", R"("version":5,"psk":"key")", R"("psk":"key")",
             R"("version":"4","psk":"key")", R"("version":4,"password":"old")", R"("version":6,"psk":"")",
             R"("version":4,"psk":123)", R"("version":4,"psk":"key","userkey":false)",
             R"("version":4,"psk":"key","reuse":1)", R"("version":6,"psk":"key","mode":"legacy")",
             R"("version":4,"psk":"key","mode":"default")", R"("version":6,"psk":"key","obfs_mode":"none")",
             R"("version":6,"psk":"key","obfs_host":"edge.test")", R"("version":4,"psk":"key","obfs_mode":"bad")",
             R"("version":4,"psk":"key","obfs_mode":"none","obfs_host":"edge.test")",
             R"("version":4,"psk":"key","network":"udp")", R"("version":6,"psk":"key","network":["udp"])",
             R"("version":4,"psk":"key","network":["tcp","bad"])", R"("version":6,"psk":"key","network":true)"}) {
        auto result = singbox(fields);
        check(!result && result.error().contains("outbounds[snell]"), fields);
    }
    for (std::string_view legacy : {"password", "user", "user_key", "obfs", "obfs_opts", "obfs_uri"}) {
        std::string fields = R"("version":4,"psk":"key",")";
        fields.append(legacy).append(R"(":"legacy")");
        auto result = singbox(fields);
        check(!result && result.error().contains("unsupported field") && result.error().contains(legacy), legacy);
    }

    auto v4 = singbox(R"("version":4,"psk":"primary","userkey":"secondary","network":["tcp"],
                         "reuse":true,"obfs_mode":"http","obfs_host":"edge.test")");
    check(v4 && v4->proxies.size() == 2, "Snell v4 accepts userkey and a TCP-only network list");
    if (v4 && v4->proxies.size() == 2) {
        auto const& proxy = v4->proxies.back();
        auto node = provider::convert_parsed_proxy_to_workspace_node(proxy);
        check(node.protocol == "snell" && node.password == "primary" && node.extra.snell_version == 4 &&
              node.extra.snell_userkey == "secondary" && node.extra.snell_reuse && !node.extra.snell_udp &&
              node.extra.snell_obfs == "http" && node.extra.snell_obfs_host == "edge.test",
              "structured Snell v4 node preserves credentials, obfs, reuse and disabled UDP");
        std::vector<std::string> secrets;
        auto kdl = provider::emit_outbound_kdl(proxy,
            [&](std::string_view hint, std::string_view value) -> std::expected<std::string, std::string> {
                secrets.emplace_back(value);
                return "/run/" + std::string(hint);
            }, {});
        check(kdl && secrets == std::vector<std::string>{"primary", "secondary"} &&
              kdl->contains(R"(psk-file "/run/next-psk")") && kdl->contains(R"(user-file "/run/next-userkey")") &&
              kdl->contains(R"(obfs-mode "http")") && kdl->contains(R"(obfs-host "edge.test")") &&
              kdl->contains("reuse #true") && kdl->contains("udp #false"),
              "Snell v4 writes PSK and userkey separately and emits the TCP-only policy");
    }

    auto writer = [](std::string_view hint, std::string_view) -> std::expected<std::string, std::string> {
        return "/run/" + std::string(hint);
    };
    for (std::string_view mode : {"default", "unshaped", "unsafe-raw"}) {
        std::string fields = R"("version":6,"psk":"p","userkey":"u","reuse":false,"network":["udp","tcp"],"mode":")";
        fields.append(mode).append("\"");
        auto v6 = singbox(fields);
        check(v6 && v6->proxies.size() == 2, mode);
        if (!v6 || v6->proxies.size() != 2) continue;
        auto const& proxy = v6->proxies.back();
        auto node = provider::convert_parsed_proxy_to_workspace_node(proxy);
        auto kdl = provider::emit_outbound_kdl(proxy, writer, {});
        check(proxy.snell_reuse == false && proxy.udp && node.extra.snell_version == 6 &&
              node.extra.snell_mode == mode && node.extra.snell_userkey == "u" && node.extra.snell_udp &&
              kdl && kdl->contains("version 6") && kdl->contains(std::format("mode \"{}\"", mode)) &&
              kdl->contains("reuse #false") && kdl->contains("user-file ") && !kdl->contains("udp #false"),
              "Snell v6 preserves mode, explicit disabled reuse and dual-network support");
    }

    constexpr std::string_view yaml = R"(proxies:
  - {name: v5, type: snell, server: edge.test, port: 443, psk: secret, version: 5, userkey: aux, reuse: true, udp: false}
)";
    auto clash = provider::parse_subscription(yaml, provider::ProviderFormat::clash_yaml);
    auto uri = provider::parse_share_uri(
        "snell://secret@edge.test:443?version=5&userkey=aux&reuse=true&obfs=http&obfs-host=cdn.test&obfs-uri=asset#v5");
    check(clash && clash->proxies.size() == 1 && uri, "Clash and URI accept Snell v5 server hints");
    if (!clash || clash->proxies.size() != 1 || !uri) return;
    for (auto const* proxy : {&clash->proxies.front(), &*uri}) {
        auto node = provider::convert_parsed_proxy_to_workspace_node(*proxy);
        auto kdl = provider::emit_outbound_kdl(*proxy, writer, {});
        check(proxy->snell_version == 5 && node.extra.snell_version == 4 && node.extra.snell_reuse &&
              node.extra.snell_userkey == "aux" && kdl && kdl->contains("version 4") &&
              !kdl->contains("version 5") && kdl->contains("user-file ") && kdl->contains("reuse #true"),
              "Clash and URI Snell v5 hints both produce v4 clients");
        if (!kdl) continue;
        if (proxy == &*uri)
            check(kdl->contains(R"(obfs-host "cdn.test")") && kdl->contains(R"(obfs-uri "/asset")"),
                  "Snell v5 URI preserves HTTP obfs");
        else
            check(!node.extra.snell_udp && kdl->contains("udp #false"), "Snell v5 Clash preserves disabled UDP");
    }
}

auto test_hysteria2_provider_imports() -> void {
    using enum provider::ProviderFormat;
    for (auto query : {"obfs=webrtc&obfs-password=aux", "obfs=gecko&obfs-password=aux", "obfs=unknown",
                       "obfs=salamander", "obfs-password=aux", "obfs=plain&obfs-password=aux",
                       "obfs=gecko&obfs=salamander&obfs-password=aux",
                       "obfs=salamander&obfs-password=first&obfs-password=second",
                       "mimic=true", "mimic", "mimic.enabled=1", "%6Dimic=on"}) {
        auto result = provider::parse_share_uri(std::string("hysteria2://uri-password@edge.test/?") + query);
        check(!result && result.error().contains("Hysteria2") && !result.error().contains("uri-password"), query);
    }
    auto plain = provider::parse_share_uri("hy2://pass@hy2:443/?obfs=plain&mimic=0");
    check(plain && plain->host == "hy2" && plain->port == 443 &&
          plain->obfs.empty() && plain->obfs_password.empty(), "plain Hysteria2 keeps a host named hy2");

    constexpr std::string_view lines =
        "# private subscription\n"
        "hy2://uri-password@edge.test:443?obfs=webrtc&obfs-password=aux#bad\n"
        "hysteria2://uri-password@edge.test/?mimic=true#blocked\n"
        "hy2://p%40ss@hysteria2:443,8443?obfs=salamander&obfs-password=mask%2Bkey&mimic=false#kept\n";
    auto encoded = encoding::encode_base64({reinterpret_cast<std::uint8_t const*>(lines.data()), lines.size()});
    for (auto fmt : {uri_list, base64_uri}) {
        auto doc = provider::parse_subscription(fmt == uri_list ? lines : std::string_view(encoded), fmt);
        check(doc && doc->proxies.size() == 1 && doc->warnings.size() == 2, "mixed Hysteria2 subscription filters each bad URI");
        if (!doc || doc->proxies.size() != 1 || doc->warnings.size() != 2) continue;
        auto const& warnings = doc->warnings;
        check(warnings[0].contains("line 2") && warnings[0].contains("webrtc") &&
              warnings[1].contains("line 3") && warnings[1].contains("Mimic") &&
              std::ranges::none_of(warnings, [](auto const& message) {
                  return message.contains("uri-password") || message.contains("aux") || message.contains("://");
              }), "URI diagnostics identify the offending line without disclosing credentials");
        auto const& proxy = doc->proxies.front();
        auto node = provider::convert_parsed_proxy_to_workspace_node(proxy);
        check(proxy.tag == "kept" && proxy.host == "hysteria2" && proxy.secret == "p@ss" &&
              node.extra.hy2_salamander_password == "mask+key" && node.extra.hy2_ports == "443,8443",
              "Salamander password, port hopping and literal hostname survive URI conversion");
    }

    constexpr std::string_view clash = R"(proxies:
  - {name: masked, type: hy2, server: edge.test, port: 443, password: auth, obfs: salamander, obfs-password: mask, mimic: {enabled: false}}
  - {name: web, type: hysteria2, server: edge.test, port: 443, password: auth, obfs: webrtc, obfs-password: mask}
  - {name: bad-mode, type: hy2, server: edge.test, port: 443, password: auth, obfs: {type: gecko}}
  - {name: no-key, type: hy2, server: edge.test, port: 443, password: auth, obfs: salamander}
  - {name: packet-rewrite, type: hy2, server: edge.test, port: 443, password: auth, mimic: {enabled: true}}
  - {type: hy2, server: "hy2://nested-password@edge.test", port: 443, password: auth}
)";
    auto yaml = provider::parse_subscription(clash, clash_yaml);
    check(yaml && yaml->proxies.size() == 1 && yaml->warnings.size() == 5 &&
          yaml->warnings[0].contains("webrtc") && yaml->warnings[1].contains("bad-mode") &&
          yaml->warnings[2].contains("no-key") && yaml->warnings[3].contains("Mimic") &&
          yaml->warnings[4].contains("URI") && !yaml->warnings[4].contains("nested-password"),
          "Clash reports unsupported Hysteria2 options and nested share URIs");

    constexpr std::string_view json = R"({"outbounds":[
        {"type":"hysteria2","tag":"masked","server":"edge.test","server_port":443,"password":"auth",
         "obfs":{"type":"salamander","password":"mask"},"mimic":false},
        {"type":"hysteria2","tag":"gecko","server":"edge.test","server_port":443,"password":"auth",
         "obfs":{"type":"gecko","password":"aux"}},
        {"type":"hysteria2","tag":"legacy","server":"edge.test","server_port":443,"password":"auth","obfs":"webrtc"},
        {"type":"hysteria2","tag":"rewrite","server":"edge.test","server_port":443,"password":"auth","mimic":{"enabled":true}},
        {"type":"hysteria2","server":"hysteria2://nested-password@edge.test:443","server_port":443,"password":"auth"}
    ]})";
    auto sb = provider::parse_subscription(json, singbox_json);
    check(sb && sb->proxies.size() == 1 && sb->warnings.size() == 4 &&
          sb->warnings[0].contains("gecko") && sb->warnings[1].contains("legacy") &&
          sb->warnings[2].contains("Mimic") && sb->warnings[3].contains("URI") &&
          !sb->warnings[3].contains("nested-password"), "sing-box reports unsupported obfs and Mimic per node");
    for (auto const* doc : {&yaml, &sb}) {
        if (!*doc || (*doc)->proxies.size() != 1) continue;
        auto proxy = (*doc)->proxies.front();
        std::vector<std::string> secrets;
        auto writer = [&](std::string_view hint, std::string_view secret) -> std::expected<std::string, std::string> {
            secrets.emplace_back(secret);
            return "/run/" + std::string(hint);
        };
        auto kdl = provider::emit_outbound_kdl(proxy, writer, {});
        check(kdl && kdl->contains(R"(salamander-password-file "/run/masked-salamander")") &&
              secrets == std::vector<std::string>{"auth", "mask"}, "supported Salamander always emits its own key");
        secrets.clear();
        proxy.obfs = "gecko";
        auto rejected = provider::emit_outbound_kdl(proxy, writer, {});
        check(!rejected && rejected.error().contains("gecko") && secrets.empty(),
              "direct KDL emission rejects unsupported Hysteria2 obfs before writing any secrets");
    }
}
