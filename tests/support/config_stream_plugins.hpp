#pragma once

static auto test_snell_configuration(std::string const& complete, auto const& add_inbound) -> int {
    auto snell_inbound = [](std::string_view address) {
        return std::format(R"(    inbound "snell" type="snell" {{
        listen host="{}" port=1080
        version 5
        psk-file "/tmp/snell-psk"
        replay-window-seconds 60
    }}
)", address);
    };
    auto with_snell = [&](std::string_view address) { return add_inbound(complete, snell_inbound(address)); };
    if (!config::parse_kdl(with_snell("127.0.0.2")) ||
        config::parse_kdl(with_snell("127.0.0.1")) ||
        config::parse_kdl(with_snell("0.0.0.0")) ||
        !config::parse_kdl(with_snell("::1")) ||
        config::parse_kdl(with_snell("not-an-ip"))) return 1;
    if (!config::parse_kdl(add_inbound(with_snell("127.0.0.2"),
            replace(snell_inbound("127.0.0.3"), "inbound \"snell\"", "inbound \"snell2\"")))) return 1;

    auto grouped_snell = R"(
inbounds { snell "in" { listen host="127.0.0.1" port=10080; version 5; psk-file "/tmp/psk"; replay-window-seconds 60; } }
outbounds { direct "direct"; snell "edge" { server host="127.0.0.1" port=1234; version 4; psk-file "/tmp/psk"; } }
routing { final "edge"; }
)";
    auto snell_groups = config::parse_kdl(grouped_snell);
    if (!snell_groups) { std::cerr << "grouped Snell: " << snell_groups.error() << '\n'; return 1; }
    if (snell_groups->inbounds.size() != 1 || snell_groups->inbounds[0].type != config::Inbound::plugin ||
        !snell_groups->inbounds[0].plugin || snell_groups->inbounds[0].plugin->library != "builtin:snell" ||
        snell_groups->tcp_proxy_outbounds.size() != 1 || snell_groups->default_outbound != 2) return 1;
    auto snell_option = [](config::PluginSpec const& spec, std::string_view name) -> config::kdl::Node const* {
        if (spec.library != "builtin:snell" || !spec.options.empty()) return nullptr;
        auto nodes = spec.structured_options.nodes();
        auto it = std::ranges::find(nodes, name, &config::kdl::Node::name);
        return it == nodes.end() ? nullptr : &*it;
    };
    auto snell_field = [&](config::Config const& cfg, bool inbound, std::string_view name, std::string_view expected) {
        auto const& spec = inbound ? cfg.inbounds[0].plugin : cfg.tcp_proxy_outbounds[0].config.plugin;
        if (!spec) return false;
        auto opt = snell_option(*spec, name);
        auto value = opt ? config::kdl::scalar(*opt) : nullptr;
        return value && *value == expected;
    };
    if (!snell_groups->tcp_proxy_outbounds[0].config.udp ||
        !snell_field(*snell_groups, false, "psk-file", "/tmp/psk") ||
        snell_option(*snell_groups->tcp_proxy_outbounds[0].config.plugin, "reuse")) return 1;
    for (int version : {4, 6}) {
        auto options = std::format(R"(version {}; udp #false; user-file "/tmp/user"; reuse #true; psk-file)", version);
        auto parsed = config::parse_kdl(replace(grouped_snell, "version 4; psk-file", options));
        if (!parsed || !snell_field(*parsed, false, "user-file", "/tmp/user")) return 1;
        auto const& outbound = parsed->tcp_proxy_outbounds[0].config;
        auto const& spec = *outbound.plugin;
        auto reuse = snell_option(spec, "reuse");
        if (outbound.udp || snell_option(spec, "udp") || !reuse || config::kdl::boolean(*reuse) != true) return 1;
        constexpr std::array<std::string_view, 2> files{"/tmp/user", "/tmp/psk"};
        if (!std::ranges::equal(spec.structured_options.files(), files)) return 1;
    }
    for (auto flag : {"#true", "#false"}) {
        auto fast = config::parse_kdl(replace(grouped_snell, "version 4; psk-file", std::string("tcp-fast-open ") + flag + "; version 4; psk-file"));
        if (!fast || fast->tcp_proxy_outbounds[0].config.tcp_options.tcp_fast_open != (std::string_view(flag) == "#true")) return 1;
        auto value = config::parse_kdl(replace(grouped_snell, "version 4; psk-file", std::string("reuse ") + flag + "; version 4; psk-file"));
        if (!value) return 1;
        auto reuse = snell_option(*value->tcp_proxy_outbounds[0].config.plugin, "reuse");
        if (!reuse || config::kdl::boolean(*reuse) != (std::string_view(flag) == "#true")) return 1;
    }
    for (auto field : {"tcp-fast-open 1", "tcp-fast-open #true; tcp-fast-open #false", R"(tcp-fast-open #true; detour "direct")"})
        if (config::parse_kdl(replace(grouped_snell, "version 4; psk-file", std::string(field) + "; version 4; psk-file"))) return 1;
    auto snell_obfs = replace(grouped_snell, "version 4; psk-file", R"(obfs-mode "http"; obfs-host "edge.example"; obfs-uri "/path"; version 4; psk-file)");
    snell_obfs = replace(snell_obfs, "version 5; psk-file", R"(obfs-mode "http"; version 5; psk-file)");
    auto parsed_snell_obfs = config::parse_kdl(snell_obfs);
    if (!parsed_snell_obfs || !snell_field(*parsed_snell_obfs, true, "obfs-mode", "http") ||
        !snell_field(*parsed_snell_obfs, false, "obfs-mode", "http") ||
        !snell_field(*parsed_snell_obfs, false, "obfs-host", "edge.example") ||
        !snell_field(*parsed_snell_obfs, false, "obfs-uri", "/path")) return 1;
    auto snell_tls_obfs = replace(grouped_snell, "version 4; psk-file", R"(obfs-mode "tls"; obfs-host "cdn.example"; version 4; psk-file)");
    snell_tls_obfs = replace(snell_tls_obfs, "version 5; psk-file", R"(obfs-mode "tls"; version 5; psk-file)");
    auto parsed_snell_tls = config::parse_kdl(snell_tls_obfs);
    if (!parsed_snell_tls || !snell_field(*parsed_snell_tls, true, "obfs-mode", "tls") ||
        !snell_field(*parsed_snell_tls, false, "obfs-mode", "tls")) return 1;
    auto snell_v6 = replace(grouped_snell, "version 4; psk-file", R"(version 6; mode "unshaped"; user-file "/tmp/user"; psk-file)");
    snell_v6 = replace(snell_v6, "version 5; psk-file", R"(version 6; mode "unsafe-raw"; users { user "u1" user-file="/tmp/p1"; }; psk-file)");
    auto parsed_v6 = config::parse_kdl(snell_v6);
    if (!parsed_v6 || !snell_field(*parsed_v6, false, "mode", "unshaped") ||
        !snell_field(*parsed_v6, true, "mode", "unsafe-raw")) return 1;
    for (auto const* spec : {&*parsed_v6->inbounds[0].plugin, &*parsed_v6->tcp_proxy_outbounds[0].config.plugin}) {
        auto version = snell_option(*spec, "version");
        if (!version || config::kdl::integer(*version) != 6) return 1;
    }
    auto users = snell_option(*parsed_v6->inbounds[0].plugin, "users");
    if (!users || users->children.size() != 1) return 1;
    auto path = config::kdl::text_property(users->children.front(), "user-file");
    if (!path || *path != "/tmp/p1") return 1;

#ifdef MCPP_FEATURE_SNELL
    // Protocol-specific options are interpreted only when the plugin is bound.
    stream_test::Credential snell_key("nexus-test-snell-key");
    auto snell_load = [&](std::string_view options, bool inbound = false) {
        auto block = std::format("{}; psk-file {:?}\n", options, snell_key.path.generic_string());
        config::PluginSpec spec{.library = "builtin:snell",
            .structured_options = config::PluginSpec::parse_options(block).value()};
        return relay::plugin::load(spec, inbound, true);
    };
    if (!snell_load("version 4") || !snell_load("version 5", true)) return 1;
    stream_test::Credential user_key("snell-user");
    for (int version : {4, 6}) {
        auto block = std::format("version {}; psk-file {:?}; user-file {:?}; reuse #true",
                                 version, snell_key.path.generic_string(), user_key.path.generic_string());
        config::PluginSpec spec{.library = "builtin:snell",
            .structured_options = config::PluginSpec::parse_options(block).value()};
        auto loaded = relay::plugin::load(spec, false, false);
        if (!loaded || !(*loaded)->pool || !(*loaded)->cache.idle_limit) return 1;
        spec.options = "ambiguous";
        auto mixed = relay::plugin::load(spec, false, false);
        if (mixed || !mixed.error().contains(config::PluginSpec::mixed_options_error)) return 1;
    }
    for (auto field : {"reuse 1", "reuse #true; reuse #false", R"(obfs-mode "quic")", R"(obfs-mode "http"; obfs-mode "http")",
                       R"(obfs-host "edge.example")", R"(obfs-mode "http"; obfs-host "bad host")",
                       R"(obfs-mode "http"; obfs-uri "relative")", R"(version 6; obfs-mode "http")",
                       R"(mode "unshaped")", R"(obfs "http")"})
        if (snell_load(field)) return 1;
    if (snell_load(R"(obfs-mode "tls"; version 6)", true)) return 1;
#endif
    return 0;
}

static auto test_keyed_outbound(std::string const& complete, auto const& add_outbound) -> int {
    auto ss = add_outbound(complete, "    outbound \"ss\" type=\"shadowsocks\" { server host=\"127.0.0.1\" port=8388; method \"2022-blake3-aes-128-gcm\"; key-file \"/secret\"; }\n");
    ss = replace(ss, "final \"direct\"", "final \"ss\"");
    auto parsed_ss = config::parse_kdl(ss);
    if (!parsed_ss || parsed_ss->tcp_proxy_outbounds.size() != 1 || parsed_ss->default_outbound != 2 ||
        !parsed_ss->tcp_proxy_outbounds[0].config.plugin ||
        parsed_ss->tcp_proxy_outbounds[0].config.plugin->library != "builtin:shadowsocks" ||
        parsed_ss->tcp_proxy_outbounds[0].config.plugin->options != "2022-blake3-aes-128-gcm" ||
        !parsed_ss->tcp_proxy_outbounds[0].config.plugin->host ||
        parsed_ss->tcp_proxy_outbounds[0].config.plugin->host->key_files != std::vector<std::string>{"/secret"} ||
        parsed_ss->tcp_proxy_outbounds[0].config.connect_timeout_ms != 10000) return 1;
    for (auto flag : {"#true", "#false"}) {
        auto fast = config::parse_kdl(replace(ss, "key-file \"/secret\"", std::string("key-file \"/secret\"; tcp-fast-open ") + flag));
        if (!fast || fast->tcp_proxy_outbounds[0].config.tcp_options.tcp_fast_open != (std::string_view(flag) == "#true")) return 1;
    }
    for (auto field : {"tcp-fast-open 1", "tcp-fast-open #true; tcp-fast-open #false", "tcp-fast-open #true; detour \"direct\""})
        if (config::parse_kdl(replace(ss, "key-file \"/secret\"", std::string("key-file \"/secret\"; ") + field))) return 1;
    auto ss_timeout = replace(ss, "key-file \"/secret\"", "key-file \"/secret\"; connect-timeout-ms 12500");
    auto parsed_ss_timeout = config::parse_kdl(ss_timeout);
    if (!parsed_ss_timeout || parsed_ss_timeout->tcp_proxy_outbounds[0].config.connect_timeout_ms != 12500) return 1;
    for (auto value : {"0", "3600001", "-1", "\"500\"", "500; connect-timeout-ms 500"})
        if (config::parse_kdl(replace(ss_timeout, "12500", value))) return 1;
    for (auto bad : {replace(ss, "key-file \"/secret\"", "key-file \"relative\""),
                     replace(ss, "2022-blake3-aes-128-gcm", ""),
                     replace(ss, "outbound \"ss\"", "outbound \"direct\""),
                     replace(ss, "final \"ss\"", "final \"direct\"")})
        if (config::parse_kdl(bad)) return 1;
    auto ss_uot = replace(ss, "key-file \"/secret\"", "key-file \"/secret\"; udp-over-tcp \"v2\"");
    auto parsed_uot = config::parse_kdl(ss_uot);
    if (!parsed_uot || parsed_uot->tcp_proxy_outbounds[0].config.plugin->native_datagrams ||
        !parsed_uot->tcp_proxy_outbounds[0].config.udp || parsed_ss->tcp_proxy_outbounds[0].config.udp ||
        config::parse_kdl(replace(ss_uot, "udp-over-tcp \"v2\"", "udp-over-tcp \"v1\"")) ||
        config::parse_kdl(replace(ss_uot, "udp-over-tcp \"v2\"", "udp-over-tcp \"v2\"; udp-over-tcp \"v2\""))) return 1;
    auto ss_boot = replace(ss, "server host=\"127.0.0.1\"", "domain-resolver \"boot\"; server host=\"edge.test\"");
    ss_boot = "dns { servers { server \"boot\" type=\"udp\" host=\"127.0.0.1\"; }; }\n" + ss_boot;
    auto ss_boot_uot = config::parse_kdl(replace(ss_boot, "key-file \"/secret\"", "key-file \"/secret\"; udp-over-tcp \"v2\""));
    if (!ss_boot_uot || !ss_boot_uot->tcp_proxy_outbounds[0].config.udp || ss_boot_uot->tcp_proxy_outbounds[0].config.bootstrap_index != 0) return 1;
    auto parsed_ss_boot = config::parse_kdl(ss_boot);
    if (!parsed_ss_boot || parsed_ss_boot->tcp_proxy_outbounds[0].config.bootstrap_index != 0 ||
        config::parse_kdl(replace(ss_boot, "domain-resolver \"boot\"", "domain-resolver \"missing\"")) ||
        config::parse_kdl(replace(ss_boot, "domain-resolver", "bootstrap-resolver")) ||
        config::parse_kdl(replace(ss_boot, "edge.test", "127.0.0.1")) ||
        config::parse_kdl(replace(ss_boot, "domain-resolver \"boot\";", "domain-resolver \"boot\"; domain-resolver \"boot\";"))) return 1;
    return 0;
}

static auto test_keyed_inbound(std::string const& typed) -> int {
    auto ss_in = replace(typed, R"(socks5 "local" {
        listen host="127.0.0.1" port=1080
        authentication "none"
    })", R"(shadowsocks "local" {
        listen host="127.0.0.1" port=1080
        method "2022-blake3-aes-128-gcm"
        key-file "/secret"
    })");
    auto ss_in_config = config::parse_kdl(ss_in);
    if (!ss_in_config || ss_in_config->inbounds[0].type != config::Inbound::plugin ||
        !ss_in_config->inbounds[0].native_listener()) return 1;
    auto const& listener = *ss_in_config->inbounds[0].plugin;
    if (listener.library != "builtin:shadowsocks" || listener.options != "2022-blake3-aes-128-gcm" ||
        !listener.host || listener.host->key_files != std::vector<std::string>{"/secret"}) return 1;
    auto alias = replace(ss_in, R"(shadowsocks "local")", R"(encrypted "local")");
    alias = replace(alias, "method ", "options ");
    alias = replace(alias, "key-file ", R"(udp-mode "native"; host-key-file )");
    alias = R"(libraries { library "encrypted" builtin="shadowsocks"; })" + alias;
    auto explicit_listener = config::parse_kdl(alias);
    if (!explicit_listener || !explicit_listener->inbounds[0].native_listener() ||
        explicit_listener->inbounds[0].plugin != listener) return 1;
    auto stream_only = config::parse_kdl(replace(alias, R"(udp-mode "native"; )", ""));
    if (!stream_only || stream_only->inbounds[0].native_listener() || !stream_only->inbounds[0].keyed) return 1;
    if (config::parse_kdl(replace(alias, R"(udp-mode "native")", R"(udp-mode "native"; udp-mode "native")")) ||
        config::parse_kdl(replace(alias, R"(host-key-file "/secret")", R"(host-key-file "/secret"; host-key-file "/another")"))) return 1;
#ifdef MCPP_FEATURE_SS2022
    stream_test::Credential ss_key("VVVVVVVVVVVVVVVVVVVVVQ==");
    for (bool inbound : {true, false}) {
        auto options = listener;
        options.native_datagrams = false;
        options.host->key_files.front() = ss_key.path.string();
        if (!relay::plugin::load(options, inbound, false)) return 1;
        options.options = "aes-128-gcm";
        if (relay::plugin::load(options, inbound, false)) return 1;
    }
#endif
    for (auto bad : {replace(ss_in, "key-file \"/secret\"", "key-file \"relative\""),
                     replace(ss_in, "2022-blake3-aes-128-gcm", ""),
                     replace(ss_in, "key-file \"/secret\"", "key-file \"/secret\"; key-file \"/secret\""),
                     replace(ss_in, "key-file \"/secret\"", "authentication \"none\"; key-file \"/secret\"")})
        if (config::parse_kdl(bad)) return 1;
    return 0;
}
