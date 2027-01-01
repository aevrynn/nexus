#pragma once

// Large user lists and credential indexes for the bundled authentication roles.
namespace {
    auto test_multi_user_inbound_configs() -> void {
        constexpr int kUsers = 140;
        // Shadowsocks (>32), VLESS (>64), Trojan (>64), AnyTLS (>64), Hysteria2 (>64), ShadowTLS (>64), TUIC (>64), Naive (>64)
        auto parse_server = [](std::string const& body, std::string_view label) {
            std::string kdl =
                "inbounds {\n" + body + "}\n"
                "outbounds { outbound \"direct\" type=\"direct\"; }\n"
                "routing { final \"direct\"; }\n";
            auto r = config::parse_kdl(kdl);
            require(r.has_value(), r ? "" : std::string(label) + ": " + r.error());
            return std::move(*r);
        };

        std::string ss_users = "    authentication {\n";
        for (int i = 0; i < kUsers; ++i)
            ss_users += std::format("      user \"u{:03d}\" key-file=\"/etc/nexus/ss/u{:03d}.key\"\n", i, i);
        ss_users += "    }\n";
        auto ss = parse_server(
            "  inbound \"ss\" type=\"shadowsocks\" {\n"
            "    listen host=\"127.0.0.1\" port=8388\n"
            "    method \"2022-blake3-aes-256-gcm\"\n"
            "    key-file \"/etc/nexus/ss/server.key\"\n" + ss_users + "  }\n", "shadowsocks 140 users");
        require(ss.inbounds[0].keyed && ss.inbounds[0].keyed->users.size() == kUsers, "SS2022 140 users");

        std::string vless_users = "    authentication {\n";
        for (int i = 0; i < kUsers; ++i)
            vless_users += std::format("      user \"u{:03d}\" uuid-file=\"/etc/nexus/v/u{:03d}.uuid\"\n", i, i);
        vless_users += "    }\n";
        auto vl = parse_server(
            "  inbound \"vl\" type=\"vless\" {\n"
            "    listen host=\"127.0.0.1\" port=8443\n"
            "    tls { certificate-file \"/etc/nexus/cert.pem\"; private-key-file \"/etc/nexus/key.pem\"; }\n"
            + vless_users + "  }\n", "vless 140 users");
        require(vl.inbounds[0].plugin && vl.inbounds[0].user_limits.size() == kUsers, "VLESS 140 users");

        std::string pw_users = "    authentication {\n";
        for (int i = 0; i < kUsers; ++i)
            pw_users += std::format("      user \"u{:03d}\" password-file=\"/etc/nexus/pw/u{:03d}.pw\"\n", i, i);
        pw_users += "    }\n";
        for (std::string_view proto : {"trojan", "anytls", "hysteria2"}) {
            auto r = parse_server(std::format(
                "  inbound \"in\" type=\"{}\" {{\n"
                "    listen host=\"127.0.0.1\" port=8444\n"
                "    tls {{ certificate-file \"/etc/nexus/cert.pem\"; private-key-file \"/etc/nexus/key.pem\"; }}\n"
                "{}  }}\n", proto, pw_users), proto);
            require(r.inbounds.size() == 1 && r.inbounds.front().user_limits.size() == kUsers, proto);
        }

        auto stls = parse_server(
            "  inbound \"stls\" type=\"shadowtls\" {\n"
            "    listen host=\"127.0.0.1\" port=8445\n"
            "    handshake host=\"example.com\" port=443\n"
            "    target host=\"127.0.0.1\" port=8388\n" + pw_users + "  }\n", "shadowtls 140 users");
        require(stls.inbounds[0].plugin && stls.inbounds[0].user_limits.size() == kUsers, "ShadowTLS 140 users");

        std::string tuic_users = "    authentication {\n";
        for (int i = 0; i < kUsers; ++i)
            tuic_users += std::format(
                "      user \"u{:03d}\" uuid-file=\"/etc/nexus/t/u{:03d}.uuid\" password-file=\"/etc/nexus/t/u{:03d}.pw\"\n",
                i, i, i);
        tuic_users += "    }\n";
        auto tc = parse_server(
            "  inbound \"tuic\" type=\"tuic\" {\n"
            "    listen host=\"127.0.0.1\" port=8446\n"
            "    tls { certificate-file \"/etc/nexus/cert.pem\"; private-key-file \"/etc/nexus/key.pem\"; }\n"
            + tuic_users + "  }\n", "tuic 140 users");
        require(tc.inbounds[0].quic_app && tc.inbounds[0].quic_app->principals.size() == kUsers, "TUIC 140 users");

        std::string naive_users = "    authentication {\n";
        for (int i = 0; i < kUsers; ++i)
            naive_users += std::format(
                "      user \"u{:03d}\" username=\"user{:03d}\" password-file=\"/etc/nexus/n/u{:03d}.pw\"\n",
                i, i, i);
        naive_users += "    }\n";
        auto nv = parse_server(
            "  inbound \"nv\" type=\"naive\" {\n"
            "    listen host=\"127.0.0.1\" port=8447\n"
            "    tls { certificate-file \"/etc/nexus/cert.pem\"; private-key-file \"/etc/nexus/key.pem\"; }\n"
            + naive_users + "  }\n", "naive 140 users");
        require(nv.inbounds[0].http && nv.inbounds[0].http->users.size() == kUsers, "Naive 140 users");
        std::cout << "  [PASS] Multi-user inbound configs (140 users across SS2022/VLESS/Trojan/AnyTLS/Hy2/ShadowTLS/TUIC/Naive)\n";
    }

    auto test_o1_auth_tables() -> void {
        constexpr std::size_t kN = 160;
        auto& keys = *relay::plugin::key_services();
        naive_test::Credentials files;
        auto users = [&](std::string_view field, auto make_secret, bool duplicate = false) {
            std::string text = "authentication {\n";
            for (std::size_t i = 0; i < (duplicate ? 2 : kN); ++i) {
                auto file = files.write(std::format("{}-{}-{}", field, duplicate, i), make_secret(duplicate ? 0 : i));
                text += std::format(R"(user "u{}" {}="{}"; )", i, field, file);
            }
            text += "}\n";
            return config::PluginSpec{.structured_options = config::PluginSpec::parse_options(text).value()};
        };
        constexpr std::array<std::size_t, 3> probes{0, kN / 2, kN - 1};
        namespace vl = nexus::vless;
        auto uuid = [](std::size_t i) { return std::format("11111111-1111-1111-1111-{:012x}", i); };
        relay::plugin::Options input;
        vl::Profile profile(keys, true, false);
        require(input.assign(users("uuid-file", uuid)) && profile.load(*input.get(), nullptr), "VLESS index");
        for (auto i : probes) {
            vl::UserId id;
            require(vl::uuid(uuid(i), id), "VLESS UUID");
            auto* user = profile.users.find(id);
            require(user && user->name == std::format("u{}", i), "VLESS UUID lookup");
            std::array<std::uint8_t, 4> loopback{127, 0, 0, 1};
            vl::Request request{id, vl::Command::connect, false, {vl::Family::ipv4, 443, loopback}};
            std::array<std::uint8_t, vl::max_request> wire;
            auto size = request.write(wire);
            vl::Session session(profile);
            std::size_t tail = 0;
            nx_destination dest{};
            require(size && session.handshake(dest, wire, *size, tail) == NX_READY && dest.port == 443 &&
                    session.principal() == user->name && !tail, "VLESS listener uses the shared user index");
        }
        require(!profile.users.find(vl::UserId{}), "VLESS unknown user");
        vl::Profile duplicate(keys, true, false);
        require(input.assign(users("uuid-file", uuid, true)) && !duplicate.load(*input.get(), nullptr), "duplicate UUID");

        std::vector<std::string> tr_keys(kN);
        std::vector<std::array<std::uint8_t, 56>> tr_raw(kN);
        for (std::size_t i = 0; i < kN; ++i) {
            auto pw = std::format("trojan-secret-{}", i);
            auto k = trojan::PasswordKey::from_password({reinterpret_cast<std::uint8_t const*>(pw.data()), pw.size()});
            require(k.has_value(), "trojan PasswordKey");
            std::ranges::copy(k->view(), tr_raw[i].begin());
            tr_keys[i] = std::move(pw);
        }
        auto tr_table = trojan::UserTable::create(tr_keys);
        require(tr_table.has_value() && tr_table->size() == kN, "trojan::UserTable 160 users");
        for (std::size_t idx : {std::size_t{0}, std::size_t{80}, kN - 1})
            require(tr_table->authenticate(tr_raw[idx]) == idx, "trojan::UserTable O(1) hit");
        std::array<std::uint8_t, 56> tr_bad{}; tr_bad.fill('0');
        require(!tr_table->authenticate(tr_bad).has_value(), "trojan::UserTable miss");

        // Use the same file projection for digest-only and raw password factories.
        auto password = [](std::size_t i) { return std::format("scale-credential-{:04d}", i); };
        require(bool(input.assign(users("password-file", password))), "project authentication options");
        auto source = *input.get();
        source.count = 0;
        source.nodes = nullptr;
        nx_multiplex_policy policy{};
        auto any = std::unique_ptr<anytls::Configuration>(static_cast<anytls::Configuration*>(
            anytls::prepare(keys.host, NX_INBOUND, &source, &policy)));
        require(bool(any), "AnyTLS hashed user table");
        hy2_plugin::Profile hy(keys, true);
        require(input.get()->count == 1 && hy.load_users(*input.get(), input.get()->nodes[0]) && hy.users.size() == kN,
                "Hysteria2 password table");
        for (auto i : probes) {
            auto pw = password(i);
            auto hash = crypto::digest(crypto::Hash::sha256, vl::bytes(pw));
            require(hash && hash->size() == 32 && any->authenticate(std::span(*hash).first<32>()) == i, "AnyTLS hit");
            require(hy.authenticate(pw) == &hy.users[i], "Hysteria2 hit");
        }
        require(any->authenticate(anytls::Key{}) == NX_MULTIPLEX_NO_USER, "AnyTLS miss");
        require(!hy.authenticate(password(kN)), "Hysteria2 miss");

        ss2022::Crypto crypto_api{keys, NX_AES_128_GCM};
        std::vector<std::array<std::uint8_t, 16>> ss_keys(kN);
        std::vector<std::string> names(kN);
        std::vector<nx_listener_user> ss_users(kN);
        tuic_plugin::Profile tuic(keys, true);
        config::HttpInbound naive;
        naive.has_tls = true;
        naive.plugin.emplace().library = "builtin:naive";
        for (std::size_t i = 0; i < kN; ++i) {
            names[i] = std::format("name-{:03d}", i);
            ss_keys[i].fill(0x22);
            ss_keys[i][0] = static_cast<std::uint8_t>(i);
            ss_users[i] = {names[i].data(), names[i].size(), ss2022::view(ss_keys[i]), i};
            tuic.users.push_back({names[i], ss_keys[i], {1}});
            auto path = input.get()->nodes[0].children[i].properties[0].value.text;
            naive.users.emplace_back(names[i], std::format("user-{:03d}", i), std::string(path.data, path.size));
        }
        std::array<std::uint8_t, 16> missing{};
        auto directory = ss2022::Directory::create(crypto_api, missing, ss_users, false, false);
        require(directory && tuic.seal(), "SS2022 and TUIC user indexes");
        for (auto i : probes) {
            auto hash = crypto_api.identity(ss_keys[i]);
            auto* user = hash ? (*directory)->find(crypto_api, *hash) : nullptr;
            require(user && user->token == i && user->name == names[i], "SS2022 identity hit");
            require(tuic.find(ss_keys[i]) == &tuic.users[i], "TUIC UUID hit");
        }
        require(!(*directory)->find(crypto_api, missing) && !tuic.find(missing), "SS2022 and TUIC miss");
        auto bound = naive_test::Probe::run(naive, [&](naive_test::Binding server) {
            using namespace naive_test;
            for (auto i : probes)
                require(admitted(server, basic(std::format("user-{:03d}:{}", i, password(i))), names[i]), "Naive principal");
            require(admitted(server, basic("user-000:wrong-pass"), ""), "Naive wrong password");
            require(admitted(server, basic("ghost:" + password(0)), ""), "Naive unknown user");
        });
        require(bool(bound), bound ? "" : bound.error());
        std::cout << "  [PASS] O(1) credential lookup tables (VLESS/Trojan/AnyTLS/SS2022/Hy2/Naive/TUIC x 160 users)\n";
    }
}
