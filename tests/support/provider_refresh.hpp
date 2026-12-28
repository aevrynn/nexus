#pragma once

    // A shared HTTP pool must respect different client headers across subscriptions.
    auto test_bug2_http_pool_authorization_rotation(TempDir const& tmp, AuditHttpsServer& srv,
        std::filesystem::path const& cert) -> void {
        auto cache_dir = tmp.path / "auth-cache";
        auto cfg_path = (tmp.path / "auth.kdl").string();
        auto make_kdl = [&](std::string_view auth_val, std::uint32_t interval_ms) {
            return std::format(
                "certificate {{ ca-file \"{}\" }}\n"
                "dns {{ servers {{ local \"sys\" }}; final \"sys\"; }}\n"
                "http-clients {{ sub-hc {{ outbound \"direct\"; domain-resolver \"sys\"; ca-file \"{}\"; "
                "protocol \"http/1.1\"; timeout-ms 5000; header \"Authorization\" \"{}\"; }} }}\n"
                "proxy-providers {{ http \"sub\" {{ url \"https://127.0.0.1:{}/auth-sub\"; "
                "http-client \"sub-hc\"; format \"uri\"; update-interval-ms {}; cache-dir \"{}\"; }} }}\n"
                "inbounds {{ inbound \"s\" type=\"socks5\" {{ listen \"127.0.0.1:1080\"; authentication \"none\"; }} }}\n"
                "outbounds {{ direct; selector \"auto\" {{ use \"sub\"; }}; }}\nrouting {{ final \"auto\"; }}\n",
                cert.string(), cert.string(), auth_val, srv.port, interval_ms, cache_dir.string());
        };
        auto k1 = make_kdl("Bearer token-v1", 1000), k2 = make_kdl("Bearer token-v2", 1000);
        auto pool = cli::create_managed_http_pool();
        auto m1 = config::parse_provider_manifest(k1), m2 = config::parse_provider_manifest(k2);
        check(bool(m1) && bool(m2) && bool(pool), "Bug2 parse manifests & create pool");
        if (m1 && m2 && pool) {
            auto f1 = cli::fetch_managed_provider(m1->config, m1->providers[0], "", false, {}, pool.get());
            check(bool(f1), f1 ? "Bug2 pooled fetch v1" : f1.error());
            check(f1 && f1->nodes && f1->nodes->proxies.size() == 1 &&
                  f1->nodes->proxies.front().host == "198.51.100.1", "HTTP 200 transfers parsed provider nodes");
            { std::lock_guard lk(srv.mu); srv.expected_auth = "Bearer token-v2"; }
            auto f2 = cli::fetch_managed_provider(m2->config, m2->providers[0], "", false, {}, pool.get());
            check(bool(f2) && srv.auth_401.load() == 0, f2 ? "Bug2 pooled fetch v2 sends new Authorization" : f2.error());
        }
        // Drive the standalone publisher at the individual subscription's deadlines.
        // No wall-clock sleep or proxy listener is needed.
        { std::lock_guard lk(srv.mu); srv.expected_auth = "Bearer token-v1"; }
        srv.auth_401.store(0); srv.auth_200.store(0);
        auto candidate = cli::ProxyProviderManager::prepare_readonly(k1, cfg_path, false);
        check(bool(candidate), candidate ? "provider initial v1" : candidate.error());
        if (!candidate || !pool) return;
        auto accept = [&] {
            auto ok = candidate->persist_secrets();
            check(bool(ok), ok ? "persist provider secrets" : ok.error());
            if (ok) candidate->published();
        };
        accept();
        std::vector<std::string> errors;
        auto refresh = [&](auto deadline) {
            errors.clear();
            auto update = candidate->refresh_due(deadline, {}, pool.get(), errors);
            check(errors.empty(), errors.empty() ? "" : errors.front());
            return update;
        };
        auto first = candidate->next_refresh();
        check(!refresh(first - std::chrono::milliseconds(1)) && srv.auth_200.load() == 1,
            "no subscription fetch before its deadline");
        { std::lock_guard lk(srv.mu); srv.auth_body = "trojan://pw-v1@198.51.100.11:443?sni=a.test#SG-1\n"; }
        check(refresh(first) && srv.auth_200.load() == 2, "refresh v1 using the pooled client");
        accept();
        { std::lock_guard lk(srv.mu); srv.expected_auth = "Bearer token-v2"; srv.auth_body = "trojan://pw-v2@198.51.100.2:443?sni=b.test#SG-2\n"; }
        candidate = cli::ProxyProviderManager::prepare_readonly(k2, cfg_path, false);
        check(bool(candidate), candidate ? "prepare candidate v2" : candidate.error());
        if (!candidate) return;
        accept();
        auto url = std::format("https://127.0.0.1:{}/auth-sub", srv.port);
        auto current = [&](std::string_view tag, std::string_view ip) {
            auto cached = cli::read_provider_cache(cache_dir, "sub", url);
            return cached && cached->etag == tag && cached->body.contains(ip);
        };
        check(current("\"v2\"","198.51.100.2"), "published v2 updates the offline cache");
        { std::lock_guard lk(srv.mu); srv.auth_body = "trojan://pw-v3@198.51.100.3:443?sni=c.test#SG-3\n"; }
        check(refresh(candidate->next_refresh()) && srv.auth_401.load() == 0,
            "refresh sends rotated Authorization without 401");
        auto proposal = candidate->expand_kdl(k2);
        check(proposal && proposal->contains("198.51.100.3") && current("\"v2\"","198.51.100.2"),
            "unpublished refresh leaves the offline cache intact");
        check(refresh(candidate->next_refresh()) && srv.auth_304.load() == 1 && current("\"v2\"","198.51.100.2"),
            "failed publication revalidates the pending ETag on 304");
        check(candidate->expand_kdl(k2) == proposal, "304 retries the exact previously rejected payload");
        accept();
        check(current("\"v3\"","198.51.100.3"), "successful retry advances the cache");
        check(!refresh(candidate->next_refresh()) && srv.auth_304.load() == 2, "published 304 skips replacement");
        if (m2 && pool) {
            auto const& spec = m2->providers.front();
            auto disk = cli::read_provider_cache(cache_dir, "sub", url);
            check(disk && !disk->nodes, "disk cache holds raw subscriptions only");
            auto cold = cli::fetch_managed_provider(m2->config, spec, {}, true, {}, pool.get());
            check(cold && cold->unchanged && !cold->from_cache && cold->body.contains("SG-3") &&
                  cold->nodes && cold->nodes->proxies.size() == 1 && cold->nodes->proxies.front().host == "198.51.100.3",
                  "cold 304 transfers the validated disk body and nodes together");
            auto live = cli::fetch_managed_provider(m2->config, spec, "\"v3\"", true, {}, pool.get());
            check(live && live->unchanged && live->body.empty() && !live->nodes,
                  "live 304 relies on the running provider content");
            if (disk) {
                disk->body = "malformed subscription";
                check(cli::write_provider_cache(cache_dir, "sub", url, *disk).has_value(), "replace cached body with invalid input");
                auto recovered = cli::fetch_managed_provider(m2->config, spec, {}, true, {}, pool.get());
                check(recovered && !recovered->unchanged && recovered->nodes && recovered->body.contains("SG-3"),
                      "an invalid disk body cannot supply a conditional validator");
            }
        }
    }
