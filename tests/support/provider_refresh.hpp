#pragma once

    // Bug 2: Pooled HTTP client must rebuild when headers (e.g. Authorization) change on reload.
    auto test_bug2_http_pool_authorization_rotation(TempDir const& tmp, AuditHttpsServer& srv,
        std::filesystem::path const& cert) -> void {
        auto cache_dir = tmp.path / "auth-cache";
        auto cfg_path = (tmp.path / "auth.kdl").string();
        auto make_kdl = [&](std::string_view auth_val, std::uint32_t interval_ms) {
            return std::format(
                "schema-version 1\nrole \"client\"\ncertificate {{ ca-file \"{}\" }}\n"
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
            auto f1 = cli::fetch_managed_provider(*m1, m1->proxy_providers[0], "", false, {}, pool.get());
            check(bool(f1), f1 ? "Bug2 pooled fetch v1" : f1.error());
            { std::lock_guard lk(srv.mu); srv.expected_auth = "Bearer token-v2"; }
            auto f2 = cli::fetch_managed_provider(*m2, m2->proxy_providers[0], "", false, {}, pool.get());
            check(bool(f2) && srv.auth_401.load() == 0, f2 ? "Bug2 pooled fetch v2 sends new Authorization" : f2.error());
        }
        // End-to-end ProxyProviderManager background refresh across reload retaining http_pool_.
        { std::lock_guard lk(srv.mu); srv.expected_auth = "Bearer token-v1"; }
        srv.auth_401.store(0); srv.auth_200.store(0);
        logging::Runtime logs; (void)logs.start({});
        cli::ProxyProviderManager mgr;
        auto init = mgr.prepare_initial(k1, cfg_path, false);
        check(bool(init), init ? "Bug2 mgr initial v1" : init.error());
        // The host waits on the same wake pipe used by the production refresh path.
        corosio::io_context io;
        cli::run_detail::ControlEventBridge wake;
        wake.attach(&io,-1,-1);
        auto next_refresh = [&] {
            io.restart();
            wake.arm();
            (void)io.run_for(std::chrono::seconds(5));
            wake.drain_wake_pipe();
            return mgr.take_refresh();
        };
        { std::lock_guard lk(srv.mu); srv.auth_body = "trojan://pw-v1@198.51.100.11:443?sni=a.test#SG-1\n"; }
        mgr.start_background(logs);
        auto stale = next_refresh();
        check(stale && srv.auth_200.load() >= 2, "background worker reused v1 client");
        { std::lock_guard lk(srv.mu); srv.expected_auth = "Bearer token-v2"; srv.auth_body = "trojan://pw-v2@198.51.100.2:443?sni=b.test#SG-2\n"; }
        auto staged = mgr.prepare_candidate(k2, cfg_path, false);
        check(bool(staged), staged ? "prepare candidate v2" : staged.error());
        if (staged) mgr.commit_candidate(std::move(*staged));
        if (stale) mgr.commit_candidate(std::move(*stale));
        auto url = std::format("https://127.0.0.1:{}/auth-sub", srv.port);
        auto current = [&](std::string_view tag,std::string_view ip) {
            auto cached = cli::read_provider_cache(cache_dir,"sub",url);
            auto active = mgr.expand_kdl(k2);
            auto entries = mgr.summaries();
            return cached && cached->etag == tag && cached->body.contains(ip) && active && active->contains(ip) &&
                   entries.size() == 1 && entries.front().etag == tag;
        };
        check(current("\"v2\"","198.51.100.2"),"stale worker cannot overwrite manual commit or its cache");
        int hits_after_commit = srv.auth_200.load(), err_before_bg = srv.auth_401.load();
        { std::lock_guard lk(srv.mu); srv.auth_body = "trojan://pw-v3@198.51.100.3:443?sni=c.test#SG-3\n"; }
        auto candidate = next_refresh();
        check(srv.auth_200.load() > hits_after_commit && srv.auth_401.load() == err_before_bg && candidate,
            "background refresh sends rotated Authorization without 401");
        if (candidate) {
            auto proposal = candidate->expand_kdl(k2);
            check(proposal && proposal->contains("198.51.100.3") && !mgr.take_refresh(), "new provider staged once");
            check(current("\"v2\"","198.51.100.2"),"unpublished refresh leaves active document and offline cache intact");
            mgr.retry_refresh(std::move(*candidate));
            auto retry = next_refresh();
            check(retry && srv.auth_304.load() == 1 && current("\"v2\"","198.51.100.2"),
                "failed reload revalidates the pending ETag on 304 without publishing it");
            if (retry) {
                check(retry->expand_kdl(k2) == proposal,"304 retries the exact previously rejected payload");
                mgr.commit_candidate(std::move(*retry));
                check(current("\"v3\"","198.51.100.3") && !mgr.take_refresh(),"successful retry advances active and cache together");
            }
        }
        mgr.stop(); logs.shutdown();
    }
