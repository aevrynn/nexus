// Regression tests for route-mode persist-before-publish, HTTP pool Authorization rotation,
// provider name isolation, candidate/readonly secret safety, offline cache preservation, and multi-TUN rollback.
#include <openssl/asn1.h>
#include <openssl/ec.h>
#include <openssl/evp.h>
#include <openssl/nid.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#include <unistd.h>

import std;
import capy;
import corosio;
import cli.control;
import cli.proxy_control;
import cli.proxy_control_operations;
import cli.proxy_dns_reload;
import cli.proxy_group_health;
import cli.proxy_host;
import cli.proxy_http_control;
import control_api.types;
import cli.proxy_listener;
import cli.proxy_mode;
import cli.proxy_providers;
import cli.proxy_tun_reload;
import cli.route_files;
import config;
import logging;
import logging.cli;
import relay;
import rulefile;
import rules;
import tls.application_io;
import tls.byte_stream;
import tls.corosio_application;
import tls.corosio_server_handshake;
import tls.profiles;
import tls.server_handshake_io;

namespace {
    int g_failures = 0;
    auto check(bool ok, std::string_view msg) -> void { if (!ok) { ++g_failures; std::cerr << "FAIL: " << msg << '\n'; } }

    struct TempDir {
        std::filesystem::path path;
        explicit TempDir(std::string_view stem) { path = std::filesystem::temp_directory_path() / std::format("{}-{}-{}", stem, ::getpid(), std::chrono::steady_clock::now().time_since_epoch().count()); std::filesystem::remove_all(path); std::filesystem::create_directories(path); }
        ~TempDir() { std::error_code ec; std::filesystem::remove_all(path, ec); }
    };

    auto write_file(std::filesystem::path const& p, std::string_view data) -> void { std::filesystem::create_directories(p.parent_path()); std::ofstream f(p, std::ios::out | std::ios::binary | std::ios::trunc); f.write(data.data(), static_cast<std::streamsize>(data.size())); }

    auto make_loopback_cert(std::filesystem::path const& cert_path, std::filesystem::path const& key_path) -> bool {
        EVP_PKEY* pkey = EVP_PKEY_new(); EC_KEY* ec = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1); X509* x = X509_new();
        bool ok = false;
        if (pkey && ec && x && EC_KEY_generate_key(ec) && EVP_PKEY_assign_EC_KEY(pkey, ec)) {
            ec = nullptr; X509_set_version(x, 2); ASN1_INTEGER_set(X509_get_serialNumber(x), 1);
            X509_gmtime_adj(X509_getm_notBefore(x), 0); X509_gmtime_adj(X509_getm_notAfter(x), 86400); X509_set_pubkey(x, pkey);
            X509_NAME* sub = X509_get_subject_name(x);
            X509_NAME_add_entry_by_txt(sub, "CN", MBSTRING_ASC, reinterpret_cast<unsigned char const*>("localhost"), 9, -1, 0);
            X509_set_issuer_name(x, sub);
            X509_EXTENSION* ext = X509V3_EXT_nconf_nid(nullptr, nullptr, NID_subject_alt_name, const_cast<char*>("IP:127.0.0.1,DNS:localhost"));
            if (ext && X509_add_ext(x, ext, -1) && X509_sign(x, pkey, EVP_sha256())) {
                FILE *cf = std::fopen(cert_path.c_str(), "wb"), *kf = std::fopen(key_path.c_str(), "wb");
                if (cf && kf && PEM_write_X509(cf, x) && PEM_write_PrivateKey(kf, pkey, nullptr, nullptr, 0, nullptr, nullptr)) ok = true;
                if (cf) std::fclose(cf); if (kf) std::fclose(kf);
            }
            if (ext) X509_EXTENSION_free(ext);
        }
        if (ec) EC_KEY_free(ec); if (x) X509_free(x); if (pkey) EVP_PKEY_free(pkey);
        if (ok) { std::error_code sec; std::filesystem::permissions(key_path, std::filesystem::perms::owner_read | std::filesystem::perms::owner_write, std::filesystem::perm_options::replace, sec); }
        return ok;
    }

    struct AuditHttpsServer {
        ::corosio::io_context ctx; ::corosio::tcp_acceptor acc{ctx}; std::uint16_t port = 0;
        std::optional<tls::ServerCredential> cred; std::atomic<bool> stopping{false}; std::mutex mu;
        std::string expected_auth{"Bearer token-v1"};
        std::string auth_body{"trojan://pw-v1@198.51.100.1:443?sni=a.test#SG-1\n"};
        std::string filter_body{"trojan://pw-sg@198.51.100.10:443?sni=sg.test#SG-01\n"};
        std::atomic<int> auth_401{0}, auth_200{0}, filter_hits{0}; std::jthread worker;

        static auto extract_header(std::string_view req, std::string_view lname) -> std::string {
            for (std::size_t pos = 0; pos < req.size();) {
                auto end = req.find("\r\n", pos); if (end == req.npos) break;
                auto line = req.substr(pos, end - pos); pos = end + 2;
                auto colon = line.find(':'); if (colon == line.npos) continue;
                std::string k(line.substr(0, colon));
                for (auto& c : k) if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
                if (k != lname) continue;
                auto v = line.substr(colon + 1);
                while (!v.empty() && (v.front() == ' ' || v.front() == '\t')) v.remove_prefix(1);
                return std::string(v);
            }
            return {};
        }

        auto serve_loop() -> ::capy::task<> {
            auto now_ms = []() noexcept { return static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now().time_since_epoch()).count()); };
            while (!stopping.load(std::memory_order_relaxed)) {
                auto [ec, sock] = co_await acc.accept(); if (ec) co_return;
                auto hs = tls::make_server_handshake(*cred, now_ms(), now_ms() + 4000); if (!hs) continue;
                auto res = co_await tls::detail::server_handshake(sock, *hs); if (!res) continue;
                tls::detail::ApplicationConnection<::corosio::tcp_socket> app(sock, std::move(res->records), std::move(res->unread));
                tls::detail::ByteStream<::corosio::tcp_socket> stream(app);
                std::string req; std::array<std::uint8_t, 4096> buf{};
                while (!req.contains("\r\n\r\n")) {
                    auto r = co_await stream.read(buf); if (!r || *r == 0) break;
                    req.append(reinterpret_cast<char const*>(buf.data()), *r);
                }
                std::string resp;
                if (req.starts_with("GET /auth-sub ")) {
                    auto got = extract_header(req, "authorization"); std::string exp, body;
                    { std::lock_guard lk(mu); exp = expected_auth; body = auth_body; }
                    if (got != exp) { auth_401.fetch_add(1, std::memory_order_relaxed); resp = "HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"; }
                    else { auth_200.fetch_add(1, std::memory_order_relaxed); resp = std::format("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", body.size(), body); }
                } else if (req.starts_with("GET /filter-sub ")) {
                    filter_hits.fetch_add(1, std::memory_order_relaxed); std::string body;
                    { std::lock_guard lk(mu); body = filter_body; }
                    resp = std::format("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", body.size(), body);
                } else resp = "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                (void)co_await stream.send(std::span(reinterpret_cast<std::uint8_t const*>(resp.data()), resp.size()));
                (void)co_await stream.close_output();
            }
        }

        auto start(std::filesystem::path const& cert, std::filesystem::path const& key) -> bool {
            auto c = tls::load_server_credential(cert.string(), key.string()); if (!c) return false;
            cred = std::move(*c);
            if (acc.open() || acc.bind(::corosio::endpoint(::corosio::ipv4_address::loopback(), 0)) || acc.listen()) return false;
            port = acc.local_endpoint().port();
            ::capy::run_async(ctx.get_executor())(serve_loop());
            worker = std::jthread([this] { ctx.run_for(std::chrono::seconds(20)); });
            return true;
        }
        auto stop() -> void { stopping.store(true, std::memory_order_relaxed); ctx.stop(); if (worker.joinable()) worker.join(); acc.close(); }
        ~AuditHttpsServer() { stop(); }
    };

    // Bug 1: Route mode switch must persist BEFORE publishing to data-plane shared atomics.
    auto test_bug1_route_mode_persist_before_publish() -> void {
        constexpr std::string_view kdl = R"kdl(schema-version 1; role "client"
inbounds { socks5 "in" { listen "127.0.0.1:1080"; authentication "none"; }; }
outbounds {
    direct; block
    socks5 "node-a" { server "127.0.0.1:1081"; }
    socks5 "node-b" { server "127.0.0.1:1082"; }
    selector "g" { member "node-a"; member "node-b"; selected "node-a"; }
}
routing { final "g"; })kdl";
        auto parsed = config::parse_kdl(kdl);
        check(bool(parsed), parsed ? "Bug1 parse config" : parsed.error());
        if (!parsed) return;
        std::optional<config::Config> running = *parsed;
        cli::run_detail::RuntimeRouteModeController ctrl;
        ctrl.sync(*running);
        cli::run_detail::ControlOperations ops;
        rules::RuleSet rblock{.rules = {{"domain-suffix", "blocked.test", {}}}, .version = 2};
        std::vector<rules::ProgramRule> pr{rules::ProgramRule{.predicates = rblock, .action = {rules::ProgramActionKind::route, 1}, .source_index = 0}};
        auto compiled = rules::RouteProgram::compile_policy(pr, 2, 4);
        check(bool(compiled), "Bug1 compile RouteProgram");
        compiled->set_runtime_mode(ctrl.shared);

        bool stayed_rule = false;
        std::array<std::string_view, 2> cmd_dir{"mode", "direct"};
        auto r1 = ctrl.handle_command_with(running, cli::ControlRole::administrator, cmd_dir, ops,
            [&](std::string_view m, std::string_view) -> std::expected<bool, std::string> {
                auto hit = compiled->match_with_rule({.domain = "x.blocked.test", .port = 443, .network = rules::Network::tcp});
                stayed_rule = (m == "direct") && ctrl.shared->mode.load(std::memory_order_acquire) == rules::RouteMode::rule && hit && hit->outbound == 1;
                return std::unexpected("io-error");
            });
        check(!r1 && stayed_rule && ctrl.mode_name() == "rule" && ops.generation() == 1,
            "Bug1: failing rule->direct never leaks direct to data-plane during save");

        auto prev_ob = ctrl.shared->global_outbound.load(std::memory_order_acquire);
        bool stayed_ob = false;
        std::array<std::string_view, 3> cmd_glob{"mode", "global", "node-b"};
        auto r2 = ctrl.handle_command_with(running, cli::ControlRole::administrator, cmd_glob, ops,
            [&](std::string_view m, std::string_view g) -> std::expected<bool, std::string> {
                stayed_ob = (m == "global" && g == "node-b") && ctrl.shared->mode.load(std::memory_order_acquire) == rules::RouteMode::rule &&
                    ctrl.shared->global_outbound.load(std::memory_order_acquire) == prev_ob && ctrl.global_outbound_name != "node-b";
                return std::unexpected("io-error");
            });
        check(!r2 && stayed_ob && ctrl.shared->global_outbound.load() == prev_ob && ops.generation() == 1,
            "Bug1: failing rule->global never leaks global_outbound during save");

        bool old_during_ok = false;
        auto r3 = ctrl.handle_command_with(running, cli::ControlRole::administrator, cmd_dir, ops,
            [&](std::string_view, std::string_view) -> std::expected<bool, std::string> {
                old_during_ok = ctrl.shared->mode.load(std::memory_order_acquire) == rules::RouteMode::rule;
                return true;
            });
        check(bool(r3) && old_during_ok && ctrl.shared->mode.load() == rules::RouteMode::direct && ops.generation() == 2,
            "Bug1: succeeding save publishes direct only after persistence succeeds");
    }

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
        mgr.start_background(logs);
        for (int i = 0; i < 60 && srv.auth_200.load() < 2; ++i) std::this_thread::sleep_for(std::chrono::milliseconds(50));
        check(srv.auth_200.load() >= 2, "Bug2 background worker pooled v1 client");
        { std::lock_guard lk(srv.mu); srv.expected_auth = "Bearer token-v2"; srv.auth_body = "trojan://pw-v2@198.51.100.2:443?sni=b.test#SG-2\n"; }
        auto staged = mgr.prepare_candidate(k2, cfg_path, false);
        check(bool(staged), staged ? "Bug2 prepare_candidate v2" : staged.error());
        if (staged) mgr.commit_candidate(std::move(*staged));
        int hits_after_commit = srv.auth_200.load(), err_before_bg = srv.auth_401.load();
        { std::lock_guard lk(srv.mu); srv.auth_body = "trojan://pw-v3@198.51.100.3:443?sni=c.test#SG-3\n"; }
        bool bg_updated = false;
        for (int i = 0; i < 80; ++i) {
            if (srv.auth_200.load() > hits_after_commit && mgr.consume_updated()) { bg_updated = true; break; }
            std::this_thread::sleep_for(std::chrono::milliseconds(50));
        }
        mgr.stop(); logs.shutdown();
        check(srv.auth_200.load() > hits_after_commit && srv.auth_401.load() == err_before_bg && bg_updated,
            "Bug2: background refresh after reload sends rotated Authorization without 401");
    }

    // Bug 3: team.a vs team-a must NEVER collide on credential files or HTTP cache stems.
    auto test_bug3_provider_name_credential_isolation(TempDir const& tmp, std::filesystem::path const& cert) -> void {
        auto sub1 = tmp.path / "dot.txt", sub2 = tmp.path / "dash.txt";
        write_file(sub1, "trojan://pw-from-dot@198.51.100.1:443?sni=dot.test#edge\n");
        write_file(sub2, "trojan://pw-from-dash@198.51.100.2:443?sni=dash.test#edge\n");
        auto verify_pair = [&](std::string_view label, std::string const& extra_state, std::string const& extra_cache) {
            auto cfg_p = tmp.path / (std::string(label) + ".kdl");
            auto raw = std::format(
                "schema-version 1\nrole \"client\"\ncertificate {{ ca-file \"{}\"; }}\n{}\nproxy-providers {{\n"
                "  provider \"team.a\" {{ type \"file\"; path \"{}\"; {} }}\n"
                "  provider \"team-a\" {{ type \"file\"; path \"{}\"; {} }}\n}}\n"
                "inbounds {{ inbound \"in\" type=\"socks5\" {{ listen \"127.0.0.1:1080\"; authentication \"none\"; }} }}\n"
                "outbounds {{ direct; selector \"g1\" {{ use \"team.a\"; }}; selector \"g2\" {{ use \"team-a\"; }}; }}\n"
                "routing {{ final \"g1\"; }}\n", cert.string(), extra_state, sub1.string(), extra_cache, sub2.string(), extra_cache);
            cli::ProxyProviderManager mgr;
            auto exp = mgr.prepare_initial(raw, cfg_p.string(), true);
            check(bool(exp), exp ? "Bug3 expand" : exp.error());
            if (!exp) return;
            auto parsed = config::parse_kdl(*exp);
            check(bool(parsed) && parsed->trojan_outbounds.size() == 2, parsed ? "Bug3 2 trojans" : parsed.error());
            if (!parsed || parsed->trojan_outbounds.size() != 2) return;
            auto const &a = parsed->trojan_outbounds[0].config, &b = parsed->trojan_outbounds[1].config;
            check(a.password_file != b.password_file, std::string("Bug3 distinct password_file (") + std::string(label) + ")");
            auto pa = rulefile::read_regular_file(a.password_file), pb = rulefile::read_regular_file(b.password_file);
            bool match = (a.host == "198.51.100.1" && pa == "pw-from-dot" && b.host == "198.51.100.2" && pb == "pw-from-dash") ||
                         (b.host == "198.51.100.1" && pb == "pw-from-dot" && a.host == "198.51.100.2" && pa == "pw-from-dash");
            check(match, std::string("Bug3 exact distinct passwords preserved (") + std::string(label) + ")");
        };
        verify_pair("default-dir", "", "");
        verify_pair("shared-cache-dir", "", std::format("cache-dir \"{}\";", (tmp.path / "shared-c").string()));
        verify_pair("state-cache-dir", std::format("state {{ cache-directory \"{}\"; }}", (tmp.path / "state-c").string()), "");
        check(std::get<0>(cli::provider_cache_paths(tmp.path / "c", "team.a", "https://example.test/sub")) !=
              std::get<0>(cli::provider_cache_paths(tmp.path / "c", "team-a", "https://example.test/sub")),
            "Bug3 team.a vs team-a have distinct HTTP cache paths");
    }

    // Bug 5: Rejected candidate & prepare_readonly (nexus check) must NEVER overwrite live credential files.
    auto test_bug5_rejected_candidate_and_readonly_preserve_live_secrets(TempDir const& tmp, std::filesystem::path const& cert) -> void {
        auto sub = tmp.path / "sub5.txt", cache = tmp.path / "cache5", cfg_p = tmp.path / "cfg5.kdl";
        write_file(sub, "trojan://live-secret-v1@198.51.100.1:443?sni=a.test#edge\n");
        auto raw = std::format(
            "schema-version 1\nrole \"client\"\ncertificate {{ ca-file \"{}\"; }}\nproxy-providers {{\n"
            "  provider \"sub\" {{ type \"file\"; path \"{}\"; cache-dir \"{}\"; }}\n}}\n"
            "inbounds {{ inbound \"in\" type=\"socks5\" {{ listen \"127.0.0.1:1080\"; authentication \"none\"; }} }}\n"
            "outbounds {{ direct; selector \"g\" {{ use \"sub\"; }}; }}\nrouting {{ final \"g\"; }}\n",
            cert.string(), sub.string(), cache.string());
        cli::ProxyProviderManager mgr;
        auto init = mgr.prepare_initial(raw, cfg_p.string(), true);
        auto parsed1 = init ? config::parse_kdl(*init) : std::unexpected(std::string("none"));
        check(bool(parsed1) && parsed1->trojan_outbounds.size() == 1, parsed1 ? "Bug5 parsed live trojan" : parsed1.error());
        if (!parsed1 || parsed1->trojan_outbounds.empty()) return;
        std::filesystem::path live_pw = parsed1->trojan_outbounds[0].config.password_file;
        check(rulefile::read_regular_file(live_pw.string()) == "live-secret-v1", "Bug5 live password v1 on disk");

        write_file(sub, "trojan://rotated-secret-v2@198.51.100.1:443?sni=a.test#edge\n");
        cli::ProxyProviderManager ro_mgr;
        auto ro = ro_mgr.prepare_readonly(raw, cfg_p.string(), true);
        check(bool(ro), ro ? "Bug5 prepare_readonly ok" : ro.error());
        if (ro) {
            auto rp = config::parse_kdl(ro->expanded_kdl);
            check(bool(rp) && rp->trojan_outbounds.size() == 1, "Bug5 readonly expanded KDL parses");
            if (rp && !rp->trojan_outbounds.empty()) {
                std::filesystem::path ro_pw = rp->trojan_outbounds[0].config.password_file;
                check(ro_pw != live_pw && !std::filesystem::exists(ro_pw), "Bug5 prepare_readonly writes zero secret files");
            }
        }
        check(rulefile::read_regular_file(live_pw.string()) == "live-secret-v1", "Bug5 prepare_readonly preserves live secret");

        std::filesystem::path staged_pw;
        {
            auto cand = mgr.prepare_candidate(raw, cfg_p.string(), true);
            check(bool(cand), cand ? "Bug5 prepare_candidate v2" : cand.error());
            if (cand) if (auto cp = config::parse_kdl(cand->expanded_kdl); cp && !cp->trojan_outbounds.empty()) {
                staged_pw = cp->trojan_outbounds[0].config.password_file;
                check(staged_pw != live_pw && rulefile::read_regular_file(staged_pw.string()) == "rotated-secret-v2",
                    "Bug5 staged candidate writes isolated path while live_pw untouched");
            }
            check(rulefile::read_regular_file(live_pw.string()) == "live-secret-v1", "Bug5 live secret untouched during staging");
        }
        check(!staged_pw.empty() && rulefile::read_regular_file(staged_pw.string()) == "rotated-secret-v2",
            "Bug5 content-addressed staged secret remains intact for concurrent exporters");
        check(rulefile::read_regular_file(live_pw.string()) == "live-secret-v1", "Bug5 live secret intact after rollback");

        write_file(sub, "trojan://live-secret-v1@198.51.100.1:443?sni=a.test#edge\n");
        { auto cand_same = mgr.prepare_candidate(raw, cfg_p.string(), true); check(bool(cand_same), "Bug5 unchanged candidate"); }
        check(rulefile::read_regular_file(live_pw.string()) == "live-secret-v1", "Bug5 uncommitted candidate never deletes live secret");
    }

    // Bug 6: Valid HTTP 200 whose nodes are all filtered out must NOT overwrite last-good offline cache.
    auto test_bug6_filtered_empty_http_200_preserves_cache(TempDir const& tmp, AuditHttpsServer& srv,
        std::filesystem::path const& cert) -> void {
        auto cache_dir = tmp.path / "filt-cache";
        auto cfg_path = (tmp.path / "filt.kdl").string();
        std::string url = std::format("https://127.0.0.1:{}/filter-sub", srv.port);
        auto kdl = std::format(
            "schema-version 1\nrole \"client\"\ncertificate {{ ca-file \"{}\" }}\n"
            "dns {{ servers {{ local \"sys\" }}; final \"sys\"; }}\n"
            "http-clients {{ c {{ outbound \"direct\"; domain-resolver \"sys\"; ca-file \"{}\"; protocol \"http/1.1\"; timeout-ms 5000; }} }}\n"
            "proxy-providers {{ http \"sub\" {{ url \"{}\"; http-client \"c\"; format \"uri\"; "
            "include \"SG\"; update-interval-ms 3600000; cache-dir \"{}\"; }} }}\n"
            "inbounds {{ inbound \"s\" type=\"socks5\" {{ listen \"127.0.0.1:1080\"; authentication \"none\"; }} }}\n"
            "outbounds {{ direct; selector \"auto\" {{ use \"sub\"; }}; }}\nrouting {{ final \"auto\"; }}\n",
            cert.string(), cert.string(), url, cache_dir.string());
        cli::ProxyProviderManager mgr;
        auto init = mgr.prepare_initial(kdl, cfg_path, true);
        check(bool(init) && init->contains("198.51.100.10"), "Bug6 initial SG node cached");

        { std::lock_guard lk(srv.mu); srv.filter_body = "trojan://pw-us@198.51.100.20:443?sni=us.test#US-01\n"; }
        check(!mgr.sync_once(false).has_value(), "Bug6 filtered-empty HTTP 200 rejected");
        auto cached = cli::read_provider_cache(cache_dir, "sub", url);
        check(cached && cached->body.contains("SG-01") && !cached->body.contains("US-01"),
            "Bug6 filtered-empty HTTP 200 preserves last-good offline cache");

        { std::lock_guard lk(srv.mu); srv.filter_body = "trojan://pw-sg2@198.51.100.30:443?sni=sg2.test#SG-02\n"; }
        {
            auto r = *cached; r.fetched_at = 1;
            check(cli::write_provider_cache(cache_dir, "sub", url, r).has_value(), "Bug6 expire meta");
            cli::ProxyProviderManager cand_mgr;
            auto st = cand_mgr.prepare_candidate(kdl, cfg_path, false);
            check(bool(st) && st->expanded_kdl.contains("198.51.100.30"), "Bug6 uncommitted candidate fetches SG-02");
        }
        auto still_sg1 = cli::read_provider_cache(cache_dir, "sub", url);
        check(still_sg1 && still_sg1->body.contains("SG-01") && !still_sg1->body.contains("SG-02"),
            "Bug6 uncommitted candidate does not overwrite disk cache");

        srv.stop();
        cli::ProxyProviderManager offline_mgr;
        auto offline = offline_mgr.prepare_initial(kdl, cfg_path, true);
        check(bool(offline) && offline->contains("198.51.100.10"), "Bug6 cold offline restart boots from preserved SG-01 cache");
    }

    // Bug 4 & Bug 7: Multi-TUN update rolls back device #0 on device #1 failure; platform error leaves applied_route_sets intact.
    auto test_bug4_and_bug7_multi_tun_rollback_and_platform_error(TempDir const& tmp) -> void {
        auto inc = tmp.path / "inc.kdl", cfg_p = tmp.path / "tun.kdl";
        write_file(inc, "schema-version 2\nkind \"predicate\"\nrule type=\"ip-cidr\" value=\"10.10.0.0/16\"\n");
        auto kdl = std::format(R"kdl(schema-version 1
role "client"
inbounds {{
    tun "tun0" {{ interface-name "utun10"; inet4-address "198.18.0.1/24"; auto-route #true; route-address-set "inc"; }}
    tun "tun1" {{ interface-name "utun11"; inet4-address "198.18.1.1/24"; auto-route #true; route-address-set "inc"; }}
}}
outbounds {{ direct; block; }}
routing {{
    rulesets {{ "inc" path="{}" format="kdl"; }}
    rules udp=#true {{ - final "direct"; }}
}})kdl", inc.string());
        write_file(cfg_p, kdl);
        auto cfg = config::parse_kdl(kdl);
        check(bool(cfg), cfg ? "Bug7 parse multi-TUN config" : cfg.error());
        if (!cfg) return;
        std::vector<cli::run_detail::Listener> listeners;
        for (int i = 0; i < 2; ++i) {
            auto s = relay::Server::create(); check(bool(s), "Bug7 create server");
            listeners.push_back({std::move(*s), 0, relay::Inbound::socks5});
        }
        relay::RouteSnapshots snapshots;
        cli::RuleFileInput ri1(cfg_p.string());
        auto files1 = cli::load_route_files(*cfg, ri1);
        check(bool(files1), "Bug7 load initial files");
        cli::run_detail::TunLiveReload tun_reload;
        check(tun_reload.record_initial_route_sets(*cfg, *files1).has_value(), "Bug7 record initial");
        check(cli::run_detail::publish_group_routes(listeners, snapshots, *cfg, *files1).has_value(), "Bug7 publish gen 1");

        write_file(inc, "schema-version 2\nkind \"predicate\"\nrule type=\"ip-cidr\" value=\"10.10.0.0/16\"\nrule type=\"ip-cidr\" value=\"172.20.0.0/16\"\n");
        cli::RuleFileInput ri2(cfg_p.string());
        auto files2 = cli::load_route_files(*cfg, ri2);
        check(bool(files2), "Bug7 load updated files");

        std::array<std::vector<std::string>, 2> kernel_inc{std::vector<std::string>{"10.10.0.0/16"}, std::vector<std::string>{"10.10.0.0/16"}};
        int tun0_calls = 0, tun1_calls = 0;
        auto fail2 = tun_reload.publish_same_config_routes_with(listeners, snapshots, *cfg, *files2, false, nullptr,
            [&](std::size_t idx, config::TunInbound const& tun) -> std::expected<bool, std::string> {
                if (idx == 0) { ++tun0_calls; kernel_inc[0] = tun.route_includes; return true; }
                ++tun1_calls; return std::unexpected("simulated netlink failure on tun1");
            });
        check(!fail2.has_value() && tun0_calls == 2 && tun1_calls == 1, "Bug7 2nd TUN failure rolls back device #0");
        check(kernel_inc[0] == std::vector<std::string>{"10.10.0.0/16"},
            "Bug7 device #0 kernel routes restored to original CIDRs");
        check(snapshots.load()->front().generation == 1 &&
              tun_reload.applied_route_sets[0].includes == std::vector<std::string>{"10.10.0.0/16"} &&
              tun_reload.applied_route_sets[1].includes == std::vector<std::string>{"10.10.0.0/16"},
            "Bug7 snapshot & applied_route_sets stay at gen 1");

        int plat_calls = 0;
        for (int attempt = 0; attempt < 2; ++attempt) {
            auto r = tun_reload.publish_same_config_routes_with(listeners, snapshots, *cfg, *files2, false, nullptr,
                [&](std::size_t, config::TunInbound const&) -> std::expected<bool, std::string> {
                    ++plat_calls; return std::unexpected("live TUN route-set update is not supported on macOS; restart required");
                });
            check(!r.has_value() && r.error().contains("not supported"), "Bug4 unsupported platform fails closed");
        }
        check(plat_calls == 2 && snapshots.load()->front().generation == 1, "Bug4 failed platform update never marks CIDRs applied");

        int ok0 = 0, ok1 = 0;
        auto ok = tun_reload.publish_same_config_routes_with(listeners, snapshots, *cfg, *files2, false, nullptr,
            [&](std::size_t idx, config::TunInbound const& tun) -> std::expected<bool, std::string> {
                if (idx == 0) ++ok0; else ++ok1;
                kernel_inc[idx] = tun.route_includes; return true;
            });
        check(bool(ok) && ok0 == 1 && ok1 == 1 && snapshots.load()->front().generation == 2 &&
              std::ranges::contains(kernel_inc[0], std::string("172.20.0.0/16")) &&
              std::ranges::contains(kernel_inc[1], std::string("172.20.0.0/16")),
            "Bug7 retry updates both devices and publishes gen 2");
    }

    auto test_r4_bucket_cap_close_and_zero_inbound(TempDir const& tmp) -> void {
        std::vector<cli::run_detail::Listener> act(2); act[0].server = std::move(*relay::Server::create()); act[1].server = std::move(*relay::Server::create());
        std::vector<std::unique_ptr<cli::run_detail::RetiredTcpGeneration>> ret;
        auto g = std::make_unique<cli::run_detail::RetiredTcpGeneration>();
        for (int i = 0; i < 2; ++i) { auto s = std::move(*relay::Server::create()); check(s->enable_traffic_stats(0), "stats"); g->listeners.push_back({std::move(s), static_cast<std::uint16_t>(1080 + i), relay::Inbound::socks5}); }
        g->listeners[0].server->track_traffic(relay::TrafficProtocol::socks5, relay::ConnectPath::direct, std::nullopt, 443, true).count(true, 100, false);
        g->bucket_cap = 2; g->deadline = std::chrono::steady_clock::now() + std::chrono::seconds(60); ret.push_back(std::move(g));
        cli::run_detail::ControlOperations ops; cli::LocalControl ctrl; std::optional<config::Config> rcfg; std::vector<relay::TrafficBytes> rec;
        auto pub = [](config::Config const&, std::string_view, std::string_view, bool) -> std::expected<bool, std::string> { return true; };
        { auto t1 = ret.front()->listeners[1].server->track_traffic(relay::TrafficProtocol::socks5, relay::ConnectPath::direct, std::nullopt, 443, true); t1.count(true, 200, false);
            auto id = ret.front()->listeners[1].server->traffic_snapshot().active.front().id;
            auto t1_id = std::to_string(id);
            auto hs = cli::run_detail::build_control_api_snapshot(act, rcfg, 1, {}, nullptr, nullptr, ops, ctrl, nullptr, control_api::SnapshotFields::connections, std::nullopt, ret);
            auto cw = cli::run_detail::control_request(act, rcfg, 1, {}, std::array<std::string_view, 3>{"close", "0", t1_id}, pub, std::nullopt, nullptr, nullptr, cli::ControlRole::administrator, ops, ctrl, nullptr, nullptr, nullptr, true, ret);
            auto cr = cli::run_detail::control_request(act, rcfg, 1, {}, std::array<std::string_view, 3>{"close", "1", t1_id}, pub, std::nullopt, nullptr, nullptr, cli::ControlRole::administrator, ops, ctrl, nullptr, nullptr, nullptr, true, ret);
            ret.front()->bucket_cap = 1;
            auto detail = cli::run_detail::build_control_api_snapshot(act, rcfg, 1, {}, nullptr, nullptr, ops, ctrl,
                nullptr, control_api::SnapshotFields::connections, id, ret);
            check(detail.connections.size() == 1 && detail.connections[0].id == id &&
                  detail.connections[0].listener == 0 && detail.connections[0].upload_bytes == 200,
                  "HTTP detail finds retired connection in remapped listener");
            auto cs = cli::run_detail::control_request(act, rcfg, 1, {}, std::array<std::string_view, 2>{"connection", t1_id}, pub, std::nullopt, nullptr, nullptr, cli::ControlRole::administrator, ops, ctrl, nullptr, nullptr, nullptr, true, ret);
            check(hs.connections.size() == 1 && hs.connections[0].listener == 1 && !cw && cw.error() == "unknown-connection" && cr && *cr == "queued\n" && cs && cs->contains("listener=0 "), "R4/R5 close, http conn, connection clamp"); }
        ret.front()->bucket_cap = 1; ret.front()->deadline = std::chrono::steady_clock::now() - std::chrono::seconds(1);
        check(cli::run_detail::reclaim_retired_generations(ret, false, rec, 2) && rec.size() == 1 && rec[0].direct_upload == 300, "R4 bucket_cap");
        auto ap = tmp.path / "a.psk", bp = tmp.path / "b.psk"; write_file(ap, "supersecretpsk123456\n"); write_file(bp, "supersecretpsk123456\n");
        std::error_code pec; std::filesystem::permissions(ap, std::filesystem::perms::owner_read | std::filesystem::perms::owner_write, pec); std::filesystem::permissions(bp, std::filesystem::perms::owner_read | std::filesystem::perms::owner_write, pec);
        config::Config zcfg{}, sc{}; zcfg.direct_outbound_name = "d"; zcfg.dns = config::DnsRouting{}; zcfg.dns->servers.push_back({.name = "u"}); zcfg.dns->final = 0; cli::RouteFiles zfiles{}; std::vector<cli::run_detail::Listener> no_l; auto snaps = std::make_shared<relay::RouteSnapshots>();
        sc.inbounds = {{.snell = config::SnellInbound{.psk_file = ap.string(), .replay_window_seconds = 60}}, {.snell = config::SnellInbound{.psk_file = bp.string(), .replay_window_seconds = 120}}};
        check(bool(cli::run_detail::publish_group_routes(no_l, *snaps, zcfg, zfiles)) && cli::run_detail::dns_rule_source(snaps)().view == 1 && cli::run_detail::snell_candidate_has_internal_conflict(sc), "R4/R5 0-in DNS & Snell conflict");
    }
}

auto main() -> int {
    TempDir tmp("nexus-w38-audit"); auto cert = tmp.path / "srv.pem", key = tmp.path / "srv.key";
    check(make_loopback_cert(cert, key), "generate loopback cert");
    test_bug1_route_mode_persist_before_publish(); test_bug3_provider_name_credential_isolation(tmp, cert); test_bug5_rejected_candidate_and_readonly_preserve_live_secrets(tmp, cert); test_bug4_and_bug7_multi_tun_rollback_and_platform_error(tmp); test_r4_bucket_cap_close_and_zero_inbound(tmp);
    AuditHttpsServer srv; check(srv.start(cert, key), "start loopback HTTPS audit server");
    if (srv.port != 0) { test_bug2_http_pool_authorization_rotation(tmp, srv, cert); test_bug6_filtered_empty_http_200_preserves_cache(tmp, srv, cert); }
    srv.stop(); if (g_failures != 0) { std::cerr << g_failures << " failure(s)\n"; return 1; } std::println("PASS runtime_state_audit_unit"); return 0;
}
