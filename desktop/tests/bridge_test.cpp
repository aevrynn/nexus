#ifndef _WIN32
#include <cstdio>
#include <cstddef>
#include <cstring>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>
#endif

import std;
import desktop.async_worker;
import desktop.core_supervisor;
import desktop.ui_presentation;
import desktop.http_control;
import desktop.share_link;
import desktop.single_instance;
import desktop.system_proxy;
import desktop.tray_controller;
import desktop.tun_privilege;

namespace {
    auto expect(bool cond, std::string_view msg) -> void {
        if (!cond) {
            throw std::runtime_error(std::string(msg));
        }
    }

    auto test_private_memory_metric() -> void {
        expect(desktop::current_process_id() > 0, "current_process_id reports positive PID");
        auto bytes = desktop::current_process_memory_bytes();
        expect(bytes > 0, "current_process_memory_bytes reports positive private memory");
    }

    auto test_single_instance_wakeup() -> void {
        auto const app_id = std::format("nexus-desktop-test-{}", desktop::current_process_id());
        expect(!desktop::SingleInstanceGuard::acquire("", {}), "empty app id rejected");
        expect(!desktop::SingleInstanceGuard::acquire("bad/id", {}), "invalid app id rejected");
        std::counting_semaphore<> wakeups{0};
        auto first = desktop::SingleInstanceGuard::acquire(app_id, [&] { wakeups.release(); });
        expect(first != nullptr, "first instance acquired");
        auto owner = std::move(*first);
        first.reset();
        for (int i = 0; i < 3; ++i) {
            expect(!desktop::SingleInstanceGuard::acquire(app_id, {}), "second instance rejected");
            expect(wakeups.try_acquire_for(std::chrono::seconds(3)), "existing instance notified");
        }
    }

    auto test_single_instance_release() -> void {
        auto const app_id = std::format("nexus-release-test-{}", desktop::current_process_id());
        for (int i = 0; i < 3; ++i) {
            auto first = desktop::SingleInstanceGuard::acquire(app_id, [] {});
            expect(first != nullptr, "instance acquired after previous owner stopped");
            expect(!desktop::SingleInstanceGuard::acquire(app_id, {}), "only one active owner");
        }
    }

    auto test_supervisor_missing_binary() -> void {
        desktop::CoreSupervisor sup("/nonexistent/nexus-binary");
        expect(!sup.running(), "not running initially");
        auto res = sup.validate_config("/nonexistent/config.kdl");
        expect(!res.ok, "validate fails when binary missing");
    }

    auto test_async_worker_fifo_and_drain() -> void {
        std::vector<int> order;
        struct FalseBoolCallable {
            std::vector<int>* out = nullptr;
            explicit operator bool() const noexcept { return false; }
            auto operator()() const -> void { out->push_back(99); }
        };
        void (*null_fn)() = nullptr;
        expect(!static_cast<bool>(desktop::AsyncTask(nullptr)), "nullptr AsyncTask is empty");
        expect(!static_cast<bool>(desktop::AsyncTask(null_fn)), "null function pointer AsyncTask is empty");
        {
            desktop::AsyncWorker worker;
            for (int i = 1; i <= 5; ++i) {
                expect(worker.post([&order, i] { order.push_back(i); }), "post task");
            }
            expect(worker.post(FalseBoolCallable{&order}), "post callable whose operator bool() returns false");
            expect(!worker.post(null_fn), "reject null function pointer task");
            worker.stop();
            expect(!worker.post([] {}), "reject task after stop");
        }
        expect(order == std::vector<int>({1, 2, 3, 4, 5, 99}), "async worker drains in FIFO order including false-bool callable");
    }

    auto test_share_links() -> void {
        auto vless = desktop::parse_share_link(
            "vless://11111111-2222-3333-4444-555555555555@edge.example.com:443"
            "?security=reality&sni=www.example.com&fp=chrome-133&pbk=0123abcd&sid=cafe&type=xhttp&path=%2Fapi&mode=stream-one#HK%20Edge");
        expect(vless.has_value(), "parse vless reality+xhttp");
        expect(vless->tag == "HK-Edge" && vless->port == 443 && vless->transport == "xhttp" && vless->path == "/api" &&
               vless->reality_public_key == "0123abcd" && vless->reality_short_id == "cafe",
            "vless fields decoded");

        auto trojan = desktop::parse_share_link("trojan://secretpass@tr.example.com:443?sni=tr.example.com&type=ws&path=%2Fws&host=cdn.example.com&certificate-sha256=abcdef01#TR");
        expect(trojan.has_value() && trojan->tag == "TR" && trojan->transport == "websocket" &&
               trojan->certificate_sha256 == "abcdef01", "parse trojan share link");

        auto anytls = desktop::parse_share_link("anytls://anypass@any.example.com:443?sni=any.example.com&type=grpc&serviceName=tun&authority=any.example.com#AnyNode");
        expect(anytls.has_value() && anytls->transport == "grpc" && anytls->path == "tun", "parse anytls grpc share link");

        auto tuic = desktop::parse_share_link("tuic://11111111-2222-3333-4444-555555555555:tuicpass@t.example.com:8443?sni=t.example.com&congestion_control=bbr&udp_relay_mode=quic#TUIC");
        expect(tuic.has_value() && tuic->username == "11111111-2222-3333-4444-555555555555" &&
               tuic->congestion_control == "bbr" && tuic->udp_relay_mode == "quic" && tuic->tls_enabled,
            "parse tuic share link with udp_relay_mode");

        expect(!desktop::parse_share_link("snell://pskvalue@sn.example.com:6160?version=5&obfs=http&obfs-host=bing.com#Snell5").has_value(),
            "reject removed snell v5 share link");
        auto snell = desktop::parse_share_link("snell://pskvalue@sn.example.com:6160?obfs=http&obfs-host=bing.com#SnellDefault");
        expect(snell.has_value() && snell->snell_version == 4 && snell->obfs == "http" && !snell->tls_enabled && snell->sni.empty(),
            "parse snell default v4 share link without TLS");
        auto snell6 = desktop::parse_share_link("snell://psk6@sn6.example.com:6160?version=6&mode=unshaped&userkey=uk123#Snell6");
        expect(snell6.has_value() && snell6->snell_version == 6 && snell6->snell_mode == "unshaped" && snell6->snell_userkey == "uk123" && !snell6->tls_enabled,
            "parse snell v6 share link with mode and userkey");
        auto snell4_tls = desktop::parse_share_link("snell://psk4@sn4.example.com:6160?version=4&obfs-mode=tls&obfs-host=cdn.example.com#Snell4");
        expect(snell4_tls.has_value() && snell4_tls->snell_version == 4 && snell4_tls->obfs == "tls" && snell4_tls->obfs_host == "cdn.example.com",
            "parse snell v4 tls obfs share link");
        auto stls = desktop::parse_share_link("shadowtls://secretpw@st.example.com:443?sni=www.bing.com&strict-tls13=0#STLS");
        expect(stls.has_value() && stls->scheme == desktop::OutboundScheme::shadowtls && stls->secret == "secretpw" && !stls->strict_tls13,
            "parse shadowtls share link");
        auto tor = desktop::parse_share_link("tor://127.0.0.1:9050#TorExit");
        expect(tor.has_value() && tor->scheme == desktop::OutboundScheme::tor && tor->host == "127.0.0.1" && tor->port == 9050 && !tor->tls_enabled,
            "parse tor share link");

        auto ss = desktop::parse_share_link("ss://MjAyMi1ibGFrZTMtYWVzLTEyOC1nY206c2VjcmV0a2V5@[2001:db8::1]:8443#JP_SS");
        expect(ss.has_value() && ss->method == "2022-blake3-aes-128-gcm" && ss->secret == "secretkey" && ss->host == "2001:db8::1" && !ss->tls_enabled,
            "parse ss SIP002 IPv6");
        expect(!desktop::parse_share_link("ss://aes-256-gcm:classicpw@1.2.3.4:8388#ClassicSS").has_value(),
            "reject removed classic shadowsocks cipher");
        expect(!desktop::parse_share_link("ss://Y2hhY2hhMjAtaWV0Zi1wb2x5MTMwNTpwYXNz@1.2.3.4:8388#ClassicB64").has_value(),
            "reject removed classic base64 shadowsocks cipher");

        auto ssh_pw = desktop::parse_share_link("ssh://alice:s3cr3t@bastion.example.com:2222?host-key-sha256=SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU&cipher=chacha20-poly1305@openssh.com#Bastion");
        expect(ssh_pw.has_value() && ssh_pw->scheme == desktop::OutboundScheme::ssh && ssh_pw->username == "alice" && ssh_pw->secret == "s3cr3t" &&
               ssh_pw->port == 2222 && !ssh_pw->tls_enabled && ssh_pw->sni.empty() && ssh_pw->certificate_sha256.empty() &&
               ssh_pw->ssh_host_key_sha256 == "SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU",
            "parse ssh password link without TLS and route host-key-sha256 separately");

        auto vless_none = desktop::parse_share_link("vless://11111111-2222-3333-4444-555555555555@plain.example.com:80?security=none#PlainVless");
        expect(vless_none.has_value() && !vless_none->tls_enabled && vless_none->sni.empty(),
            "vless security=none disables TLS and leaves sni empty");

        auto hy2 = desktop::parse_share_link("hy2://pw@hy.example.com:443?sni=hy.example.com&cc=bbr#Hy2Node");
        expect(hy2.has_value() && hy2->tls_enabled && hy2->congestion_control.empty(),
            "hy2 cc does not leak into tuic congestion_control");

        // Security: untrusted ssh:// URIs must never inject local filesystem private-key-file paths.
        auto ssh_key = desktop::parse_share_link("ssh://git@ssh.example.com:22?private-key-file=/etc/passwd&host-key-sha256=SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU#KeyJump");
        expect(ssh_key.has_value() && ssh_key->username == "git" && ssh_key->secret.empty() && ssh_key->private_key_file.empty(),
            "reject untrusted ssh private-key-file query param");

        auto nh2 = desktop::parse_share_link("naive+https://alice:s3cr3t@naive.example.com:443?sni=naive.example.com&fp=chrome#NaiveH2");
        expect(nh2.has_value() && nh2->scheme == desktop::OutboundScheme::naive && nh2->protocol == "h2" && nh2->padding, "parse naive+https");

        auto nh3 = desktop::parse_share_link("naive+quic://bob:pw@nq.example.com:8443?padding=0#NaiveH3");
        expect(nh3.has_value() && nh3->scheme == desktop::OutboundScheme::naive && nh3->protocol == "h3" && !nh3->padding, "parse naive+quic");

        auto h3p = desktop::parse_share_link("https://u:p@h3p.example.com:443?h3=1&udp=1&fp=chrome#H3Proxy");
        expect(h3p.has_value() && h3p->scheme == desktop::OutboundScheme::http_connect && h3p->http_version == "h3" && h3p->udp, "parse https h3+udp");

        auto h2p = desktop::parse_share_link("https://h2p.example.com:8443?h2=1#H2Proxy");
        expect(h2p.has_value() && h2p->scheme == desktop::OutboundScheme::http_connect && h2p->http_version == "h2" && !h2p->udp, "parse anonymous https h2");

        auto slash_port = desktop::parse_share_link("vless://11111111-2222-3333-4444-555555555555@edge.example.com:443/?security=tls&sni=edge.example.com#SlashPort");
        expect(slash_port.has_value() && slash_port->host == "edge.example.com" && slash_port->port == 443, "parse vless trailing slash port");
        auto slash_v6 = desktop::parse_share_link("vless://11111111-2222-3333-4444-555555555555@[2001:db8::1]:443/?security=tls&sni=edge.example.com#SlashV6");
        expect(slash_v6.has_value() && slash_v6->host == "2001:db8::1" && slash_v6->port == 443, "parse vless ipv6 trailing slash port");
        auto ss_slash = desktop::parse_share_link("ss://MjAyMi1ibGFrZTMtYWVzLTEyOC1nY206YT8/@1.2.3.4:8388/?plugin=none#SlashB64");
        expect(ss_slash.has_value() && ss_slash->method == "2022-blake3-aes-128-gcm" && ss_slash->secret == "a??" &&
               ss_slash->host == "1.2.3.4" && ss_slash->port == 8388, "parse ss base64 slash before @");
        expect(!desktop::parse_share_link("snell://pskvalue@sn.example.com:6160?version=3#Snell3").has_value(), "reject unsupported snell version");
        expect(!desktop::parse_share_link("http://example.com").has_value(), "reject unsupported scheme");
    }

    auto test_tray_controller() -> void {
        bool showed = false, reloaded = false, quitted = false;
        desktop::TrayController tray({
            .on_show = [&] { showed = true; },
            .on_reload = [&] { reloaded = true; },
            .on_quit = [&] { quitted = true; },
        });
        expect(tray.state() == desktop::TrayState::offline, "initial tray offline");
        tray.update_snapshot({.state = desktop::TrayState::tun_active, .core_running = true, .tun_enabled = true});
        expect(tray.state() == desktop::TrayState::tun_active && tray.tooltip().contains("TUN"), "tray tun status");
        tray.trigger_show();
        tray.trigger_reload();
        tray.trigger_quit();
        expect(showed && reloaded && quitted && tray.quit_requested(), "tray callbacks & atomic quit");
        tray.stop();
        desktop::TrayController live_tray;
        live_tray.update_snapshot({.state = desktop::TrayState::running, .core_running = true});
        tray = std::move(live_tray);
        expect(tray.state() == desktop::TrayState::running && live_tray.state() == desktop::TrayState::offline,
            "move-assigned TrayController tears down old impl and transfers state");
    }

    auto test_http_control_parsers() -> void {
        constexpr std::string_view kMetrics =
            "# HELP nexus_control_generation gen\n"
            "nexus_control_generation 4 1700000000\n"
            "nexus_active_sessions{listener=\"0\"} 3\n"
            "nexus_traffic_upload_bytes_total{listener=\"0\"} 1024 1700000000\n"
            "nexus_traffic_download_bytes_total{listener=\"0\"} 4096\n";
        auto m = desktop::parse_openmetrics_summary(kMetrics);
        expect(m.control_generation == 4 && m.active_sessions == 3 &&
               m.upload_bytes == 1024 && m.download_bytes == 4096, "OpenMetrics summary parser with timestamps");

        // Verify depth-1 field parsing when nested objects appear before top-level keys, plus JSON escape decoding.
        constexpr std::string_view kOutbounds =
            R"({"groups":[{"members":[{"name":"hk-01","state":"up","latency_ms":42},{"name":"jp-02","state":"up","latency_ms":68}],"name":"auto","mode":"url-test","selected":"hk-01","override":true}]})";
        auto groups = desktop::parse_outbounds_json(kOutbounds);
        expect(groups.size() == 1 && groups[0].tag == "auto" && groups[0].manual_override &&
               groups[0].members.size() == 2 && groups[0].members[0].selected &&
               groups[0].members[0].overridden && groups[0].members[0].latency_ms == 42,
               "Outbounds JSON parser (nested members first)");

        expect(desktop::url_encode("HK Group/1") == "HK%20Group%2F1", "URL component encoding");
        expect(desktop::json_escape("a\"b\\c\nd") == "a\\\"b\\\\c\\nd", "JSON string escaping");
        desktop::HttpControlClient bad_hdr("127.0.0.1\r\nX-Inject: 1", 9090);
        expect(!bad_hdr.health().ok, "reject CRLF in HTTP control host");

        constexpr std::string_view kConns =
            R"({"connections":[{"id":"77","listener":0,"inbound":"socks","protocol":"socks5","path":"direct","outbound":"direct","target":"1.1.1.1:443","destination_port":443,"duration_ms":"250","upload_bytes":"2048","download_bytes":"16384","can_close":true}]})";
        auto conns = desktop::parse_connections_json(kConns);
        expect(conns.size() == 1 && conns[0].id == 77 && conns[0].protocol == "socks5" &&
               conns[0].inbound == "socks" && conns[0].outbound == "direct" && conns[0].duration_ms == 250 &&
               conns[0].destination_port == 443 && conns[0].download_bytes == 16384 && conns[0].can_close,
               "Connections JSON parser");
        auto det = desktop::parse_connection_detail_json(
            R"({"id":"77","listener":0,"inbound":"socks","protocol":"socks5","path":"direct","source":"127.0.0.1:50000","target":"1.1.1.1:443","outbound":"direct","route_mode":"ordered","route_rule":"1","process_path":"/usr/bin/curl","source_uid":1000,"destination_port":443,"duration_ms":"321","upload_bytes":"512","download_bytes":"4096","can_close":true})");
        expect(det.has_value() && det->id == 77 && det->process_path == "/usr/bin/curl" && det->source_uid == 1000 && det->route_mode == "ordered",
               "Connection detail JSON parser");
        auto logs = desktop::parse_logs_json(
            R"({"latest_seq":"12","evicted":"2","entries":[{"seq":"11","level":"info","domain":"core","event":100,"message":"proxy started"},{"seq":"12","level":"trace","domain":"route","event":102,"message":"matched"}]})");
        expect(logs.latest_seq == 12 && logs.evicted == 2 && logs.entries.size() == 2 &&
               logs.entries[0].seq == 11 && logs.entries[0].domain == "core" && logs.entries[0].event_code == 100 && logs.entries[1].level == "trace",
               "Logs JSON parser");
        auto probe_ok = desktop::parse_outbound_probe_json(
            R"({"outbound":"proxy","resolved_outbound":"hk-01","state":"healthy","latency_ms":42,"status_code":204,"url":"https://www.gstatic.com/generate_204"})");
        expect(probe_ok.ok && probe_ok.outbound == "proxy" && probe_ok.resolved_outbound == "hk-01" &&
               probe_ok.latency_ms == 42 && probe_ok.status_code == 204,
               "Outbound probe healthy JSON parser");
        auto probe_fail = desktop::parse_outbound_probe_json(
            R"({"outbound":"proxy","resolved_outbound":"hk-01","state":"timeout","latency_ms":null,"url":"https://api.github.com"})");
        expect(!probe_fail.ok && probe_fail.state == "timeout" && probe_fail.latency_ms == -1,
               "Outbound probe timeout JSON parser");
    }

    auto test_diagnostic_guard() -> void {
        desktop::SystemProxyController proxy;
        proxy.set_diagnostic_mode(true);
        expect(proxy.diagnostic_mode(), "diagnostic mode active");
        expect(!proxy.enable("127.0.0.1", 10808), "diagnostic mode refuses system proxy mutation");
        expect(!proxy.active(), "system proxy remains inactive under diagnostic mode");
    }

    auto test_wintun_detection() -> void {
        auto tmp = std::filesystem::temp_directory_path() / "nexus-desktop-svc-test";
        std::error_code ec;
        std::filesystem::remove_all(tmp, ec);
        std::filesystem::create_directories(tmp, ec);
        {
            std::ofstream w(tmp / "wintun.dll", std::ios::binary);
            w << "stub";
        }
        expect(desktop::detect_wintun_dll(tmp).has_value(), "detect wintun.dll when present");
        std::filesystem::remove_all(tmp, ec);
    }

#ifndef _WIN32
    auto reserve_loopback_port() -> std::uint16_t {
        int s = ::socket(AF_INET, SOCK_STREAM, 0);
        expect(s >= 0, "reserve socket");
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        addr.sin_port = 0;
        expect(::bind(s, reinterpret_cast<sockaddr const*>(&addr), sizeof(addr)) == 0, "bind reserve");
        socklen_t len = sizeof(addr);
        expect(::getsockname(s, reinterpret_cast<sockaddr*>(&addr), &len) == 0, "getsockname reserve");
        auto port = ntohs(addr.sin_port);
        ::close(s);
        return port;
    }

    auto test_live_nexus_control_plane() -> void {
        char const* bin = std::getenv("NEXUS_CORE_BIN");
        if (!bin || !*bin) return;
        auto tmp = std::filesystem::temp_directory_path() / std::format("nexus-desktop-live-{}", ::getpid());
        auto run_dir = tmp / "run";
        std::filesystem::create_directories(run_dir);
        std::filesystem::permissions(run_dir,
            std::filesystem::perms::owner_read | std::filesystem::perms::owner_write | std::filesystem::perms::owner_exec);
        auto sock_path = (run_dir / "control.sock").string();
        auto socks_port = reserve_loopback_port();
        auto http_port = reserve_loopback_port();
        auto token_path = tmp / "bearer.tok";
        auto cfg_path = tmp / "config.kdl";
        {
            std::ofstream tf(token_path);
            tf << "desktop-live-secret-token\n";
        }
        std::filesystem::permissions(token_path, std::filesystem::perms::owner_read | std::filesystem::perms::owner_write);
        {
            std::ofstream cf(cfg_path);
            cf << std::format(
                "workers 1\n"
                "control socket=\"{}\" http-listen=\"127.0.0.1:{}\" bearer-token-file=\"{}\" metrics=#true\n"
                "inbounds {{\n"
                "  inbound \"local\" type=\"socks5\" {{ listen host=\"127.0.0.1\" port={}; authentication \"none\"; }}\n"
                "}}\n"
                "outbounds {{\n"
                "  outbound \"direct\" type=\"direct\"\n"
                "  outbound \"alt\" type=\"socks5\" {{ server host=\"127.0.0.1\" port=18081; }}\n"
                "  outbound \"proxy\" type=\"selector\" {{ member \"direct\"; member \"alt\"; selected \"direct\"; }}\n"
                "}}\n"
                "routing {{ final \"proxy\"; }}\n",
                sock_path, http_port, token_path.string(), socks_port);
        }

        desktop::CoreSupervisor sup(bin);
        auto val = sup.validate_config(cfg_path);
        expect(val.ok, "live CoreSupervisor::validate_config: " + val.message);
        auto exp_ok = desktop_ui_helpers::explain_rule(cfg_path, "local", "tcp", "example.com:443",
            "resolved-ip=93.184.216.34", {}, true);
        expect(exp_ok && exp_ok->outbound == "direct", "in-process rule diagnosis selects direct");
        // Check whether the provided Core binary was built with control-http before starting the HTTP control test.
        bool has_http_ctrl = false;
        if (FILE* fp = ::popen((std::string("\"") + bin + "\" version --json 2>/dev/null").c_str(), "r")) {
            std::string ver;
            char b[256];
            while (std::size_t n = std::fread(b, 1, sizeof(b), fp)) ver.append(b, n);
            ::pclose(fp);
            has_http_ctrl = ver.contains("\"control-http\"");
        }
        if (!has_http_ctrl) {
            std::error_code ec;
            std::filesystem::remove_all(tmp, ec);
            std::println("Desktop C++26 live validate/explain PASSED (skipping HTTP control: binary lacks control-http feature)");
            return;
        }
        expect(sup.start(cfg_path), "live CoreSupervisor::start");

        desktop::HttpControlClient unauth("127.0.0.1", http_port);
        desktop::HttpControlClient authed("127.0.0.1", http_port, "desktop-live-secret-token");
        expect(authed.health().ok, "live Nexus /v1/health reachable");
        expect(unauth.status().status_code == 401, "unauthenticated /v1/status rejected with 401");
        {
            desktop::CoreSupervisor external(tmp / "no-executable", cfg_path);
            desktop::HttpControlClient api({}, 0);
            expect(external.external() && !external.running(), "service selected but not yet attached");
            expect(!external.start(cfg_path), "service mode never spawns a child");
            expect(external.attach(api).has_value() && external.running() && api.status().ok,
                "attach to the running service without an executable");
            auto generation = api.endpoint_generation();
            auto other = tmp / "wrong-token.kdl";
            auto invalid = tmp / "other.tok";
            { std::ofstream(invalid) << "different-test-token\n"; }
            { std::ofstream(other) << std::format("control http-listen=\"127.0.0.1:{}\" bearer-token-file=\"{}\"\n",
                http_port, invalid.string()); }
            desktop::CoreSupervisor denied({}, other);
            expect(!denied.attach(api) && !denied.running() && api.endpoint_generation() == generation && api.status().ok,
                "failed authentication cannot replace the active endpoint or its bearer");
            external.stop();
            expect(!external.running() && sup.running() && authed.status().ok, "detach preserves external service");
            expect(external.attach(api).has_value(), "can reattach");
            api.set_endpoint("127.0.0.1", http_port, "different-test-token");
            expect(api.endpoint_generation() != generation && api.status().status_code == 401,
                "token rotation invalidates pending requests even at the same address");
        }
        expect(sup.running() && authed.status().ok, "service survives supervisor destruction");
        auto st = authed.status();
        expect(st.ok && st.status_code == 200, "authenticated /v1/status 200 OK");
        auto ob1 = authed.outbounds();
        expect(ob1.ok, "authenticated /v1/outbounds 200 OK");
        auto g1 = desktop::parse_outbounds_json(ob1.body);
        expect(g1.size() == 1 && g1[0].tag == "proxy" && g1[0].active == "direct",
            "initial group active=direct (got body: " + ob1.body + ")");
        auto sel_b = authed.select_group("proxy", "alt");
        expect(sel_b.ok, "PUT /v1/groups/proxy member=alt (status=" + std::to_string(sel_b.status_code) + " body=" + sel_b.body + ")");
        auto ob2 = authed.outbounds();
        auto g2 = desktop::parse_outbounds_json(ob2.body);
        expect(g2.size() == 1 && g2[0].active == "alt",
            "switched group active=alt (got body: " + ob2.body + ")");
        expect(authed.select_group("proxy", "direct").ok, "PUT /v1/groups/proxy member=direct");
        expect(authed.set_log_level("debug").ok, "POST /v1/log-level debug 200 OK");
        expect(authed.set_log_level("info").ok, "POST /v1/log-level info 200 OK");
        auto global = authed.set_mode("global", "alt");
        expect(global.ok && desktop::parse_mode_json(global.body).outbound == "alt", "global route uses the explicit outbound");
        for (auto mode : {"direct", "rule"}) {
            auto reply = authed.set_mode(mode);
            auto confirmed = desktop::parse_mode_json(reply.body);
            expect(reply.ok && confirmed.mode == mode && confirmed.outbound == "alt",
                "mode-only switches preserve the global target independently of the displayed group");
        }
        auto conns = authed.connections();
        expect(conns.ok && conns.body.contains("\"connections\""), "GET /v1/connections 200 OK");
        auto miss_detail = authed.connection_detail(999999);
        expect(miss_detail.status_code == 404, "GET /v1/connections/999999 returns 404");
        auto live_logs = authed.logs("trace", "all", {}, 0, 32);
        expect(live_logs.ok && live_logs.body.contains("\"entries\":["), "GET /v1/logs 200 OK");
        auto parsed_logs = desktop::parse_logs_json(live_logs.body);
        expect(!parsed_logs.entries.empty(), "live /v1/logs backlog contains startup entries");
        auto m1 = authed.metrics();
        expect(m1.ok && m1.body.contains("nexus_control_generation"), "authenticated /metrics 200 OK");
        auto gen1 = desktop::parse_openmetrics_summary(m1.body).control_generation;
        auto clr = authed.clear_cache();
        expect(clr.ok && clr.body.contains("\"cleared\":true"), "authenticated POST /v1/state/clear-cache 200 OK");
        auto nc = authed.notify_network_change(12);
        expect(nc.ok && nc.body.contains("\"accepted\":true"), "authenticated POST /v1/network-change 200 OK");
        auto close_miss = authed.close_connection(999999);
        expect(close_miss.status_code == 404, "DELETE /v1/connections/999999 returns 404");
        for (auto bad : {R"({"ids":[]})", R"({"ids":["1","0"]})", R"({"ids":[1]})", R"({"ids":["1"]}junk)"})
            expect(authed.request("POST", "/v1/connections/close", bad).status_code == 400, "reject invalid batch");
        expect(authed.request("DELETE", "/v1/connections?ids=1").status_code == 400, "no ambiguous close-all");
        std::array<std::uint64_t, 2> missing{999999, 999999};
        auto batch = authed.close_batch(missing);
        expect(batch.ok && batch.body.contains(R"("expired":["999999"])"), "deduplicate expired connections");
        expect(!desktop::batch_succeeded(R"({"failed":["1"]})"), "report partial batch failure");
        auto close_all = authed.close_all_connections();
        expect(close_all.ok && close_all.body.contains("\"closed\":"), "DELETE /v1/connections returns 200 OK");
        auto probe_sel = authed.probe_group("proxy");
        expect(probe_sel.status_code == 409, "POST /v1/groups/proxy/probe returns 409 on plain selector");
        auto diag = authed.diagnostics();
        expect(diag.ok && diag.body.contains("\"authorized_requests\":"), "GET /v1/diagnostics 200 OK");
        auto ev = authed.events();
        expect(ev.ok && ev.body.contains("\"events\":["), "GET /v1/events 200 OK");
        expect(authed.reload().ok, "authenticated POST /v1/reload 200 OK");
        auto m2 = authed.metrics();
        expect(desktop::parse_openmetrics_summary(m2.body).control_generation > gen1, "control_generation incremented after clear-cache");
        sup.stop();
        std::error_code ec;
        std::filesystem::remove_all(tmp, ec);
        std::println("Desktop C++26 live integration against real Nexus binary PASSED (http_port={})", http_port);
    }
#endif
}

auto main() -> int {
    try {
        test_private_memory_metric();
        test_single_instance_wakeup();
        test_single_instance_release();
        test_supervisor_missing_binary();
        test_async_worker_fifo_and_drain();
        test_share_links();
        test_tray_controller();
        test_http_control_parsers();
        test_diagnostic_guard();
        test_wintun_detection();
#ifndef _WIN32
        test_live_nexus_control_plane();
#endif
        std::println("nexus-desktop-tests: ALL PASSED (C++26 + mcpp import std)");
        return 0;
    } catch (std::exception const& e) {
        std::println(std::cerr, "FAIL: {}", e.what());
        return 1;
    }
}
