#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

import std;
import desktop.http_control;
import desktop.workspace_models;
import desktop.workspace_store;

namespace {
    int g_failures = 0;

    auto check(bool cond, std::string_view msg) -> void {
        if (!cond) {
            std::cerr << "FAIL: " << msg << "\n";
            ++g_failures;
        }
    }

    // Minimal loopback HTTP/1.1 mock server for testing Control API & SSE endpoints.
    struct LoopbackHttpMock {
#ifdef _WIN32
        SOCKET listen_fd = INVALID_SOCKET;
#else
        int listen_fd = -1;
#endif
        std::uint16_t port = 0;
        std::thread server_thread;
        std::atomic<bool> stop_flag{false};
        std::mutex mu;
        std::vector<std::string> requests;

        explicit LoopbackHttpMock(std::function<std::string(std::string const& req)> handler) {
#ifdef _WIN32
            WSADATA wsa{};
            (void)::WSAStartup(MAKEWORD(2, 2), &wsa);
            listen_fd = ::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
#else
            listen_fd = ::socket(AF_INET, SOCK_STREAM, 0);
            int one = 1;
            (void)::setsockopt(listen_fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
#endif
            sockaddr_in addr{};
            addr.sin_family = AF_INET;
            addr.sin_addr.s_addr = ::htonl(INADDR_LOOPBACK);
            addr.sin_port = 0;
            if (::bind(listen_fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0 ||
                ::listen(listen_fd, 8) != 0) {
                return;
            }
            socklen_t len = sizeof(addr);
            if (::getsockname(listen_fd, reinterpret_cast<sockaddr*>(&addr), &len) == 0) {
                port = ntohs(addr.sin_port);
            }
            server_thread = std::thread([this, handler = std::move(handler)] {
                while (!stop_flag.load(std::memory_order_acquire)) {
                    auto client = ::accept(listen_fd, nullptr, nullptr);
#ifdef _WIN32
                    if (client == INVALID_SOCKET) break;
#else
                    if (client < 0) break;
#endif
                    if (stop_flag.load(std::memory_order_acquire)) {
#ifdef _WIN32
                        ::closesocket(client);
#else
                        ::close(client);
#endif
                        break;
                    }
                    std::string req;
                    char buf[2048];
                    while (!req.contains("\r\n\r\n")) {
#ifdef _WIN32
                        auto n = ::recv(client, buf, static_cast<int>(sizeof(buf)), 0);
#else
                        auto n = ::recv(client, buf, sizeof(buf), 0);
#endif
                        if (n <= 0) break;
                        req.append(buf, static_cast<std::size_t>(n));
                    }
                    // Read body if Content-Length present
                    if (auto cl_pos = req.find("Content-Length:"); cl_pos != std::string::npos) {
                        auto nl = req.find("\r\n", cl_pos);
                        std::size_t cl = 0;
                        auto sv = std::string_view(req).substr(cl_pos + 15, nl - (cl_pos + 15));
                        while (!sv.empty() && sv.front() == ' ') sv.remove_prefix(1);
                        std::from_chars(sv.data(), sv.data() + sv.size(), cl);
                        auto sep = req.find("\r\n\r\n");
                        while (sep != std::string::npos && req.size() - (sep + 4) < cl) {
#ifdef _WIN32
                            auto n = ::recv(client, buf, static_cast<int>(sizeof(buf)), 0);
#else
                            auto n = ::recv(client, buf, sizeof(buf), 0);
#endif
                            if (n <= 0) break;
                            req.append(buf, static_cast<std::size_t>(n));
                        }
                    }
                    {
                        std::lock_guard lk(mu);
                        requests.push_back(req);
                    }
                    auto resp = handler(req);
                    std::size_t off = 0;
                    while (off < resp.size()) {
#ifdef _WIN32
                        auto n = ::send(client, resp.data() + off, static_cast<int>(resp.size() - off), 0);
#else
                        auto n = ::send(client, resp.data() + off, resp.size() - off, 0);
#endif
                        if (n <= 0) break;
                        off += static_cast<std::size_t>(n);
                    }
#ifdef _WIN32
                    ::closesocket(client);
#else
                    ::close(client);
#endif
                }
            });
        }

        ~LoopbackHttpMock() {
            stop_flag.store(true, std::memory_order_release);
#ifdef _WIN32
            if (listen_fd != INVALID_SOCKET) {
                ::shutdown(listen_fd, SD_BOTH);
                ::closesocket(listen_fd);
            }
#else
            if (listen_fd >= 0) {
                ::shutdown(listen_fd, SHUT_RDWR);
                ::close(listen_fd);
            }
#endif
            if (server_thread.joinable()) server_thread.join();
        }
    };
}

auto main() -> int {
    {
        desktop::OutboundLedger ledger;
        std::map<std::string, std::int64_t> bytes;
        auto write = [&](std::string_view tag, auto up, auto down) {
            bytes[std::string(tag)] += up + down;
            return true;
        };
        auto first = R"({"instance":"one","outbounds":[{"tag":"a","upload_bytes":"4","download_bytes":"2"},{"tag":"b","upload_bytes":"9","download_bytes":"1"}]})";
        check(!ledger.consume(first, [](auto, auto, auto) { return false; }), "failed writes are retryable");
        check(ledger.consume(first, write) && ledger.consume(first, write), "idempotent snapshot");
        check(ledger.consume(R"({"instance":"one","outbounds":[{"tag":"b","upload_bytes":"10","download_bytes":"1"},{"tag":null,"upload_bytes":"8"}]})", write), "tag deltas");
        check(ledger.consume(R"({"instance":"two","outbounds":[{"tag":"a","upload_bytes":"7","download_bytes":"1"}]})", write), "reset per instance");
        check(bytes.size() == 2 && bytes["a"] == 14 && bytes["b"] == 11, "traffic follows actual leaf tags");
    }
    // 1. Extended outbounds/groups JSON with display_name, selected_display_name, ewma_ms, last_status, breaker_open
    {
        auto groups = desktop::parse_outbounds_json(
            R"({"groups":[{"name":"proxy","display_name":"Proxy","mode":"url-test","selected":"ob_hk_01_12345678","selected_display_name":"HK Edge 01","selected_udp":"ob_jp_01_87654321","selected_udp_display_name":"JP UDP 01","override":true,"members":[)"
            R"({"name":"ob_hk_01_12345678","display_name":"HK Edge 01","state":"healthy","latency_ms":34,"ewma_ms":41,"last_status":204},)"
            R"({"name":"ob_jp_01_87654321","state":"timeout","latency_ms":0,"last_status":503,"breaker_open":true}]}]})");
        check(groups.size() == 1, "parse_outbounds_json 1 group");
        check(groups[0].label() == "Proxy" && groups[0].selected_label() == "HK Edge 01", "group display_name & selected_display_name");
        check(groups[0].active_udp == "ob_jp_01_87654321" && groups[0].selected_udp_label() == "JP UDP 01",
              "group selected_udp & selected_udp_display_name");
        check(groups[0].members.size() == 2, "parse_outbounds_json 2 members");
        check(groups[0].members[0].label() == "HK Edge 01" && groups[0].members[1].label() == "ob_jp_01_87654321",
              "member display_name & tag fallback");
        check(groups[0].members[0].ewma_ms == 41, "ewma_ms parsed");
        check(groups[0].members[0].last_status == 204, "last_status parsed");
        check(!groups[0].members[0].breaker_open, "breaker_open false default");
        check(groups[0].members[1].breaker_open, "breaker_open true parsed");
        check(groups[0].members[1].last_status == 503, "failed member last_status parsed");
    }

    // 2. Live rules, connections, mode & events JSON parsers (with display_name + tag fallback)
    {
        auto rules = desktop::parse_rules_json(
            R"({"rules":[{"index":0,"type":"domain-suffix","action":"route","target":"grp_ai_12345678","target_display_name":"AI Group","summary":"openai.com -> AI Group"},)"
            R"({"index":1,"type":"ip-is-private","action":"direct","target":"direct","summary":"private -> direct"}]})");
        check(rules.size() == 2, "parse_rules_json count");
        check(rules[0].type == "domain-suffix" && rules[0].target == "grp_ai_12345678" && rules[0].target_label() == "AI Group",
              "parse_rules_json target_display_name");
        check(rules[1].index == 1 && rules[1].target_label() == "direct", "parse_rules_json fallback target");

        auto conns = desktop::parse_connections_json(
            R"({"connections":[{"id":7,"inbound":"mixed-in","protocol":"tcp","can_close":true,"source":"127.0.0.1:5000","target":"example.com:443","outbound":"ob_hk_12345678","outbound_display_name":"HK Edge"}]})");
        check(conns.size() == 1 && conns[0].outbound == "ob_hk_12345678" && conns[0].outbound_label() == "HK Edge",
              "parse_connections_json outbound_display_name");
        check(conns[0].can_close && !conns[0].is_datagram(), "TCP close capability");
        auto rows = desktop::parse_connections_json(
            R"({"connections":[{"id":8,"protocol":"tun-udp","path":"direct"},{"id":9,"protocol":"ss2022-uot"},{"id":10,"protocol":"socks5"}]})");
        check(rows.size() == 3 && rows[0].is_direct() && rows[0].is_datagram() && !rows[0].can_close &&
              rows[1].is_datagram() && !rows[2].is_datagram(), "datagram family and absent close capability");

        auto mode = desktop::parse_mode_json(R"({"mode":"global","outbound":"ob_hk_12345678","outbound_display_name":"HK Edge"})");
        check(mode.mode == "global" && mode.outbound_label() == "HK Edge", "parse_mode_json outbound_display_name");
    }

    // 3. Live DNS query JSON parser (NOERROR + error payload)
    {
        auto q = desktop::parse_dns_query_json(
            R"({"name":"example.com","type":"A","rcode":0,"rcode_name":"NOERROR","ttl":300,"elapsed_ms":14,)"
            R"("answers":[{"name":"example.com","type":"A","ttl":300,"data":"93.184.216.34"}]})");
        check(q.ok, "parse_dns_query_json ok");
        check(q.rcode == 0 && q.rcode_name == "NOERROR", "parse_dns_query_json rcode");
        check(q.elapsed_ms == 14 && q.ttl == 300, "parse_dns_query_json timing/ttl");
        check(q.answers.size() == 1 && q.answers[0].data == "93.184.216.34", "parse_dns_query_json answer");

        auto err_q = desktop::parse_dns_query_json(R"({"error":"dns-timeout","message":"upstream timed out"})");
        check(!err_q.ok && err_q.error == "upstream timed out", "parse_dns_query_json flat error");

        auto nested_q = desktop::parse_dns_query_json(R"({"error":{"code":"dns-servfail","message":"upstream SERVFAIL"}})");
        check(!nested_q.ok && nested_q.error == "upstream SERVFAIL", "parse_dns_query_json nested error message");
        auto nested_code = desktop::parse_outbound_probe_json(R"({"error":{"code":"not-found"}})");
        check(!nested_code.ok && nested_code.error == "not-found", "parse_outbound_probe_json nested error code");
        auto nested_probe = desktop::parse_outbound_probe_json(R"({"error":{"code":"probe-fail","message":"outbound hk-99 missing"}})");
        check(!nested_probe.ok && nested_probe.error == "outbound hk-99 missing", "parse_outbound_probe_json nested error message");
    }

    // 4. FakeIP flush JSON parser + parse_logs_json "event" fallback
    {
        auto fl = desktop::parse_fakeip_flush_json(R"({"flushed":42,"fakeip":true})");
        check(fl.ok && fl.fakeip && fl.flushed == 42, "parse_fakeip_flush_json ok");
        auto bad = desktop::parse_fakeip_flush_json(R"({"error":"fakeip-unavailable"})");
        check(!bad.ok && bad.error == "fakeip-unavailable", "parse_fakeip_flush_json flat error");
        auto nested_bad = desktop::parse_fakeip_flush_json(R"({"error":{"code":"fakeip-disabled","message":"fakeip is not enabled"}})");
        check(!nested_bad.ok && nested_bad.error == "fakeip is not enabled", "parse_fakeip_flush_json nested error");

        auto logs = desktop::parse_logs_json(
            R"({"latest_seq":12,"evicted":0,"entries":[)"
            R"({"seq":11,"level":"info","domain":"dns","event":402,"message":"resolved"},)"
            R"({"seq":12,"level":"warn","domain":"proxy","event":501,"message":"retry"}]})");
        check(logs.latest_seq == 12 && logs.entries.size() == 2, "parse_logs_json count");
        check(logs.entries[0].event_code == 402, "parse_logs_json Core 'event' field 0");
        check(logs.entries[1].event_code == 501, "parse_logs_json Core 'event' field 1");
    }

    // 5b. Runtime health (/v1/status & /v1/health) & explicit hot-reload (/v1/reload) JSON parsers
    {
        auto st = desktop::parse_status_metrics_json(
            R"({"instance":"nx","state":"running","workers":2,"listeners":2,"control_generation":"9","active_sessions":5,)"
            R"("upload_bytes_total":"2048","download_bytes_total":"4096","restart_required":true,"restart_reasons":["listeners","tun"],)"
            R"("components":{"listeners":{"state":"running","healthy":true,"count":2},"dns":{"state":"running","healthy":true,"count":3,"detail":"listener"},"tun":{"state":"degraded","healthy":false,"count":1,"detail":"route-failed"}}})");
        check(st && st->has_runtime_health && st->restart_required && st->restart_reasons.size() == 2 &&
              st->restart_reasons[0] == "listeners" && st->restart_reasons[1] == "tun",
              "parse_status_metrics_json parses restart_required and restart_reasons");
        check(st && st->components.has_components &&
              st->components.listeners.state == "running" && st->components.listeners.healthy && st->components.listeners.count == 2 &&
              st->components.dns.state == "running" && st->components.dns.healthy && st->components.dns.detail == "listener" &&
              st->components.tun.state == "degraded" && !st->components.tun.healthy && st->components.tun.detail == "route-failed",
              "parse_status_metrics_json parses components.{listeners,dns,tun}");

        auto hl = desktop::parse_status_metrics_json(
            R"({"status":"degraded","instance":"nx","restart_required":false,"restart_reasons":[],)"
            R"("components":{"listeners":{"state":"running","healthy":true,"count":1},"dns":{"state":"disabled","healthy":true},"tun":{"state":"disabled","healthy":true}}})");
        check(hl && hl->has_runtime_health && !hl->restart_required && hl->components.has_components &&
              hl->components.listeners.count == 1 && hl->components.dns.state == "disabled" && hl->components.tun.state == "disabled",
              "parse_status_metrics_json parses /v1/health payload with omitted dns/tun count");

        auto r_ok = desktop::parse_reload_json(R"({"state":"succeeded","operation_id":14,"restart_required":false,"restart_reasons":[],"detail":"ok"})", 200);
        check(r_ok.ok && !r_ok.restart_required && r_ok.operation_id == 14 && r_ok.state == "succeeded",
              "parse_reload_json 200 succeeded");
        auto r_pend = desktop::parse_reload_json(R"({"state":"pending","operation_id":15,"restart_required":false,"restart_reasons":[],"detail":"queued"})", 202);
        check(r_pend.ok && !r_pend.restart_required && r_pend.operation_id == 15 && r_pend.state == "pending",
              "parse_reload_json 202 pending");
        auto r_rst = desktop::parse_reload_json(R"({"state":"restart_required","operation_id":16,"restart_required":true,"restart_reasons":["listeners","dns-listen"],"detail":"restart"})", 409);
        check(!r_rst.ok && r_rst.restart_required && r_rst.restart_reasons.size() == 2 &&
              r_rst.restart_reasons[0] == "listeners" && r_rst.restart_reasons[1] == "dns-listen",
              "parse_reload_json 409 restart_required");
        auto r_unavail = desktop::parse_reload_json(
            R"({"error":{"code":"reload-unavailable","message":"reload-unavailable"},"restart_required":true,"restart_reasons":["listeners"]})", 409);
        check(!r_unavail.ok && r_unavail.restart_required && r_unavail.restart_reasons.size() == 1 &&
              r_unavail.restart_reasons[0] == "listeners" && r_unavail.error == "reload-unavailable",
              "parse_reload_json 409 reload-unavailable");
    }

    // 6. Live loopback HTTP mock server for /v1/status, /v1/reload, /v1/rules, /v1/dns/query, /v1/cache/fakeip/flush, /v1/log-level?domain, and SSE stream
    {
        LoopbackHttpMock mock([](std::string const& req) -> std::string {
            if (req.starts_with("GET /v1/status ")) {
                std::string b = R"({"instance":"mock","state":"running","workers":1,"listeners":2,"control_generation":"5","active_sessions":3,"upload_bytes_total":"100","download_bytes_total":"200","restart_required":true,"restart_reasons":["tun"],"components":{"listeners":{"state":"running","healthy":true,"count":2},"dns":{"state":"running","healthy":true,"count":2,"detail":"resolver"},"tun":{"state":"running","healthy":true,"count":1}}})";
                return std::format("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", b.size(), b);
            }
            if (req.starts_with("POST /v1/reload ")) {
                std::string b = R"({"state":"restart_required","operation_id":9,"restart_required":true,"restart_reasons":["listeners"],"detail":"restart-required=1"})";
                return std::format("HTTP/1.1 409 Conflict\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", b.size(), b);
            }
            if (req.starts_with("GET /v1/rules ")) {
                std::string b = R"({"rules":[{"index":0,"type":"domain","action":"route","target":"proxy","summary":"a.com"}]})";
                return std::format("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", b.size(), b);
            }
            if (req.starts_with("GET /v1/dns/query?")) {
                std::string b = R"({"name":"nexus.test","type":"AAAA","rcode":0,"rcode_name":"NOERROR","ttl":60,"elapsed_ms":9,"answers":[{"name":"nexus.test","type":"AAAA","ttl":60,"data":"2001:db8::1"}]})";
                return std::format("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", b.size(), b);
            }
            if (req.starts_with("POST /v1/cache/fakeip/flush ")) {
                std::string b = R"({"flushed":19,"fakeip":true})";
                return std::format("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", b.size(), b);
            }
            if (req.starts_with("POST /v1/log-level ")) {
                std::string b = R"({"domain":"dns","level":"debug"})";
                return std::format("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", b.size(), b);
            }
            return "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
        });
        check(mock.port > 0, "mock server listening");
        desktop::HttpControlClient cli("127.0.0.1", mock.port, "test-bearer-123");

        auto r_status = cli.status();
        auto st_parsed = desktop::parse_status_metrics_json(r_status.body);
        check(r_status.ok && st_parsed && st_parsed->restart_required && st_parsed->restart_reasons.size() == 1 &&
              st_parsed->restart_reasons[0] == "tun" && st_parsed->components.listeners.count == 2 &&
              st_parsed->components.dns.detail == "resolver" && st_parsed->components.tun.state == "running",
              "GET /v1/status live with components and restart_required");

        auto r_reload = cli.reload();
        auto rel_parsed = desktop::parse_reload_json(r_reload.body, r_reload.status_code);
        check(!r_reload.ok && r_reload.status_code == 409 && rel_parsed.restart_required &&
              rel_parsed.restart_reasons.size() == 1 && rel_parsed.restart_reasons[0] == "listeners",
              "POST /v1/reload 409 restart_required live");

        auto r_rules = cli.rules();
        check(r_rules.ok && desktop::parse_rules_json(r_rules.body).size() == 1, "GET /v1/rules live");

        auto r_dns = cli.dns_query("nexus.test", "AAAA", "remote");
        auto dns_parsed = desktop::parse_dns_query_json(r_dns.body);
        check(r_dns.ok && dns_parsed.ok && dns_parsed.answers.size() == 1 && dns_parsed.answers[0].data == "2001:db8::1", "GET /v1/dns/query live");

        auto r_fip = cli.flush_fakeip();
        auto fip_parsed = desktop::parse_fakeip_flush_json(r_fip.body);
        check(r_fip.ok && fip_parsed.ok && fip_parsed.flushed == 19, "POST /v1/cache/fakeip/flush live");

        auto r_lvl = cli.set_log_level("debug", "dns");
        check(r_lvl.ok, "POST /v1/log-level with domain live");

        std::lock_guard lk(mock.mu);
        bool saw_domain_payload = false;
        bool saw_bearer = false;
        for (auto const& req : mock.requests) {
            if (req.contains("Authorization: Bearer test-bearer-123")) saw_bearer = true;
            if (req.contains("\"domain\":\"dns\"")) saw_domain_payload = true;
        }
        check(saw_bearer, "Bearer token forwarded");
        check(saw_domain_payload, "set_log_level forwarded domain field");
    }

    // 7. Extended WorkspaceDocument v2 JSON round-trip (h2mux, WS early data, TLS fragment/ECH, detour, groups, routing_schemes, raw_configs)
    {
        auto doc = desktop::make_default_workspace();
        desktop::OutboundItem node{};
        node.id = "ext-node";
        node.tag = desktop::make_outbound_tag(node.id);
        node.name = "Extended Node";
        node.kind = "protocol";
        node.node.protocol = "vless";
        node.node.server = "edge.example.net";
        node.node.port = 443;
        node.node.tls.enabled = true;
        node.node.tls.fragment = true;
        node.node.tls.record_fragment = true;
        node.node.tls.ech_mode = "dns";
        node.node.tls.ech_query_server_name = "public.example.net";
        node.node.transport.type = "websocket";
        node.node.transport.path = "/ws";
        node.node.transport.max_early_data = 2048;
        node.node.transport.early_data_header_name = "Sec-WebSocket-Protocol";
        node.node.transport.grpc_idle_timeout_ms = 15000;
        node.node.transport.grpc_ping_timeout_ms = 5000;
        node.node.transport.grpc_permit_without_stream = true;
        node.node.multiplex.enabled = true;
        node.node.multiplex.protocol = "h2mux";
        node.node.multiplex.max_connections = 4;
        node.node.multiplex.padding = true;
        doc.outbounds.push_back(std::move(node));

        desktop::GroupItem grp{};
        grp.id = "ext-grp";
        grp.tag = desktop::make_group_tag(grp.id);
        grp.name = "Auto Pool";
        grp.mode = "url-test";
        grp.static_members = {"ext-node"};
        grp.interrupt_exist_connections = true;
        doc.groups.push_back(std::move(grp));

        doc.routing_schemes.front().rules.push_back({
            .id = "r-frag", .target = "ext-grp", .domains = {"frag.example.com"}, .tls_fragment = true,
        });
        doc.dns.simple.remote_detour_target = "ext-grp";
        doc.raw_configs.push_back({.id = "raw-1", .name = "Lab KDL", .override_dns = true, .kdl = "schema-version 2\n"});

        auto json = desktop::workspace_to_json(doc);
        auto parsed = desktop::workspace_from_json(json);
        check(parsed.has_value() && parsed->schema_version == 2, "workspace_from_json v2 extended round-trip");
        if (parsed) {
            auto const& pn = parsed->outbounds.front().node;
            check(pn.tls.fragment && pn.tls.record_fragment && pn.tls.ech_query_server_name == "public.example.net", "TLS fragment/ECH round-trip");
            check(pn.transport.max_early_data == 2048 && pn.transport.early_data_header_name == "Sec-WebSocket-Protocol", "WS early-data round-trip");
            check(pn.transport.grpc_idle_timeout_ms == 15000 && pn.transport.grpc_ping_timeout_ms == 5000 && pn.transport.grpc_permit_without_stream, "gRPC keepalive round-trip");
            check(pn.multiplex.enabled && pn.multiplex.protocol == "h2mux" && pn.multiplex.max_connections == 4 && pn.multiplex.padding, "h2mux round-trip");
            auto const* g = desktop::find_group(*parsed, "ext-grp");
            check(g && g->interrupt_exist_connections && g->static_members.size() == 1, "GroupItem interrupt_exist_connections round-trip");
            auto const& rs = parsed->routing_schemes.front();
            check(!rs.rules.empty() && rs.rules.back().tls_fragment && rs.rules.back().target == "ext-grp", "RoutingRule v2 round-trip");
            check(parsed->dns.simple.remote_detour_target == "ext-grp", "DNS remote_detour_target round-trip");
            check(parsed->raw_configs.size() == 1 && parsed->raw_configs[0].override_dns, "RawConfigItem round-trip");
        }
    }

    if (g_failures > 0) {
        std::cerr << g_failures << " test failure(s).\n";
        return 1;
    }
    std::cout << "ALL DESKTOP HTTP CONTROL & WORKSPACE TESTS PASSED\n";
    return 0;
}
