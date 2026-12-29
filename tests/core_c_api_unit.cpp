#include "../include/nexus/core_c_api.h"
#include "../include/nexus/protocol_plugin.h"

#include <cerrno>
#include <csignal>
#include <fcntl.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

import std;
import platform.socket_options;
import platform.tun_bridge;

template <class T>
inline auto require(T const& cond, std::source_location loc = std::source_location::current()) -> void {
    if (!static_cast<bool>(cond)) { std::cerr << "FAIL " << loc.file_name() << ":" << loc.line() << "\n"; std::exit(1); }
}

namespace {
    std::atomic<bool> g_sigint_called{false};
    extern "C" void custom_sigint_handler(int) {
        g_sigint_called.store(true, std::memory_order_relaxed);
    }

    auto make_temp_dir(std::string_view tag) -> std::filesystem::path {
        auto dir = std::filesystem::temp_directory_path() /
            (std::string(tag) + "-" + std::to_string(::getpid()));
        std::error_code ec;
        std::filesystem::remove_all(dir, ec);
        std::filesystem::create_directories(dir, ec);
        return dir;
    }

    auto pick_free_port() -> std::uint16_t {
        int fd = ::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
        if (fd < 0) return 18943;
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        std::uint16_t port = 18943;
        if (::bind(fd, reinterpret_cast<sockaddr const*>(&addr), sizeof(addr)) == 0) {
            socklen_t len = sizeof(addr);
            if (::getsockname(fd, reinterpret_cast<sockaddr*>(&addr), &len) == 0)
                port = ntohs(addr.sin_port);
        }
        ::close(fd);
        return port ? port : 18943;
    }

    auto test_directory_flag_and_signals(std::filesystem::path const& dir) -> void {
        auto cfg_path = dir / "sub.kdl";
        auto port = pick_free_port();
        {
            std::ofstream out(cfg_path, std::ios::binary | std::ios::trunc);
            out << ""
                << "inbounds { inbound \"s\" type=\"socks5\" { listen host=\"127.0.0.1\" port=" << port << "; authentication \"none\"; }; }\n"
                << "outbounds { outbound \"direct\" type=\"direct\"; }\n"
                << "routing { final \"direct\"; }\n";
        }
        auto prev = std::signal(SIGINT, custom_sigint_handler);

        std::string a0 = "run", a1 = "--config", a2 = cfg_path.filename().string(), a3 = "-D", a4 = dir.string();
        std::string pos_port = std::to_string(port);
        char* const legacy_pos_argv[] = {a0.data(), pos_port.data(), nullptr};
        require(nexus_core_run_args(2, legacy_pos_argv) == 2);
        char* const missing_dir_argv[] = {a0.data(), a1.data(), a2.data(), a3.data(), nullptr};
        require(nexus_core_run_args(4, missing_dir_argv) == 2);

        char* const argv[] = {a0.data(), a1.data(), a2.data(), a3.data(), a4.data()};
        bool saw_live_health = false;
        auto inspect = +[](void* ctx) {
            require(nexus_core_is_running() == 1);
            auto& observed = *static_cast<bool*>(ctx);
            require(!observed);
            char live_json[512]{};
            size_t live_len = 0;
            require(nexus_core_runtime_info_json(live_json, sizeof(live_json), &live_len) == 0);
            std::string_view sv(live_json, live_len);
            require(sv.contains("\"running\":true"));
            require(sv.contains("\"listeners\":{\"state\":\"running\",\"healthy\":true,\"count\":1}"));
            require(sv.contains("\"dns\":{\"state\":\"disabled\",\"healthy\":true}"));
            require(sv.contains("\"tun\":{\"state\":\"disabled\",\"healthy\":true}"));
            require(sv.contains("\"restart_required\":false"));
            observed = true;
            nexus_core_request_stop();
        };
        require(nexus_core_run_args_with_ready(4, missing_dir_argv, inspect, &saw_live_health) == 2);
        require(!saw_live_health);
        require(nexus_core_run_args_with_ready(5, argv, inspect, &saw_live_health) == 0);
        require(saw_live_health);
        {
            char after_json[512]{};
            size_t after_len = 0;
            require(nexus_core_runtime_info_json(after_json, sizeof(after_json), &after_len) == 0);
            std::string_view sv(after_json, after_len);
            require(sv.contains("\"running\":false") && sv.contains("\"listeners\":{\"state\":\"stopped\",\"healthy\":true,\"count\":0}"));
        }

        require(std::signal(SIGINT, prev) == custom_sigint_handler);
        require(!g_sigint_called.load(std::memory_order_relaxed));

        // Concurrent start + stop race stress (no lost stop signal).
        for (int i = 0; i < 12; ++i) {
            std::latch ready(1);
            std::jthread t([&] {
                auto signal = +[](void* ctx) { static_cast<std::latch*>(ctx)->count_down(); };
                require(nexus_core_run_args_with_ready(5, argv, signal, &ready) == 0);
            });
            ready.wait();
            nexus_core_request_stop();
            t.join();
        }
        require(nexus_core_is_running() == 0);
    }

    auto test_callback_drain_barriers_and_fd_adopt() -> void {
        struct BridgeCtx {
            std::latch entered{1};
            std::atomic<bool> finished{false};
        } bctx;
        auto slow_out = +[](unsigned char const*, size_t, void* p) {
            auto* c = static_cast<BridgeCtx*>(p);
            c->entered.count_down();
            while (platform::global_tun_bridge()) std::this_thread::yield();
            c->finished.store(true, std::memory_order_release);
        };
        require(nexus_core_tun_bridge_enable(1, 1500, slow_out, &bctx) == 0);
        auto br = platform::global_tun_bridge();
        require(br != nullptr);
        std::uint8_t pkt[20]{0x45};
        std::jthread writer([&] { (void)br->write_packet(pkt); });
        bctx.entered.wait();
        require(nexus_core_tun_bridge_enable(0, 0, nullptr, nullptr) == 0);
        require(bctx.finished.load(std::memory_order_acquire));
        writer.join();
        br.reset();

        struct ProtCtx {
            std::latch entered{1};
            std::atomic<bool> finished{false};
        } pctx;
        auto slow_prot = +[](int, void* p) -> int {
            auto* c = static_cast<ProtCtx*>(p);
            c->entered.count_down();
            while (platform::has_protect_fd_callback()) std::this_thread::yield();
            c->finished.store(true, std::memory_order_release);
            return 0;
        };
        nexus_core_set_protect_fd_callback(slow_prot, &pctx);
        std::jthread invoker([] { (void)platform::invoke_protect_fd(1); });
        pctx.entered.wait();
        nexus_core_set_protect_fd_callback(nullptr, nullptr);
        require(pctx.finished.load(std::memory_order_acquire));
        invoker.join();

        int fds[2]{-1, -1};
        require(::pipe(fds) == 0);
        nexus_core_set_tun_fd(fds[0], 1, 1);
        nexus_core_set_tun_fd(-1, 0, 0);
        require(::fcntl(fds[0], F_GETFD) == -1 && errno == EBADF);
        ::close(fds[1]);
    }
}

int main() {
    static int instance;
    static const nx_protocol_v3 local{
        .version = NX_PROTOCOL_ABI, .size = sizeof(nx_protocol_v3), .capabilities = NX_INBOUND,
        .configure = [](nx_host_v1 const*, uint32_t, char const*, size_t) -> void* { return &instance; },
        .release = [](void*) { ++instance; },
        .open = [](void const*) -> void* { return &instance; },
        .close = [](void*) {},
        .handshake = [](void*, nx_destination*, uint8_t*, size_t, size_t, size_t*) { return -1; },
    };
    require(nexus_core_register_protocol("local", &local) == 0);
    require(nexus_core_register_protocol("local", &local) != 0);
    require(nexus_core_register_protocol("bad/path", &local) != 0);
    auto builtin_dir = make_temp_dir("nexus-static-plugin");
    auto builtin = builtin_dir / "local.kdl";
    std::ofstream(builtin) << R"(libraries { library "demo" builtin="local"; }
inbounds { plugin "in" { listen host="127.0.0.1" port=1080; library "demo"; }; }
outbounds { direct; }
routing { final "direct"; }
)";
    require(nexus_core_check_config(builtin.c_str()) == 0 && instance > 0);
    std::filesystem::remove_all(builtin_dir);
    require(nexus_core_version() != nullptr);
    require(nexus_core_is_running() == 0);
    nexus_core_request_reload();
    nexus_core_request_stop();
    require(nexus_core_check_config(nullptr) != 0);
    require(nexus_core_check_config("") != 0);
    require(nexus_core_run_args(0, nullptr) != 0);
    require(nexus_core_is_running() == 0);

    auto dummy_protect = +[](int fd, void* ctx) -> int {
        if (ctx) *static_cast<int*>(ctx) = fd;
        return 0;
    };
    int seen_fd = -1;
    nexus_core_set_protect_fd_callback(dummy_protect, &seen_fd);
    nexus_core_set_protect_fd_callback(nullptr, nullptr);
    nexus_core_set_tun_fd(7, 0, 1);
    nexus_core_set_tun_fd(-1, 0, 0);

    require(nexus_core_tun_bridge_enable(1, 1500, nullptr, nullptr) == 0);
    const unsigned char fake_pkt[] = {0x45, 0x00, 0x00, 0x14, 0, 0, 0, 0, 64, 17, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2};
    require(nexus_core_tun_bridge_inject(fake_pkt, sizeof(fake_pkt)) == 0);
    unsigned char out_buf[64]{};
    size_t out_len = 99;
    require(nexus_core_tun_bridge_pop_outbound(out_buf, sizeof(out_buf), &out_len) == 1);
    require(out_len == 0);
    require(nexus_core_tun_bridge_enable(0, 0, nullptr, nullptr) == 0);
    require(nexus_core_tun_bridge_inject(fake_pkt, sizeof(fake_pkt)) != 0);

    require(nexus_core_build_features() != nullptr);
    char err_buf[256]{};
    const char* ok_kdl = "inbounds { inbound \"s\" type=\"socks5\" { listen host=\"127.0.0.1\" port=1080; authentication \"none\"; }; }\noutbounds { outbound \"direct\" type=\"direct\"; }\nrouting { final \"direct\"; }\n";
    require(nexus_core_check_config_text(ok_kdl, err_buf, sizeof(err_buf)) == 0);
    require(nexus_core_check_config_text("bad {", err_buf, sizeof(err_buf)) != 0);

    size_t conv_len = 0;
    const char* uri = "ss://MjAyMi1ibGFrZTMtYWVzLTEyOC1nY206QVFJREJBVUdCd2dKQ2dzTURRNFBFQT09@198.51.100.3:8388#node1\n";
    require(nexus_core_convert_config("uri", uri, nullptr, 0, &conv_len, err_buf, sizeof(err_buf)) == -4);
    require(conv_len > 16 && conv_len < 4096);
    char conv_buf[4096]{};
    require(nexus_core_convert_config("uri", uri, conv_buf, sizeof(conv_buf), &conv_len, err_buf, sizeof(err_buf)) == 0);
    require(nexus_core_check_config_text(conv_buf, err_buf, sizeof(err_buf)) == 0);

    char info_json[512]{};
    size_t info_len = 0;
    require(nexus_core_runtime_info_json(info_json, sizeof(info_json), &info_len) == 0 && info_len > 20 && info_len < sizeof(info_json));
    {
        std::string_view sv(info_json, info_len);
        if (auto* b = std::getenv("NEXUS_IO_BACKEND"); b && std::string_view(b) == "epoll")
            require(sv.contains("\"backend\":\"epoll\""));
        else
            require(sv.contains("\"backend\":\"io_uring\"") || sv.contains("\"backend\":\"epoll\"") ||
                   sv.contains("\"backend\":\"kqueue\"") || sv.contains("\"backend\":\"iocp\""));
        require(sv.contains("\"restart_required\":false"));
        require(sv.contains("\"restart_reasons\":[]"));
        require(sv.contains("\"components\":{\"listeners\":{\"state\":\"stopped\",\"healthy\":true,\"count\":0},"));
        require(sv.contains("\"dns\":{\"state\":\"disabled\",\"healthy\":true},\"tun\":{\"state\":\"disabled\",\"healthy\":true}}"));
    }

    auto tmp_dir = make_temp_dir("nexus-capi");
    {
        auto ws_sec = tmp_dir / "ws-secrets";
        const char* ws_json = R"json({
            "schema_version": 2,
            "outbounds": [
                {"id": "ob_n1", "tag": "ob_n1", "name": "HK-1", "kind": "protocol", "node": {
                    "protocol": "vless", "server": "edge.example.test", "port": 443,
                    "password": "11111111-2222-3333-4444-555555555555",
                    "tls": {"enabled": true, "sni": "edge.example.test"}
                }}
            ],
            "groups": [
                {"id": "grp_proxy", "tag": "proxy", "name": "Proxy", "mode": "selector",
                 "filters": [{"subscription_id": "*"}]}
            ],
            "routing_schemes": [{"id": "rs1", "name": "Default", "default_target": "grp_proxy"}],
            "active_routing_scheme_id": "rs1"
        })json";
        const char* host_json = R"json({
            "schema_version": 2, "platform": "desktop-linux",
            "inbounds": [{"tag": "mixed-in", "type": "mixed", "listen": "127.0.0.1:7890"}]
        })json";
        require(nexus_core_compose_workspace(nullptr, host_json, ws_sec.c_str(), "ob_n1", nullptr, 0, nullptr, err_buf, sizeof(err_buf)) == -1);
        size_t comp_len = 0;
        require(nexus_core_compose_workspace(ws_json, host_json, ws_sec.c_str(), "ob_n1", nullptr, 0, &comp_len, err_buf, sizeof(err_buf)) == -4);
        require(comp_len > 64);
        std::string comp_buf(comp_len + 1, '\0');
        require(nexus_core_compose_workspace(ws_json, host_json, ws_sec.c_str(), "ob_n1", comp_buf.data(), comp_buf.size(), &comp_len, err_buf, sizeof(err_buf)) == 0);
        require(comp_buf.find("\"ok\":true") != std::string::npos);
        require(comp_buf.find("\"selector_tag\":\"proxy\"") != std::string::npos);
        // Fail-closed broken detour_target returns -2 with structured errors[] and cleans up secrets
        auto fail_sec = tmp_dir / "ws-fail-secrets";
        const char* bad_ws = R"json({
            "schema_version": 2,
            "outbounds": [
                {"id": "ob_n1", "tag": "ob_n1", "name": "Hop1", "kind": "protocol", "node": {
                    "protocol": "trojan", "server": "198.51.100.1", "port": 443, "password": "pw",
                    "tls": {"enabled": true, "sni": "h1.test"}
                }},
                {"id": "ob_c1", "tag": "ob_c1", "name": "BrokenDetour", "kind": "protocol", "detour_target": "ob_missing", "node": {
                    "protocol": "trojan", "server": "198.51.100.2", "port": 443, "password": "pw",
                    "tls": {"enabled": true, "sni": "h2.test"}
                }}
            ]
        })json";
        size_t bad_len = 0;
        require(nexus_core_compose_workspace(bad_ws, host_json, fail_sec.c_str(), "ob_c1", nullptr, 0, &bad_len, err_buf, sizeof(err_buf)) == -4);
        std::string bad_buf(bad_len + 1, '\0');
        require(nexus_core_compose_workspace(bad_ws, host_json, fail_sec.c_str(), "ob_c1", bad_buf.data(), bad_buf.size(), &bad_len, err_buf, sizeof(err_buf)) == -2);
        require(bad_buf.find("\"ok\":false") != std::string::npos && bad_buf.find("detour_target") != std::string::npos);
        require(!std::filesystem::exists(fail_sec) || std::filesystem::is_empty(fail_sec));

        // Workspace share & sync C APIs: export-share / import-share / seal-sync / open-sync
        require(nexus_core_workspace_export_share(nullptr, "ob_n1", nullptr, 0, nullptr, err_buf, sizeof(err_buf)) == -1);
        size_t exp_len = 0;
        require(nexus_core_workspace_export_share(ws_json, "ob_n1", nullptr, 0, &exp_len, err_buf, sizeof(err_buf)) == -4);
        std::string exp_buf(exp_len + 1, '\0');
        require(nexus_core_workspace_export_share(ws_json, "ob_n1", exp_buf.data(), exp_buf.size(), &exp_len, err_buf, sizeof(err_buf)) == 0);
        auto uri_pos = exp_buf.find("nexus://share/v1/");
        require(uri_pos != std::string::npos);
        auto uri_end = exp_buf.find('"', uri_pos);
        std::string share_uri = exp_buf.substr(uri_pos, uri_end - uri_pos);

        size_t imp_len = 0;
        require(nexus_core_workspace_import_share(ws_json, share_uri.c_str(), nullptr, nullptr, 0, &imp_len, err_buf, sizeof(err_buf)) == -4);
        std::string imp_buf(imp_len + 1, '\0');
        require(nexus_core_workspace_import_share(ws_json, share_uri.c_str(), nullptr, imp_buf.data(), imp_buf.size(), &imp_len, err_buf, sizeof(err_buf)) == 0);
        require(imp_buf.find("\"ok\":true") != std::string::npos && imp_buf.find("ob_") != std::string::npos);
        // Oversized >256 KiB share URI must fail cleanly with -2
        std::string big_uri = "nexus://share/v1/" + std::string(360000, 'A');
        size_t big_len = 0;
        require(nexus_core_workspace_import_share(ws_json, big_uri.c_str(), nullptr, nullptr, 0, &big_len, err_buf, sizeof(err_buf)) == -4);
        std::string big_buf(big_len + 1, '\0');
        require(nexus_core_workspace_import_share(ws_json, big_uri.c_str(), nullptr, big_buf.data(), big_buf.size(), &big_len, err_buf, sizeof(err_buf)) == -2);
        require(big_buf.find("\"ok\":false") != std::string::npos);

        require(nexus_core_workspace_seal_sync_v2(ws_json, nullptr, "unit", nullptr, nullptr, 0, nullptr, err_buf, sizeof(err_buf)) == -1);
        size_t seal_len = 0;
        require(nexus_core_workspace_seal_sync_v2(ws_json, "correct-horse-battery", "unit-box", nullptr, nullptr, 0, &seal_len, err_buf, sizeof(err_buf)) == -4);
        std::string seal_buf(seal_len + 1, '\0');
        require(nexus_core_workspace_seal_sync_v2(ws_json, "correct-horse-battery", "unit-box", nullptr, seal_buf.data(), seal_buf.size(), &seal_len, err_buf, sizeof(err_buf)) == 0);
        require(seal_buf.find("\"ok\":true") != std::string::npos && seal_buf.find("nexus-sync-v1") != std::string::npos);
        // Extract unescaped envelope_json from seal result via a simple raw-envelope round-trip check
        auto ek = seal_buf.find("\"envelope_json\":\"");
        require(ek != std::string::npos);
        std::string env_json;
        for (std::size_t i = ek + 17; i < seal_buf.size() && seal_buf[i] != '"'; ++i) {
            if (seal_buf[i] == '\\' && i + 1 < seal_buf.size()) { env_json.push_back(seal_buf[++i]); }
            else env_json.push_back(seal_buf[i]);
        }
        size_t open_len = 0;
        require(nexus_core_workspace_open_sync_v2(env_json.c_str(), "correct-horse-battery", nullptr, nullptr, 0, &open_len, err_buf, sizeof(err_buf)) == -4);
        std::string open_buf(open_len + 1, '\0');
        require(nexus_core_workspace_open_sync_v2(env_json.c_str(), "correct-horse-battery", nullptr, open_buf.data(), open_buf.size(), &open_len, err_buf, sizeof(err_buf)) == 0);
        require(open_buf.find("\"ok\":true") != std::string::npos && open_buf.find("unit-box") != std::string::npos);
        size_t bad_open_len = 0;
        require(nexus_core_workspace_open_sync_v2(env_json.c_str(), "wrong-pass", nullptr, nullptr, 0, &bad_open_len, err_buf, sizeof(err_buf)) == -4);
        std::string bad_open_buf(bad_open_len + 1, '\0');
        require(nexus_core_workspace_open_sync_v2(env_json.c_str(), "wrong-pass", nullptr, bad_open_buf.data(), bad_open_buf.size(), &bad_open_len, err_buf, sizeof(err_buf)) == -2);
        require(bad_open_buf.find("\"ok\":false") != std::string::npos);

        // Managed custom_kdl secret bundling via non-null secrets_dir across seal_sync_v2 -> open_sync_v2
        {
            auto sec_src = make_temp_dir("nexus-capi-sec-src");
            auto sec_dst = make_temp_dir("nexus-capi-sec-dst");
            std::filesystem::permissions(sec_src, std::filesystem::perms::owner_all, std::filesystem::perm_options::replace);
            std::filesystem::permissions(sec_dst, std::filesystem::perms::owner_all, std::filesystem::perm_options::replace);
            auto ca_path = sec_src / "capi-secret-ca.pem";
            {
                std::ofstream out(ca_path, std::ios::binary | std::ios::trunc);
                out << "-----BEGIN CERTIFICATE-----\nCAPI_SECRET\n-----END CERTIFICATE-----\n";
            }
            std::filesystem::permissions(ca_path, std::filesystem::perms::owner_read | std::filesystem::perms::owner_write);
            std::string ws_sec_json = std::string(R"json({"schema_version":2,"revision":7,"outbounds":[{"id":"ob_c1","tag":"ob_c1","name":"Custom","kind":"custom_kdl","custom_kdl":"outbound \"ob_c1\" type=\"vless\" { server host=\"198.51.100.1\" port=443; uuid-file \")json")
                + ca_path.generic_string()
                + R"json(\"; tls { server-name \"edge.example\"; }; }"}]})json";
            size_t s_need = 0;
            require(nexus_core_workspace_seal_sync_v2(ws_sec_json.c_str(), "correct-horse-battery", "sec-box", sec_src.string().c_str(), nullptr, 0, &s_need, err_buf, sizeof(err_buf)) == -4);
            std::string s_out(s_need + 1, '\0');
            require(nexus_core_workspace_seal_sync_v2(ws_sec_json.c_str(), "correct-horse-battery", "sec-box", sec_src.string().c_str(), s_out.data(), s_out.size(), &s_need, err_buf, sizeof(err_buf)) == 0);
            auto sek = s_out.find("\"envelope_json\":\"");
            require(sek != std::string::npos);
            std::string s_env;
            for (std::size_t i = sek + 17; i < s_out.size() && s_out[i] != '"'; ++i) {
                if (s_out[i] == '\\' && i + 1 < s_out.size()) s_env.push_back(s_out[++i]);
                else s_env.push_back(s_out[i]);
            }
            size_t o_need = 0;
            require(nexus_core_workspace_open_sync_v2(s_env.c_str(), "correct-horse-battery", sec_dst.string().c_str(), nullptr, 0, &o_need, err_buf, sizeof(err_buf)) == -4);
            require(std::filesystem::is_empty(sec_dst) || !std::filesystem::exists(sec_dst));
            std::string o_out(o_need + 1, '\0');
            require(nexus_core_workspace_open_sync_v2(s_env.c_str(), "correct-horse-battery", sec_dst.string().c_str(), o_out.data(), o_out.size(), &o_need, err_buf, sizeof(err_buf)) == 0);
            require(o_out.find("\"ok\":true") != std::string::npos && o_out.find("sec-") != std::string::npos);
            bool found_restored_pem = false;
            for (auto const& ent : std::filesystem::directory_iterator(sec_dst)) {
                auto const fn = ent.path().filename().string();
                if (ent.is_regular_file() && fn.starts_with("sec-") && fn.ends_with(".pem")) found_restored_pem = true;
            }
            require(found_restored_pem);
            std::error_code ec;
            std::filesystem::remove_all(sec_src, ec);
            std::filesystem::remove_all(sec_dst, ec);
        }

        // Workspace v2 C APIs: compose v2 (nullptr active + diagnostics), upgrade, refresh_subscription, compose_raw_kdl_override
        auto call_json = [](auto fn, std::string& out) -> int {
            size_t need = 0;
            int rc = fn(nullptr, 0, &need);
            require(rc == -4 && need > 2);
            out.assign(need + 1, '\0');
            return fn(out.data(), out.size(), &need);
        };
        const char* ws_v2_json = R"json({
            "schema_version": 2,
            "active_config_mode": "workspace",
            "active_routing_scheme_id": "rs_def",
            "subscriptions": [{"id": "sub1", "name": "DemoSub", "kind": "node_list"}],
            "outbounds": [
                {"id": "ob_hk1", "tag": "ob_hk1", "name": "HK-1", "subscription_id": "sub1", "kind": "protocol", "node": {
                    "protocol": "vless", "server": "edge.example.test", "port": 443,
                    "password": "11111111-2222-3333-4444-555555555555",
                    "tls": {"enabled": true, "sni": "edge.example.test"}
                }}
            ],
            "groups": [
                {"id": "grp_proxy", "tag": "proxy", "name": "Proxy", "mode": "selector",
                 "filters": [{"subscription_id": "*"}]},
                {"id": "grp_empty", "tag": "grp_empty", "name": "Empty", "mode": "selector",
                 "filters": [{"subscription_id": "sub_none"}]}
            ],
            "routing_schemes": [{"id": "rs_def", "name": "Default", "default_target": "grp_proxy"}],
            "dns": {"mode": "simple", "simple": {"direct_dns": ["223.5.5.5"], "remote_dns": ["https://1.1.1.1/dns-query"]}}
        })json";
        auto v2_sec = tmp_dir / "ws-v2-secrets";
        std::string v2_comp;
        require(call_json([&](char* b, size_t c, size_t* l) {
            return nexus_core_compose_workspace(ws_v2_json, host_json, v2_sec.c_str(), nullptr, b, c, l, err_buf, sizeof(err_buf));
        }, v2_comp) == 0);
        require(v2_comp.contains("\"ok\":true") && v2_comp.contains("\"selector_tag\":\"proxy\""));
        require(v2_comp.contains("\"diagnostics\":[") && v2_comp.contains("\"code\":\"empty_group\"") && v2_comp.contains("grp_empty"));

        // Non-v2 workspace JSON is rejected cleanly
        std::string v1_rej;
        require(call_json([&](char* b, size_t c, size_t* l) {
            return nexus_core_compose_workspace(R"({"schema_version":1,"profiles":[]})", host_json, v2_sec.c_str(), nullptr, b, c, l, err_buf, sizeof(err_buf));
        }, v1_rej) == -2);
        require(v1_rej.contains("\"ok\":false") && v1_rej.contains("schema_version"));

        const char* refresh_uris =
            "vless://11111111-2222-3333-4444-555555555555@edge.example.test:443?security=tls&sni=edge.example.test#HK-1-Renamed\n"
            "ss://MjAyMi1ibGFrZTMtYWVzLTEyOC1nY206QVFJREJBVUdCd2dKQ2dzTURRNFBFQT09@198.51.100.9:8388#SG-New\n";
        require(nexus_core_workspace_refresh_subscription(nullptr, "sub1", refresh_uris, "uri", 1700000000000LL, nullptr, 0, nullptr, err_buf, sizeof(err_buf)) == -1);
        require(nexus_core_workspace_refresh_subscription(ws_v2_json, "sub1", refresh_uris, "nope", 1700000000000LL, nullptr, 0, nullptr, err_buf, sizeof(err_buf)) == -1);
        std::string ref_buf, bad_ref_buf;
        require(call_json([&](char* b, size_t c, size_t* l) {
            return nexus_core_workspace_refresh_subscription(ws_v2_json, "sub1", refresh_uris, "uri", 1700000000000LL, b, c, l, err_buf, sizeof(err_buf));
        }, ref_buf) == 0);
        require(ref_buf.contains("\"ok\":true") && ref_buf.contains("\"matched_nodes\":1") && ref_buf.contains("\"added_nodes\":1"));
        require(ref_buf.contains("ob_hk1") && ref_buf.contains("1700000000000"));
        require(call_json([&](char* b, size_t c, size_t* l) {
            return nexus_core_workspace_refresh_subscription(ws_v2_json, "sub_missing", refresh_uris, "auto", 0, b, c, l, err_buf, sizeof(err_buf));
        }, bad_ref_buf) == -2);
        require(bad_ref_buf.contains("\"ok\":false"));

        const char* raw_ok_kdl = "inbounds { inbound \"old\" type=\"socks5\" { listen host=\"127.0.0.1\" port=1080; authentication \"none\"; }; }\noutbounds { outbound \"direct\" type=\"direct\"; }\nrouting { final \"direct\"; }\n";
        const char* raw_bad_kdl = "inbounds { inbound \"old\" type=\"socks5\" { listen host=\"127.0.0.1\" port=1080; authentication \"none\"; }; }\noutbounds { outbound \"direct\" type=\"direct\"; outbound \"p\" type=\"trojan\" { server \"198.51.100.1\" port=443; password-file \"/etc/passwd\"; tls { sni \"a.test\"; }; }; }\nrouting { final \"direct\"; }\n";
        require(nexus_core_compose_raw_kdl_override(nullptr, host_json, nullptr, nullptr, 1, 0, nullptr, 0, nullptr, err_buf, sizeof(err_buf)) == -1);
        std::string raw_buf, raw_dns_buf, raw_sbx_buf, raw_auth_ok, raw_auth_fail;
        require(call_json([&](char* b, size_t c, size_t* l) {
            return nexus_core_compose_raw_kdl_override(raw_ok_kdl, host_json, v2_sec.c_str(), nullptr, 1, 0, b, c, l, err_buf, sizeof(err_buf));
        }, raw_buf) == 0);
        require(raw_buf.contains("\"ok\":true") && raw_buf.contains("7890"));
        require(call_json([&](char* b, size_t c, size_t* l) {
            return nexus_core_compose_raw_kdl_override(raw_ok_kdl, host_json, v2_sec.c_str(), ws_v2_json, 1, 1, b, c, l, err_buf, sizeof(err_buf));
        }, raw_dns_buf) == 0);
        require(raw_dns_buf.contains("\"ok\":true") && raw_dns_buf.contains("dns"));
        require(call_json([&](char* b, size_t c, size_t* l) {
            return nexus_core_compose_raw_kdl_override(raw_bad_kdl, host_json, v2_sec.c_str(), nullptr, 1, 0, b, c, l, err_buf, sizeof(err_buf));
        }, raw_sbx_buf) == -2);
        require(raw_sbx_buf.contains("\"ok\":false") && raw_sbx_buf.contains("sandbox"));
        const char* auth_host_json = R"json({
            "schema_version": 2, "platform": "desktop-linux",
            "inbounds": [{"tag": "lan-in", "type": "mixed", "listen": "127.0.0.1:7891", "allow_lan": true, "username": "alice", "password": "secret-lan-password"}]
        })json";
        auto raw_sec = tmp_dir / "raw-kdl-secrets";
        require(call_json([&](char* b, size_t c, size_t* l) {
            return nexus_core_compose_raw_kdl_override(raw_ok_kdl, auth_host_json, nullptr, nullptr, 1, 0, b, c, l, err_buf, sizeof(err_buf));
        }, raw_auth_fail) == -2);
        require(raw_auth_fail.contains("\"ok\":false") && raw_auth_fail.contains("secrets_dir"));
        require(call_json([&](char* b, size_t c, size_t* l) {
            return nexus_core_compose_raw_kdl_override(raw_ok_kdl, auth_host_json, raw_sec.c_str(), nullptr, 1, 0, b, c, l, err_buf, sizeof(err_buf));
        }, raw_auth_ok) == 0);
        require(raw_auth_ok.contains("\"ok\":true") && raw_auth_ok.contains("in-pass-") && !raw_auth_ok.contains("/etc/nexus/secrets/"));
        require(std::filesystem::exists(raw_sec) && !std::filesystem::is_empty(raw_sec));
    }
    test_directory_flag_and_signals(tmp_dir);
    test_callback_drain_barriers_and_fd_adopt();
    std::error_code ec;
    std::filesystem::remove_all(tmp_dir, ec);
    return 0;
}
