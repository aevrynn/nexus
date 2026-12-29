#include "../../../include/nexus/core_c_api.h"

import std;
import corosio;
import utility;
import cli.proxy_run;
import relay.plugin;
import cli.route_files;
import platform.platform_defaults;
import platform.socket_options;
import platform.tun_bridge;
import platform.system_proxy;

auto nexus_run_embedded(int argc, char** argv, void (*ready)(void*), void* ctx) -> int;
auto nexus_check(int argc, char** argv) -> int;

namespace {
    std::mutex g_lifecycle_mu;
    std::atomic<bool> g_core_running{false};

    auto feature_list_literal() -> char const* {
        static std::string const features = [] {
            std::vector<std::string_view> f;
#ifdef NEXUS_ENABLE_IO_URING
            f.push_back("io-uring");
#endif
#ifdef NEXUS_ENABLE_KTLS
            f.push_back("ktls");
#endif
#ifdef NEXUS_ENABLE_TUN
            f.push_back("tun-inbound");
#endif
#ifdef NEXUS_ENABLE_FAKEIP
            f.push_back("dns-fakeip");
#endif
#ifdef NEXUS_DNS_RESPONSE
            f.push_back("dns-response");
#endif
#ifdef NEXUS_ENABLE_CONTROL_HTTP
            f.push_back("control-http");
#endif
#ifdef NEXUS_ENABLE_OPENVPN
            f.push_back("openvpn");
#endif
#ifdef MCPP_FEATURE_SNELL
            f.push_back("snell");
#endif
#ifdef NEXUS_ENABLE_OPENCONNECT
            f.push_back("openconnect");
#endif
            std::string out;
            for (std::size_t i = 0; i < f.size(); ++i) {
                if (i) out.push_back(',');
                out += f[i];
            }
            return out;
        }();
        return features.c_str();
    }
}

extern "C" {
    int nexus_core_register_protocol(const char* name, const nx_protocol_v3* descriptor) {
        if (!name || !descriptor) return 2;
        try {
            std::lock_guard lock(g_lifecycle_mu);
            if (g_core_running.load(std::memory_order_acquire)) return 1;
            return relay::plugin::register_builtin(name, descriptor) ? 0 : 2;
        } catch (...) { return 1; }
    }

    const char* nexus_core_version(void) {
        return "0.1.0";
    }

    int nexus_core_is_running(void) {
        return g_core_running.load(std::memory_order_acquire) ? 1 : 0;
    }

    void nexus_core_request_stop(void) {
        try {
            std::unique_lock lk(g_lifecycle_mu);
            auto target = cli::run_detail::ProxyRunStop::mark_stopping();
            lk.unlock();
            target.request_stop();
            cli::run_detail::notify_proxy_control_wakeup();
        } catch (...) {}
    }

    void nexus_core_request_reload(void) {
        try {
            std::lock_guard lk(g_lifecycle_mu);
            cli::request_proxy_reload();
        } catch (...) {}
    }

    void nexus_core_request_network_change(void) {
        try {
            std::lock_guard lk(g_lifecycle_mu);
            cli::request_proxy_network_change();
        } catch (...) {}
    }

    int nexus_core_check_config(const char* config_path) {
        try {
            if (!config_path || config_path[0] == '\0') return 2;
            std::string arg0 = "check";
            std::string path = config_path;
            char* argv[] = {arg0.data(), path.data(), nullptr};
            return nexus_check(2, argv);
        } catch (...) {
            return 1;
        }
    }

    int nexus_core_run_args(int argc, char* const* argv) {
        return nexus_core_run_args_with_ready(argc, argv, nullptr, nullptr);
    }

    int nexus_core_run_args_with_ready(int argc, char* const* argv, nexus_core_ready_fn ready, void* ctx) {
        try {
            if (argc <= 0 || !argv) return 2;
            std::vector<std::string> storage;
            storage.reserve(static_cast<std::size_t>(argc));
            std::optional<std::filesystem::path> pending_dir;
            for (int i = 0; i < argc; ++i) {
                if (!argv[i]) return 2;
                std::string_view arg(argv[i]);
                if (arg == "-D" || arg == "--directory") {
                    if (i + 1 >= argc || !argv[i + 1]) return 2;
                    std::error_code ec;
                    auto dir = std::filesystem::canonical(argv[i + 1], ec);
                    if (ec || !std::filesystem::is_directory(dir, ec)) return 2;
                    pending_dir = std::move(dir);
                    ++i;
                    continue;
                }
                storage.emplace_back(arg);
            }
            if (storage.empty()) return 2;
            std::optional<std::filesystem::path> prev_working_dir;
            bool changed_working_dir = false;
            {
                std::lock_guard lk(g_lifecycle_mu);
                if (g_core_running.load(std::memory_order_acquire)) return 1;
                if (pending_dir) {
                    prev_working_dir = route_config::working_directory();
                    route_config::set_working_directory(std::move(*pending_dir));
                    changed_working_dir = true;
                }
                cli::reset_proxy_signals();
                g_core_running.store(true, std::memory_order_release);
            }
            utility::scope_exit reset_flag([&] {
                std::lock_guard lk(g_lifecycle_mu);
                if (changed_working_dir) route_config::restore_working_directory(std::move(prev_working_dir));
                g_core_running.store(false, std::memory_order_release);
            });
            std::vector<char*> mutable_argv;
            mutable_argv.reserve(storage.size() + 1);
            for (auto& item : storage) mutable_argv.push_back(item.data());
            mutable_argv.push_back(nullptr);
            return nexus_run_embedded(static_cast<int>(storage.size()), mutable_argv.data(), ready, ctx);
        } catch (...) {
            return 1;
        }
    }

    void nexus_core_set_protect_fd_callback(nexus_protect_fd_fn cb, void* ctx) {
        try {
            platform::set_protect_fd_callback(cb, ctx);
        } catch (...) {}
    }

    void nexus_core_set_tun_fd(int fd, int adopt, int skip_ioctl) {
        try {
            platform::set_external_tun_fd(fd, adopt != 0, skip_ioctl != 0);
        } catch (...) {}
    }

    int nexus_core_tun_bridge_enable(int enabled, unsigned short mtu,
        nexus_packet_output_fn on_outbound_packet, void* ctx) {
        try {
            if (enabled && mtu != 0 && mtu < 68) return -1;
            auto effective_mtu = static_cast<std::uint16_t>(mtu == 0 ? 1500 : mtu);
            (void)platform::enable_global_tun_bridge(enabled != 0, effective_mtu, on_outbound_packet, ctx);
            return 0;
        } catch (...) {
            return -1;
        }
    }

    int nexus_core_tun_bridge_inject(const unsigned char* packet, size_t len) {
        try {
            if (!packet || len == 0) return -1;
            auto bridge = platform::global_tun_bridge();
            if (!bridge) return -2;
            auto ok = bridge->inject_packet(std::span<std::uint8_t const>(packet, len));
            return ok ? 0 : -3;
        } catch (...) {
            return -1;
        }
    }

    int nexus_core_tun_bridge_pop_outbound(unsigned char* out_buf, size_t capacity, size_t* out_len) {
        try {
            if (out_len) *out_len = 0;
            if ((!out_buf && capacity > 0) || (!out_buf && !out_len)) return -1;
            auto bridge = platform::global_tun_bridge();
            if (!bridge) return -2;
            auto res = bridge->pop_outbound_checked(
                out_buf ? std::span<std::uint8_t>(out_buf, capacity) : std::span<std::uint8_t>{});
            if (res.status == platform::PopOutboundStatus::empty) return 1;
            if (out_len) *out_len = res.size;
            if (res.status == platform::PopOutboundStatus::buffer_too_small) return -4;
            return 0;
        } catch (...) {
            return -1;
        }
    }

    const char* nexus_core_build_features(void) {
        try {
            return feature_list_literal();
        } catch (...) {
            return "";
        }
    }

    int nexus_core_set_system_proxy(int enabled, const char* host,
        unsigned short http_port, unsigned short socks_port, const char* bypass_csv) {
        try {
            if (!enabled) return platform::disable_system_proxy() ? 0 : -1;
            platform::SystemProxyConfig cfg{
                .host = (host && host[0]) ? std::string(host) : std::string("127.0.0.1"),
                .http_port = http_port,
                .socks_port = socks_port,
                .bypass = (bypass_csv && bypass_csv[0]) ? platform::parse_bypass_csv(bypass_csv) : platform::default_bypass_list(),
            };
            return platform::enable_system_proxy(cfg) ? 0 : -1;
        } catch (...) {
            return -1;
        }
    }

    int nexus_core_runtime_info_json(char* out_buf, size_t out_cap, size_t* out_len) {
        try {
            if (out_len) *out_len = 0;
            constexpr std::string_view os = platform::host_os_name();
#if defined(__aarch64__) || defined(_M_ARM64)
            constexpr std::string_view arch = "aarch64";
#elif defined(__x86_64__) || defined(_M_X64)
            constexpr std::string_view arch = "x86_64";
#else
            constexpr std::string_view arch = "unknown";
#endif
            bool const running = g_core_running.load(std::memory_order_acquire);
            auto h = running ? cli::run_detail::read_runtime_health() : cli::run_detail::CoreComponentHealthState{};
            if (!running || !h.active) {
                h.listeners_state = running ? "starting" : "stopped";
                h.listeners_healthy = true;
                h.listeners_count = 0;
                h.dns_state = "disabled";
                h.dns_healthy = true;
                h.tun_state = "disabled";
                h.tun_healthy = true;
                h.restart_required = false;
                h.restart_reasons.clear();
            }
            std::string reasons_json = "[";
            for (std::size_t i = 0; i < h.restart_reasons.size() && i < 4 && reasons_json.size() < 72; ++i) {
                if (i) reasons_json.push_back(',');
                reasons_json.push_back('"');
                reasons_json += h.restart_reasons[i];
                reasons_json.push_back('"');
            }
            reasons_json.push_back(']');
            auto json = std::format(
                "{{\"version\":\"0.1.0\",\"os\":\"{}\",\"arch\":\"{}\",\"backend\":\"{}\",\"running\":{},\"protect_fd\":{},\"tun_bridge\":{},\"features\":\"{}\","
                "\"restart_required\":{},\"restart_reasons\":{},\"components\":{{\"listeners\":{{\"state\":\"{}\",\"healthy\":{},\"count\":{}}},"
                "\"dns\":{{\"state\":\"{}\",\"healthy\":{}}},\"tun\":{{\"state\":\"{}\",\"healthy\":{}}}}}}}",
                os, arch, corosio::runtime_backend_name(), running ? "true" : "false",
                platform::has_protect_fd_callback() ? "true" : "false", platform::global_tun_bridge() ? "true" : "false",
                feature_list_literal(), h.restart_required ? "true" : "false", reasons_json,
                h.listeners_state, h.listeners_healthy ? "true" : "false", h.listeners_count,
                h.dns_state, h.dns_healthy ? "true" : "false", h.tun_state, h.tun_healthy ? "true" : "false");
            if (out_len) *out_len = json.size();
            if (!out_buf || out_cap <= json.size()) return -4;
            std::ranges::copy(json, out_buf);
            out_buf[json.size()] = '\0';
            return 0;
        } catch (...) {
            return -1;
        }
    }
}
