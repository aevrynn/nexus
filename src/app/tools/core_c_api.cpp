#include "../../../include/nexus/core_c_api.h"

import std;
import corosio;
import utility;
import config;
import provider;
import provider.workspace_compose;
import cli.proxy_run;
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

    auto write_c_buf(std::string_view text, char* dst, std::size_t cap) noexcept -> void {
        if (!dst || cap == 0) return;
        auto n = std::min(text.size(), cap - 1);
        std::ranges::copy_n(text.data(), n, dst);
        dst[n] = '\0';
    }

    auto write_json_result(bool ok, std::vector<std::string> const& errors, std::string_view json,
        char* out_buf, size_t out_cap, size_t* out_len, char* err_buf, size_t err_cap) noexcept -> int {
        if (!ok && !errors.empty()) write_c_buf(errors.front(), err_buf, err_cap);
        if (out_len) *out_len = json.size();
        if (!out_buf || out_cap <= json.size()) return -4;
        std::ranges::copy(json, out_buf);
        out_buf[json.size()] = '\0';
        return ok ? 0 : -2;
    }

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
            std::string arg0 = "nexus-check";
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
                    prev_working_dir = cli::working_directory();
                    cli::set_working_directory(std::move(*pending_dir));
                    changed_working_dir = true;
                }
                cli::ensure_http_fetchers_registered();
                cli::reset_proxy_signals();
                g_core_running.store(true, std::memory_order_release);
            }
            utility::scope_exit reset_flag([&] {
                std::lock_guard lk(g_lifecycle_mu);
                if (changed_working_dir) cli::restore_working_directory(std::move(prev_working_dir));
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

    int nexus_core_check_config_text(const char* kdl_text, char* err_buf, size_t err_cap) {
        try {
            write_c_buf({}, err_buf, err_cap);
            if (!kdl_text) {
                write_c_buf("kdl_text must not be null", err_buf, err_cap);
                return 2;
            }
            auto parsed = config::parse_kdl(kdl_text);
            if (!parsed) {
                write_c_buf(parsed.error(), err_buf, err_cap);
                return 1;
            }
            return 0;
        } catch (...) {
            write_c_buf("internal error", err_buf, err_cap);
            return 1;
        }
    }

    int nexus_core_convert_config(const char* format, const char* input_text,
        char* out_buf, size_t out_cap, size_t* out_len, char* err_buf, size_t err_cap) {
        try {
            if (out_len) *out_len = 0;
            write_c_buf({}, err_buf, err_cap);
            if (!input_text) {
                write_c_buf("input_text must not be null", err_buf, err_cap);
                return -1;
            }
            auto parsed_fmt = provider::parse_format(format ? std::string_view(format) : std::string_view{}, true);
            if (!parsed_fmt) {
                write_c_buf("unsupported config format", err_buf, err_cap);
                return -1;
            }
            provider::ConvertOptions opts{.format = *parsed_fmt};
            auto res = provider::convert_config_to_kdl(input_text, opts);
            if (!res) {
                write_c_buf(res.error(), err_buf, err_cap);
                return -2;
            }
            auto const& kdl = res->first;
            if (out_len) *out_len = kdl.size();
            if (!out_buf || out_cap <= kdl.size()) return -4;
            std::ranges::copy(kdl, out_buf);
            out_buf[kdl.size()] = '\0';
            return 0;
        } catch (...) {
            write_c_buf("internal error", err_buf, err_cap);
            return -2;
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

    int nexus_core_compose_workspace(const char* workspace_json, const char* host_json,
        const char* secrets_dir, const char* active_profile_id,
        char* out_buf, size_t out_cap, size_t* out_len, char* err_buf, size_t err_cap) {
        try {
            if (out_len) *out_len = 0;
            write_c_buf({}, err_buf, err_cap);
            if (!workspace_json || !host_json) { write_c_buf("workspace_json and host_json must not be null", err_buf, err_cap); return -1; }
            provider::WorkspaceComposeOptions opts{
                .secrets_dir = secrets_dir ? std::string(secrets_dir) : std::string{},
                .active_profile_id = active_profile_id ? std::string(active_profile_id) : std::string{},
            };
            auto res = provider::compose_workspace(workspace_json, host_json, opts);
            return write_json_result(res.ok, res.errors, provider::serialize_compose_result_json(res),
                out_buf, out_cap, out_len, err_buf, err_cap);
        } catch (...) { write_c_buf("internal error", err_buf, err_cap); return -2; }
    }

    int nexus_core_workspace_refresh_subscription(const char* workspace_json, const char* subscription_id,
        const char* payload_text, const char* format, long long now_ms,
        char* out_buf, size_t out_cap, size_t* out_len, char* err_buf, size_t err_cap) {
        try {
            if (out_len) *out_len = 0;
            write_c_buf({}, err_buf, err_cap);
            if (!workspace_json || !subscription_id || !payload_text) {
                write_c_buf("workspace_json, subscription_id, and payload_text must not be null", err_buf, err_cap);
                return -1;
            }
            auto parsed_fmt = provider::parse_format(format ? std::string_view(format) : std::string_view{}, true);
            if (!parsed_fmt) { write_c_buf("unsupported config format", err_buf, err_cap); return -1; }
            provider::WorkspaceRefreshOptions opts{
                .subscription_id = subscription_id,
                .format = *parsed_fmt,
                .now_ms = static_cast<std::int64_t>(now_ms),
            };
            auto res = provider::refresh_workspace_subscription(workspace_json, payload_text, opts);
            return write_json_result(res.ok, res.errors, provider::serialize_refresh_result_json(res),
                out_buf, out_cap, out_len, err_buf, err_cap);
        } catch (...) { write_c_buf("internal error", err_buf, err_cap); return -2; }
    }

    int nexus_core_compose_raw_kdl_override(const char* raw_kdl, const char* host_json,
        const char* secrets_dir, const char* workspace_json, int untrusted, int override_dns,
        char* out_buf, size_t out_cap, size_t* out_len, char* err_buf, size_t err_cap) {
        try {
            if (out_len) *out_len = 0;
            write_c_buf({}, err_buf, err_cap);
            if (!raw_kdl || !host_json) { write_c_buf("raw_kdl and host_json must not be null", err_buf, err_cap); return -1; }
            provider::WorkspaceComposeOptions opts{
                .secrets_dir = secrets_dir ? std::string(secrets_dir) : std::string{},
                .untrusted_raw_kdl = (untrusted != 0),
                .override_dns = (override_dns != 0),
            };
            auto res = provider::compose_raw_kdl_override(
                raw_kdl, host_json, opts, workspace_json ? std::string_view(workspace_json) : std::string_view{});
            return write_json_result(res.ok, res.errors, provider::serialize_compose_result_json(res),
                out_buf, out_cap, out_len, err_buf, err_cap);
        } catch (...) { write_c_buf("internal error", err_buf, err_cap); return -2; }
    }

    int nexus_core_workspace_export_share(const char* workspace_json, const char* profile_ids_csv,
        char* out_buf, size_t out_cap, size_t* out_len, char* err_buf, size_t err_cap) {
        try {
            if (out_len) *out_len = 0;
            write_c_buf({}, err_buf, err_cap);
            if (!workspace_json || !profile_ids_csv) { write_c_buf("workspace_json and profile_ids_csv must not be null", err_buf, err_cap); return -1; }
            std::vector<std::string> ids;
            for (std::string_view rest(profile_ids_csv); !rest.empty();) {
                auto c = rest.find(',');
                auto tok = rest.substr(0, c);
                while (!tok.empty() && std::isspace(static_cast<unsigned char>(tok.front()))) tok.remove_prefix(1);
                while (!tok.empty() && std::isspace(static_cast<unsigned char>(tok.back()))) tok.remove_suffix(1);
                if (!tok.empty()) ids.emplace_back(tok);
                if (c == std::string_view::npos) break;
                rest.remove_prefix(c + 1);
            }
            auto res = provider::export_workspace_share(workspace_json, ids);
            return write_json_result(res.ok, res.errors, provider::serialize_share_export_result_json(res),
                out_buf, out_cap, out_len, err_buf, err_cap);
        } catch (...) { write_c_buf("internal error", err_buf, err_cap); return -2; }
    }

    int nexus_core_workspace_import_share(const char* workspace_json, const char* share_uri,
        const char* subscription_id, char* out_buf, size_t out_cap, size_t* out_len,
        char* err_buf, size_t err_cap) {
        try {
            if (out_len) *out_len = 0;
            write_c_buf({}, err_buf, err_cap);
            if (!workspace_json || !share_uri) { write_c_buf("workspace_json and share_uri must not be null", err_buf, err_cap); return -1; }
            auto res = provider::import_workspace_share(
                workspace_json, share_uri, subscription_id ? std::string_view(subscription_id) : std::string_view{});
            return write_json_result(res.ok, res.errors, provider::serialize_share_import_result_json(res),
                out_buf, out_cap, out_len, err_buf, err_cap);
        } catch (...) { write_c_buf("internal error", err_buf, err_cap); return -2; }
    }

    int nexus_core_workspace_seal_sync_v2(const char* workspace_json, const char* passphrase,
        const char* device_label, const char* secrets_dir, char* out_buf, size_t out_cap, size_t* out_len,
        char* err_buf, size_t err_cap) {
        try {
            if (out_len) *out_len = 0;
            write_c_buf({}, err_buf, err_cap);
            if (!workspace_json || !passphrase) { write_c_buf("workspace_json and passphrase must not be null", err_buf, err_cap); return -1; }
            auto res = provider::seal_workspace_sync(
                workspace_json, passphrase, device_label ? std::string_view(device_label) : std::string_view{},
                secrets_dir ? std::string_view(secrets_dir) : std::string_view{});
            return write_json_result(res.ok, res.errors, provider::serialize_sync_seal_result_json(res),
                out_buf, out_cap, out_len, err_buf, err_cap);
        } catch (...) { write_c_buf("internal error", err_buf, err_cap); return -2; }
    }

    int nexus_core_workspace_open_sync_v2(const char* envelope_json, const char* passphrase,
        const char* secrets_dir, char* out_buf, size_t out_cap, size_t* out_len, char* err_buf, size_t err_cap) {
        try {
            if (out_len) *out_len = 0;
            write_c_buf({}, err_buf, err_cap);
            if (!envelope_json || !passphrase) { write_c_buf("envelope_json and passphrase must not be null", err_buf, err_cap); return -1; }
            std::string_view const sec_dir = secrets_dir ? std::string_view(secrets_dir) : std::string_view{};
            auto staged = provider::open_workspace_sync_staged(envelope_json, passphrase, sec_dir);
            if (!out_buf || out_cap <= staged.result_json.size() || !staged.result.ok || !staged.has_pending_secrets()) {
                return write_json_result(staged.result.ok, staged.result.errors, staged.result_json,
                    out_buf, out_cap, out_len, err_buf, err_cap);
            }
            if (auto committed = staged.commit_secrets(); !committed) {
                provider::WorkspaceSyncOpenResult fail{}; fail.errors.push_back(committed.error());
                return write_json_result(false, fail.errors, provider::serialize_sync_open_result_json(fail),
                    out_buf, out_cap, out_len, err_buf, err_cap);
            }
            return write_json_result(staged.result.ok, staged.result.errors, staged.result_json,
                out_buf, out_cap, out_len, err_buf, err_cap);
        } catch (...) { write_c_buf("internal error", err_buf, err_cap); return -2; }
    }

    int nexus_core_workspace_seal_sync(const char* workspace_json, const char* passphrase,
        const char* device_label, char* out_buf, size_t out_cap, size_t* out_len,
        char* err_buf, size_t err_cap) {
        return nexus_core_workspace_seal_sync_v2(
            workspace_json, passphrase, device_label, nullptr, out_buf, out_cap, out_len, err_buf, err_cap);
    }

    int nexus_core_workspace_open_sync(const char* envelope_json, const char* passphrase,
        char* out_buf, size_t out_cap, size_t* out_len, char* err_buf, size_t err_cap) {
        return nexus_core_workspace_open_sync_v2(
            envelope_json, passphrase, nullptr, out_buf, out_cap, out_len, err_buf, err_cap);
    }
}
