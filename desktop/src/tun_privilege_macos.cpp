module;

#include <mach-o/dyld.h>
#include <sys/stat.h>
#include <unistd.h>

module desktop.tun_privilege;

import std;
import desktop.os;
import desktop.tun_helper_protocol;

namespace desktop {
    namespace {
        constexpr std::array<std::string_view, 1> kMacOsascriptDirs{"/usr/bin"};

        auto resolve_osascript() -> std::optional<std::filesystem::path> {
            return resolve_privileged_executable_path("osascript", kMacOsascriptDirs);
        }

        auto tr_msg(bool is_en, std::string_view zh, std::string_view en) -> std::string {
            return std::string(is_en ? en : zh);
        }

        auto canonicalize_binary(std::filesystem::path const& p) -> std::filesystem::path {
            if (p.empty()) return {};
            std::error_code ec;
            auto canon = std::filesystem::weakly_canonical(p, ec);
            return (!ec && !canon.empty()) ? canon : p;
        }

        auto resolve_tun_helper_binary(std::filesystem::path const& core_binary) -> std::optional<std::filesystem::path> {
            auto check_dir = [](std::filesystem::path const& dir) -> std::optional<std::filesystem::path> {
                if (dir.empty()) return std::nullopt;
                std::error_code ec;
                auto candidate = dir / "nexus-tun-helper";
                if (!std::filesystem::is_regular_file(candidate, ec)) return std::nullopt;
                if (::access(candidate.c_str(), X_OK) != 0) return std::nullopt;
                auto canon = std::filesystem::weakly_canonical(candidate, ec);
                return (!ec && !canon.empty()) ? canon : candidate;
            };
            if (!core_binary.empty()) {
                if (auto found = check_dir(core_binary.parent_path())) return found;
            }
            std::uint32_t sz = 0;
            (void)::_NSGetExecutablePath(nullptr, &sz);
            if (sz > 0 && sz < 4096) {
                std::string buf(sz, '\0');
                if (::_NSGetExecutablePath(buf.data(), &sz) == 0) {
                    if (auto found = check_dir(std::filesystem::path(buf.c_str()).parent_path())) return found;
                }
            }
            return std::nullopt;
        }

        auto macos_read_verified_pinned_config() -> std::optional<TunHelperPinnedConfig> {
            struct stat st{};
            std::string const path(kMacTunHelperConfigPath);
            if (::lstat(path.c_str(), &st) != 0) return std::nullopt;
            if (!S_ISREG(st.st_mode) || st.st_uid != 0 || (st.st_mode & 0022) != 0) return std::nullopt;
            std::ifstream in(path, std::ios::binary);
            if (!in) return std::nullopt;
            std::ostringstream ss;
            ss << in.rdbuf();
            auto parsed = parse_tun_helper_config(ss.str());
            if (!parsed) return std::nullopt;
            return *parsed;
        }

        auto run_macos_osascript_argv(
            std::vector<std::string> const& args,
            std::string const& osascript_path) -> std::tuple<bool, bool, std::string> {
            std::vector<std::string_view> views;
            views.reserve(args.size());
            for (auto const& a : args) views.push_back(a);
            auto script = build_macos_osascript_admin_script(views);
            if (!script) return {false, false, script.error()};
            auto const exec = os::run_execv_capture_combined({osascript_path, "-e", *script});
            if (!exec.launched) return {false, false, "Failed to launch osascript"};
            if (exec.exit_code != 0) {
                bool const cancelled = exec.output.contains("-128") || exec.output.contains("User canceled") || exec.output.contains("User cancelled");
                return {false, cancelled, exec.output};
            }
            return {true, false, {}};
        }
    }

    auto probe_tun_privilege(std::filesystem::path const& core_binary) -> TunPrivilegeProbe {
        TunPrivilegeProbe out{};
        auto const osascript = resolve_osascript();
        out.supports_session_only = osascript.has_value();
        out.supports_persistent = osascript.has_value() && resolve_tun_helper_binary(core_binary).has_value();
        auto const pinned = macos_read_verified_pinned_config();
        out.has_persistent_grant = pinned.has_value();
        if (::geteuid() == 0) {
            out.status = TunPrivilegeStatus::ready_root_or_admin;
            out.detail = "Root privileges active";
            return out;
        }
        auto const canon = canonicalize_binary(core_binary);
        auto const cur_sha = sha256_file(canon);
        if (pinned && !pinned->staged_binary.empty() && cur_sha && *cur_sha == pinned->sha256 &&
            canonicalize_binary(pinned->binary) == canon &&
            tun_helper_rpc(TunHelperCommand::ping, 1500).ok) {
            out.status = TunPrivilegeStatus::ready_persistent_cap;
            out.has_persistent_grant = true;
            out.helper_required_for_persistent = true;
            out.detail = "io.nexus.tun-helper LaunchDaemon active";
            return out;
        }
        if (out.supports_persistent || out.supports_session_only) {
            out.status = TunPrivilegeStatus::needs_elevation;
            out.detail = out.supports_persistent
                ? "Requires one-time admin authorization for LaunchDaemon"
                : "Requires per-session macOS admin authorization";
            return out;
        }
        out.status = TunPrivilegeStatus::unavailable;
        out.detail = "osascript unavailable on host";
        return out;
    }

    auto grant_persistent_tun_privilege(
        std::filesystem::path const& core_binary, bool is_en,
        std::filesystem::path const& config_path, std::filesystem::path const& workdir) -> ElevationResult {
        auto const helper = resolve_tun_helper_binary(core_binary);
        auto const osascript = resolve_osascript();
        if (!helper || !osascript) {
            return {false, false, tr_msg(is_en, "未找到 nexus-tun-helper 或 osascript", "nexus-tun-helper or osascript not found")};
        }
        if (config_path.empty()) {
            return {false, false, tr_msg(is_en, "缺少有效配置文件路径", "Config path required for LaunchDaemon helper")};
        }
        auto const canon_bin = canonicalize_binary(core_binary);
        auto const wd = workdir.empty() ? config_path.parent_path() : workdir;
        auto [ok, cancelled, out_msg] = run_macos_osascript_argv({
            helper->string(), "--install", "--binary", canon_bin.string(), "--config", config_path.string(),
            "--workdir", wd.string(), "--owner-uid", std::to_string(static_cast<unsigned long>(::getuid())),
        }, osascript->string());
        if (!ok) {
            return {false, cancelled,
                cancelled ? tr_msg(is_en, "已取消权限授权", "Authorization cancelled")
                          : (!out_msg.empty() ? out_msg : tr_msg(is_en, "macOS 授权安装失败", "macOS helper install failed"))};
        }
        for (int i = 0; i < 15; ++i) {
            if (tun_helper_rpc(TunHelperCommand::ping, 1000).ok) {
                return {true, false, tr_msg(is_en, "已安装并启动 LaunchDaemon 持久授权", "macOS LaunchDaemon persistent helper active")};
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(150));
        }
        return {false, false, tr_msg(is_en, "LaunchDaemon 已注册但未响应本地套接字", "LaunchDaemon registered but socket ping failed")};
    }

    auto revoke_persistent_tun_privilege(std::filesystem::path const& core_binary, bool is_en) -> ElevationResult {
        auto const helper = resolve_tun_helper_binary(core_binary);
        auto const osascript = resolve_osascript();
        if (!helper || !osascript) {
            return {false, false, tr_msg(is_en, "未找到 nexus-tun-helper 或 osascript", "nexus-tun-helper or osascript not found")};
        }
        auto [ok, cancelled, out_msg] = run_macos_osascript_argv({helper->string(), "--uninstall"}, osascript->string());
        if (!ok) {
            return {false, cancelled,
                cancelled ? tr_msg(is_en, "已取消撤销授权", "Revocation cancelled")
                          : (!out_msg.empty() ? out_msg : tr_msg(is_en, "卸载 LaunchDaemon 失败", "Failed to remove LaunchDaemon"))};
        }
        return {true, false, tr_msg(is_en, "已卸载 macOS LaunchDaemon 持久授权", "macOS LaunchDaemon persistent helper removed")};
    }
}
