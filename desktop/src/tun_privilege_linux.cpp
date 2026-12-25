module;

#include <cerrno>
#include <sys/statvfs.h>
#include <sys/xattr.h>
#include <unistd.h>

module desktop.tun_privilege;

import std;
import desktop.os;
import desktop.posix_process;

namespace desktop {
    namespace {
        constexpr std::uint32_t kVfsCapFlagsEffective = 0x000001u;
        constexpr std::uint32_t kVfsCapRevisionMask = 0xFF000000u;
        constexpr std::uint32_t kVfsCapRevision2 = 0x02000000u;
        constexpr std::uint32_t kVfsCapRevision3 = 0x03000000u;

        auto tr_msg(bool is_en, std::string_view zh, std::string_view en) -> std::string {
            return std::string(is_en ? en : zh);
        }

        auto canonicalize_binary(std::filesystem::path const& p) -> std::filesystem::path {
            if (p.empty()) return {};
            std::error_code ec;
            auto canon = std::filesystem::weakly_canonical(p, ec);
            return (!ec && !canon.empty()) ? canon : p;
        }

        auto read_le_u32(unsigned char const* p) noexcept -> std::uint32_t {
            return static_cast<std::uint32_t>(p[0]) | (static_cast<std::uint32_t>(p[1]) << 8)
                | (static_cast<std::uint32_t>(p[2]) << 16) | (static_cast<std::uint32_t>(p[3]) << 24);
        }

        auto fs_has_nosuid(std::filesystem::path const& p) noexcept -> bool {
            struct statvfs sv{};
            return ::statvfs(p.c_str(), &sv) == 0 && (sv.f_flag & ST_NOSUID) != 0;
        }

        auto binary_has_net_admin_file_cap(std::filesystem::path const& canonical_bin) -> bool {
            if (canonical_bin.empty() || fs_has_nosuid(canonical_bin)) return false;
            unsigned char buf[64]{};
            auto const n = ::getxattr(canonical_bin.c_str(), "security.capability", buf, sizeof(buf));
            if (n >= 20) {
                auto const magic = read_le_u32(buf);
                auto const rev = magic & kVfsCapRevisionMask;
                bool const rev_ok = (rev == kVfsCapRevision2) || (rev == kVfsCapRevision3 && n >= 24 && read_le_u32(buf + 20) == 0);
                return rev_ok && (magic & kVfsCapFlagsEffective) != 0 && (read_le_u32(buf + 4) & (1u << 12)) != 0;
            }
            if (n < 0 && (errno == ENODATA || errno == ENOENT)) return false;
            if (auto getcap = resolve_privileged_executable_path("getcap")) {
                auto out = posix::capture_interactive({getcap->string(), canonical_bin.string()});
                if (out.launched && out.exit_code == 0) return parse_getcap_has_net_admin(out.output);
            }
            return false;
        }

        auto process_has_net_admin_cap() -> bool {
            std::ifstream in("/proc/self/status");
            if (!in) return ::geteuid() == 0;
            std::ostringstream ss;
            ss << in.rdbuf();
            return parse_linux_cap_eff_has_net_admin(ss.str());
        }

        auto run_linux_setcap_op(std::filesystem::path const& core_binary, bool grant, bool is_en) -> ElevationResult {
            std::error_code ec;
            auto const canon = canonicalize_binary(core_binary);
            if (!std::filesystem::is_regular_file(canon, ec)) {
                return {false, false, tr_msg(is_en, "未找到服务组件", "Service binary not found")};
            }
            auto const pkexec = resolve_privileged_executable_path("pkexec");
            auto const setcap = resolve_privileged_executable_path("setcap");
            if (!pkexec || !setcap) {
                return {false, false, tr_msg(is_en, "系统缺少 pkexec 或 setcap 工具", "pkexec or setcap not found")};
            }
            auto const argv = grant ? build_linux_setcap_grant_argv(canon, pkexec->string(), setcap->string())
                                    : build_linux_setcap_revoke_argv(canon, pkexec->string(), setcap->string());
            auto const exec = posix::capture_interactive(argv);
            if (!exec.launched) return {false, false, tr_msg(is_en, "无法启动授权程序 pkexec", "Failed to launch pkexec")};
            if (exec.exit_code == 126 || exec.exit_code == 127) {
                return {false, true, grant ? tr_msg(is_en, "已取消权限授权", "Authorization cancelled")
                                           : tr_msg(is_en, "已取消撤销授权", "Revocation cancelled")};
            }
            if (exec.exit_code != 0) {
                return {false, false, !exec.output.empty() ? exec.output
                    : (grant ? tr_msg(is_en, "持久授权失败", "Persistent authorization failed")
                             : tr_msg(is_en, "撤销持久授权失败", "Failed to revoke persistent capability"))};
            }
            if (grant) {
                if (fs_has_nosuid(canon) || !binary_has_net_admin_file_cap(canon)) {
                    return {false, false, tr_msg(is_en,
                        "文件系统不支持持久授权，请关闭持久授权改用每次授权",
                        "Filesystem ignores file capabilities; switch to Ask Each Time")};
                }
                return {true, false, tr_msg(is_en, "已授予 TUN 持久授权", "Persistent TUN authorization granted")};
            }
            if (binary_has_net_admin_file_cap(canon)) {
                return {false, false, tr_msg(is_en, "撤销后仍检测到文件能力", "File capability still present after revoke")};
            }
            return {true, false, tr_msg(is_en, "已撤销 TUN 持久授权", "Persistent TUN grant revoked")};
        }
    }

    auto probe_tun_privilege(std::filesystem::path const& core_binary) -> TunPrivilegeProbe {
        TunPrivilegeProbe out{};
        auto const canon = canonicalize_binary(core_binary);
        auto const pkexec = resolve_privileged_executable_path("pkexec");
        auto const setcap = resolve_privileged_executable_path("setcap");
        auto const setpriv = resolve_privileged_executable_path("setpriv");
        out.supports_persistent = pkexec.has_value() && setcap.has_value() && !fs_has_nosuid(canon);
        out.supports_session_only = pkexec.has_value() && setpriv.has_value();
        if (process_has_net_admin_cap()) {
            out.status = TunPrivilegeStatus::ready_root_or_admin;
            out.has_persistent_grant = binary_has_net_admin_file_cap(canon);
            out.detail = "CAP_NET_ADMIN already active";
            return out;
        }
        if (binary_has_net_admin_file_cap(canon)) {
            out.status = TunPrivilegeStatus::ready_persistent_cap;
            out.has_persistent_grant = true;
            out.detail = "cap_net_admin,cap_net_bind_service=+ep";
            return out;
        }
        if (out.supports_persistent || out.supports_session_only) {
            out.status = TunPrivilegeStatus::needs_elevation;
            out.detail = out.supports_persistent ? "Requires Polkit authorization for TUN" : "Requires per-session pkexec authorization";
            return out;
        }
        out.status = TunPrivilegeStatus::unavailable;
        out.detail = "pkexec / setcap / setpriv unavailable on host";
        return out;
    }

    auto grant_persistent_tun_privilege(
        std::filesystem::path const& core_binary, bool is_en,
        std::filesystem::path const&, std::filesystem::path const&) -> ElevationResult {
        return run_linux_setcap_op(core_binary, true, is_en);
    }

    auto revoke_persistent_tun_privilege(std::filesystem::path const& core_binary, bool is_en) -> ElevationResult {
        return run_linux_setcap_op(core_binary, false, is_en);
    }
}
