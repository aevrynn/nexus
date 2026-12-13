module desktop.tun_privilege;

import std;
import desktop.os;

namespace desktop {
    namespace {
        constexpr std::uint64_t kCapNetAdminBit = 1ULL << 12;

        auto is_ws(char c) noexcept -> bool { return c == ' ' || c == '\t' || c == '\r' || c == '\n'; }

        auto trim_sv(std::string_view sv) noexcept -> std::string_view {
            while (!sv.empty() && is_ws(sv.front())) sv.remove_prefix(1);
            while (!sv.empty() && is_ws(sv.back())) sv.remove_suffix(1);
            return sv;
        }

        auto ascii_lower(char c) noexcept -> char {
            return (c >= 'A' && c <= 'Z') ? static_cast<char>(c - 'A' + 'a') : c;
        }

        auto ieq_ascii(std::string_view a, std::string_view b) noexcept -> bool {
            if (a.size() != b.size()) return false;
            for (std::size_t i = 0; i < a.size(); ++i) {
                if (ascii_lower(a[i]) != ascii_lower(b[i])) return false;
            }
            return true;
        }

        auto icontains_ascii(std::string_view sv, char lower_ch) noexcept -> bool {
            for (char c : sv) if (ascii_lower(c) == lower_ch) return true;
            return false;
        }

        auto canonicalize_binary(std::filesystem::path const& p) -> std::filesystem::path {
            if (p.empty()) return {};
            std::error_code ec;
            auto canon = std::filesystem::weakly_canonical(p, ec);
            return (!ec && !canon.empty()) ? canon : p;
        }
    }

    auto parse_linux_cap_eff_has_net_admin(std::string_view proc_status_text) noexcept -> bool {
        while (!proc_status_text.empty()) {
            auto nl = proc_status_text.find('\n');
            auto line = nl == std::string_view::npos ? proc_status_text : proc_status_text.substr(0, nl);
            proc_status_text = nl == std::string_view::npos ? std::string_view{} : proc_status_text.substr(nl + 1);
            if (!line.starts_with("CapEff:")) continue;
            auto val = trim_sv(line.substr(7));
            if (val.starts_with("0x") || val.starts_with("0X")) val.remove_prefix(2);
            if (val.empty()) return false;
            std::uint64_t mask = 0;
            auto [ptr, ec] = std::from_chars(val.data(), val.data() + val.size(), mask, 16);
            return ec == std::errc{} && ptr == val.data() + val.size() && (mask & kCapNetAdminBit) != 0;
        }
        return false;
    }

    auto parse_getcap_has_net_admin(std::string_view getcap_output) noexcept -> bool {
        std::string_view rem(getcap_output);
        while (!rem.empty()) {
            while (!rem.empty() && is_ws(rem.front())) rem.remove_prefix(1);
            if (rem.empty()) break;
            auto end = rem.find_first_of(" \t\r\n");
            auto tok = end == std::string_view::npos ? rem : rem.substr(0, end);
            rem = end == std::string_view::npos ? std::string_view{} : rem.substr(end);
            auto op = tok.find_first_of("=+");
            if (op == std::string_view::npos || op == 0 || op + 1 >= tok.size()) continue;
            auto caps_part = tok.substr(0, op);
            auto flags_part = tok.substr(op + 1);
            if (auto minus = flags_part.find('-'); minus != std::string_view::npos) flags_part = flags_part.substr(0, minus);
            if (!icontains_ascii(flags_part, 'e') || !icontains_ascii(flags_part, 'p')) continue;
            while (!caps_part.empty()) {
                auto comma = caps_part.find(',');
                auto cap = comma == std::string_view::npos ? caps_part : caps_part.substr(0, comma);
                caps_part = comma == std::string_view::npos ? std::string_view{} : caps_part.substr(comma + 1);
                if (ieq_ascii(cap, "cap_net_admin")) return true;
            }
        }
        return false;
    }

    auto match_linux_cmdline_for_core(
        std::string_view proc_cmdline_nul_bytes,
        std::string_view expected_binary,
        std::string_view expected_config) noexcept -> bool {
        if (proc_cmdline_nul_bytes.empty() || expected_binary.empty() || expected_config.empty()) return false;
        auto next_tok = [&]() -> std::optional<std::string_view> {
            if (proc_cmdline_nul_bytes.empty()) return std::nullopt;
            auto nul = proc_cmdline_nul_bytes.find('\0');
            if (nul == std::string_view::npos) {
                auto tok = proc_cmdline_nul_bytes;
                proc_cmdline_nul_bytes = {};
                return tok;
            }
            auto tok = proc_cmdline_nul_bytes.substr(0, nul);
            proc_cmdline_nul_bytes.remove_prefix(nul + 1);
            return tok;
        };
        auto argv0 = next_tok();
        if (!argv0 || *argv0 != expected_binary) return false;
        bool expect_cfg = false;
        while (auto tok = next_tok()) {
            if (expect_cfg) return *tok == expected_config;
            if (*tok == "--config") expect_cfg = true;
        }
        return false;
    }

    auto build_linux_setcap_grant_argv(
        std::filesystem::path const& core_binary, std::string_view pkexec_bin, std::string_view setcap_bin) -> std::vector<std::string> {
        if (core_binary.empty() || pkexec_bin.empty() || setcap_bin.empty()) return {};
        return {std::string(pkexec_bin), std::string(setcap_bin), "cap_net_admin,cap_net_bind_service=+ep", canonicalize_binary(core_binary).string()};
    }

    auto build_linux_setcap_revoke_argv(
        std::filesystem::path const& core_binary, std::string_view pkexec_bin, std::string_view setcap_bin) -> std::vector<std::string> {
        if (core_binary.empty() || pkexec_bin.empty() || setcap_bin.empty()) return {};
        return {std::string(pkexec_bin), std::string(setcap_bin), "-r", canonicalize_binary(core_binary).string()};
    }

    auto build_linux_session_elevated_argv(
        std::filesystem::path const& core_binary, std::filesystem::path const& config_path, std::filesystem::path const& workdir,
        std::uint32_t uid, std::uint32_t gid, std::string_view pkexec_bin, std::string_view setpriv_bin) -> std::vector<std::string> {
        if (core_binary.empty() || config_path.empty() || pkexec_bin.empty() || setpriv_bin.empty()) return {};
        std::vector<std::string> argv{
            std::string(pkexec_bin), std::string(setpriv_bin),
            std::format("--reuid={}", uid), std::format("--regid={}", gid), "--init-groups",
            "--inh-caps=+net_admin,+net_bind_service", "--ambient-caps=+net_admin,+net_bind_service",
            "--", canonicalize_binary(core_binary).string(),
        };
        if (!workdir.empty()) { argv.push_back("-D"); argv.push_back(workdir.string()); }
        argv.push_back("run"); argv.push_back("--config"); argv.push_back(config_path.string());
        return argv;
    }

    auto resolve_executable_path(std::string_view name, std::span<std::string_view const> fallback_dirs) -> std::optional<std::filesystem::path> {
        if (name.empty()) return std::nullopt;
        if (name.contains('/') || name.contains('\\')) {
            std::filesystem::path direct(name);
            return os::is_executable_file(direct) ? std::optional<std::filesystem::path>(std::move(direct)) : std::nullopt;
        }
        auto try_dir = [&](std::string_view dir) -> std::optional<std::filesystem::path> {
            if (dir.empty()) return std::nullopt;
            auto candidate = std::filesystem::path(dir) / std::filesystem::path(name);
            return os::is_executable_file(candidate) ? std::optional<std::filesystem::path>(std::move(candidate)) : std::nullopt;
        };
        if (char const* path_env = std::getenv("PATH"); path_env && *path_env) {
            std::string_view rem(path_env);
            char const sep = os::path_env_separator();
            while (!rem.empty()) {
                auto pos = rem.find(sep);
                auto dir = pos == std::string_view::npos ? rem : rem.substr(0, pos);
                rem = pos == std::string_view::npos ? std::string_view{} : rem.substr(pos + 1);
                if (auto found = try_dir(dir)) return found;
            }
        }
        for (auto dir : fallback_dirs) if (auto found = try_dir(dir)) return found;
        for (auto sys_dir : os::system_exec_fallback_dirs()) if (auto found = try_dir(sys_dir)) return found;
        return std::nullopt;
    }

    auto detect_wintun_dll(std::filesystem::path const& search_dir)
        -> std::optional<std::filesystem::path> {
        std::error_code ec;
        auto candidate = search_dir / "wintun.dll";
        if (std::filesystem::is_regular_file(candidate, ec)) return candidate;
        return std::nullopt;
    }
}
