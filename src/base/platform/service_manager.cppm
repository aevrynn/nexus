export module platform.service_manager;
import std;
import platform.platform_defaults;
import platform.core_shutdown;

export namespace platform {
    inline constexpr std::string_view default_service_name = "nxd";

    struct ServiceSpec {
        std::string name{default_service_name};
        std::string binary_path;
        std::string config_path;
        std::string working_dir;
        std::string description = "Nexus Network Proxy Service";
        std::string log_path;
        bool user_scope = false;
    };

    enum class ServiceTarget { native, systemd, launchd, windows };
    enum class ServiceState { not_installed, stopped, running, unknown };

    struct ServiceStatus {
        bool installed = false;
        ServiceState state = ServiceState::not_installed;
        std::string unit_path;
        std::string backend;
        std::string detail;
    };

    inline constexpr std::string_view default_launchd_label = "org.nexus.core.daemon";

    [[nodiscard]] inline auto launchd_service_label(std::string_view name) -> std::string {
        if (name.empty() || name == default_service_name) return std::string(default_launchd_label);
        return std::format("{}.{}", default_launchd_label, name);
    }

    [[nodiscard]] inline auto launchd_plist_path(std::string_view label, bool user_scope,
        std::string_view dir_override = {}) -> std::string {
        if (!dir_override.empty())
            return (std::filesystem::path(dir_override) / std::format("{}.plist", label)).string();
        if (user_scope) {
            char const* home = std::getenv("HOME");
            std::string base = (home && home[0]) ? std::string(home) : "~";
            return std::format("{}/Library/LaunchAgents/{}.plist", base, label);
        }
        return std::format("/Library/LaunchDaemons/{}.plist", label);
    }

    [[nodiscard]] inline auto validate_service_spec(ServiceSpec const& spec, bool require_paths = true)
        -> std::expected<void, std::string> {
        auto is_alnum = [](unsigned char c) noexcept -> bool {
            return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9');
        };
        if (spec.name.empty() || spec.name.size() > 64 || !is_alnum(static_cast<unsigned char>(spec.name.front())) ||
            !std::ranges::all_of(spec.name, [&](unsigned char c) {
                return is_alnum(c) || c == '.' || c == '_' || c == '-' || c == '@';
            }))
            return std::unexpected("invalid service name");
        auto bad_line = [](std::string_view s) noexcept -> bool {
            return std::ranges::any_of(s, [](unsigned char c) { return c < 0x20 || c == 0x7f; });
        };
        auto bad_path = [](std::string_view s) noexcept -> bool {
            return std::ranges::any_of(s, [](unsigned char c) { return c == '"' || c == '%'; }) ||
                   (!s.empty() && s.back() == '\\');
        };
        if (bad_line(spec.binary_path) || bad_line(spec.config_path) ||
            bad_line(spec.working_dir) || bad_line(spec.description) || bad_line(spec.log_path))
            return std::unexpected("service specification contains forbidden control characters");
        if (bad_path(spec.binary_path) || bad_path(spec.config_path) ||
            bad_path(spec.working_dir) || bad_path(spec.log_path))
            return std::unexpected("service path contains forbidden quote, specifier, or trailing backslash");
        if (require_paths && (spec.binary_path.empty() || spec.config_path.empty()))
            return std::unexpected("service requires both binary_path and config_path");
        return {};
    }

    [[nodiscard]] inline auto effective_service_target(ServiceTarget target) noexcept -> ServiceTarget {
        if (target != ServiceTarget::native) return target;
        if constexpr (kIsWindows) return ServiceTarget::windows;
        else if constexpr (host_os_name() == "darwin") return ServiceTarget::launchd;
        else return ServiceTarget::systemd;
    }

    [[nodiscard]] inline auto default_unit_path(ServiceSpec const& spec,
        ServiceTarget target = ServiceTarget::native) -> std::string {
        auto resolved = effective_service_target(target);
        if (resolved == ServiceTarget::windows) return spec.name;
        if (resolved == ServiceTarget::launchd)
            return launchd_plist_path(launchd_service_label(spec.name), spec.user_scope);
        if (spec.user_scope) {
            char const* home = std::getenv("HOME");
            std::string base = (home && home[0]) ? std::string(home) : "~";
            return std::format("{}/.config/systemd/user/{}.service", base, spec.name);
        }
        return std::format("/etc/systemd/system/{}.service", spec.name);
    }

    [[nodiscard]] inline auto render_systemd_unit(ServiceSpec const& spec)
        -> std::expected<std::string, std::string> {
        if (auto ok = validate_service_spec(spec); !ok) return std::unexpected(ok.error());
        auto has_backslash = [](std::string_view s) noexcept -> bool { return s.find('\\') != std::string_view::npos; };
        if (has_backslash(spec.binary_path) || has_backslash(spec.config_path) ||
            has_backslash(spec.working_dir) || has_backslash(spec.log_path) ||
            (!spec.description.empty() && spec.description.back() == '\\'))
            return std::unexpected("systemd unit fields must not contain backslash escapes");
        auto escape_systemd_pct = [](std::string_view s) {
            std::string escaped;
            escaped.reserve(s.size());
            for (char c : s) {
                if (c == '%') escaped += "%%";
                else escaped.push_back(c);
            }
            return escaped;
        };
        std::string out;
        out += "[Unit]\n";
        out += std::format("Description={}\n", escape_systemd_pct(spec.description));
        out += "After=network-online.target nss-lookup.target\n";
        out += "Wants=network-online.target\n\n";
        out += "[Service]\n";
        out += "Type=simple\n";
        if (!spec.user_scope) {
            out += "User=nexus\n";
            out += "Group=nexus\n";
            out += "ConfigurationDirectory=nexus\n";
            out += "ConfigurationDirectoryMode=0755\n";
            out += "StateDirectory=nexus\n";
            out += "StateDirectoryMode=0700\n";
            out += "CacheDirectory=nexus\n";
            out += "CacheDirectoryMode=0700\n";
            out += "RuntimeDirectory=nexus\n";
            out += "RuntimeDirectoryMode=0700\n";
            out += "AmbientCapabilities=CAP_NET_BIND_SERVICE CAP_NET_ADMIN\n";
            out += "CapabilityBoundingSet=CAP_NET_BIND_SERVICE CAP_NET_ADMIN\n";
            out += "NoNewPrivileges=yes\n";
            out += "PrivateTmp=yes\n";
            out += "ProtectSystem=strict\n";
        }
        if (!spec.working_dir.empty())
            out += std::format("WorkingDirectory={}\n", spec.working_dir);
        out += std::format("ExecStartPre=\"{}\" check --config \"{}\"\n", spec.binary_path, spec.config_path);
        out += std::format("ExecStart=\"{}\" run --config \"{}\"\n", spec.binary_path, spec.config_path);
        if (!spec.user_scope) out += std::format("ExecStopPost=\"{}\" --cleanup-tun\n", spec.binary_path);
        out += "ExecReload=/bin/kill -HUP $MAINPID\n";
        out += std::format("Restart=on-failure\nRestartSec=3s\nTimeoutStopSec={}s\n", core_shutdown::timeout_ms / 1000);
        if (!spec.log_path.empty()) {
            out += std::format("StandardOutput=append:{}\nStandardError=append:{}\n", spec.log_path, spec.log_path);
        }
        out += "\n[Install]\n";
        out += spec.user_scope ? "WantedBy=default.target\n" : "WantedBy=multi-user.target\n";
        return out;
    }

    [[nodiscard]] inline auto render_launchd_plist(ServiceSpec const& spec)
        -> std::expected<std::string, std::string> {
        if (auto ok = validate_service_spec(spec); !ok) return std::unexpected(ok.error());
        auto xml_escape = [](std::string_view s) {
            std::string out;
            out.reserve(s.size());
            for (char c : s) {
                switch (c) {
                case '&': out += "&amp;"; break;
                case '<': out += "&lt;"; break;
                case '>': out += "&gt;"; break;
                case '"': out += "&quot;"; break;
                case '\'': out += "&apos;"; break;
                default: out.push_back(c); break;
                }
            }
            return out;
        };
        std::string out =
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
            "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n"
            "<plist version=\"1.0\">\n<dict>\n";
        out += std::format("    <key>Label</key>\n    <string>{}</string>\n", xml_escape(launchd_service_label(spec.name)));
        out += "    <key>ProgramArguments</key>\n    <array>\n";
        out += std::format("        <string>{}</string>\n", xml_escape(spec.binary_path));
        out += "        <string>run</string>\n        <string>--config</string>\n";
        out += std::format("        <string>{}</string>\n", xml_escape(spec.config_path));
        out += "    </array>\n";
        if (!spec.working_dir.empty())
            out += std::format("    <key>WorkingDirectory</key>\n    <string>{}</string>\n", xml_escape(spec.working_dir));
        if (!spec.log_path.empty()) {
            auto escaped = xml_escape(spec.log_path);
            out += std::format("    <key>StandardOutPath</key>\n    <string>{}</string>\n", escaped);
            out += std::format("    <key>StandardErrorPath</key>\n    <string>{}</string>\n", escaped);
        }
        out += std::format("    <key>ExitTimeOut</key>\n    <integer>{}</integer>\n", core_shutdown::timeout_ms / 1000);
        out += "    <key>RunAtLoad</key>\n    <true/>\n    <key>KeepAlive</key>\n    <true/>\n</dict>\n</plist>\n";
        return out;
    }

    [[nodiscard]] inline auto render_windows_service_command(ServiceSpec const& spec)
        -> std::expected<std::string, std::string> {
        if (auto ok = validate_service_spec(spec); !ok) return std::unexpected(ok.error());
        return std::format("\"{}\" run --config \"{}\"", spec.binary_path, spec.config_path);
    }

    [[nodiscard]] auto install_service(ServiceSpec const& spec, std::string const& output_dir_override = {},
        bool dry_run = false) -> std::expected<std::string, std::string>;
    [[nodiscard]] auto uninstall_service(std::string const& name, bool user_scope,
        bool dry_run = false, std::string const& output_dir_override = {}) -> std::expected<void, std::string>;
    [[nodiscard]] auto control_service(std::string const& name, std::string_view action,
        bool user_scope) -> std::expected<void, std::string>;
    [[nodiscard]] auto query_service_status(std::string const& name, bool user_scope) -> ServiceStatus;
}

namespace platform::service_manager_detail {
    struct PosixCmdResult {
        bool spawned = false, stdin_complete = true;
        int exit_code = -1;
        std::string output;
    };

    auto write_service_file_posix(std::filesystem::path const& path, std::string_view text)
        -> std::expected<void, std::string>;
    auto run_service_cmd_capture(char const* const argv[], bool capture_stdout, bool capture_stderr,
        std::string_view stdin_bytes = {}, bool trim_eol = true) -> PosixCmdResult;
    auto run_service_cmd(char const* const argv[], std::string* out = nullptr) -> bool;
}
