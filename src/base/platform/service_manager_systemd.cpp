module platform.service_manager;
import std;

namespace platform {
    namespace {
        using service_manager_detail::run_service_cmd;
        using service_manager_detail::write_service_file_posix;

        auto run_systemctl(bool user_scope, char const* a1, char const* a2 = nullptr,
            char const* a3 = nullptr, char const* a4 = nullptr, std::string* out = nullptr) -> bool {
            char const* argv[7]{};
            int i = 0;
            argv[i++] = "systemctl";
            if (user_scope) argv[i++] = "--user";
            argv[i++] = a1;
            if (a2) argv[i++] = a2;
            if (a3) argv[i++] = a3;
            if (a4) argv[i++] = a4;
            argv[i] = nullptr;
            return run_service_cmd(argv, out);
        }
    }

    auto install_service(ServiceSpec const& spec, std::string const& output_dir_override, bool dry_run)
        -> std::expected<std::string, std::string> {
        auto rendered = render_systemd_unit(spec);
        auto filename = std::format("{}.service", spec.name);
        if (!rendered) return std::unexpected(rendered.error());
        if (dry_run) return *rendered;
        std::filesystem::path dest = output_dir_override.empty()
            ? std::filesystem::path(default_unit_path(spec))
            : (std::filesystem::path(output_dir_override) / filename);
        if (auto ok = write_service_file_posix(dest, *rendered); !ok) return std::unexpected(ok.error());
        if (output_dir_override.empty()) (void)run_systemctl(spec.user_scope, "daemon-reload");
        return dest.string();
    }

    auto uninstall_service(std::string const& name, bool user_scope, bool dry_run,
        std::string const& output_dir_override) -> std::expected<void, std::string> {
        if (auto ok = validate_service_spec({.name = name, .user_scope = user_scope}, false); !ok) return ok;
        if (dry_run) return {};
        auto path = output_dir_override.empty()
            ? std::filesystem::path(default_unit_path({.name = name, .user_scope = user_scope}))
            : (std::filesystem::path(output_dir_override) / std::format("{}.service", name));
        if (output_dir_override.empty()) (void)run_systemctl(user_scope, "disable", "--now", "--", name.c_str());
        std::error_code ec;
        std::filesystem::remove(path, ec);
        if (output_dir_override.empty()) (void)run_systemctl(user_scope, "daemon-reload");
        return {};
    }

    auto control_service(std::string const& name, std::string_view action, bool user_scope)
        -> std::expected<void, std::string> {
        if (auto ok = validate_service_spec({.name = name, .user_scope = user_scope}, false); !ok) return ok;
        if (action != "start" && action != "stop" && action != "restart")
            return std::unexpected("unsupported service action");
        std::string act(action);
        return run_systemctl(user_scope, act.c_str(), "--", name.c_str())
            ? std::expected<void, std::string>{} : std::unexpected("systemctl " + act + " failed");
    }

    auto query_service_status(std::string const& name, bool user_scope) -> ServiceStatus {
        ServiceStatus st{.unit_path = default_unit_path({.name = name, .user_scope = user_scope}), .backend = "systemd"};
        if (validate_service_spec({.name = name, .user_scope = user_scope}, false)) {
            std::error_code ec;
            st.installed = std::filesystem::exists(st.unit_path, ec);
        }
        if (!st.installed) return st;
        std::string out;
        bool active = run_systemctl(user_scope, "is-active", "--", name.c_str(), nullptr, &out);
        st.detail = out;
        st.state = active ? ServiceState::running
            : (out == "inactive" || out == "failed") ? ServiceState::stopped : ServiceState::unknown;
        return st;
    }
}
