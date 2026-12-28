export module desktop.paths;

import std;
import desktop.os;

export namespace desktop {
    enum class DesktopPlatform : std::uint8_t {
        linux_os,
        windows,
        macos,
    };

    enum class CoreBinarySource : std::uint8_t {
        user_override,
        system_lib,
        system_libexec,
        bundled_adjacent,
        system_path,
        missing,
    };

    // Host-local storage & Core binary path overrides stored in <bootstrap_config_dir>/paths.json.
    // NEVER serialized into workspace.json, WebDAV sync envelopes, or nexus://share/v1/ bundles.
    struct DesktopPathOverrides {
        std::string core_binary_path;
        std::string service_config_path;
        std::string data_dir;
        std::string config_dir;
        std::string cache_dir;
        std::string log_dir;
    };

    struct PathResolveEnv {
        DesktopPlatform platform = DesktopPlatform::linux_os;
        std::filesystem::path exe_dir;
        std::string home_dir;
        std::string xdg_config_home;
        std::string xdg_data_home;
        std::string xdg_cache_home;
        std::string xdg_state_home;
        std::string xdg_runtime_dir;
        std::string appdata;
        std::string localappdata;
        std::string path_env;
        std::string nexus_data_dir_env;
        std::string nexus_core_bin_env;
        std::uint32_t uid = 0;
        bool portable_marker = false;
        std::function<bool(std::filesystem::path const&)> is_executable;
    };

    struct DesktopPaths {
        DesktopPlatform platform = DesktopPlatform::linux_os;
        bool portable = false;
        std::filesystem::path bootstrap_config_dir;
        std::filesystem::path config_dir;
        std::filesystem::path data_dir;
        std::filesystem::path cache_dir;
        std::filesystem::path log_dir;
        std::filesystem::path runtime_dir;
        std::filesystem::path core_binary_path;
        std::filesystem::path service_config_path;
        CoreBinarySource core_source = CoreBinarySource::missing;
        DesktopPathOverrides overrides{};

        [[nodiscard]] auto db_path() const -> std::filesystem::path {
            return data_dir / "nexus-client.db";
        }
        [[nodiscard]] auto secrets_dir() const -> std::filesystem::path {
            return data_dir / "secrets";
        }
        [[nodiscard]] auto state_dir() const -> std::filesystem::path {
            return data_dir / "state";
        }
        [[nodiscard]] auto runtime_config_path() const -> std::filesystem::path {
            return data_dir / "runtime" / "config.kdl";
        }
        [[nodiscard]] auto core_log_file() const -> std::filesystem::path {
            return log_dir / "nexus-core.log";
        }
        [[nodiscard]] auto control_socket_path() const -> std::string {
            if (platform == DesktopPlatform::windows) return R"(\\.\pipe\nexus-desktop-control)";
            return os::path_to_utf8(runtime_dir / "control.sock");
        }
        [[nodiscard]] auto paths_override_file() const -> std::filesystem::path {
            return bootstrap_config_dir / "paths.json";
        }
    };

    [[nodiscard]] auto current_desktop_platform() noexcept -> DesktopPlatform;
    [[nodiscard]] auto detect_path_resolve_env(std::filesystem::path const& exe_dir = {}) -> PathResolveEnv;

    [[nodiscard]] auto load_path_overrides(std::filesystem::path const& paths_json) -> DesktopPathOverrides;
    [[nodiscard]] auto save_path_overrides(
        std::filesystem::path const& paths_json,
        DesktopPathOverrides const& overrides) -> std::expected<void, std::string>;

    [[nodiscard]] auto resolve_desktop_paths(
        PathResolveEnv const& env,
        DesktopPathOverrides const& overrides = {}) -> DesktopPaths;

    [[nodiscard]] auto resolve_runtime_desktop_paths(
        std::filesystem::path const& exe_dir = {}) -> DesktopPaths;

    [[nodiscard]] auto validate_core_binary_path(std::filesystem::path const& path) -> std::expected<void, std::string>;
    [[nodiscard]] auto validate_desktop_paths(
        DesktopPaths const& paths,
        bool check_core_exec = false) -> std::expected<void, std::string>;

    [[nodiscard]] auto ensure_desktop_directories(DesktopPaths const& paths) -> std::expected<void, std::string>;

    [[nodiscard]] auto open_folder_in_os(std::filesystem::path const& dir) -> std::expected<void, std::string>;
    [[nodiscard]] auto core_binary_source_label(CoreBinarySource src, bool is_en = true) noexcept -> std::string_view;

    // Creates a brand-new private file (POSIX 0600 O_CREAT|O_EXCL|O_NOFOLLOW; Windows owner-only DACL CREATE_NEW).
    [[nodiscard]] auto write_private_file_exclusive(std::filesystem::path const& path, std::string_view content) -> bool;
    // Creates a unique owner-only subdirectory under parent_dir (e.g., secrets_dir/ovpn-<rnd>-<seq>/).
    [[nodiscard]] auto create_unique_private_subdir(
        std::filesystem::path const& parent_dir,
        std::string_view prefix) -> std::expected<std::filesystem::path, std::string>;
    // Zero-wipes regular non-symlink files inside dir and removes dir recursively.
    auto wipe_and_remove_private_dir(std::filesystem::path const& dir) noexcept -> void;
}
