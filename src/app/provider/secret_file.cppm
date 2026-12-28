// Platform-split hardened secret file persistence & absolute path validation.
export module provider.secret_file;
import std;
import config.kdl_common;
import platform.os_fs;

export namespace provider {
    struct SecretFileWrite {
        std::string filename;
        std::string_view content;
        std::string display_path;
    };

    struct SecretFileIdentity {
        std::uint64_t dev = 0;
        std::uint64_t ino = 0;
        bool valid = false;
        auto operator==(SecretFileIdentity const&) const noexcept -> bool = default;
    };

    struct WriteSecretResult {
        bool created = false;
        SecretFileIdentity identity{};
    };

    struct SplitWindowsPath {
        std::string root;
        std::vector<std::string> parts;
        auto operator==(SplitWindowsPath const&) const -> bool = default;
    };

    [[nodiscard]] inline auto is_posix_absolute_path(std::string_view path) noexcept -> bool {
        return config::kdl::is_posix_absolute_path(path);
    }

    [[nodiscard]] inline auto is_windows_absolute_path(std::string_view path) noexcept -> bool {
        return config::kdl::is_windows_absolute_path(path);
    }

    [[nodiscard]] auto is_host_absolute_path(std::string_view path) noexcept -> bool;

    // Lexically splits an accepted Windows absolute path into its complete openable Win32 root
    // (X:\, \\server\share\, \\?\X:\, or \\?\UNC\server\share\) plus validated relative components.
    [[nodiscard]] inline auto split_windows_absolute_root(std::string_view path)
        -> std::expected<SplitWindowsPath, std::string> {
        if (!is_windows_absolute_path(path))
            return std::unexpected("not a valid Windows absolute path: " + std::string(path));
        auto is_alpha = [](char c) noexcept {
            return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z');
        };
        auto split_tail = [](std::string_view tail, bool extended)
            -> std::expected<std::vector<std::string>, std::string> {
            if (extended && tail.find('/') != std::string_view::npos)
                return std::unexpected("invalid forward slash in extended Windows path");
            std::vector<std::string> parts;
            std::size_t pos = 0;
            while (pos < tail.size()) {
                std::size_t next = extended ? tail.find('\\', pos) : tail.find_first_of("\\/", pos);
                auto seg = (next == std::string_view::npos) ? tail.substr(pos) : tail.substr(pos, next - pos);
                if (!seg.empty()) {
                    if (seg == "..")
                        return std::unexpected("refusing parent traversal ('..') in Windows path");
                    if (seg == ".") {
                        if (extended)
                            return std::unexpected("invalid '.' component in extended Windows path");
                    } else {
                        parts.emplace_back(seg);
                    }
                }
                if (next == std::string_view::npos) break;
                pos = next + 1u;
            }
            return parts;
        };

        std::string root;
        std::string_view rem;
        bool extended = false;
        if (path.size() >= 3u && is_alpha(path[0]) && path[1] == ':' && (path[2] == '\\' || path[2] == '/')) {
            root = {path[0], ':', '\\'};
            rem = path.substr(3u);
        } else if (path.starts_with("\\\\?\\")) {
            extended = true;
            auto tail = path.substr(4u);
            if (tail.size() >= 3u && is_alpha(tail[0]) && tail[1] == ':' && tail[2] == '\\') {
                root = std::string("\\\\?\\") + tail[0] + ":\\";
                rem = tail.substr(3u);
            } else {
                auto unc = tail.substr(4u); // after "UNC\" or "unc\"
                auto sep = unc.find('\\');
                auto server = unc.substr(0u, sep);
                auto after = unc.substr(sep + 1u);
                auto share_end = after.find('\\');
                auto share = (share_end == std::string_view::npos) ? after : after.substr(0u, share_end);
                root = "\\\\?\\UNC\\" + std::string(server) + "\\" + std::string(share) + "\\";
                rem = (share_end == std::string_view::npos) ? std::string_view{} : after.substr(share_end + 1u);
            }
        } else {
            auto rest = path.substr(2u); // after "\\"
            auto sep = rest.find('\\');
            auto server = rest.substr(0u, sep);
            auto after = rest.substr(sep + 1u);
            auto share_end = after.find_first_of("\\/");
            auto share = (share_end == std::string_view::npos) ? after : after.substr(0u, share_end);
            root = "\\\\" + std::string(server) + "\\" + std::string(share) + "\\";
            rem = (share_end == std::string_view::npos) ? std::string_view{} : after.substr(share_end + 1u);
        }
        auto parts = split_tail(rem, extended);
        if (!parts) return std::unexpected(parts.error());
        return SplitWindowsPath{std::move(root), std::move(*parts)};
    }

    // Resolves a secrets_dir to an absolute path WITHOUT calling canonical/weakly_canonical
    // (preserving every original path component so symlink/reparse checks cannot be bypassed).
    [[nodiscard]] inline auto resolve_secrets_dir_lexical(std::filesystem::path const& raw)
        -> std::expected<std::filesystem::path, std::string> {
        if (raw.empty()) return std::unexpected("secrets-dir must not be empty");
        auto to_utf8 = [](std::filesystem::path const& p) -> std::string {
            auto u8 = p.u8string();
            return std::string(reinterpret_cast<char const*>(u8.data()), u8.size());
        };
        auto raw_str = to_utf8(raw);
        std::error_code ec;
        std::filesystem::path abs;
        if (is_host_absolute_path(raw_str)) {
            abs = raw;
        } else {
            if (raw_str.starts_with('/') || raw_str.starts_with('\\') ||
                (raw_str.size() >= 2u && raw_str[1] == ':'))
                return std::unexpected("secrets-dir is not a valid host-absolute or relative path: " + raw_str);
            abs = std::filesystem::current_path(ec) / raw;
            if (ec) return std::unexpected("cannot resolve secrets-dir: " + ec.message());
        }
        auto str = to_utf8(abs);
        if (platform::has_dot_component(str, false))
            return std::unexpected("refusing parent traversal ('..') in secrets-dir: " + raw_str);
        if (!is_host_absolute_path(str))
            return std::unexpected("resolved secrets-dir is not host-absolute: " + str);
        return abs;
    }

    [[nodiscard]] auto write_secret_files_batch(
        std::filesystem::path const& dir,
        std::span<SecretFileWrite const> items) -> std::expected<void, std::string>;

    [[nodiscard]] auto write_secret_file_memoized(
        std::filesystem::path const& dir,
        std::string_view filename,
        std::string_view content) -> std::expected<WriteSecretResult, std::string>;

    [[nodiscard]] auto verify_secret_file_identity(
        std::filesystem::path const& dir,
        std::string_view filename,
        SecretFileIdentity const& expected) -> bool;

    [[nodiscard]] auto read_safe_secret_file(
        std::filesystem::path const& base_dir,
        std::filesystem::path const& rel_path,
        std::size_t max_bytes = 1024u * 1024u) -> std::expected<std::string, std::string>;

    auto remove_safe_secret_file(
        std::filesystem::path const& dir,
        std::string_view filename) noexcept -> bool;
}
