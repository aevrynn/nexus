module desktop.paths;

import std;
import desktop.os;

namespace desktop {
    auto ensure_desktop_directories(DesktopPaths const& paths) -> std::expected<void, std::string> {
        if (auto v = validate_desktop_paths(paths, false); !v) return v;
        std::error_code ec;
        for (auto const* d : {&paths.bootstrap_config_dir, &paths.config_dir, &paths.data_dir, &paths.log_dir}) {
            if (d->empty()) continue;
            std::filesystem::create_directories(*d, ec);
            if (ec) return std::unexpected("cannot create directory " + os::path_to_utf8(*d) + ": " + ec.message());
        }
        if (auto r = os::ensure_private_dir(paths.secrets_dir(), "secrets_dir"); !r) return r;
        if (auto r = os::ensure_private_dir(paths.state_dir(), "state_dir"); !r) return r;
        if (auto r = os::ensure_private_dir(paths.cache_dir, "cache_dir"); !r) return r;
        if (auto r = os::ensure_private_dir(paths.runtime_dir, "runtime_dir"); !r) return r;
        auto runtime = paths.runtime_config_path().parent_path();
        if (paths.runtime_dir != runtime) return os::ensure_private_dir(runtime, "runtime config");
        return {};
    }

    auto open_folder_in_os(std::filesystem::path const& dir) -> std::expected<void, std::string> {
        if (dir.empty()) return std::unexpected("directory path is empty");
        std::error_code ec;
        std::filesystem::create_directories(dir, ec);
        return os::open_folder_in_os(dir);
    }

    auto core_binary_source_label(CoreBinarySource src, bool is_en) noexcept -> std::string_view {
        switch (src) {
        case CoreBinarySource::user_override: return is_en ? "Custom" : "自定义";
        case CoreBinarySource::system_lib: return is_en ? "System" : "系统路径";
        case CoreBinarySource::system_libexec: return is_en ? "System" : "系统路径";
        case CoreBinarySource::bundled_adjacent: return is_en ? "Bundled" : "内置";
        case CoreBinarySource::system_path: return "PATH";
        case CoreBinarySource::missing: return is_en ? "Missing" : "未找到";
        }
        return is_en ? "Missing" : "未找到";
    }

    auto write_private_file_exclusive(std::filesystem::path const& path, std::string_view content) -> bool {
        if (path.empty()) return false;
        std::error_code ec;
        if (!path.parent_path().empty()) {
            bool const created = std::filesystem::create_directories(path.parent_path(), ec);
            if (ec) return false;
            if (created) os::chmod_private_dir(path.parent_path());
        }
        return os::write_file_exclusive_0600(path, content, true);
    }

    auto create_unique_private_subdir(
        std::filesystem::path const& parent_dir,
        std::string_view prefix) -> std::expected<std::filesystem::path, std::string> {
        if (parent_dir.empty()) return std::unexpected("parent directory is empty");
        if (auto ready = os::ensure_private_dir(parent_dir, "secrets directory"); !ready)
            return std::unexpected(std::move(ready.error()));
        std::string clean_prefix;
        for (unsigned char c : prefix) {
            if (std::isalnum(c) || c == '-' || c == '_') clean_prefix.push_back(static_cast<char>(c));
        }
        if (clean_prefix.empty()) clean_prefix = "import";
        static std::atomic<std::uint64_t> seq{0};
        std::random_device rd;
        for (int attempt = 0; attempt < 16; ++attempt) {
            std::uint64_t const rnd = (static_cast<std::uint64_t>(rd()) << 32) ^ static_cast<std::uint64_t>(rd());
            auto const n = seq.fetch_add(1, std::memory_order_relaxed);
            auto sub = parent_dir / std::format("{}-{:016x}-{}", clean_prefix, rnd, n);
            auto created = os::create_private_dir_exclusive(sub);
            if (!created) return std::unexpected(created.error());
            if (*created) return sub;
        }
        return std::unexpected("exhausted unique subdirectory attempts");
    }

    auto wipe_and_remove_private_dir(std::filesystem::path const& dir) noexcept -> void {
        if (dir.empty()) return;
        try {
            std::error_code ec;
            auto st = std::filesystem::symlink_status(dir, ec);
            if (ec || !std::filesystem::is_directory(st) || std::filesystem::is_symlink(st)) return;
            std::vector<std::filesystem::path> pending{dir};
            std::filesystem::directory_iterator const end{};
            while (!pending.empty()) {
                auto cur = std::move(pending.back());
                pending.pop_back();
                ec.clear();
                for (auto it = std::filesystem::directory_iterator(cur, ec); !ec && it != end; it.increment(ec)) {
                    auto const entry_path = it->path();
                    std::error_code sec;
                    auto const est = std::filesystem::symlink_status(entry_path, sec);
                    if (sec || std::filesystem::is_symlink(est)) continue;
                    if (std::filesystem::is_directory(est)) {
                        pending.push_back(entry_path);
                        continue;
                    }
                    if (!std::filesystem::is_regular_file(est)) continue;
                    auto sz = std::filesystem::file_size(entry_path, sec);
                    if (!sec && sz > 0 && sz <= 16ULL * 1024ULL * 1024ULL) {
                        if (std::ofstream out(entry_path, std::ios::binary | std::ios::in | std::ios::out); out) {
                            std::string zeros(static_cast<std::size_t>(std::min<std::uintmax_t>(sz, 4096)), '\0');
                            for (std::uintmax_t rem = sz; rem > 0;) {
                                auto chunk = static_cast<std::streamsize>(std::min<std::uintmax_t>(rem, zeros.size()));
                                out.write(zeros.data(), chunk);
                                rem -= static_cast<std::uintmax_t>(chunk);
                            }
                            out.flush();
                        }
                    }
                }
            }
            ec.clear();
            std::filesystem::remove_all(dir, ec);
        } catch (...) {
        }
    }
}
