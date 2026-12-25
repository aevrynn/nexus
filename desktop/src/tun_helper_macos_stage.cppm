module;

#include <cerrno>
#include <cstdio>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

module desktop.tun_helper_protocol:staging;

import std;
import desktop.tun_helper_protocol;

namespace desktop::tun_stage {
    auto ensure_root_dir(std::filesystem::path const& dir) -> bool {
        struct stat st{};
        if (::lstat(dir.c_str(), &st) == 0) {
            if (!S_ISDIR(st.st_mode)) return false;
        } else {
            if (::mkdir(dir.c_str(), 0755) != 0 && errno != EEXIST) return false;
            if (::lstat(dir.c_str(), &st) != 0 || !S_ISDIR(st.st_mode)) return false;
        }
        return ::chown(dir.c_str(), 0, 0) == 0 && ::chmod(dir.c_str(), 0755) == 0;
    }

    auto write_root_file_atomic(std::filesystem::path const& dest, std::string_view content, mode_t mode) -> bool {
        auto tmp = dest;
        tmp += ".tmp." + std::to_string(static_cast<long>(::getpid()));
        (void)::unlink(tmp.c_str());
        int fd = ::open(tmp.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, mode);
        if (fd < 0) return false;
        std::size_t off = 0;
        while (off < content.size()) {
            auto n = ::write(fd, content.data() + off, content.size() - off);
            if (n < 0 && errno == EINTR) continue;
            if (n <= 0) { ::close(fd); ::unlink(tmp.c_str()); return false; }
            off += static_cast<std::size_t>(n);
        }
        bool ok = (::fchmod(fd, mode) == 0 && ::fchown(fd, 0, 0) == 0 && ::fsync(fd) == 0);
        ::close(fd);
        if (!ok || ::rename(tmp.c_str(), dest.c_str()) != 0) { ::unlink(tmp.c_str()); return false; }
        return true;
    }

    auto secure_wipe_and_unlink_macos(std::filesystem::path const& path) noexcept -> void {
        int fd = ::open(path.c_str(), O_RDWR | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
        if (fd >= 0) {
            struct stat st{};
            if (::fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && st.st_size > 0 && st.st_size <= 8 * 1024 * 1024) {
                std::array<char, 4096> zeros{};
                std::size_t rem = static_cast<std::size_t>(st.st_size);
                while (rem > 0) {
                    std::size_t chunk = std::min(rem, zeros.size());
                    auto w = ::write(fd, zeros.data(), chunk);
                    if (w < 0 && errno == EINTR) continue;
                    if (w <= 0) break;
                    rem -= static_cast<std::size_t>(w);
                }
                (void)::fsync(fd);
            }
            ::close(fd);
        }
        (void)::unlink(path.c_str());
    }

    auto wipe_macos_runtime_dir() noexcept -> void {
        std::filesystem::path const rt_dir(desktop::kMacTunHelperRuntimeDir);
        struct stat st{};
        if (::lstat(rt_dir.c_str(), &st) != 0 || !S_ISDIR(st.st_mode)) return;
        std::error_code ec;
        for (auto const& ent : std::filesystem::directory_iterator(rt_dir, ec)) {
            if (ec) break;
            secure_wipe_and_unlink_macos(ent.path());
        }
    }

    auto ensure_root_private_dir_macos(std::filesystem::path const& dir) -> bool {
        struct stat st{};
        if (::lstat(dir.c_str(), &st) == 0) {
            if (!S_ISDIR(st.st_mode)) return false;
        } else {
            if (::mkdir(dir.c_str(), 0700) != 0 && errno != EEXIST) return false;
            if (::lstat(dir.c_str(), &st) != 0 || !S_ISDIR(st.st_mode)) return false;
        }
        return ::chown(dir.c_str(), 0, 0) == 0 && ::chmod(dir.c_str(), 0700) == 0;
    }

    auto read_owner_file_macos(
        std::filesystem::path const& path, uid_t owner_uid, bool require_private_mode, std::size_t max_bytes)
        -> std::expected<std::string, std::string> {
        int fd = ::open(path.c_str(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
        if (fd < 0) return std::unexpected("failed to open owner file");
        struct stat st{};
        if (::fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_uid != owner_uid) {
            ::close(fd);
            return std::unexpected("file failed owner verification");
        }
        if (require_private_mode && (st.st_mode & 07077) != 0) {
            ::close(fd);
            return std::unexpected("secret file must be owner-only (0600)");
        }
        if (st.st_size < 0 || static_cast<std::size_t>(st.st_size) > max_bytes) {
            ::close(fd);
            return std::unexpected("file exceeds maximum allowed size");
        }
        std::string out;
        out.reserve(static_cast<std::size_t>(st.st_size));
        std::array<char, 8192> buf{};
        for (;;) {
            auto r = ::read(fd, buf.data(), buf.size());
            if (r < 0 && errno == EINTR) continue;
            if (r < 0) { ::close(fd); return std::unexpected("failed to read file"); }
            if (r == 0) break;
            if (out.size() + static_cast<std::size_t>(r) > max_bytes) {
                ::close(fd);
                return std::unexpected("file grew beyond maximum allowed size");
            }
            out.append(buf.data(), static_cast<std::size_t>(r));
        }
        ::close(fd);
        return out;
    }

    auto stage_macos_runtime_config(
        desktop::TunHelperPinnedConfig const& cfg, uid_t owner_uid) -> std::expected<std::filesystem::path, std::string> {
        std::filesystem::path const rt_dir(desktop::kMacTunHelperRuntimeDir);
        if (!ensure_root_dir(rt_dir.parent_path()) || !ensure_root_private_dir_macos(rt_dir)) {
            return std::unexpected("failed to prepare root-only runtime staging directory");
        }
        wipe_macos_runtime_dir();

        auto kdl = read_owner_file_macos(cfg.config, owner_uid, false, 4 * 1024 * 1024);
        if (!kdl) return std::unexpected("failed to read pinned config.kdl: " + kdl.error());

        std::filesystem::path const secrets_root = cfg.workdir.empty()
            ? std::filesystem::path{} : (std::filesystem::path(cfg.workdir) / "secrets");
        auto rewritten = desktop::rewrite_kdl_secret_paths(
            *kdl, secrets_root,
            [&](std::filesystem::path const& src, std::size_t idx) -> std::expected<std::string, std::string> {
                auto bytes = read_owner_file_macos(src, owner_uid, true, 1024 * 1024);
                if (!bytes) return std::unexpected("failed to stage secret file: " + bytes.error());
                auto const dst = rt_dir / std::format("secret-{}.dat", idx);
                bool const ok = write_root_file_atomic(dst, *bytes, 0600);
                for (volatile char& ch : *bytes) ch = 0;
                if (!ok) return std::unexpected("failed to write root-owned staged secret");
                return dst.string();
            },
            cfg.workdir.empty() ? std::filesystem::path{} : std::filesystem::path(cfg.workdir));
        if (!rewritten) {
            wipe_macos_runtime_dir();
            return std::unexpected(rewritten.error());
        }

        auto const staged_cfg = rt_dir / "config.kdl";
        if (!write_root_file_atomic(staged_cfg, rewritten->rewritten_kdl, 0600)) {
            wipe_macos_runtime_dir();
            return std::unexpected("failed to write root-owned staged config.kdl");
        }
        return staged_cfg;
    }
}
