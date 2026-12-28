module;
#include <cerrno>
#include <csignal>
#include <cstdio>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

module platform.os_fs;
import std;

namespace platform {
    auto is_absolute_path(std::string_view path) noexcept -> bool {
        return !path.empty() && path.find('\0') == std::string_view::npos && path.front() == '/';
    }

    auto ignore_sigpipe() noexcept -> bool {
#ifdef SIGPIPE
        return std::signal(SIGPIPE, SIG_IGN) != SIG_ERR;
#else
        return true;
#endif
    }

    auto reload_signal_number() noexcept -> std::optional<int> {
#ifdef SIGHUP
        return SIGHUP;
#else
        return std::nullopt;
#endif
    }

    auto traffic_signal_number() noexcept -> std::optional<int> {
#ifdef SIGUSR1
        return SIGUSR1;
#else
        return std::nullopt;
#endif
    }

    auto write_fd_signal_safe(int fd, std::uint8_t byte) noexcept -> void {
        int const saved_errno = errno;
        if (fd >= 0) (void)::write(fd, &byte, 1);
        errno = saved_errno;
    }

    ProcessStopEvent::ProcessStopEvent() noexcept = default;
    ProcessStopEvent::~ProcessStopEvent() = default;
    auto ProcessStopEvent::signaled() const noexcept -> bool { return false; }

    auto ensure_private_directory(std::filesystem::path const& dir) -> std::expected<void, std::string> {
        if (dir.empty()) return std::unexpected("invalid empty directory path");
        std::error_code ec;
        auto abs = dir.is_absolute() ? dir.lexically_normal()
            : (std::filesystem::current_path(ec) / dir).lexically_normal();
        if (ec || abs.empty()) return std::unexpected("cannot resolve directory path: " + dir.string());
        int cur = ::open("/", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        if (cur < 0) return std::unexpected("cannot open root directory");
        struct FdGuard { int fd; ~FdGuard() { if (fd >= 0) ::close(fd); } } guard{cur};
        std::string_view remaining = abs.native();
        if (remaining.contains('\0')) return std::unexpected("invalid private directory path");
        auto part = take_path_component(remaining);
        if (part.empty()) return std::unexpected("refusing root directory as private directory");
        std::string name;
        while (!part.empty()) {
            if (part == "." || part == "..") return std::unexpected("unsafe path: " + dir.string());
            name.assign(part);
            part = take_path_component(remaining);
            bool const last = part.empty();
            int next = ::openat(guard.fd, name.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
            if (next < 0 && !last && (errno == ELOOP || errno == ENOTDIR)) {
                struct stat lst{};
                if (::fstatat(guard.fd, name.c_str(), &lst, AT_SYMLINK_NOFOLLOW) == 0 &&
                    S_ISLNK(lst.st_mode) && (lst.st_uid == 0 || lst.st_uid == ::geteuid())) {
                    next = ::openat(guard.fd, name.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
                }
            }
            if (next < 0 && errno == ENOENT) {
                if (::mkdirat(guard.fd, name.c_str(), 0700) != 0 && errno != EEXIST)
                    return std::unexpected("cannot create directory: " + dir.string());
                next = ::openat(guard.fd, name.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
            }
            if (next < 0) return std::unexpected("cannot open directory safely: " + dir.string());
            ::close(guard.fd);
            guard.fd = next;
            if (last) {
                struct stat st{};
                if (::fstat(guard.fd, &st) != 0 || !S_ISDIR(st.st_mode) ||
                    st.st_uid != ::geteuid() || ::fchmod(guard.fd, 0700) != 0)
                    return std::unexpected("unsafe directory ownership or permissions: " + dir.string());
            }
        }
        return {};
    }

    auto write_private_file_atomic(std::filesystem::path const& path, std::string_view data,
        bool canonicalize_parent, bool set_windows_owner_perms) -> std::expected<void, std::string> {
        (void)set_windows_owner_perms;
        static std::atomic<std::uint64_t> seq{0};
        std::error_code ec;
        auto parent = path.has_parent_path() ? path.parent_path() : std::filesystem::current_path(ec);
        if (ec || parent.empty()) return std::unexpected("invalid file path: " + path.string());
        if (canonicalize_parent) {
            if (!std::filesystem::exists(parent, ec)) {
                if (auto made = ensure_private_directory(parent); !made) return made;
            }
            parent = std::filesystem::weakly_canonical(parent, ec);
            if (ec) return std::unexpected("cannot canonicalize output directory: " + ec.message());
        }
        auto const base = path.filename().string();
        if (base.empty() || base == "." || base == "..") return std::unexpected("invalid file path: " + path.string());
        int const dfd = ::open(parent.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
        if (dfd < 0) return std::unexpected("cannot open parent directory: " + parent.string());
        struct DirFd { int fd; ~DirFd() { if (fd >= 0) ::close(fd); } } d{dfd};
        struct stat dst{};
        if (::fstat(dfd, &dst) != 0 || !S_ISDIR(dst.st_mode) || dst.st_uid != ::geteuid())
            return std::unexpected("unsafe parent directory: " + parent.string());
        if ((dst.st_mode & (S_IWGRP | S_IWOTH)) != 0)
            return std::unexpected("unsafe parent directory: " + parent.string());
        auto const tmp = std::format(".{}.tmp.{}.{}", base, ::getpid(), seq.fetch_add(1, std::memory_order_relaxed));
        int const fd = ::openat(dfd, tmp.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
        if (fd < 0) return std::unexpected("cannot create file: " + path.string());
        auto drop = [&] { ::close(fd); (void)::unlinkat(dfd, tmp.c_str(), 0); };
        if (::fchmod(fd, 0600) != 0) { drop(); return std::unexpected("cannot chmod file: " + path.string()); }
        for (std::size_t off = 0; off < data.size();) {
            auto const n = ::write(fd, data.data() + off, data.size() - off);
            if (n <= 0) {
                if (n < 0 && errno == EINTR) continue;
                drop();
                return std::unexpected("failed writing file: " + path.string());
            }
            off += static_cast<std::size_t>(n);
        }
        if (::close(fd) != 0 || ::renameat(dfd, tmp.c_str(), dfd, base.c_str()) != 0) {
            (void)::unlinkat(dfd, tmp.c_str(), 0);
            return std::unexpected("failed installing file: " + path.string());
        }
        return {};
    }

    auto atomic_replace_path(std::filesystem::path const& source,
        std::filesystem::path const& destination) -> std::error_code {
        if (source.empty() || destination.empty()) return std::make_error_code(std::errc::invalid_argument);
        if (::rename(source.c_str(), destination.c_str()) == 0) return {};
        return {errno, std::generic_category()};
    }

    auto is_reparse_or_symlink(std::filesystem::path const& path) noexcept
        -> std::expected<bool, std::error_code> {
        if (path.empty()) return std::unexpected(std::make_error_code(std::errc::invalid_argument));
        struct stat info{};
        if (::lstat(path.c_str(), &info) == 0) return S_ISLNK(info.st_mode);
        if (errno == ENOENT) return false;
        return std::unexpected(std::error_code{errno, std::generic_category()});
    }

    auto read_confined_regular_file(std::filesystem::path const& root, std::string_view rel_path,
        std::size_t max_bytes, bool head_only) -> ConfinedFileRead {
        using S = ConfinedFileRead::Status;
        if (root.empty() || rel_path.empty()) return {S::forbidden, 0, {}};
        std::vector<std::string> segs;
        for (std::size_t pos = 0; pos < rel_path.size();) {
            auto slash = rel_path.find('/', pos);
            auto seg = slash == std::string_view::npos ? rel_path.substr(pos) : rel_path.substr(pos, slash - pos);
            if (seg.empty() || seg == "." || seg == ".." || seg.front() == '.' || seg.contains('\0') || seg.contains('\\'))
                return {S::forbidden, 0, {}};
            segs.emplace_back(seg);
            if (slash == std::string_view::npos) break;
            pos = slash + 1;
        }
        if (segs.empty()) return {S::forbidden, 0, {}};
        struct Fd { int v = -1; ~Fd() { if (v >= 0) ::close(v); } };
        Fd dir{::open(root.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC)};
        if (dir.v < 0) return {S::not_found, 0, {}};
        for (std::size_t i = 0; i + 1 < segs.size(); ++i) {
            int next = ::openat(dir.v, segs[i].c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
            if (next < 0) {
                if (errno == ELOOP) return {S::forbidden, 0, {}};
                if (errno == ENOENT || errno == ENOTDIR) return {S::not_found, 0, {}};
                return {S::io_error, 0, {}};
            }
            ::close(dir.v);
            dir.v = next;
        }
        Fd leaf{::openat(dir.v, segs.back().c_str(), O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)};
        if (leaf.v < 0) {
            if (errno == ELOOP) return {S::forbidden, 0, {}};
            if (errno == EISDIR) return {S::is_directory, 0, {}};
            if (errno == ENOENT || errno == ENOTDIR) return {S::not_found, 0, {}};
            return {S::io_error, 0, {}};
        }
        struct stat st{};
        if (::fstat(leaf.v, &st) != 0) return {S::io_error, 0, {}};
        if (S_ISDIR(st.st_mode)) return {S::is_directory, 0, {}};
        if (!S_ISREG(st.st_mode)) return {S::forbidden, 0, {}};
        if (st.st_size < 0 || static_cast<std::uint64_t>(st.st_size) > max_bytes)
            return {S::too_large, st.st_size > 0 ? static_cast<std::uint64_t>(st.st_size) : 0u, {}};
        std::size_t const want = static_cast<std::size_t>(st.st_size);
        if (head_only) return {S::ok, want, {}};
        std::string body(want, '\0');
        std::size_t off = 0;
        while (off < want) {
            auto n = ::read(leaf.v, body.data() + off, want - off);
            if (n < 0) { if (errno == EINTR) continue; return {S::io_error, 0, {}}; }
            if (n == 0) break;
            off += static_cast<std::size_t>(n);
        }
        body.resize(off);
        return {S::ok, off, std::move(body)};
    }
}
