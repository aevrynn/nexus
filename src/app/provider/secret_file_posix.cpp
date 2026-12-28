// POSIX hardened secret file writer (component-wise O_NOFOLLOW walk, O_NONBLOCK probe,
// O_CREAT|O_EXCL 0600, atomic no-replace linkat + batch rollback, dev/ino cache revalidation).
module;
#include <cerrno>
#include <fcntl.h>
#include <stdio.h>
#include <sys/file.h>
#include <sys/stat.h>
#if __has_include(<sys/syscall.h>)
#include <sys/syscall.h>
#endif
#include <unistd.h>

module provider.secret_file;
import std;
import crypto;
import encoding.hex;
import platform.os_fs;

namespace provider {
    namespace {
        struct FdGuard {
            int fd = -1;
            explicit FdGuard(int f = -1) noexcept : fd(f) {}
            FdGuard(FdGuard const&) = delete;
            auto operator=(FdGuard const&) -> FdGuard& = delete;
            FdGuard(FdGuard&& o) noexcept : fd(std::exchange(o.fd, -1)) {}
            auto operator=(FdGuard&& o) noexcept -> FdGuard& {
                if (this != &o) {
                    if (fd >= 0) ::close(fd);
                    fd = std::exchange(o.fd, -1);
                }
                return *this;
            }
            ~FdGuard() { if (fd >= 0) ::close(fd); }
            auto close_checked() noexcept -> bool {
                int f = std::exchange(fd, -1);
                return f < 0 || ::close(f) == 0;
            }
        };

        constexpr char const* kDirLockFile = ".nexus-secret.lock";

        struct DirLockGuard {
            FdGuard fd;
            DirLockGuard() = default;
            explicit DirLockGuard(FdGuard f) noexcept : fd(std::move(f)) {}
            DirLockGuard(DirLockGuard const&) = delete;
            auto operator=(DirLockGuard const&) -> DirLockGuard& = delete;
            DirLockGuard(DirLockGuard&&) noexcept = default;
            auto operator=(DirLockGuard&&) noexcept -> DirLockGuard& = default;
            ~DirLockGuard() {
                if (fd.fd >= 0) (void)::flock(fd.fd, LOCK_UN);
            }
        };

        auto lock_secrets_dir(int dfd, bool exclusive, bool create_if_missing)
            -> std::expected<DirLockGuard, std::string> {
            int flags = (exclusive ? O_RDWR : O_RDONLY) | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC;
            if (create_if_missing) flags |= O_CREAT;
            int raw_fd = ::openat(dfd, kDirLockFile, flags, 0600);
            if (raw_fd < 0) {
                if (!create_if_missing && errno == ENOENT) return DirLockGuard{};
                return std::unexpected("cannot open secrets-dir lock file safely");
            }
            FdGuard lfd(raw_fd);
            struct stat st{};
            if (::fstat(lfd.fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_uid != ::geteuid())
                return std::unexpected("unsafe secrets-dir lock file");
            if (create_if_missing && (st.st_mode & 0777) != 0600) {
                if (::fchmod(lfd.fd, 0600) != 0)
                    return std::unexpected("cannot enforce 0600 on secrets-dir lock file");
            }
            int op = exclusive ? LOCK_EX : LOCK_SH;
            while (::flock(lfd.fd, op) != 0) {
                if (errno == EINTR) continue;
                return std::unexpected("cannot acquire flock on secrets-dir lock file");
            }
            return DirLockGuard(std::move(lfd));
        }

        // Atomically installs tmp_name -> final_name without ever replacing an existing target.
        // Uses linkat, falling back ONLY to Linux renameat2(RENAME_NOREPLACE); never replacing renameat.
        auto install_temp_noreplace(int dfd, std::string const& tmp_name, std::string const& final_name) noexcept -> int {
            if (::linkat(dfd, tmp_name.c_str(), dfd, final_name.c_str(), 0) == 0) {
                (void)::unlinkat(dfd, tmp_name.c_str(), 0);
                return 0;
            }
            int err = errno;
            if (err == EEXIST) {
                (void)::unlinkat(dfd, tmp_name.c_str(), 0);
                return EEXIST;
            }
#if defined(SYS_renameat2)
            if (err == EPERM || err == EOPNOTSUPP || err == ENOSYS || err == EXDEV) {
                constexpr unsigned kRenameNoReplace = 1u;
                if (::syscall(SYS_renameat2, dfd, tmp_name.c_str(), dfd, final_name.c_str(), kRenameNoReplace) == 0)
                    return 0;
                err = errno;
                if (err == EEXIST) {
                    (void)::unlinkat(dfd, tmp_name.c_str(), 0);
                    return EEXIST;
                }
            }
#endif
            (void)::unlinkat(dfd, tmp_name.c_str(), 0);
            return err != 0 ? err : EOPNOTSUPP;
        }

        auto valid_secret_leaf_name(std::string_view name) noexcept -> bool {
            return !name.empty() && name != "." && name != ".." && name != kDirLockFile &&
                   !name.contains('/') && !name.contains('\0');
        }

        auto take_component(std::string_view& path) noexcept -> std::string_view {
            auto part = platform::take_path_component(path);
            while (part == ".") part = platform::take_path_component(path);
            return part;
        }

        auto stat_to_identity(struct stat const& st) noexcept -> SecretFileIdentity {
            return {static_cast<std::uint64_t>(st.st_dev), static_cast<std::uint64_t>(st.st_ino), true};
        }

        // Walks every directory component from '/' with O_DIRECTORY | O_NOFOLLOW so parent symlinks
        // cannot redirect writes, and returns the pinned directory fd.
        auto open_safe_secrets_dir(std::filesystem::path const& dir, bool create_missing)
            -> std::expected<FdGuard, std::string> {
            auto abs_r = resolve_secrets_dir_lexical(dir);
            if (!abs_r) return std::unexpected(abs_r.error());
            auto const& abs = *abs_r;

            int root_fd = ::open("/", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
            if (root_fd < 0) return std::unexpected("cannot open filesystem root");
            FdGuard cur(root_fd);

            std::string_view remaining = abs.native();
            if (remaining.contains('\0')) return std::unexpected("invalid component in secrets-dir");
            auto part = take_component(remaining);
            if (part.empty()) return std::unexpected("refusing to use filesystem root as secrets-dir");

            std::string name;
            for (; !part.empty(); part = take_component(remaining)) {
                if (part == "..") return std::unexpected("invalid component in secrets-dir: " + dir.string());
                name.assign(part);
                int next = ::openat(cur.fd, name.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
                if (next < 0 && errno == ENOENT && create_missing) {
                    if (::mkdirat(cur.fd, name.c_str(), 0700) != 0 && errno != EEXIST)
                        return std::unexpected("cannot create secrets-dir component: " + dir.string());
                    next = ::openat(cur.fd, name.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
                }
                if (next < 0)
                    return std::unexpected("cannot open secrets-dir safely (symlink or invalid directory): " + dir.string());
                FdGuard next_guard(next);
                struct stat st{};
                if (::fstat(next_guard.fd, &st) != 0 || !S_ISDIR(st.st_mode))
                    return std::unexpected("secrets-dir component is not a directory: " + dir.string());
                cur = std::move(next_guard);
            }

            struct stat st{};
            if (::fstat(cur.fd, &st) != 0 || !S_ISDIR(st.st_mode) || st.st_uid != ::geteuid())
                return std::unexpected("unsafe secrets-dir ownership: " + dir.string());
            if (create_missing) {
                if (::fchmod(cur.fd, 0700) != 0)
                    return std::unexpected("cannot enforce 0700 permissions on secrets-dir: " + dir.string());
            } else if ((st.st_mode & 077) != 0) {
                return std::unexpected("unsafe secrets-dir permissions (expected 0700): " + dir.string());
            }
            return cur;
        }

        auto make_unique_temp_name(std::string_view base) -> std::string {
            static std::atomic<std::uint64_t> seq{0};
            std::array<std::uint8_t, 8> rnd{};
            std::string suffix;
            if (crypto::random_bytes(rnd)) {
                suffix = encoding::hex_encode(rnd);
            } else {
                suffix = std::to_string(seq.fetch_add(1, std::memory_order_relaxed));
            }
            return std::format(".{}.tmp.{}.{}.{}", base, ::getpid(),
                               seq.fetch_add(1, std::memory_order_relaxed), suffix);
        }

        struct TempFileResult {
            std::string name;
            SecretFileIdentity identity{};
        };

        auto write_temp_secret_at(int dfd, std::string_view filename, std::string_view content,
                                  std::string_view display_path) -> std::expected<TempFileResult, std::string> {
            auto tmp = make_unique_temp_name(filename);
            int raw_fd = ::openat(dfd, tmp.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
            if (raw_fd < 0) return std::unexpected("cannot create secret file: " + std::string(display_path));
            FdGuard fd(raw_fd);
            auto drop = [&] {
                fd.close_checked();
                (void)::unlinkat(dfd, tmp.c_str(), 0);
            };
            if (::fchmod(fd.fd, 0600) != 0) {
                drop();
                return std::unexpected("cannot chmod secret file: " + std::string(display_path));
            }
            for (std::size_t off = 0; off < content.size();) {
                auto n = ::write(fd.fd, content.data() + off, content.size() - off);
                if (n <= 0) {
                    if (n < 0 && errno == EINTR) continue;
                    drop();
                    return std::unexpected("cannot write secret file: " + std::string(display_path));
                }
                off += static_cast<std::size_t>(n);
            }
            struct stat st{};
            if (::fstat(fd.fd, &st) != 0 || !S_ISREG(st.st_mode)) {
                drop();
                return std::unexpected("cannot stat secret file: " + std::string(display_path));
            }
            auto id = stat_to_identity(st);
            if (!fd.close_checked()) {
                (void)::unlinkat(dfd, tmp.c_str(), 0);
                return std::unexpected("cannot close secret file: " + std::string(display_path));
            }
            return TempFileResult{std::move(tmp), id};
        }

        auto existing_secret_matches(int dfd, std::string const& filename, std::string_view content,
                                     SecretFileIdentity* id_out = nullptr) -> bool {
            int raw_fd = ::openat(dfd, filename.c_str(), O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC);
            if (raw_fd < 0) return false;
            FdGuard fd(raw_fd);
            struct stat st{};
            if (::fstat(fd.fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_uid != ::geteuid() ||
                (st.st_mode & 0777) != 0600 || static_cast<std::size_t>(st.st_size) != content.size())
                return false;
            std::string existing(content.size(), '\0');
            struct WipeStr {
                std::string& s;
                ~WipeStr() { if (!s.empty()) crypto::cleanse({reinterpret_cast<std::uint8_t*>(s.data()), s.size()}); }
            } wipe_existing{existing};
            for (std::size_t off = 0; off < existing.size();) {
                auto n = ::read(fd.fd, existing.data() + off, existing.size() - off);
                if (n < 0) { if (errno == EINTR) continue; return false; }
                if (n == 0) return false;
                off += static_cast<std::size_t>(n);
            }
            if (!crypto::constant_time_equal(
                    {reinterpret_cast<std::uint8_t const*>(existing.data()), existing.size()},
                    {reinterpret_cast<std::uint8_t const*>(content.data()), content.size()})) return false;
            if (id_out) *id_out = stat_to_identity(st);
            return true;
        }
    }

    auto is_host_absolute_path(std::string_view path) noexcept -> bool {
        return is_posix_absolute_path(path);
    }

    auto write_secret_files_batch(
        std::filesystem::path const& dir,
        std::span<SecretFileWrite const> items) -> std::expected<void, std::string> {
        if (items.empty()) return {};
        auto dfd_r = open_safe_secrets_dir(dir, true);
        if (!dfd_r) return std::unexpected(dfd_r.error());
        FdGuard dfd = std::move(*dfd_r);
        // Serialize batch publication, reuse verification, and rollback across concurrent writers.
        auto lock_r = lock_secrets_dir(dfd.fd, true, true);
        if (!lock_r) return std::unexpected(lock_r.error());

        struct PendingInstall {
            std::string tmp_name;
            std::string final_name;
            std::string_view content;
            std::string display_path;
        };
        std::vector<PendingInstall> pending;
        pending.reserve(items.size());
        std::vector<std::uint8_t> temp_live;
        temp_live.reserve(items.size());
        std::vector<std::size_t> newly_installed_idx;
        newly_installed_idx.reserve(items.size());
        struct PublishGuard {
            int dfd;
            std::vector<PendingInstall> const& pending;
            std::vector<std::uint8_t> const& temp_live;
            std::vector<std::size_t> const& installed;
            bool committed = false;
            ~PublishGuard() noexcept {
                if (committed) return;
                for (std::size_t i = 0; i < pending.size(); ++i)
                    if (temp_live[i]) (void)::unlinkat(dfd, pending[i].tmp_name.c_str(), 0);
                for (std::size_t idx : installed)
                    (void)::unlinkat(dfd, pending[idx].final_name.c_str(), 0);
            }
        } publish_guard{dfd.fd, pending, temp_live, newly_installed_idx};
        std::unordered_map<std::string, std::string_view> seen_batch;

        for (auto const& item : items) {
            if (!valid_secret_leaf_name(item.filename))
                return std::unexpected("invalid secret filename: " + item.display_path);
            if (auto it = seen_batch.find(item.filename); it != seen_batch.end()) {
                if (it->second == item.content) continue;
                return std::unexpected("conflicting duplicate secret filename in batch: " + item.display_path);
            }
            seen_batch.emplace(item.filename, item.content);

            if (existing_secret_matches(dfd.fd, item.filename, item.content))
                continue;

            struct stat target_st{};
            if (::fstatat(dfd.fd, item.filename.c_str(), &target_st, AT_SYMLINK_NOFOLLOW) == 0) {
                if (!S_ISREG(target_st.st_mode))
                    return std::unexpected("refusing to replace non-regular secret path: " + item.display_path);
                return std::unexpected("refusing to overwrite existing secret file with different content: " + item.display_path);
            }
            std::string fn(item.filename), disp(item.display_path);
            auto tmp = write_temp_secret_at(dfd.fd, fn, item.content, disp);
            if (!tmp) return std::unexpected(tmp.error());
            pending.push_back({std::move(tmp->name), std::move(fn), item.content, std::move(disp)});
            temp_live.push_back(1u);
        }

        for (std::size_t i = 0; i < pending.size(); ++i) {
            auto const& p = pending[i];
            int err = install_temp_noreplace(dfd.fd, p.tmp_name, p.final_name);
            if (err == 0) {
                temp_live[i] = 0u;
                newly_installed_idx.push_back(i);
                continue;
            }
            if (err == EEXIST) {
                if (existing_secret_matches(dfd.fd, p.final_name, p.content)) {
                    (void)::unlinkat(dfd.fd, p.tmp_name.c_str(), 0);
                    temp_live[i] = 0u;
                    continue; // Concurrent identical content-addressed install; do not rollback.
                }
                return std::unexpected("refusing to overwrite existing secret file: " + p.display_path);
            }
            return std::unexpected("cannot install secret file atomically without replace: " + p.display_path);
        }
        if (!newly_installed_idx.empty()) {
            while (::fsync(dfd.fd) != 0) {
                if (errno == EINTR) continue;
                return std::unexpected("cannot sync secrets directory after install");
            }
        }
        publish_guard.committed = true;
        return {};
    }

    auto write_secret_file_memoized(
        std::filesystem::path const& dir,
        std::string_view filename,
        std::string_view content) -> std::expected<WriteSecretResult, std::string> {
        if (!valid_secret_leaf_name(filename))
            return std::unexpected("invalid secret filename");
        auto dfd_r = open_safe_secrets_dir(dir, true);
        if (!dfd_r) return std::unexpected(dfd_r.error());
        FdGuard dfd = std::move(*dfd_r);
        auto lock_r = lock_secrets_dir(dfd.fd, true, true);
        if (!lock_r) return std::unexpected(lock_r.error());

        std::string fname(filename);
        auto display = (dir / fname).string();
        SecretFileIdentity existing_id{};
        if (existing_secret_matches(dfd.fd, fname, content, &existing_id))
            return WriteSecretResult{.created = false, .identity = existing_id};

        struct stat st{};
        bool existed = false;
        if (::fstatat(dfd.fd, fname.c_str(), &st, AT_SYMLINK_NOFOLLOW) == 0) {
            if (!S_ISREG(st.st_mode) || st.st_uid != ::geteuid())
                return std::unexpected("refusing to replace non-regular or unowned secret path: " + display);
            existed = true;
        }
        auto tmp = write_temp_secret_at(dfd.fd, fname, content, display);
        if (!tmp) return std::unexpected(tmp.error());
        if (!existed) {
            int err = install_temp_noreplace(dfd.fd, tmp->name, fname);
            if (err == 0)
                return WriteSecretResult{.created = true, .identity = tmp->identity};
            if (err == EEXIST) {
                if (existing_secret_matches(dfd.fd, fname, content, &existing_id))
                    return WriteSecretResult{.created = false, .identity = existing_id};
                return std::unexpected("refusing to overwrite conflicting secret file: " + display);
            }
            return std::unexpected("cannot install secret file atomically without replace: " + display);
        }
        if (::renameat(dfd.fd, tmp->name.c_str(), dfd.fd, fname.c_str()) != 0) {
            (void)::unlinkat(dfd.fd, tmp->name.c_str(), 0);
            return std::unexpected("cannot install secret file: " + display);
        }
        return WriteSecretResult{.created = false, .identity = tmp->identity};
    }

    auto verify_secret_file_identity(
        std::filesystem::path const& dir,
        std::string_view filename,
        SecretFileIdentity const& expected) -> bool {
        if (!expected.valid || !valid_secret_leaf_name(filename)) return false;
        auto dfd_r = open_safe_secrets_dir(dir, false);
        if (!dfd_r) return false;
        auto lock_r = lock_secrets_dir(dfd_r->fd, false, false);
        if (!lock_r) return false;
        std::string fname(filename);
        int raw_fd = ::openat(dfd_r->fd, fname.c_str(), O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC);
        if (raw_fd < 0) return false;
        FdGuard fd(raw_fd);
        struct stat st{};
        if (::fstat(fd.fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_uid != ::geteuid() ||
            (st.st_mode & 0777) != 0600)
            return false;
        return stat_to_identity(st) == expected;
    }

    auto read_safe_secret_file(
        std::filesystem::path const& base_dir,
        std::filesystem::path const& rel_path,
        std::size_t max_bytes) -> std::expected<std::string, std::string> {
        if (rel_path.empty() || rel_path.is_absolute())
            return std::unexpected("secret path must be relative to secrets-dir");
        auto cur_r = open_safe_secrets_dir(base_dir, false);
        if (!cur_r) return std::unexpected(cur_r.error());
        FdGuard cur = std::move(*cur_r);
        auto lock_r = lock_secrets_dir(cur.fd, false, false);
        if (!lock_r) return std::unexpected(lock_r.error());

        std::string_view remaining = rel_path.native();
        auto part = take_component(remaining);
        if (part.empty()) return std::unexpected("empty relative secret path");
        std::string name;
        for (;;) {
            if (!valid_secret_leaf_name(part))
                return std::unexpected("invalid relative secret path component");
            name.assign(part);
            part = take_component(remaining);
            if (part.empty()) break;
            int next = ::openat(cur.fd, name.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
            if (next < 0) return std::unexpected("cannot open secret subdirectory safely");
            FdGuard next_g(next);
            struct stat dst{};
            if (::fstat(next_g.fd, &dst) != 0 || !S_ISDIR(dst.st_mode) || dst.st_uid != ::geteuid() ||
                (dst.st_mode & 077) != 0)
                return std::unexpected("unsafe secret subdirectory");
            cur = std::move(next_g);
        }

        int raw_fd = ::openat(cur.fd, name.c_str(), O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC);
        if (raw_fd < 0) return std::unexpected("cannot open managed secret file safely");
        FdGuard fd(raw_fd);
        struct stat st{};
        if (::fstat(fd.fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_uid != ::geteuid() ||
            (st.st_mode & 077) != 0)
            return std::unexpected("managed secret file is not an owned private regular file");
        if (st.st_size < 0 || static_cast<std::uint64_t>(st.st_size) > max_bytes)
            return std::unexpected("managed secret file exceeds maximum size");
        std::string data;
        data.reserve(static_cast<std::size_t>(st.st_size));
        std::array<char, 8192> buf{};
        struct WipeBuf {
            std::array<char, 8192>& b;
            ~WipeBuf() { crypto::cleanse({reinterpret_cast<std::uint8_t*>(b.data()), b.size()}); }
        } wipe_buf{buf};
        for (;;) {
            auto n = ::read(fd.fd, buf.data(), buf.size());
            if (n < 0) {
                if (errno == EINTR) continue;
                if (!data.empty()) crypto::cleanse({reinterpret_cast<std::uint8_t*>(data.data()), data.size()});
                return std::unexpected("failed reading managed secret file");
            }
            if (n == 0) break;
            if (data.size() + static_cast<std::size_t>(n) > max_bytes) {
                if (!data.empty()) crypto::cleanse({reinterpret_cast<std::uint8_t*>(data.data()), data.size()});
                return std::unexpected("managed secret file grew beyond maximum size");
            }
            data.append(buf.data(), static_cast<std::size_t>(n));
        }
        return data;
    }

    auto remove_safe_secret_file(std::filesystem::path const& dir, std::string_view filename) noexcept -> bool {
        if (!valid_secret_leaf_name(filename)) return false;
        auto dfd_r = open_safe_secrets_dir(dir, false);
        if (!dfd_r) return false;
        auto lock_r = lock_secrets_dir(dfd_r->fd, true, false);
        if (!lock_r) return false;
        std::string fname(filename);
        struct stat st{};
        if (::fstatat(dfd_r->fd, fname.c_str(), &st, AT_SYMLINK_NOFOLLOW) != 0 ||
            !S_ISREG(st.st_mode) || st.st_uid != ::geteuid())
            return false;
        return ::unlinkat(dfd_r->fd, fname.c_str(), 0) == 0;
    }
}
