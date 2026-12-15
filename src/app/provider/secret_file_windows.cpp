// Windows hardened secret file writer (component-wise reparse-safe NtCreateFile walk,
// pinned directory handle, handle-relative create/probe/rename/rollback, owner-only DACL).
module;
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <winternl.h>
#include <aclapi.h>
#include <sddl.h>
#ifdef _MSC_VER
#pragma comment(lib, "advapi32.lib")
#endif

module provider.secret_file;
import std;
import crypto;
import encoding.hex;
import platform.os_fs;

namespace provider {
    namespace {
        constexpr ULONG kFileOpen = 1u, kFileCreate = 2u;
        constexpr ULONG kDirOpts = 0x00000001u | 0x00200000u | 0x00000020u; // DIR | OPEN_REPARSE_POINT | SYNC
        constexpr ULONG kFileOpts = 0x00000040u | 0x00200000u | 0x00000020u; // NON_DIR | OPEN_REPARSE_POINT | SYNC
        constexpr ULONG kAnyOpts = 0x00200000u | 0x00000020u;
        constexpr ULONG kShareAll = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;
        constexpr NTSTATUS kStatusNotFound = static_cast<NTSTATUS>(0xC0000034u);
        constexpr NTSTATUS kStatusCollision = static_cast<NTSTATUS>(0xC0000035u);
        constexpr NTSTATUS kStatusPathNotFound = static_cast<NTSTATUS>(0xC000003Au);

        using NtCreateFileFn = NTSTATUS(NTAPI*)(
            PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, PIO_STATUS_BLOCK, PLARGE_INTEGER,
            ULONG, ULONG, ULONG, ULONG, PVOID, ULONG);

        auto nt_create_file_fn() noexcept -> NtCreateFileFn {
            static NtCreateFileFn fn = reinterpret_cast<NtCreateFileFn>(
                ::GetProcAddress(::GetModuleHandleW(L"ntdll.dll"), "NtCreateFile"));
            return fn;
        }

        struct WinHandle {
            HANDLE value = INVALID_HANDLE_VALUE;
            explicit WinHandle(HANDLE h = INVALID_HANDLE_VALUE) noexcept : value(h) {}
            WinHandle(WinHandle const&) = delete;
            auto operator=(WinHandle const&) -> WinHandle& = delete;
            WinHandle(WinHandle&& o) noexcept : value(std::exchange(o.value, INVALID_HANDLE_VALUE)) {}
            auto operator=(WinHandle&& o) noexcept -> WinHandle& {
                if (this != &o) { close_checked(); value = std::exchange(o.value, INVALID_HANDLE_VALUE); }
                return *this;
            }
            ~WinHandle() { if (value != INVALID_HANDLE_VALUE && value != nullptr) ::CloseHandle(value); }
            auto close_checked() noexcept -> bool {
                HANDLE h = std::exchange(value, INVALID_HANDLE_VALUE);
                return h == INVALID_HANDLE_VALUE || h == nullptr || ::CloseHandle(h) != 0;
            }
        };

        struct LocalMemGuard {
            HLOCAL ptr = nullptr;
            explicit LocalMemGuard(HLOCAL p = nullptr) noexcept : ptr(p) {}
            LocalMemGuard(LocalMemGuard const&) = delete;
            auto operator=(LocalMemGuard const&) -> LocalMemGuard& = delete;
            ~LocalMemGuard() { if (ptr) ::LocalFree(ptr); }
        };

        struct OwnerSecurity {
            std::vector<std::byte> user_token_buf;
            PSID user_sid = nullptr;
            PSECURITY_DESCRIPTOR sd = nullptr;
            OwnerSecurity() = default;
            OwnerSecurity(OwnerSecurity const&) = delete;
            auto operator=(OwnerSecurity const&) -> OwnerSecurity& = delete;
            OwnerSecurity(OwnerSecurity&& o) noexcept
                : user_token_buf(std::move(o.user_token_buf)), user_sid(std::exchange(o.user_sid, nullptr)),
                  sd(std::exchange(o.sd, nullptr)) {}
            ~OwnerSecurity() { if (sd) ::LocalFree(sd); }
        };

        auto valid_leaf(std::string_view n) noexcept -> bool {
            return !n.empty() && n != "." && n != ".." && n != ".secrets.lock" &&
                   !n.contains('/') && !n.contains('\\') && !n.contains(':') && !n.contains('\0');
        }

        auto to_wide(std::string_view s) -> std::wstring {
            return std::filesystem::path(std::u8string_view(
                reinterpret_cast<char8_t const*>(s.data()), s.size())).wstring();
        }

        auto to_id(BY_HANDLE_FILE_INFORMATION const& i) noexcept -> SecretFileIdentity {
            return {static_cast<std::uint64_t>(i.dwVolumeSerialNumber),
                    (static_cast<std::uint64_t>(i.nFileIndexHigh) << 32u) | i.nFileIndexLow, true};
        }

        auto is_dir_no_reparse(HANDLE h) noexcept -> bool {
            BY_HANDLE_FILE_INFORMATION info{};
            return ::GetFileInformationByHandle(h, &info) != 0 &&
                   (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0 &&
                   (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) == 0;
        }

        auto build_owner_security() -> std::expected<OwnerSecurity, std::string> {
            OwnerSecurity out{};
            HANDLE raw_tok = nullptr;
            if (!::OpenProcessToken(::GetCurrentProcess(), TOKEN_QUERY, &raw_tok))
                return std::unexpected("cannot query process token for secret DACL");
            WinHandle tok(raw_tok);
            DWORD need = 0;
            (void)::GetTokenInformation(tok.value, TokenUser, nullptr, 0, &need);
            if (!need || need > 65536) return std::unexpected("invalid process token user size");
            out.user_token_buf.resize(need);
            if (!::GetTokenInformation(tok.value, TokenUser, out.user_token_buf.data(), need, &need))
                return std::unexpected("cannot read process token user SID");
            out.user_sid = reinterpret_cast<TOKEN_USER const*>(out.user_token_buf.data())->User.Sid;
            if (!out.user_sid || !::IsValidSid(out.user_sid)) return std::unexpected("invalid process owner SID");
            LPWSTR sid_str = nullptr;
            if (!::ConvertSidToStringSidW(out.user_sid, &sid_str) || !sid_str)
                return std::unexpected("cannot format owner SID for secret DACL");
            LocalMemGuard sg(sid_str);
            std::wstring sddl = L"D:P(A;;GA;;;" + std::wstring(sid_str) + L")";
            if (!::ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.c_str(), SDDL_REVISION_1, &out.sd, nullptr) || !out.sd)
                return std::unexpected("cannot construct owner-only secret security descriptor");
            return out;
        }

        auto nt_open_rel(HANDLE dir_h, std::wstring& name, ACCESS_MASK access, ULONG attrs,
                         ULONG share, ULONG disp, ULONG opts, PSECURITY_DESCRIPTOR sd, HANDLE& out_h) noexcept -> NTSTATUS {
            auto fn = nt_create_file_fn();
            if (!fn || name.size() > 32766u) return static_cast<NTSTATUS>(0xC0000001u);
            UNICODE_STRING us{static_cast<USHORT>(name.size() * sizeof(wchar_t)),
                              static_cast<USHORT>(name.size() * sizeof(wchar_t)), name.data()};
            OBJECT_ATTRIBUTES oa{};
            InitializeObjectAttributes(&oa, &us, OBJ_CASE_INSENSITIVE, dir_h, sd);
            IO_STATUS_BLOCK iosb{};
            out_h = INVALID_HANDLE_VALUE;
            NTSTATUS st = fn(&out_h, access, &oa, &iosb, nullptr, attrs, share, disp, opts, nullptr, 0);
            if (!NT_SUCCESS(st)) out_h = INVALID_HANDLE_VALUE;
            return st;
        }

        [[nodiscard]] auto mark_delete(HANDLE h) noexcept -> bool {
            FILE_DISPOSITION_INFO disp{static_cast<BOOLEAN>(TRUE)};
            return ::SetFileInformationByHandle(h, FileDispositionInfo, &disp, sizeof(disp)) != 0;
        }

        auto rename_rel(HANDLE h, HANDLE dir_h, std::wstring const& target, bool replace) noexcept -> bool {
            if (target.size() >= 1024u) return false;
            std::size_t bytes = target.size() * sizeof(wchar_t);
            alignas(FILE_RENAME_INFO) std::array<std::byte, sizeof(FILE_RENAME_INFO) + 1024u * sizeof(wchar_t)> buf{};
            auto* info = reinterpret_cast<FILE_RENAME_INFO*>(buf.data());
            info->ReplaceIfExists = static_cast<BOOLEAN>(replace ? TRUE : FALSE);
            info->RootDirectory = dir_h;
            info->FileNameLength = static_cast<DWORD>(bytes);
            std::memcpy(info->FileName, target.data(), bytes);
            DWORD const total = static_cast<DWORD>(sizeof(FILE_RENAME_INFO) + bytes + sizeof(wchar_t));
            return ::SetFileInformationByHandle(h, FileRenameInfo, info, total) != 0;
        }

        auto is_private_owned(HANDLE h, PSID cur_user, SecretFileIdentity* id_out = nullptr, bool expect_dir = false) noexcept -> bool {
            BY_HANDLE_FILE_INFORMATION info{};
            if (!::GetFileInformationByHandle(h, &info) ||
                (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 ||
                ((info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0) != expect_dir ||
                !cur_user || !::IsValidSid(cur_user))
                return false;
            PSID owner_sid = nullptr; PACL dacl = nullptr; PSECURITY_DESCRIPTOR sd = nullptr;
            if (::GetSecurityInfo(h, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                    &owner_sid, nullptr, &dacl, nullptr, &sd) != ERROR_SUCCESS) return false;
            LocalMemGuard sg(sd);
            if (!owner_sid || !::IsValidSid(owner_sid) || !::EqualSid(owner_sid, cur_user) || !dacl) return false;
            std::array<std::byte, SECURITY_MAX_SID_SIZE> sys_b{}, adm_b{};
            DWORD sys_sz = static_cast<DWORD>(sys_b.size()), adm_sz = static_cast<DWORD>(adm_b.size());
            bool has_sys = ::CreateWellKnownSid(WinLocalSystemSid, nullptr, sys_b.data(), &sys_sz) != 0;
            bool has_adm = ::CreateWellKnownSid(WinBuiltinAdministratorsSid, nullptr, adm_b.data(), &adm_sz) != 0;
            ACL_SIZE_INFORMATION ai{};
            if (!::GetAclInformation(dacl, &ai, sizeof(ai), AclSizeInformation)) return false;
            for (DWORD i = 0; i < ai.AceCount; ++i) {
                LPVOID raw = nullptr;
                if (!::GetAce(dacl, i, &raw) || !raw) return false;
                auto const* hdr = static_cast<ACE_HEADER const*>(raw);
                if (hdr->AceType == ACCESS_DENIED_ACE_TYPE || hdr->AceType == ACCESS_DENIED_OBJECT_ACE_TYPE) continue;
                if (hdr->AceType != ACCESS_ALLOWED_ACE_TYPE) return false;
                auto sid = reinterpret_cast<PSID>(const_cast<DWORD*>(&static_cast<ACCESS_ALLOWED_ACE const*>(raw)->SidStart));
                if (!sid || !::IsValidSid(sid)) return false;
                if (!::EqualSid(sid, cur_user) && !(has_sys && ::EqualSid(sid, sys_b.data())) &&
                    !(has_adm && ::EqualSid(sid, adm_b.data()))) return false;
            }
            if (id_out) *id_out = to_id(info);
            return true;
        }

        auto open_safe_dir(std::filesystem::path const& dir, OwnerSecurity const& sec, bool create_missing)
            -> std::expected<WinHandle, std::string> {
            auto abs_r = resolve_secrets_dir_lexical(dir);
            if (!abs_r) return std::unexpected(abs_r.error());
            auto u8 = abs_r->u8string();
            std::string abs_utf8(reinterpret_cast<char const*>(u8.data()), u8.size());
            auto split = split_windows_absolute_root(abs_utf8);
            if (!split) return std::unexpected(split.error());
            if (split->parts.empty())
                return std::unexpected("refusing to use volume or share root as secrets-dir");
            auto root_w = to_wide(split->root);
            WinHandle cur(::CreateFileW(root_w.c_str(), FILE_LIST_DIRECTORY | FILE_TRAVERSE | FILE_READ_ATTRIBUTES,
                kShareAll, nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr));
            if (cur.value == INVALID_HANDLE_VALUE || !is_dir_no_reparse(cur.value))
                return std::unexpected("unsafe secrets-dir root: " + dir.string());

            std::vector<std::wstring> parts;
            parts.reserve(split->parts.size());
            for (auto const& comp : split->parts) parts.push_back(to_wide(comp));

            for (std::size_t i = 0; i < parts.size(); ++i) {
                bool last = (i + 1u == parts.size());
                ACCESS_MASK acc = last
                    ? (FILE_LIST_DIRECTORY | FILE_ADD_FILE | FILE_TRAVERSE | FILE_READ_ATTRIBUTES | READ_CONTROL |
                       (create_missing ? WRITE_DAC : 0u) | SYNCHRONIZE)
                    : (FILE_LIST_DIRECTORY | FILE_TRAVERSE | FILE_READ_ATTRIBUTES | SYNCHRONIZE);
                HANDLE nh = INVALID_HANDLE_VALUE;
                NTSTATUS st = nt_open_rel(cur.value, parts[i], acc, FILE_ATTRIBUTE_DIRECTORY, kShareAll, kFileOpen, kDirOpts, nullptr, nh);
                if ((st == kStatusNotFound || st == kStatusPathNotFound) && create_missing) {
                    st = nt_open_rel(cur.value, parts[i], acc, FILE_ATTRIBUTE_DIRECTORY, kShareAll, kFileCreate, kDirOpts, last ? sec.sd : nullptr, nh);
                    if (st == kStatusCollision)
                        st = nt_open_rel(cur.value, parts[i], acc, FILE_ATTRIBUTE_DIRECTORY, kShareAll, kFileOpen, kDirOpts, nullptr, nh);
                }
                if (!NT_SUCCESS(st) || nh == INVALID_HANDLE_VALUE)
                    return std::unexpected("cannot open secrets-dir safely: " + dir.string());
                WinHandle next_h(nh);
                if (!is_dir_no_reparse(next_h.value))
                    return std::unexpected("refusing reparse-point secrets-dir component: " + dir.string());
                cur = std::move(next_h);
            }

            PSID owner_sid = nullptr; PSECURITY_DESCRIPTOR cur_sd = nullptr;
            if (::GetSecurityInfo(cur.value, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION, &owner_sid, nullptr, nullptr, nullptr, &cur_sd) != ERROR_SUCCESS)
                return std::unexpected("cannot inspect secrets-dir owner: " + dir.string());
            LocalMemGuard sg(cur_sd);
            if (!owner_sid || !::IsValidSid(owner_sid) || !::EqualSid(owner_sid, sec.user_sid))
                return std::unexpected("unsafe secrets-dir ownership: " + dir.string());
            if (create_missing) {
                BOOL present = FALSE, defaulted = FALSE; PACL dacl = nullptr;
                if (::GetSecurityDescriptorDacl(sec.sd, &present, &dacl, &defaulted) && present && dacl &&
                    ::SetSecurityInfo(cur.value, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                                      nullptr, nullptr, dacl, nullptr) != ERROR_SUCCESS)
                    return std::unexpected("cannot apply owner-only DACL to secrets-dir: " + dir.string());
            } else if (!is_private_owned(cur.value, sec.user_sid, nullptr, true)) {
                return std::unexpected("unsafe secrets-dir DACL: " + dir.string());
            }
            return cur;
        }

        struct TempRes { WinHandle handle; SecretFileIdentity identity{}; };

        auto write_temp_at(HANDLE dir_h, std::string_view fname, std::string_view content,
                           std::string_view display, OwnerSecurity const& sec) -> std::expected<TempRes, std::string> {
            static std::atomic<std::uint64_t> seq{0};
            std::array<std::uint8_t, 12> rnd{};
            if (!crypto::random_bytes(rnd)) return std::unexpected("random_bytes failed for secret temp filename");
            auto tmp = to_wide(std::format(".{}.tmp.{}.{}.{}", fname, static_cast<std::uint64_t>(::GetCurrentProcessId()),
                                           seq.fetch_add(1, std::memory_order_relaxed), encoding::hex_encode(rnd)));
            HANDLE raw_h = INVALID_HANDLE_VALUE;
            NTSTATUS st = nt_open_rel(dir_h, tmp, GENERIC_WRITE | DELETE | FILE_READ_ATTRIBUTES | SYNCHRONIZE,
                                      FILE_ATTRIBUTE_NORMAL, 0, kFileCreate, kFileOpts, sec.sd, raw_h);
            if (!NT_SUCCESS(st) || raw_h == INVALID_HANDLE_VALUE)
                return std::unexpected("cannot create secret file: " + std::string(display));
            WinHandle file(raw_h);
            auto drop = [&] { (void)mark_delete(file.value); (void)file.close_checked(); };
            BY_HANDLE_FILE_INFORMATION info{};
            if (!::GetFileInformationByHandle(file.value, &info) ||
                (info.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) != 0) {
                drop(); return std::unexpected("refusing to write reparse-point secret file: " + std::string(display));
            }
            for (std::size_t off = 0; off < content.size();) {
                DWORD chunk = static_cast<DWORD>(std::min<std::size_t>(content.size() - off, 0x7fffffff));
                DWORD n = 0;
                if (!::WriteFile(file.value, content.data() + off, chunk, &n, nullptr) || n == 0) {
                    drop(); return std::unexpected("cannot write secret file: " + std::string(display));
                }
                off += n;
            }
            if (platform::sync_native_handle(reinterpret_cast<std::uintptr_t>(file.value)) < 0) {
                drop(); return std::unexpected("cannot flush secret file: " + std::string(display));
            }
            return TempRes{std::move(file), to_id(info)};
        }

        auto inspect_target(HANDLE dir_h, std::wstring& fname, std::string_view display) -> std::expected<bool, std::string> {
            HANDLE raw_h = INVALID_HANDLE_VALUE;
            NTSTATUS st = nt_open_rel(dir_h, fname, FILE_READ_ATTRIBUTES | SYNCHRONIZE,
                                      FILE_ATTRIBUTE_NORMAL, kShareAll, kFileOpen, kAnyOpts, nullptr, raw_h);
            if (st == kStatusNotFound || st == kStatusPathNotFound) return false;
            if (!NT_SUCCESS(st) || raw_h == INVALID_HANDLE_VALUE)
                return std::unexpected("cannot inspect secret target path: " + std::string(display));
            WinHandle h(raw_h);
            BY_HANDLE_FILE_INFORMATION info{};
            if (!::GetFileInformationByHandle(h.value, &info) ||
                (info.dwFileAttributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY)) != 0)
                return std::unexpected("refusing to replace reparse-point or directory secret path: " + std::string(display));
            return true;
        }

        auto existing_matches(HANDLE dir_h, std::wstring& fname, std::string_view content,
                              PSID cur_user, SecretFileIdentity* id_out = nullptr) -> bool {
            HANDLE raw_h = INVALID_HANDLE_VALUE;
            NTSTATUS st = nt_open_rel(dir_h, fname, GENERIC_READ | READ_CONTROL | SYNCHRONIZE,
                                      FILE_ATTRIBUTE_NORMAL, FILE_SHARE_READ, kFileOpen, kFileOpts, nullptr, raw_h);
            if (!NT_SUCCESS(st) || raw_h == INVALID_HANDLE_VALUE) return false;
            WinHandle in(raw_h);
            SecretFileIdentity id{};
            if (!is_private_owned(in.value, cur_user, &id)) return false;
            LARGE_INTEGER sz{};
            if (!::GetFileSizeEx(in.value, &sz) || sz.QuadPart < 0 || static_cast<std::uint64_t>(sz.QuadPart) != content.size())
                return false;
            std::string existing(content.size(), '\0');
            struct WipeStr { std::string& s; ~WipeStr() { if (!s.empty()) crypto::cleanse({reinterpret_cast<std::uint8_t*>(s.data()), s.size()}); } } ws{existing};
            for (std::size_t off = 0; off < existing.size();) {
                DWORD chunk = static_cast<DWORD>(std::min<std::size_t>(existing.size() - off, 0x7fffffff));
                DWORD n = 0;
                if (!::ReadFile(in.value, existing.data() + off, chunk, &n, nullptr) || n == 0) return false;
                off += n;
            }
            if (!crypto::constant_time_equal(
                    {reinterpret_cast<std::uint8_t const*>(existing.data()), existing.size()},
                    {reinterpret_cast<std::uint8_t const*>(content.data()), content.size()})) return false;
            if (id_out) *id_out = id;
            return true;
        }
        auto lock_secret_dir(HANDLE dir_h, OwnerSecurity const& sec) -> std::expected<WinHandle, std::string> {
            std::wstring lk_name = L".secrets.lock"; HANDLE lk_raw = INVALID_HANDLE_VALUE;
            if (!NT_SUCCESS(nt_open_rel(dir_h, lk_name, GENERIC_READ | GENERIC_WRITE | READ_CONTROL | SYNCHRONIZE,
                                        FILE_ATTRIBUTE_NORMAL, FILE_SHARE_READ | FILE_SHARE_WRITE, 3u, kFileOpts, sec.sd, lk_raw)) ||
                lk_raw == INVALID_HANDLE_VALUE)
                return std::unexpected("cannot open secrets directory lock");
            WinHandle lk(lk_raw);
            if (!is_private_owned(lk.value, sec.user_sid)) return std::unexpected("insecure secrets directory lock");
            OVERLAPPED ov{};
            if (!::LockFileEx(lk.value, LOCKFILE_EXCLUSIVE_LOCK, 0, MAXDWORD, MAXDWORD, &ov))
                return std::unexpected("cannot lock secrets directory");
            return lk;
        }
    }

    auto is_host_absolute_path(std::string_view path) noexcept -> bool { return is_windows_absolute_path(path); }

    auto write_secret_files_batch(
        std::filesystem::path const& dir, std::span<SecretFileWrite const> items) -> std::expected<void, std::string> {
        if (items.empty()) return {};
        auto sec_r = build_owner_security(); if (!sec_r) return std::unexpected(sec_r.error());
        auto dh_r = open_safe_dir(dir, *sec_r, true); if (!dh_r) return std::unexpected(dh_r.error());
        auto lk_r = lock_secret_dir(dh_r->value, *sec_r); if (!lk_r) return std::unexpected(lk_r.error());

        struct Pending { WinHandle handle; std::wstring final_w; std::string_view content; std::string display; };
        std::vector<Pending> pending;
        pending.reserve(items.size());
        std::unordered_map<std::string, std::string_view> seen;
        auto rollback_all = [&]() noexcept {
            for (auto& p : pending) if (p.handle.value != INVALID_HANDLE_VALUE) { (void)mark_delete(p.handle.value); (void)p.handle.close_checked(); }
        };
        struct BatchGuard {
            decltype(rollback_all)& rb;
            bool committed = false;
            ~BatchGuard() noexcept { if (!committed) rb(); }
        } batch_guard{rollback_all};

        for (auto const& item : items) {
            if (!valid_leaf(item.filename)) return std::unexpected("invalid secret filename: " + item.display_path);
            if (auto it = seen.find(item.filename); it != seen.end()) {
                if (it->second == item.content) continue;
                return std::unexpected("conflicting duplicate secret filename in batch: " + item.display_path);
            }
            seen.emplace(item.filename, item.content);
            auto fw = to_wide(item.filename);
            if (existing_matches(dh_r->value, fw, item.content, sec_r->user_sid)) continue;
            auto tgt = inspect_target(dh_r->value, fw, item.display_path);
            if (!tgt) return std::unexpected(tgt.error());
            if (*tgt) return std::unexpected("refusing to overwrite existing secret file with different content: " + item.display_path);
            std::string disp(item.display_path);
            auto tmp = write_temp_at(dh_r->value, item.filename, item.content, disp, *sec_r);
            if (!tmp) return std::unexpected(tmp.error());
            struct TempGuard { WinHandle& h; ~TempGuard() noexcept { if (h.value != INVALID_HANDLE_VALUE) { (void)mark_delete(h.value); (void)h.close_checked(); } } } tg{tmp->handle};
            static_assert(std::is_nothrow_move_constructible_v<Pending>);
            pending.push_back({std::move(tmp->handle), std::move(fw), item.content, std::move(disp)});
        }
        for (auto& p : pending) {
            if (!rename_rel(p.handle.value, dh_r->value, p.final_w, false)) {
                if (existing_matches(dh_r->value, p.final_w, p.content, sec_r->user_sid)) {
                    bool deleted = mark_delete(p.handle.value);
                    bool closed = p.handle.close_checked();
                    if (!deleted || !closed) return std::unexpected("cannot clean up superseded temp secret file: " + p.display);
                    continue;
                }
                return std::unexpected("cannot install secret file: " + p.display);
            }
        }
        batch_guard.committed = true;
        for (auto& p : pending) (void)p.handle.close_checked();
        return {};
    }

    auto write_secret_file_memoized(
        std::filesystem::path const& dir, std::string_view filename, std::string_view content)
        -> std::expected<WriteSecretResult, std::string> {
        if (!valid_leaf(filename)) return std::unexpected("invalid secret filename");
        auto sec_r = build_owner_security(); if (!sec_r) return std::unexpected(sec_r.error());
        auto dh_r = open_safe_dir(dir, *sec_r, true); if (!dh_r) return std::unexpected(dh_r.error());
        auto lk_r = lock_secret_dir(dh_r->value, *sec_r); if (!lk_r) return std::unexpected(lk_r.error());
        auto fw = to_wide(filename);
        auto display = (dir / fw).string();
        SecretFileIdentity id{};
        if (existing_matches(dh_r->value, fw, content, sec_r->user_sid, &id))
            return WriteSecretResult{.created = false, .identity = id};
        auto ex = inspect_target(dh_r->value, fw, display);
        if (!ex) return std::unexpected(ex.error());
        auto tmp = write_temp_at(dh_r->value, filename, content, display, *sec_r);
        if (!tmp) return std::unexpected(tmp.error());
        if (!rename_rel(tmp->handle.value, dh_r->value, fw, *ex)) {
            bool deleted = mark_delete(tmp->handle.value);
            bool closed = tmp->handle.close_checked();
            if (!*ex && deleted && closed && existing_matches(dh_r->value, fw, content, sec_r->user_sid, &id))
                return WriteSecretResult{.created = false, .identity = id};
            return std::unexpected("cannot install secret file: " + display);
        }
        if (!tmp->handle.close_checked()) return std::unexpected("cannot close secret file: " + display);
        return WriteSecretResult{.created = !*ex, .identity = tmp->identity};
    }

    auto verify_secret_file_identity(
        std::filesystem::path const& dir, std::string_view filename, SecretFileIdentity const& expected) -> bool {
        if (!expected.valid || !valid_leaf(filename)) return false;
        auto sec_r = build_owner_security();
        if (!sec_r) return false;
        auto dh_r = open_safe_dir(dir, *sec_r, false);
        if (!dh_r) return false;
        auto lk = lock_secret_dir(dh_r->value, *sec_r);
        if (!lk) return false;
        auto fw = to_wide(filename); HANDLE raw_h = INVALID_HANDLE_VALUE;
        if (!NT_SUCCESS(nt_open_rel(dh_r->value, fw, FILE_READ_ATTRIBUTES | READ_CONTROL | SYNCHRONIZE,
                                    FILE_ATTRIBUTE_NORMAL, kShareAll, kFileOpen, kFileOpts, nullptr, raw_h)) || raw_h == INVALID_HANDLE_VALUE) return false;
        WinHandle h(raw_h); SecretFileIdentity actual{};
        return is_private_owned(h.value, sec_r->user_sid, &actual) && actual == expected;
    }

    auto read_safe_secret_file(
        std::filesystem::path const& base_dir, std::filesystem::path const& rel_path, std::size_t max_bytes)
        -> std::expected<std::string, std::string> {
        if (rel_path.empty() || rel_path.is_absolute()) return std::unexpected("secret path must be relative to secrets-dir");
        auto sec_r = build_owner_security(); if (!sec_r) return std::unexpected(sec_r.error());
        auto cur_r = open_safe_dir(base_dir, *sec_r, false); if (!cur_r) return std::unexpected(cur_r.error());
        auto lk = lock_secret_dir(cur_r->value, *sec_r); if (!lk) return std::unexpected(lk.error());
        WinHandle cur = std::move(*cur_r);
        std::vector<std::wstring> parts;
        for (auto const& comp : rel_path) {
            auto ws = comp.wstring();
            if (ws.empty() || ws == L".") continue;
            if (ws == L".." || ws == L".secrets.lock" || ws.find(L'\\') != std::wstring::npos || ws.find(L'/') != std::wstring::npos || ws.find(L':') != std::wstring::npos) return std::unexpected("invalid relative secret path component");
            parts.push_back(std::move(ws));
        }
        if (parts.empty()) return std::unexpected("empty relative secret path");
        for (std::size_t i = 0; i + 1u < parts.size(); ++i) {
            HANDLE nh = INVALID_HANDLE_VALUE;
            if (!NT_SUCCESS(nt_open_rel(cur.value, parts[i], FILE_LIST_DIRECTORY | FILE_TRAVERSE | FILE_READ_ATTRIBUTES | READ_CONTROL | SYNCHRONIZE, FILE_ATTRIBUTE_DIRECTORY, kShareAll, kFileOpen, kDirOpts, nullptr, nh)) || nh == INVALID_HANDLE_VALUE) return std::unexpected("cannot open secret subdirectory safely");
            WinHandle ng(nh);
            if (!is_private_owned(ng.value, sec_r->user_sid, nullptr, true)) return std::unexpected("unsafe secret subdirectory");
            cur = std::move(ng);
        }
        HANDLE raw_h = INVALID_HANDLE_VALUE;
        if (!NT_SUCCESS(nt_open_rel(cur.value, parts.back(), GENERIC_READ | READ_CONTROL | SYNCHRONIZE, FILE_ATTRIBUTE_NORMAL, FILE_SHARE_READ, kFileOpen, kFileOpts, nullptr, raw_h)) || raw_h == INVALID_HANDLE_VALUE) return std::unexpected("cannot open managed secret file safely");
        WinHandle in(raw_h);
        if (!is_private_owned(in.value, sec_r->user_sid)) return std::unexpected("managed secret file is not an owned private regular file");
        LARGE_INTEGER sz{};
        if (!::GetFileSizeEx(in.value, &sz) || sz.QuadPart < 0 || static_cast<std::uint64_t>(sz.QuadPart) > max_bytes) return std::unexpected("managed secret file exceeds maximum size");
        std::string data; data.reserve(static_cast<std::size_t>(sz.QuadPart));
        std::array<char, 8192> buf{};
        struct WipeBuf { std::array<char, 8192>& b; ~WipeBuf() { crypto::cleanse({reinterpret_cast<std::uint8_t*>(b.data()), b.size()}); } } wb{buf};
        auto fail_wipe = [&](char const* msg) { if (!data.empty()) crypto::cleanse({reinterpret_cast<std::uint8_t*>(data.data()), data.size()}); return std::unexpected(std::string(msg)); };
        for (;;) {
            DWORD n = 0;
            if (!::ReadFile(in.value, buf.data(), static_cast<DWORD>(buf.size()), &n, nullptr)) return fail_wipe("failed reading managed secret file");
            if (n == 0) break;
            if (data.size() + n > max_bytes) return fail_wipe("managed secret file grew beyond maximum size");
            data.append(buf.data(), n);
        }
        return data;
    }

    auto remove_safe_secret_file(std::filesystem::path const& dir, std::string_view filename) noexcept -> bool {
        if (!valid_leaf(filename)) return false;
        auto sec_r = build_owner_security(); if (!sec_r) return false;
        auto dh_r = open_safe_dir(dir, *sec_r, false); if (!dh_r) return false;
        auto lk = lock_secret_dir(dh_r->value, *sec_r); if (!lk) return false;
        auto fw = to_wide(filename); HANDLE raw_h = INVALID_HANDLE_VALUE;
        if (!NT_SUCCESS(nt_open_rel(dh_r->value, fw, DELETE | READ_CONTROL | FILE_READ_ATTRIBUTES | SYNCHRONIZE,
                                    FILE_ATTRIBUTE_NORMAL, kShareAll, kFileOpen, kFileOpts, nullptr, raw_h)) || raw_h == INVALID_HANDLE_VALUE)
            return false;
        WinHandle h(raw_h);
        if (!is_private_owned(h.value, sec_r->user_sid)) return false;
        return mark_delete(h.value) && h.close_checked();
    }
}
