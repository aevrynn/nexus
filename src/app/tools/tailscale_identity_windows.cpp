module;
#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <aclapi.h>
#include <sddl.h>
#include <windows.h>
#ifdef _MSC_VER
#pragma comment(lib, "advapi32.lib")
#endif

module cli.tailscale_identity;
import std;
import crypto;

namespace cli::tailscale_identity {
    namespace {
        constexpr std::array<std::uint8_t, 8> magic{'N', 'X', 'T', 'A', 'I', 'L', 1, 0};
        using Record = std::array<std::uint8_t, 72>;

        struct WinHandle {
            HANDLE h = INVALID_HANDLE_VALUE;
            WinHandle() = default;
            explicit WinHandle(HANDLE v) noexcept : h(v) {}
            ~WinHandle() { reset(); }
            WinHandle(WinHandle const&) = delete;
            auto operator=(WinHandle const&) -> WinHandle& = delete;
            WinHandle(WinHandle&& o) noexcept : h(std::exchange(o.h, INVALID_HANDLE_VALUE)) {}
            auto operator=(WinHandle&& o) noexcept -> WinHandle& {
                if (this != &o) { reset(); h = std::exchange(o.h, INVALID_HANDLE_VALUE); }
                return *this;
            }
            auto reset() noexcept -> void {
                if (h != INVALID_HANDLE_VALUE && h != nullptr) ::CloseHandle(h);
                h = INVALID_HANDLE_VALUE;
            }
        };

        struct LocalMem {
            HLOCAL p = nullptr;
            ~LocalMem() { if (p) ::LocalFree(p); }
        };

        auto to_wide(std::wstring& out, std::string_view utf8) -> bool {
            if (utf8.empty()) return false;
            int n = ::MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, utf8.data(), static_cast<int>(utf8.size()), nullptr, 0);
            if (n <= 0) return false;
            out.resize(static_cast<std::size_t>(n));
            return ::MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, utf8.data(), static_cast<int>(utf8.size()), out.data(), n) == n;
        }

        auto current_user_sid(std::vector<std::uint8_t>& buf, PSID& out_sid) -> bool {
            HANDLE raw_tok = nullptr;
            if (!::OpenProcessToken(::GetCurrentProcess(), TOKEN_QUERY, &raw_tok)) return false;
            WinHandle tok{raw_tok};
            DWORD len = 0;
            (void)::GetTokenInformation(tok.h, TokenUser, nullptr, 0, &len);
            if (len < sizeof(TOKEN_USER)) return false;
            buf.resize(len);
            if (!::GetTokenInformation(tok.h, TokenUser, buf.data(), len, &len)) return false;
            out_sid = reinterpret_cast<TOKEN_USER const*>(buf.data())->User.Sid;
            return out_sid != nullptr && ::IsValidSid(out_sid);
        }

        auto is_privileged_system_sid(PSID sid) -> bool {
            for (WELL_KNOWN_SID_TYPE wk : {WinLocalSystemSid, WinBuiltinAdministratorsSid}) {
                std::array<std::uint8_t, SECURITY_MAX_SID_SIZE> expected{};
                DWORD sz = static_cast<DWORD>(expected.size());
                if (::CreateWellKnownSid(wk, nullptr, expected.data(), &sz) && ::EqualSid(sid, expected.data()))
                    return true;
            }
            return false;
        }
        auto is_owner_rights_sid(PSID sid) -> bool {
            PSID raw = nullptr;
            if (!::ConvertStringSidToSidW(L"S-1-3-4", &raw) || !raw) return false;
            LocalMem guard{raw};
            return ::EqualSid(sid, raw) != 0;
        }

        auto verify_private_acl(HANDLE handle) -> bool {
            std::vector<std::uint8_t> tok_buf;
            PSID user_sid = nullptr;
            if (!current_user_sid(tok_buf, user_sid)) return false;
            PSID owner_sid = nullptr;
            PACL dacl = nullptr;
            PSECURITY_DESCRIPTOR raw_sd = nullptr;
            if (::GetSecurityInfo(handle, SE_FILE_OBJECT,
                    OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                    &owner_sid, nullptr, &dacl, nullptr, &raw_sd) != ERROR_SUCCESS)
                return false;
            LocalMem sd_guard{raw_sd};
            if (!owner_sid || !::IsValidSid(owner_sid) || !dacl) return false;
            if (!::EqualSid(owner_sid, user_sid) && !is_privileged_system_sid(owner_sid)) return false;
            ACL_SIZE_INFORMATION acl_info{};
            if (!::GetAclInformation(dacl, &acl_info, sizeof(acl_info), AclSizeInformation)) return false;
            for (DWORD i = 0; i < acl_info.AceCount; ++i) {
                LPVOID ace_ptr = nullptr;
                if (!::GetAce(dacl, i, &ace_ptr) || !ace_ptr) return false;
                auto const* hdr = static_cast<ACE_HEADER const*>(ace_ptr);
                if (hdr->AceType == ACCESS_DENIED_ACE_TYPE || hdr->AceType == ACCESS_DENIED_OBJECT_ACE_TYPE) continue;
                if (hdr->AceType != ACCESS_ALLOWED_ACE_TYPE) return false;
                auto const* allow = static_cast<ACCESS_ALLOWED_ACE const*>(ace_ptr);
                PSID sid = const_cast<PSID>(reinterpret_cast<void const*>(&allow->SidStart));
                if (!::IsValidSid(sid)) return false;
                if (!::EqualSid(sid, user_sid) && !::EqualSid(sid, owner_sid) && !is_privileged_system_sid(sid) && !is_owner_rights_sid(sid))
                    return false;
            }
            return true;
        }

        auto load_record(std::wstring const& path, Record& record) -> std::expected<bool, std::string> {
            WinHandle f{::CreateFileW(path.c_str(), GENERIC_READ | READ_CONTROL, FILE_SHARE_READ, nullptr,
                OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr)};
            if (f.h == INVALID_HANDLE_VALUE) {
                if (::GetLastError() == ERROR_FILE_NOT_FOUND) return false;
                return std::unexpected("cannot open Tailscale identity");
            }
            BY_HANDLE_FILE_INFORMATION info{};
            if (!::GetFileInformationByHandle(f.h, &info) || (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) ||
                (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) ||
                info.nFileSizeHigh != 0 || info.nFileSizeLow != record.size() ||
                !verify_private_acl(f.h))
                return std::unexpected("invalid Tailscale identity permissions or size");
            DWORD got = 0;
            if (!::ReadFile(f.h, record.data(), static_cast<DWORD>(record.size()), &got, nullptr) ||
                got != record.size() || !std::ranges::equal(std::span(record).first(magic.size()), magic))
                return std::unexpected("invalid Tailscale identity record");
            return true;
        }

        auto store_record(std::wstring const& dir, std::wstring const& final_path, Record const& record) -> bool {
            std::vector<std::uint8_t> tok_buf;
            PSID user_sid = nullptr;
            if (!current_user_sid(tok_buf, user_sid)) return false;
            LPWSTR sid_str = nullptr;
            if (!::ConvertSidToStringSidW(user_sid, &sid_str) || !sid_str) return false;
            LocalMem sid_str_guard{sid_str};
            std::wstring sddl = L"D:P(A;;FA;;;" + std::wstring(sid_str) + L")";
            PSECURITY_DESCRIPTOR sd = nullptr;
            if (!::ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.c_str(), SDDL_REVISION_1, &sd, nullptr))
                return false;
            LocalMem sd_guard{sd};
            SECURITY_ATTRIBUTES sa{sizeof(SECURITY_ATTRIBUTES), sd, FALSE};
            std::array<std::uint8_t, 8> rnd{};
            if (!crypto::random_bytes(rnd)) return false;
            static constexpr wchar_t kHex[] = L"0123456789abcdef";
            std::wstring tmp = dir + L"\\.identity-new-";
            for (std::uint8_t b : rnd) { tmp.push_back(kHex[b >> 4]); tmp.push_back(kHex[b & 0xf]); }
            WinHandle f{::CreateFileW(tmp.c_str(), GENERIC_WRITE | READ_CONTROL, 0, &sa, CREATE_NEW,
                FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr)};
            if (f.h == INVALID_HANDLE_VALUE) return false;
            BY_HANDLE_FILE_INFORMATION info{};
            bool ok = ::GetFileInformationByHandle(f.h, &info) &&
                !(info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT);
            DWORD written = 0;
            ok = ok && ::WriteFile(f.h, record.data(), static_cast<DWORD>(record.size()), &written, nullptr) &&
                written == record.size() && ::FlushFileBuffers(f.h);
            ::CloseHandle(std::exchange(f.h, INVALID_HANDLE_VALUE));
            if (ok && ::MoveFileExW(tmp.c_str(), final_path.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH))
                return true;
            ::DeleteFileW(tmp.c_str());
            return false;
        }
    }

    Keys::Keys(Keys&& other) noexcept
        : machine(std::move(other.machine)), node(std::move(other.node)), handle(std::exchange(other.handle, -1)) {}
    auto Keys::operator=(Keys&& other) noexcept -> Keys& {
        if (this != &other) {
            if (handle != -1 && handle != 0) ::CloseHandle(reinterpret_cast<HANDLE>(handle));
            machine = std::move(other.machine);
            node = std::move(other.node);
            handle = std::exchange(other.handle, -1);
        }
        return *this;
    }
    Keys::~Keys() {
        if (handle != -1 && handle != 0) ::CloseHandle(reinterpret_cast<HANDLE>(handle));
    }

    auto load(std::string_view state_dir, bool ephemeral, bool check) -> std::expected<Keys, std::string> {
        Keys keys;
        Record record{};
        struct Wipe { Record& bytes; ~Wipe() { crypto::cleanse(bytes); } } wipe{record};
        bool existing = false;
        std::wstring dir_w, id_w;
        if (!ephemeral) {
            if (!to_wide(dir_w, state_dir)) return std::unexpected("invalid Tailscale state-dir");
            WinHandle dir_h{::CreateFileW(dir_w.c_str(), READ_CONTROL,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr)};
            if (dir_h.h == INVALID_HANDLE_VALUE) return std::unexpected("cannot open Tailscale state-dir");
            BY_HANDLE_FILE_INFORMATION dinfo{};
            if (!::GetFileInformationByHandle(dir_h.h, &dinfo) ||
                !(dinfo.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) ||
                (dinfo.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) ||
                !verify_private_acl(dir_h.h))
                return std::unexpected("insecure Tailscale state-dir permissions");
            if (!check) {
                std::wstring lock_w = dir_w + L"\\.identity.lock";
                PSECURITY_DESCRIPTOR sd = nullptr;
                if (!::ConvertStringSecurityDescriptorToSecurityDescriptorW(L"D:P(A;;FA;;;OW)", SDDL_REVISION_1, &sd, nullptr))
                    return std::unexpected("cannot prepare Tailscale lock ACL");
                LocalMem sd_guard{sd};
                SECURITY_ATTRIBUTES sa{sizeof(SECURITY_ATTRIBUTES), sd, FALSE};
                WinHandle lk{::CreateFileW(lock_w.c_str(), GENERIC_READ | GENERIC_WRITE | READ_CONTROL, 0, &sa,
                    OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr)};
                if (lk.h == INVALID_HANDLE_VALUE) return std::unexpected("Tailscale state-dir is locked");
                BY_HANDLE_FILE_INFORMATION linfo{};
                if (!::GetFileInformationByHandle(lk.h, &linfo) ||
                    (linfo.dwFileAttributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY)) ||
                    !verify_private_acl(lk.h))
                    return std::unexpected("invalid or insecure Tailscale lock file");
                keys.handle = reinterpret_cast<std::intptr_t>(std::exchange(lk.h, INVALID_HANDLE_VALUE));
            }
            id_w = dir_w + L"\\identity";
            auto loaded = load_record(id_w, record);
            if (!loaded) return std::unexpected(loaded.error());
            existing = *loaded;
        }
        if (!existing) {
            if (check) return keys;
            std::ranges::copy(magic, record.begin());
            if (!crypto::random_bytes(std::span(record).subspan(magic.size())))
                return std::unexpected("cannot generate Tailscale identity");
            if (!ephemeral && !store_record(dir_w, id_w, record))
                return std::unexpected("cannot persist Tailscale identity");
        }
        auto payload = std::span(record).subspan(magic.size());
        auto nonzero = [](auto bytes) { return std::ranges::any_of(bytes, [](auto byte) { return byte != 0; }); };
        if (!nonzero(payload.first(32)) || !nonzero(payload.last(32)) ||
            crypto::constant_time_equal(payload.first(32), payload.last(32)))
            return std::unexpected("invalid Tailscale identity keys");
        std::ranges::copy(payload.first(32), keys.machine.writable().begin());
        std::ranges::copy(payload.last(32), keys.node.writable().begin());
        return keys;
    }
}
