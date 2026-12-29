// Elevated processes may default new files to the Administrators group. Set
// both the owner and the protected DACL explicitly at creation.
module;
#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <sddl.h>
#ifdef _MSC_VER
#pragma comment(lib, "advapi32.lib")
#endif
export module platform.windows_owner_security;
import std;

export namespace platform {
    struct OwnerSecurity {
        PSECURITY_DESCRIPTOR sd = nullptr;
        PSID user_sid = nullptr; // Borrows the owner SID embedded in sd.
        OwnerSecurity() = default;
        OwnerSecurity(OwnerSecurity const&) = delete;
        auto operator=(OwnerSecurity const&) -> OwnerSecurity& = delete;
        OwnerSecurity(OwnerSecurity&& other) noexcept
            : sd(std::exchange(other.sd, nullptr)), user_sid(std::exchange(other.user_sid, nullptr)) {}
        ~OwnerSecurity() { if (sd) ::LocalFree(sd); }
    };

    [[nodiscard]] auto build_owner_security() -> std::expected<OwnerSecurity, std::string>;
}

module :private;
namespace platform {
    auto build_owner_security() -> std::expected<OwnerSecurity, std::string> {
        HANDLE token = nullptr;
        if (!::OpenProcessToken(::GetCurrentProcess(), TOKEN_QUERY, &token))
            return std::unexpected("cannot open process token");
        alignas(TOKEN_USER) std::byte storage[sizeof(TOKEN_USER) + SECURITY_MAX_SID_SIZE]{};
        DWORD used = 0;
        auto ok = ::GetTokenInformation(token, TokenUser, storage, sizeof(storage), &used);
        ::CloseHandle(token);
        if (!ok) return std::unexpected("cannot query process user SID");
        PSID sid = reinterpret_cast<TOKEN_USER const*>(storage)->User.Sid;
        LPWSTR text = nullptr;
        if (!sid || !::IsValidSid(sid) || !::ConvertSidToStringSidW(sid, &text))
            return std::unexpected("cannot format process user SID");
        struct Guard { LPWSTR p; ~Guard() { ::LocalFree(p); } } guard{text};
        auto sddl = std::wstring(L"O:") + text + L"D:P(A;;FA;;;" + text + L")";
        OwnerSecurity result;
        BOOL defaulted = FALSE;
        if (!::ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.c_str(), SDDL_REVISION_1, &result.sd, nullptr) ||
            !::GetSecurityDescriptorOwner(result.sd, &result.user_sid, &defaulted) || !result.user_sid ||
            !::EqualSid(sid, result.user_sid))
            return std::unexpected("cannot create user-owned security descriptor");
        return result;
    }
}
