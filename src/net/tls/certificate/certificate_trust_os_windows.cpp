module;
#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <wincrypt.h>
#ifdef _MSC_VER
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "crypt32.lib")
#endif

module tls.certificate_trust;
import crypto;
import platform.ip_address;
import std;
import tls.certificate_trust_cache;

namespace tls {
    namespace {
        struct StoreGuard { HCERTSTORE s = nullptr; ~StoreGuard() { if (s) ::CertCloseStore(s, 0); } };
        struct ChainGuard { PCCERT_CHAIN_CONTEXT c = nullptr; ~ChainGuard() { if (c) ::CertFreeCertificateChain(c); } };
        struct CtxGuard {
            PCCERT_CONTEXT c = nullptr;
            ~CtxGuard() { if (c) ::CertFreeCertificateContext(c); }
            auto reset(PCCERT_CONTEXT next) noexcept -> void { if (c) ::CertFreeCertificateContext(c); c = next; }
            auto release() noexcept -> PCCERT_CONTEXT { return std::exchange(c, nullptr); }
        };
        struct CtlGuard {
            PCCTL_CONTEXT c = nullptr;
            ~CtlGuard() { if (c) ::CertFreeCTLContext(c); }
            auto reset(PCCTL_CONTEXT next) noexcept -> void { if (c) ::CertFreeCTLContext(c); c = next; }
            auto release() noexcept -> PCCTL_CONTEXT { return std::exchange(c, nullptr); }
        };
        struct CrlGuard {
            PCCRL_CONTEXT c = nullptr;
            ~CrlGuard() { if (c) ::CertFreeCRLContext(c); }
            auto reset(PCCRL_CONTEXT next) noexcept -> void { if (c) ::CertFreeCRLContext(c); c = next; }
            auto release() noexcept -> PCCRL_CONTEXT { return std::exchange(c, nullptr); }
        };
        struct FileHandleGuard { HANDLE h = INVALID_HANDLE_VALUE; ~FileHandleGuard() { if (h != INVALID_HANDLE_VALUE && h != nullptr) ::CloseHandle(h); } };

        auto cert_allows_server_auth(PCCERT_CONTEXT cert) -> bool {
            DWORD cb = 0;
            if (!::CertGetEnhancedKeyUsage(cert, CERT_FIND_PROP_ONLY_ENHKEY_USAGE_FLAG, nullptr, &cb))
                return ::GetLastError() == CRYPT_E_NOT_FOUND;
            if (cb == 0) return true;
            std::vector<std::uint8_t> buf(cb);
            auto* usage = reinterpret_cast<PCERT_ENHKEY_USAGE>(buf.data());
            if (!::CertGetEnhancedKeyUsage(cert, CERT_FIND_PROP_ONLY_ENHKEY_USAGE_FLAG, usage, &cb) || usage->cUsageIdentifier == 0)
                return false;
            for (DWORD i = 0; i < usage->cUsageIdentifier; ++i) {
                std::string_view oid = usage->rgpszUsageIdentifier[i] ? usage->rgpszUsageIdentifier[i] : "";
                if (oid == "1.3.6.1.5.5.7.3.1" || oid == "2.5.29.37.0") return true;
            }
            return false;
        }

        auto is_small_and_recent_win(std::uint64_t size, std::uint64_t mtime, std::uint64_t ctime) noexcept -> bool {
            if (size > 16384) return false;
            constexpr std::uint64_t kEpochTicks = 116444736000000000ULL;
            auto now_sec = std::chrono::duration_cast<std::chrono::seconds>(std::chrono::system_clock::now().time_since_epoch()).count();
            auto recent = [&](std::uint64_t ticks) noexcept {
                if (ticks <= kEpochTicks) return false;
                auto s = static_cast<std::int64_t>((ticks - kEpochTicks) / 10000000ULL);
                return (now_sec >= s ? (now_sec - s) : (s - now_sec)) <= 2;
            };
            return recent(mtime) || recent(ctime);
        }

        auto to_wide_utf8(std::string_view utf8, std::wstring& out) -> bool {
            if (utf8.empty() || utf8.find('\0') != std::string_view::npos) return false;
            int n = ::MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, utf8.data(), static_cast<int>(utf8.size()), nullptr, 0);
            if (n <= 0) return false;
            out.resize(static_cast<std::size_t>(n));
            return ::MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, utf8.data(), static_cast<int>(utf8.size()), out.data(), n) == n;
        }
    }

    namespace detail {
        auto verify_server_certificate_chain_os(
            std::span<std::span<std::uint8_t const> const> chain, PeerNameKind kind,
            std::span<std::uint8_t const> name, std::int64_t now)
            -> std::expected<std::vector<std::vector<std::uint8_t>>, CertificateTrustError> {
            if (chain.empty()) return std::unexpected(CertificateTrustError::invalid_input);
            constexpr std::int64_t kWinEpochOffset = 11644473600LL;
            if (now < -kWinEpochOffset || now > 300000000000LL)
                return std::unexpected(CertificateTrustError::invalid_input);
            std::uint64_t const ticks = static_cast<std::uint64_t>(now + kWinEpochOffset) * 10000000ULL;
            FILETIME verify_ft{static_cast<DWORD>(ticks & 0xffffffffULL), static_cast<DWORD>(ticks >> 32)};

            std::string host_utf8;
            if (kind == PeerNameKind::dns) {
                host_utf8.assign(reinterpret_cast<char const*>(name.data()), name.size());
            } else if (kind == PeerNameKind::ip && name.size() == 4) {
                std::array<std::uint8_t, 4> a{}; std::copy_n(name.data(), 4, a.begin());
                host_utf8 = platform::format_ipv4(a);
            } else if (kind == PeerNameKind::ip && name.size() == 16) {
                std::array<std::uint8_t, 16> a{}; std::copy_n(name.data(), 16, a.begin());
                host_utf8 = platform::format_ipv6(a);
            } else return std::unexpected(CertificateTrustError::invalid_input);
            std::wstring host_w;
            if (!to_wide_utf8(host_utf8, host_w)) return std::unexpected(CertificateTrustError::invalid_input);

            StoreGuard mem_store{::CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, CERT_STORE_CREATE_NEW_FLAG, nullptr)};
            if (!mem_store.s) return std::unexpected(CertificateTrustError::crypto_error);
            CtxGuard leaf;
            for (std::size_t i = 0; i < chain.size(); ++i) {
                PCCERT_CONTEXT added = nullptr;
                if (!::CertAddEncodedCertificateToStore(mem_store.s, X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
                        chain[i].data(), static_cast<DWORD>(chain[i].size()), CERT_STORE_ADD_ALWAYS, i == 0 ? &added : nullptr))
                    return std::unexpected(CertificateTrustError::invalid_certificate);
                if (i == 0) leaf.reset(added);
            }
            if (!leaf.c || !leaf.c->pCertInfo) return std::unexpected(CertificateTrustError::invalid_certificate);
            if (!::CertFindExtension(szOID_SUBJECT_ALT_NAME2, leaf.c->pCertInfo->cExtension, leaf.c->pCertInfo->rgExtension))
                return std::unexpected(CertificateTrustError::verification_failed);

            LPSTR server_auth_oid = const_cast<LPSTR>(szOID_PKIX_KP_SERVER_AUTH);
            CERT_CHAIN_PARA para{};
            para.cbSize = sizeof(para);
            para.RequestedUsage.dwType = USAGE_MATCH_TYPE_AND;
            para.RequestedUsage.Usage.cUsageIdentifier = 1;
            para.RequestedUsage.Usage.rgpszUsageIdentifier = &server_auth_oid;
            PCCERT_CHAIN_CONTEXT raw_chain = nullptr;
            if (!::CertGetCertificateChain(nullptr, leaf.c, &verify_ft, mem_store.s, &para,
                    CERT_CHAIN_CACHE_ONLY_URL_RETRIEVAL, nullptr, &raw_chain) || !raw_chain)
                return std::unexpected(CertificateTrustError::crypto_error);
            ChainGuard chain_guard{raw_chain};
            if (raw_chain->TrustStatus.dwErrorStatus != CERT_TRUST_NO_ERROR ||
                raw_chain->cChain == 0 || !raw_chain->rgpChain || !raw_chain->rgpChain[0] ||
                raw_chain->rgpChain[0]->cElement == 0 || raw_chain->rgpChain[0]->cElement > 10)
                return std::unexpected(CertificateTrustError::verification_failed);

            auto const* simple = raw_chain->rgpChain[0];
            std::vector<std::vector<std::uint8_t>> verified_ders;
            verified_ders.reserve(simple->cElement);
            for (DWORD i = 0; i < simple->cElement; ++i) {
                auto const* el = simple->rgpElement[i];
                if (!el || !el->pCertContext || !el->pCertContext->pbCertEncoded ||
                    el->pCertContext->cbCertEncoded == 0 || el->pCertContext->cbCertEncoded > 1048576 ||
                    el->TrustStatus.dwErrorStatus != CERT_TRUST_NO_ERROR)
                    return std::unexpected(CertificateTrustError::verification_failed);
                verified_ders.emplace_back(el->pCertContext->pbCertEncoded,
                    el->pCertContext->pbCertEncoded + el->pCertContext->cbCertEncoded);
            }

            HTTPSPolicyCallbackData ssl_para{};
            ssl_para.cbStruct = sizeof(ssl_para);
            ssl_para.dwAuthType = AUTHTYPE_SERVER;
            ssl_para.pwszServerName = host_w.data();
            CERT_CHAIN_POLICY_PARA pol_para{};
            pol_para.cbSize = sizeof(pol_para);
            pol_para.pvExtraPolicyPara = &ssl_para;
            CERT_CHAIN_POLICY_STATUS pol_status{};
            pol_status.cbSize = sizeof(pol_status);
            if (!::CertVerifyCertificateChainPolicy(CERT_CHAIN_POLICY_SSL, raw_chain, &pol_para, &pol_status))
                return std::unexpected(CertificateTrustError::crypto_error);
            if (pol_status.dwError != 0)
                return std::unexpected(CertificateTrustError::verification_failed);
            return verified_ders;
        }

        auto load_os_system_trust_bundle_raw() -> std::expected<std::vector<std::vector<std::uint8_t>>, TrustBundleError> {
            constexpr std::size_t max_bytes = 4194304, max_count = 1024;
            std::vector<std::vector<std::uint8_t>> disallowed;
            if (StoreGuard dstore{::CertOpenSystemStoreW(0, L"Disallowed")}; dstore.s) {
                CtxGuard dctx;
                while (true) {
                    dctx.reset(::CertEnumCertificatesInStore(dstore.s, dctx.release()));
                    if (!dctx.c) break;
                    if (!dctx.c->pbCertEncoded || !dctx.c->cbCertEncoded || dctx.c->cbCertEncoded > 1048576) continue;
                    disallowed.emplace_back(dctx.c->pbCertEncoded, dctx.c->pbCertEncoded + dctx.c->cbCertEncoded);
                }
            }
            StoreGuard store{::CertOpenSystemStoreW(0, L"ROOT")};
            if (!store.s) return std::unexpected(TrustBundleError::io_error);
            std::vector<std::vector<std::uint8_t>> result;
            std::size_t total = 0;
            CtxGuard ctx;
            while (true) {
                ctx.reset(::CertEnumCertificatesInStore(store.s, ctx.release()));
                if (!ctx.c) break;
                if (!ctx.c->pbCertEncoded || !ctx.c->cbCertEncoded || !cert_allows_server_auth(ctx.c)) continue;
                if (result.size() >= max_count || ctx.c->cbCertEncoded > max_bytes - total) break;
                std::vector<std::uint8_t> der(ctx.c->pbCertEncoded, ctx.c->pbCertEncoded + ctx.c->cbCertEncoded);
                if (std::ranges::find(disallowed, der) != disallowed.end()) continue;
                if (std::ranges::find(result, der) == result.end()) {
                    total += der.size();
                    result.push_back(std::move(der));
                }
            }
            if (result.empty()) return std::unexpected(TrustBundleError::io_error);
            return result;
        }

        auto os_delegated_trust_fingerprint() -> std::optional<std::array<std::uint8_t, 32>> {
            struct Entry {
                std::uint8_t tag = 0; std::array<std::uint8_t, 32> der_sha{}, prop_sha{};
                auto operator<=>(Entry const&) const = default;
            };
            auto feed_u32 = [](crypto::DigestContext& d, std::uint32_t v) -> bool {
                std::array<std::uint8_t, 4> b{static_cast<std::uint8_t>(v), static_cast<std::uint8_t>(v >> 8),
                    static_cast<std::uint8_t>(v >> 16), static_cast<std::uint8_t>(v >> 24)};
                return d.update(b).has_value();
            };
            auto feed_prop = [&](crypto::DigestContext& d, PCCERT_CONTEXT cert, DWORD prop_id) -> bool {
                DWORD cb = 0;
                if (!::CertGetCertificateContextProperty(cert, prop_id, nullptr, &cb)) {
                    if (::GetLastError() != CRYPT_E_NOT_FOUND) return false;
                    std::uint8_t absent = 0u; return d.update(std::span(&absent, 1)).has_value();
                }
                if (cb > 1048576u) return false;
                std::uint8_t present = 1u;
                if (!d.update(std::span(&present, 1)) || !feed_u32(d, static_cast<std::uint32_t>(cb))) return false;
                if (cb == 0) return true;
                std::vector<std::uint8_t> buf(cb);
                if (!::CertGetCertificateContextProperty(cert, prop_id, buf.data(), &cb)) return false;
                return d.update(std::span(buf).first(cb)).has_value();
            };
            auto cert_prop_digest = [&](PCCERT_CONTEXT cert) -> std::optional<std::array<std::uint8_t, 32>> {
                auto ctx = crypto::DigestContext::create(crypto::Hash::sha256); if (!ctx) return std::nullopt;
                DWORD cb = 0;
                if (!::CertGetEnhancedKeyUsage(cert, CERT_FIND_PROP_ONLY_ENHKEY_USAGE_FLAG, nullptr, &cb)) {
                    if (::GetLastError() != CRYPT_E_NOT_FOUND) return std::nullopt;
                    std::uint8_t mode = 0u; if (!ctx->update(std::span(&mode, 1))) return std::nullopt;
                } else if (cb == 0) {
                    std::uint8_t mode = 2u; if (!ctx->update(std::span(&mode, 1))) return std::nullopt;
                } else {
                    std::vector<std::uint8_t> buf(cb); auto* usage = reinterpret_cast<PCERT_ENHKEY_USAGE>(buf.data());
                    if (!::CertGetEnhancedKeyUsage(cert, CERT_FIND_PROP_ONLY_ENHKEY_USAGE_FLAG, usage, &cb)) return std::nullopt;
                    std::uint8_t mode = 4u; std::vector<std::string_view> oids; oids.reserve(usage->cUsageIdentifier);
                    for (DWORD i = 0; i < usage->cUsageIdentifier; ++i) oids.emplace_back(usage->rgpszUsageIdentifier[i] ? usage->rgpszUsageIdentifier[i] : "");
                    std::sort(oids.begin(), oids.end());
                    if (!ctx->update(std::span(&mode, 1))) return std::nullopt;
                    for (auto oid : oids)
                        if (!feed_u32(*ctx, static_cast<std::uint32_t>(oid.size())) ||
                            (!oid.empty() && !ctx->update(std::span<std::uint8_t const>(reinterpret_cast<std::uint8_t const*>(oid.data()), oid.size()))))
                            return std::nullopt;
                }
                constexpr std::array<DWORD, 5> kTrustProps{
                    CERT_DISALLOWED_FILETIME_PROP_ID,
#ifdef CERT_ROOT_PROGRAM_CERT_POLICIES_PROP_ID
                    CERT_ROOT_PROGRAM_CERT_POLICIES_PROP_ID,
#else
                    83u,
#endif
#ifdef CERT_ROOT_PROGRAM_NAME_CONSTRAINTS_PROP_ID
                    CERT_ROOT_PROGRAM_NAME_CONSTRAINTS_PROP_ID,
#else
                    100u,
#endif
#ifdef CERT_NOT_BEFORE_FILETIME_PROP_ID
                    CERT_NOT_BEFORE_FILETIME_PROP_ID,
#else
                    101u,
#endif
#ifdef CERT_NOT_BEFORE_ENHKEY_USAGE_PROP_ID
                    CERT_NOT_BEFORE_ENHKEY_USAGE_PROP_ID,
#else
                    102u,
#endif
                };
                for (DWORD pid : kTrustProps) if (!feed_prop(*ctx, cert, pid)) return std::nullopt;
                auto d = ctx->snapshot(); if (!d || d->size() != 32) return std::nullopt;
                std::array<std::uint8_t, 32> out{}; std::ranges::copy(*d, out.begin()); return out;
            };
            auto hash_der = [](void const* ptr, DWORD len) -> std::optional<std::array<std::uint8_t, 32>> {
                if (!ptr || !len || len > 4194304u) return std::nullopt;
                auto d = crypto::digest(crypto::Hash::sha256, std::span<std::uint8_t const>(static_cast<std::uint8_t const*>(ptr), len));
                if (!d || d->size() != 32) return std::nullopt;
                std::array<std::uint8_t, 32> out{}; std::ranges::copy(*d, out.begin()); return out;
            };
            std::vector<Entry> entries;
            std::array<std::pair<std::uint8_t, wchar_t const*>, 3> stores{{{'R', L"ROOT"}, {'A', L"AuthRoot"}, {'D', L"Disallowed"}}};
            std::array<std::uint8_t, 3> store_present{};
            auto enum_done_ok = []() noexcept -> bool { DWORD err = ::GetLastError(); return err == CRYPT_E_NOT_FOUND || err == ERROR_NO_MORE_ITEMS; };
            for (std::size_t si = 0; si < stores.size(); ++si) {
                StoreGuard store{::CertOpenSystemStoreW(0, stores[si].second)};
                if (!store.s) { if (si == 0 || ::GetLastError() != ERROR_FILE_NOT_FOUND) return std::nullopt; continue; }
                store_present[si] = 1u;
                for (CtxGuard ctx;;) {
                    ctx.reset(::CertEnumCertificatesInStore(store.s, ctx.release()));
                    if (!ctx.c) { if (!enum_done_ok()) return std::nullopt; break; }
                    if (ctx.c->cbCertEncoded > 1048576u) return std::nullopt;
                    auto dh = hash_der(ctx.c->pbCertEncoded, ctx.c->cbCertEncoded); auto ph = cert_prop_digest(ctx.c);
                    if (!dh || !ph) return std::nullopt;
                    entries.push_back({stores[si].first, *dh, *ph});
                }
                for (CtlGuard ctl;;) {
                    ctl.reset(::CertEnumCTLsInStore(store.s, ctl.release()));
                    if (!ctl.c) { if (!enum_done_ok()) return std::nullopt; break; }
                    auto ch = hash_der(ctl.c->pbCtlEncoded, ctl.c->cbCtlEncoded); if (!ch) return std::nullopt;
                    entries.push_back({static_cast<std::uint8_t>(stores[si].first + 32u), *ch, {}});
                }
                for (CrlGuard crl;;) {
                    crl.reset(::CertEnumCRLsInStore(store.s, crl.release()));
                    if (!crl.c) { if (!enum_done_ok()) return std::nullopt; break; }
                    auto lh = hash_der(crl.c->pbCrlEncoded, crl.c->cbCrlEncoded); if (!lh) return std::nullopt;
                    entries.push_back({static_cast<std::uint8_t>(0x80u + si), *lh, {}});
                }
            }
            struct RegKeyGuard { HKEY k = nullptr; ~RegKeyGuard() { if (k) ::RegCloseKey(k); } };
            auto feed_reg_key = [&](crypto::DigestContext& out, wchar_t const* subkey) -> bool {
                RegKeyGuard hk;
                LSTATUS os = ::RegOpenKeyExW(HKEY_LOCAL_MACHINE, subkey, 0, KEY_READ | KEY_WOW64_64KEY, &hk.k);
                if (os == ERROR_FILE_NOT_FOUND || os == ERROR_PATH_NOT_FOUND) { std::uint8_t p = 0u; return out.update(std::span(&p, 1)).has_value(); }
                if (os != ERROR_SUCCESS || !hk.k) return false;
                DWORD nvals = 0, max_name = 0, max_data = 0;
                if (::RegQueryInfoKeyW(hk.k, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, &nvals, &max_name, &max_data, nullptr, nullptr) != ERROR_SUCCESS ||
                    max_data > 4194304u || max_name > 32768u) return false;
                struct RegVal { std::wstring name; DWORD type = 0; std::vector<std::uint8_t> data; };
                std::vector<RegVal> vals; vals.reserve(nvals);
                for (DWORD i = 0; i < nvals; ++i) {
                    std::wstring nm(max_name + 16u, L'\0'); std::vector<std::uint8_t> dt(max_data + 16u);
                    DWORD nl = static_cast<DWORD>(nm.size()), dl = static_cast<DWORD>(dt.size()), tp = 0;
                    LSTATUS es = ::RegEnumValueW(hk.k, i, nm.data(), &nl, nullptr, &tp, dt.data(), &dl);
                    if (es == ERROR_NO_MORE_ITEMS) break;
                    if (es != ERROR_SUCCESS || dl > 4194304u) return false;
                    nm.resize(nl); dt.resize(dl);
                    vals.push_back({std::move(nm), tp, std::move(dt)});
                }
                std::sort(vals.begin(), vals.end(), [](RegVal const& a, RegVal const& b) { return a.name < b.name; });
                std::uint8_t p = 1u;
                if (!out.update(std::span(&p, 1)) || !feed_u32(out, static_cast<std::uint32_t>(vals.size()))) return false;
                for (auto const& v : vals) {
                    auto nb = static_cast<std::uint32_t>(v.name.size() * sizeof(wchar_t));
                    if (!feed_u32(out, nb) || (nb && !out.update(std::span<std::uint8_t const>(reinterpret_cast<std::uint8_t const*>(v.name.data()), nb))) ||
                        !feed_u32(out, v.type) || !feed_u32(out, static_cast<std::uint32_t>(v.data.size())) ||
                        (!v.data.empty() && !out.update(v.data)))
                        return false;
                }
                return true;
            };
            std::sort(entries.begin(), entries.end());
            auto out_ctx = crypto::DigestContext::create(crypto::Hash::sha256);
            constexpr std::array<std::uint8_t, 12> hdr{'n','x','-','w','i','n','-','t','r','s','t','3'};
            if (!out_ctx || !out_ctx->update(hdr) || !out_ctx->update(store_present)) return std::nullopt;
            for (auto const& e : entries)
                if (!out_ctx->update(std::span(&e.tag, 1)) || !out_ctx->update(e.der_sha) || !out_ctx->update(e.prop_sha)) return std::nullopt;
            if (!feed_reg_key(*out_ctx, L"SOFTWARE\\Microsoft\\SystemCertificates\\AuthRoot\\AutoUpdate") ||
                !feed_reg_key(*out_ctx, L"SOFTWARE\\Policies\\Microsoft\\SystemCertificates\\AuthRoot"))
                return std::nullopt;
            auto sum = out_ctx->snapshot(); if (!sum || sum->size() != 32) return std::nullopt;
            std::array<std::uint8_t, 32> fp{}; std::ranges::copy(*sum, fp.begin()); return fp;
        }
    }

    auto load_shared_trust_bundle(std::string_view path) -> std::expected<SharedTrustAnchors, TrustBundleError> {
        std::wstring wide;
        if (!to_wide_utf8(path, wide)) return std::unexpected(TrustBundleError::invalid_input);
        FileHandleGuard fh{::CreateFileW(wide.c_str(), GENERIC_READ,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr)};
        if (fh.h == INVALID_HANDLE_VALUE) return std::unexpected(TrustBundleError::io_error);
        BY_HANDLE_FILE_INFORMATION info{};
        if (!::GetFileInformationByHandle(fh.h, &info) || (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0)
            return std::unexpected(TrustBundleError::io_error);
        auto u64 = [](DWORD hi, DWORD lo) noexcept -> std::uint64_t {
            return (static_cast<std::uint64_t>(hi) << 32) | static_cast<std::uint64_t>(lo);
        };
        constexpr std::size_t max_bytes = 4194304;
        std::uint64_t const fsize = u64(info.nFileSizeHigh, info.nFileSizeLow);
        if (fsize > max_bytes) return std::unexpected(TrustBundleError::limit_exceeded);
        std::uint64_t const mtime = u64(info.ftLastWriteTime.dwHighDateTime, info.ftLastWriteTime.dwLowDateTime);
        std::uint64_t ctime = mtime;
        FILE_BASIC_INFO basic{};
        if (::GetFileInformationByHandleEx(fh.h, FileBasicInfo, &basic, sizeof(basic)) && basic.ChangeTime.QuadPart > 0)
            ctime = static_cast<std::uint64_t>(basic.ChangeTime.QuadPart);
        detail::StatKey const skey{
            static_cast<std::uint64_t>(info.dwVolumeSerialNumber),
            u64(info.nFileIndexHigh, info.nFileIndexLow), fsize,
            static_cast<std::int64_t>(mtime), 0, static_cast<std::int64_t>(ctime), 0,
        };
        return detail::load_cached_trust_file(detail::trust_bundle_cache(), skey,
            is_small_and_recent_win(fsize, mtime, ctime), false, [&]() -> std::expected<std::string, TrustBundleError> {
                std::string bytes;
                std::array<char, 8192> chunk{};
                DWORD got = 0;
                for (;;) {
                    BOOL const ok = ::ReadFile(fh.h, chunk.data(), static_cast<DWORD>(chunk.size()), &got, nullptr);
                    if (!ok) return std::unexpected(TrustBundleError::io_error);
                    if (got == 0) break;
                    if (static_cast<std::size_t>(got) > max_bytes - bytes.size())
                        return std::unexpected(TrustBundleError::limit_exceeded);
                    bytes.append(chunk.data(), static_cast<std::size_t>(got));
                }
                return bytes;
            });
    }

    auto load_shared_system_trust_bundle() -> std::expected<SharedTrustAnchors, TrustBundleError> {
        if (char const* env = std::getenv("SSL_CERT_FILE"); env && env[0] != '\0')
            if (auto loaded = load_shared_trust_bundle(env); loaded && !(*loaded)->certificates.empty()) return loaded;
        auto& cache = detail::trust_bundle_cache();
        std::lock_guard lock(cache.mutex);
        if (!cache.os_system_pin) cache.os_system_pin = detail::make_os_delegated_trust_anchors();
        return cache.os_system_pin;
    }

    auto load_system_trust_bundle() -> std::expected<std::vector<std::vector<std::uint8_t>>, TrustBundleError> {
        if (char const* env = std::getenv("SSL_CERT_FILE"); env && env[0] != '\0')
            if (auto loaded = load_shared_trust_bundle(env); loaded && !(*loaded)->certificates.empty())
                return (*loaded)->certificates;
        return detail::load_os_system_trust_bundle_raw();
    }
}
