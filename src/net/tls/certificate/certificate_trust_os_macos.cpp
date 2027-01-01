module;
#include <CoreFoundation/CoreFoundation.h>
#include <Security/Security.h>

module tls.certificate_trust;
import crypto;
import std;

namespace tls::detail {
    namespace {
        struct CfRefDeleter { auto operator()(CFTypeRef r) const noexcept -> void { if (r) CFRelease(r); } };
        using CfRef = std::unique_ptr<void const, CfRefDeleter>;
        using CfArray = std::unique_ptr<std::remove_pointer_t<CFArrayRef>, CfRefDeleter>;
        using CfData = std::unique_ptr<std::remove_pointer_t<CFDataRef>, CfRefDeleter>;
        using CfDict = std::unique_ptr<std::remove_pointer_t<CFDictionaryRef>, CfRefDeleter>;
    }

    auto load_os_system_trust_bundle_raw() -> std::expected<std::vector<std::vector<std::uint8_t>>, TrustBundleError> {
        constexpr std::size_t max_bytes = 4194304, max_count = 1024;
        enum class TrustDecision : std::uint8_t { none, trusted, denied, restricted };
        auto domain_decision = [](SecCertificateRef cert, SecTrustSettingsDomain domain) noexcept -> TrustDecision {
            CFArrayRef raw_settings = nullptr;
            if (SecTrustSettingsCopyTrustSettings(cert, domain, &raw_settings) != errSecSuccess || !raw_settings) return TrustDecision::none;
            CfArray settings(raw_settings); auto const count = CFArrayGetCount(settings.get());
            if (count == 0) return TrustDecision::trusted;
            bool trusted = false;
            for (CFIndex i = 0; i < count; ++i) {
                auto const* entry = CFArrayGetValueAtIndex(settings.get(), i);
                if (!entry || CFGetTypeID(entry) != CFDictionaryGetTypeID()) continue;
                auto dict = static_cast<CFDictionaryRef>(entry); bool policy_matches_ssl = true, policy_scoped = false;
                if (auto const* policy_val = CFDictionaryGetValue(dict, kSecTrustSettingsPolicy)) {
                    if (CFGetTypeID(policy_val) != SecPolicyGetTypeID()) continue;
                    CfDict props(SecPolicyCopyProperties(static_cast<SecPolicyRef>(const_cast<void*>(policy_val)))); if (!props) continue;
                    if (CFDictionaryGetValue(props.get(), kSecPolicyName) != nullptr) policy_scoped = true;
                    if (auto const* client = CFDictionaryGetValue(props.get(), kSecPolicyClient); client && CFEqual(client, kCFBooleanTrue)) policy_scoped = true;
                    auto const* oid = CFDictionaryGetValue(props.get(), kSecPolicyOid);
                    if (!oid || !CFEqual(oid, kSecPolicyAppleSSL)) policy_matches_ssl = false;
                }
                if (!policy_matches_ssl) continue;
                auto const* val = CFDictionaryGetValue(dict, kSecTrustSettingsResult);
                if (val) {
                    if (CFGetTypeID(val) != CFNumberGetTypeID()) continue;
                    std::int32_t res = 0; if (!CFNumberGetValue(static_cast<CFNumberRef>(val), kCFNumberSInt32Type, &res) || res < 0) continue;
                    if (static_cast<std::uint32_t>(res) == kSecTrustSettingsResultDeny) return TrustDecision::denied;
                }
                if (policy_scoped || CFDictionaryGetValue(dict, kSecTrustSettingsPolicyString) != nullptr ||
                    CFDictionaryGetValue(dict, kSecTrustSettingsAllowedError) != nullptr ||
                    CFDictionaryGetValue(dict, kSecTrustSettingsApplication) != nullptr ||
                    CFDictionaryGetValue(dict, kSecTrustSettingsKeyUsage) != nullptr) continue;
                if (!val) { trusted = true; continue; }
                std::int32_t res = 0; if (!CFNumberGetValue(static_cast<CFNumberRef>(val), kCFNumberSInt32Type, &res) || res < 0) continue;
                if (auto ures = static_cast<std::uint32_t>(res); ures == kSecTrustSettingsResultTrustRoot || ures == kSecTrustSettingsResultTrustAsRoot) trusted = true;
            }
            return trusted ? TrustDecision::trusted : TrustDecision::restricted;
        };
        std::vector<std::vector<std::uint8_t>> result; std::size_t total = 0;
        auto append_cert = [&](SecCertificateRef cert) {
            if (!cert || result.size() >= max_count) return;
            CfData data(SecCertificateCopyData(cert)); if (!data) return;
            auto const len = CFDataGetLength(data.get()); auto const* ptr = reinterpret_cast<std::uint8_t const*>(CFDataGetBytePtr(data.get()));
            if (!ptr || len <= 0 || static_cast<std::size_t>(len) > max_bytes - total) return;
            std::vector<std::uint8_t> der(ptr, ptr + static_cast<std::size_t>(len));
            if (std::ranges::find(result, der) == result.end()) { total += der.size(); result.push_back(std::move(der)); }
        };
        auto as_cert = [](void const* item) noexcept -> SecCertificateRef { return (item && CFGetTypeID(item) == SecCertificateGetTypeID()) ? static_cast<SecCertificateRef>(const_cast<void*>(item)) : nullptr; };
        for (SecTrustSettingsDomain domain : {kSecTrustSettingsDomainUser, kSecTrustSettingsDomainAdmin}) {
            CFArrayRef raw_certs = nullptr; if (SecTrustSettingsCopyCertificates(domain, &raw_certs) != errSecSuccess || !raw_certs) continue;
            CfArray certs(raw_certs);
            for (CFIndex i = 0, count = CFArrayGetCount(certs.get()); i < count; ++i) {
                auto cert = as_cert(CFArrayGetValueAtIndex(certs.get(), i)); if (!cert) continue;
                if (domain == kSecTrustSettingsDomainAdmin && domain_decision(cert, kSecTrustSettingsDomainUser) == TrustDecision::denied) continue;
                if (domain_decision(cert, domain) == TrustDecision::trusted) append_cert(cert);
            }
        }
        CFArrayRef raw_anchors = nullptr;
        if (SecTrustCopyAnchorCertificates(&raw_anchors) == errSecSuccess && raw_anchors) {
            CfArray anchors(raw_anchors);
            for (CFIndex i = 0, count = CFArrayGetCount(anchors.get()); i < count; ++i) {
                auto cert = as_cert(CFArrayGetValueAtIndex(anchors.get(), i)); if (!cert) continue;
                if (auto u = domain_decision(cert, kSecTrustSettingsDomainUser); u == TrustDecision::denied) continue; else if (u == TrustDecision::trusted) { append_cert(cert); continue; }
                if (auto a = domain_decision(cert, kSecTrustSettingsDomainAdmin); a == TrustDecision::denied) continue; else if (a == TrustDecision::trusted) { append_cert(cert); continue; }
                if (auto s = domain_decision(cert, kSecTrustSettingsDomainSystem); s == TrustDecision::denied || s == TrustDecision::restricted) continue;
                append_cert(cert);
            }
        }
        if (!result.empty()) return result;
        return std::unexpected(TrustBundleError::io_error);
    }

    auto os_delegated_trust_fingerprint() -> std::optional<std::array<std::uint8_t, 32>> {
        struct Entry { std::uint8_t tag = 0; std::array<std::uint8_t, 32> der_sha{}, set_sha{}; auto operator<=>(Entry const&) const = default; };
        auto feed_u32 = [](crypto::DigestContext& d, std::uint32_t v) -> bool { std::array<std::uint8_t, 4> b{static_cast<std::uint8_t>(v), static_cast<std::uint8_t>(v >> 8), static_cast<std::uint8_t>(v >> 16), static_cast<std::uint8_t>(v >> 24)}; return d.update(b).has_value(); };
        auto cf_utf8 = [](CFStringRef s, std::string& out) -> bool {
            CfRef utf8(CFStringCreateExternalRepresentation(kCFAllocatorDefault, s, kCFStringEncodingUTF8, 0)); if (!utf8) return false;
            auto* cd = static_cast<CFDataRef>(utf8.get()); auto len = CFDataGetLength(cd); auto* ptr = CFDataGetBytePtr(cd);
            if (len < 0 || (!ptr && len > 0)) return false;
            out.assign(reinterpret_cast<char const*>(ptr), static_cast<std::size_t>(len)); return true;
        };
        auto feed_cf = [&](auto& self, crypto::DigestContext& d, CFTypeRef v, int depth = 0) -> bool {
            if (depth > 16) return false;
            std::uint8_t kind = v ? 1u : 0u; if (!d.update(std::span(&kind, 1))) return false;
            if (!v) return true;
            auto tid = CFGetTypeID(v); auto tag_u8 = [&](std::uint8_t t) { return d.update(std::span(&t, 1)).has_value(); };
            auto feed_bytes = [&](std::uint8_t t, void const* p, std::size_t n) { return tag_u8(t) && feed_u32(d, static_cast<std::uint32_t>(n)) && (!n || d.update(std::span<std::uint8_t const>(static_cast<std::uint8_t const*>(p), n)).has_value()); };
            if (tid == CFStringGetTypeID()) { std::string s; return cf_utf8(static_cast<CFStringRef>(v), s) && feed_bytes(1, s.data(), s.size()); }
            if (tid == CFDataGetTypeID()) { auto* cd = static_cast<CFDataRef>(v); auto n = CFDataGetLength(cd); auto* p = CFDataGetBytePtr(cd); return n >= 0 && (p || !n) && feed_bytes(2, p, static_cast<std::size_t>(n)); }
            if (tid == CFNumberGetTypeID()) {
                auto num = static_cast<CFNumberRef>(v);
                if (CFNumberIsFloatType(num)) { double f = 0; return CFNumberGetValue(num, kCFNumberFloat64Type, &f) && tag_u8(3) && d.update(std::span<std::uint8_t const>(reinterpret_cast<std::uint8_t const*>(&f), sizeof(f))).has_value(); }
                std::int64_t n = 0; return CFNumberGetValue(num, kCFNumberSInt64Type, &n) && tag_u8(4) && d.update(std::span<std::uint8_t const>(reinterpret_cast<std::uint8_t const*>(&n), sizeof(n))).has_value();
            }
            if (tid == CFBooleanGetTypeID()) { std::uint8_t b = CFBooleanGetValue(static_cast<CFBooleanRef>(v)) ? 1u : 0u; return tag_u8(5) && d.update(std::span(&b, 1)).has_value(); }
            if (tid == CFDateGetTypeID()) { CFAbsoluteTime t = CFDateGetAbsoluteTime(static_cast<CFDateRef>(v)); return tag_u8(6) && d.update(std::span<std::uint8_t const>(reinterpret_cast<std::uint8_t const*>(&t), sizeof(t))).has_value(); }
            if (tid == CFArrayGetTypeID()) {
                auto arr = static_cast<CFArrayRef>(v); auto n = CFArrayGetCount(arr);
                if (n < 0 || !tag_u8(7) || !feed_u32(d, static_cast<std::uint32_t>(n))) return false;
                for (CFIndex i = 0; i < n; ++i) if (!self(self, d, CFArrayGetValueAtIndex(arr, i), depth + 1)) return false;
                return true;
            }
            if (tid == CFDictionaryGetTypeID()) {
                auto dict = static_cast<CFDictionaryRef>(v); auto n = CFDictionaryGetCount(dict);
                if (n < 0 || !tag_u8(8) || !feed_u32(d, static_cast<std::uint32_t>(n))) return false;
                std::vector<void const*> ks(static_cast<std::size_t>(n)), vs(static_cast<std::size_t>(n));
                if (n > 0) CFDictionaryGetKeysAndValues(dict, ks.data(), vs.data());
                std::vector<std::pair<std::string, void const*>> items; items.reserve(static_cast<std::size_t>(n));
                for (CFIndex i = 0; i < n; ++i) {
                    std::string k; if (!ks[i] || CFGetTypeID(ks[i]) != CFStringGetTypeID() || !cf_utf8(static_cast<CFStringRef>(ks[i]), k)) return false;
                    items.emplace_back(std::move(k), vs[i]);
                }
                std::ranges::sort(items, {}, &std::pair<std::string, void const*>::first);
                for (auto const& [k, val] : items) if (!feed_u32(d, static_cast<std::uint32_t>(k.size())) || (!k.empty() && !d.update(std::span<std::uint8_t const>(reinterpret_cast<std::uint8_t const*>(k.data()), k.size()))) || !self(self, d, val, depth + 1)) return false;
                return true;
            }
            if (tid == SecPolicyGetTypeID()) { CfRef props(SecPolicyCopyProperties(static_cast<SecPolicyRef>(const_cast<void*>(v)))); return props && tag_u8(9) && self(self, d, props.get(), depth + 1); }
            return false;
        };
        auto settings_hash = [&](SecCertificateRef cert, SecTrustSettingsDomain dom, bool has_dom) -> std::optional<std::array<std::uint8_t, 32>> {
            auto ctx = crypto::DigestContext::create(crypto::Hash::sha256); if (!ctx) return std::nullopt;
            if (has_dom) {
                CFArrayRef raw = nullptr; OSStatus st = SecTrustSettingsCopyTrustSettings(cert, dom, &raw); CfRef arr(raw);
                if ((st != errSecSuccess && st != errSecItemNotFound && st != errSecNoTrustSettings) || (st == errSecSuccess && !raw)) return std::nullopt;
                std::int64_t st_i = (st == errSecSuccess ? 1 : 0), cnt = (st == errSecSuccess) ? CFArrayGetCount(raw) : -1;
                if (cnt < -1 || !ctx->update(std::span<std::uint8_t const>(reinterpret_cast<std::uint8_t const*>(&st_i), sizeof(st_i))) ||
                    !ctx->update(std::span<std::uint8_t const>(reinterpret_cast<std::uint8_t const*>(&cnt), sizeof(cnt)))) return std::nullopt;
                for (CFIndex i = 0; i < cnt; ++i) { auto* it = CFArrayGetValueAtIndex(raw, i); if (!it || CFGetTypeID(it) != CFDictionaryGetTypeID() || !feed_cf(feed_cf, *ctx, it)) return std::nullopt; }
            }
            auto s = ctx->snapshot(); if (!s || s->size() != 32) return std::nullopt;
            std::array<std::uint8_t, 32> out{}; std::ranges::copy(*s, out.begin()); return out;
        };
        std::vector<Entry> entries;
        auto add_cert = [&](std::uint8_t tag, void const* item, SecTrustSettingsDomain dom, bool has_dom) -> bool {
            if (!item || CFGetTypeID(item) != SecCertificateGetTypeID()) return false;
            auto cert = static_cast<SecCertificateRef>(const_cast<void*>(item)); CfRef data(SecCertificateCopyData(cert)); if (!data) return false;
            auto* cd = static_cast<CFDataRef>(data.get()); auto len = CFDataGetLength(cd); auto* ptr = CFDataGetBytePtr(cd);
            if (!ptr || len <= 0 || static_cast<std::size_t>(len) > 1048576) return false;
            auto dh = crypto::digest(crypto::Hash::sha256, std::span<std::uint8_t const>(ptr, static_cast<std::size_t>(len)));
            auto sh = settings_hash(cert, dom, has_dom); if (!dh || dh->size() != 32 || !sh) return false;
            Entry e{tag, {}, *sh}; std::ranges::copy(*dh, e.der_sha.begin()); entries.push_back(e); return true;
        };
        CFArrayRef anchors_raw = nullptr; if (SecTrustCopyAnchorCertificates(&anchors_raw) != errSecSuccess || !anchors_raw) return std::nullopt;
        CfRef anchors_ref(anchors_raw);
        for (CFIndex i = 0, n = CFArrayGetCount(anchors_raw); i < n; ++i) if (!add_cert('A', CFArrayGetValueAtIndex(anchors_raw, i), kSecTrustSettingsDomainSystem, false)) return std::nullopt;
        for (auto [tag, dom] : std::array<std::pair<std::uint8_t, SecTrustSettingsDomain>, 3>{{{'U', kSecTrustSettingsDomainUser}, {'M', kSecTrustSettingsDomainAdmin}, {'S', kSecTrustSettingsDomainSystem}}}) {
            CFArrayRef certs_raw = nullptr;
            OSStatus st = SecTrustSettingsCopyCertificates(dom, &certs_raw);
            CfRef certs_ref(certs_raw);
            if (st == errSecNoTrustSettings) continue;
            if (st != errSecSuccess || !certs_raw) return std::nullopt;
            for (CFIndex i = 0, n = CFArrayGetCount(certs_raw); i < n; ++i)
                if (!add_cert(tag, CFArrayGetValueAtIndex(certs_raw, i), dom, true)) return std::nullopt;
        }
        std::sort(entries.begin(), entries.end());
        auto out = crypto::DigestContext::create(crypto::Hash::sha256);
        constexpr std::array<std::uint8_t, 12> hdr{'n','x','-','m','a','c','-','t','r','s','t','2'};
        if (!out || !out->update(hdr)) return std::nullopt;
        for (auto const& e : entries) if (!out->update(std::span(&e.tag, 1)) || !out->update(e.der_sha) || !out->update(e.set_sha)) return std::nullopt;
        auto sum = out->snapshot();
        if (!sum || sum->size() != 32) return std::nullopt;
        std::array<std::uint8_t, 32> fp{}; std::ranges::copy(*sum, fp.begin()); return fp;
    }
}
