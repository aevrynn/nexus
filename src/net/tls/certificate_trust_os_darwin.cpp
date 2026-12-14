module;
#include <errno.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#include <CoreFoundation/CoreFoundation.h>
#include <Security/Security.h>

module tls.certificate_trust;
import platform.ip_address;
import std;
import tls.certificate_trust_cache;

namespace tls {
    namespace {
        struct CfRefDeleter { auto operator()(CFTypeRef r) const noexcept -> void { if (r) CFRelease(r); } };
        using CfRef = std::unique_ptr<void const, CfRefDeleter>;

        auto read_regular_fd(int fd) -> std::expected<std::string, TrustBundleError> {
            constexpr std::size_t max_bytes = 4194304;
            std::string bytes; std::array<char, 8192> chunk{};
            while (true) {
                auto n = ::read(fd, chunk.data(), chunk.size());
                if (n < 0 && errno == EINTR) continue;
                if (n < 0) return std::unexpected(TrustBundleError::io_error);
                if (!n) break;
                if (static_cast<std::size_t>(n) > max_bytes - bytes.size()) return std::unexpected(TrustBundleError::limit_exceeded);
                bytes.append(chunk.data(), static_cast<std::size_t>(n));
            }
            return bytes;
        }
        auto stat_key_from(struct stat const& st) noexcept -> detail::StatKey {
            detail::StatKey key{static_cast<std::uint64_t>(st.st_dev), static_cast<std::uint64_t>(st.st_ino), static_cast<std::uint64_t>(st.st_size)};
            key.mtime_sec = static_cast<std::int64_t>(st.st_mtimespec.tv_sec); key.mtime_nsec = static_cast<std::int64_t>(st.st_mtimespec.tv_nsec);
            key.ctime_sec = static_cast<std::int64_t>(st.st_ctimespec.tv_sec); key.ctime_nsec = static_cast<std::int64_t>(st.st_ctimespec.tv_nsec);
            return key;
        }
        auto load_shared_file(std::string_view path, bool skip_duplicates) -> std::expected<SharedTrustAnchors, TrustBundleError> {
            if (path.empty() || path.find('\0') != std::string_view::npos) return std::unexpected(TrustBundleError::invalid_input);
            std::string name(path); int fd = ::open(name.c_str(), O_RDONLY | O_CLOEXEC | O_NONBLOCK);
            if (fd < 0) return std::unexpected(TrustBundleError::io_error);
            struct Fd { int value; ~Fd() { ::close(value); } } guard{fd};
            struct stat st{}; if (::fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) return std::unexpected(TrustBundleError::io_error);
            auto const skey = stat_key_from(st);
            return detail::load_cached_trust_file(detail::trust_bundle_cache(), skey,
                detail::is_small_and_recent_sec(skey), skip_duplicates, [&] { return read_regular_fd(fd); });
        }
    }

    namespace detail {
        auto verify_server_certificate_chain_os(std::span<std::span<std::uint8_t const> const> chain, PeerNameKind kind,
                                                std::span<std::uint8_t const> name, std::int64_t now)
            -> std::expected<std::vector<std::vector<std::uint8_t>>, CertificateTrustError> {
            std::string host_s;
            if (kind == PeerNameKind::dns) host_s.assign(reinterpret_cast<char const*>(name.data()), name.size());
            else if (kind == PeerNameKind::ip && name.size() == 4) { std::array<std::uint8_t, 4> a{}; std::copy_n(name.data(), 4, a.begin()); host_s = platform::format_ipv4(a); }
            else if (kind == PeerNameKind::ip && name.size() == 16) { std::array<std::uint8_t, 16> a{}; std::copy_n(name.data(), 16, a.begin()); host_s = platform::format_ipv6(a); }
            else return std::unexpected(CertificateTrustError::invalid_input);
            CFMutableArrayRef raw_certs = CFArrayCreateMutable(kCFAllocatorDefault, static_cast<CFIndex>(chain.size()), &kCFTypeArrayCallBacks);
            if (!raw_certs) return std::unexpected(CertificateTrustError::crypto_error);
            CfRef certs_ref(raw_certs);
            for (auto der : chain) {
                CfRef data(CFDataCreate(kCFAllocatorDefault, der.data(), static_cast<CFIndex>(der.size())));
                if (!data) return std::unexpected(CertificateTrustError::crypto_error);
                CfRef sec_cert(SecCertificateCreateWithData(kCFAllocatorDefault, static_cast<CFDataRef>(data.get())));
                if (!sec_cert) return std::unexpected(CertificateTrustError::invalid_certificate);
                CFArrayAppendValue(raw_certs, sec_cert.get());
            }
            CfRef cf_host(CFStringCreateWithBytes(kCFAllocatorDefault, reinterpret_cast<UInt8 const*>(host_s.data()), static_cast<CFIndex>(host_s.size()), kCFStringEncodingUTF8, false));
            CfRef policy(cf_host ? SecPolicyCreateSSL(true, static_cast<CFStringRef>(cf_host.get())) : nullptr);
            SecTrustRef raw_trust = nullptr;
            if (!policy || SecTrustCreateWithCertificates(raw_certs, policy.get(), &raw_trust) != errSecSuccess || !raw_trust)
                return std::unexpected(CertificateTrustError::crypto_error);
            CfRef trust_ref(raw_trust);
            (void)SecTrustSetNetworkFetchAllowed(raw_trust, false);
            CfRef verify_date(CFDateCreate(kCFAllocatorDefault, static_cast<CFAbsoluteTime>(now) - 978307200.0));
            if (verify_date) (void)SecTrustSetVerifyDate(raw_trust, static_cast<CFDateRef>(verify_date.get()));
            CFErrorRef eval_err = nullptr;
            bool ok = SecTrustEvaluateWithError(raw_trust, &eval_err);
            if (eval_err) CFRelease(eval_err);
            if (!ok) return std::unexpected(CertificateTrustError::verification_failed);
            CfRef verified_chain(SecTrustCopyCertificateChain(raw_trust));
            if (!verified_chain) return std::unexpected(CertificateTrustError::crypto_error);
            auto chain_arr = static_cast<CFArrayRef>(verified_chain.get()); CFIndex const n = CFArrayGetCount(chain_arr);
            if (n <= 0 || n > 32) return std::unexpected(CertificateTrustError::verification_failed);
            std::vector<std::vector<std::uint8_t>> verified_ders; verified_ders.reserve(static_cast<std::size_t>(n));
            for (CFIndex i = 0; i < n; ++i) {
                auto const* item = CFArrayGetValueAtIndex(chain_arr, i); if (!item || CFGetTypeID(item) != SecCertificateGetTypeID()) return std::unexpected(CertificateTrustError::crypto_error);
                CfRef der_ref(SecCertificateCopyData(static_cast<SecCertificateRef>(const_cast<void*>(item)))); if (!der_ref) return std::unexpected(CertificateTrustError::crypto_error);
                auto cf_data = static_cast<CFDataRef>(der_ref.get()); auto const len = CFDataGetLength(cf_data); auto const* ptr = CFDataGetBytePtr(cf_data);
                if (!ptr || len <= 0 || static_cast<std::size_t>(len) > 1048576) return std::unexpected(CertificateTrustError::invalid_certificate);
                verified_ders.emplace_back(ptr, ptr + static_cast<std::size_t>(len));
            }
            return verified_ders;
        }
    }

    auto load_shared_trust_bundle(std::string_view path) -> std::expected<SharedTrustAnchors, TrustBundleError> {
        return load_shared_file(path, false);
    }

    auto load_shared_system_trust_bundle() -> std::expected<SharedTrustAnchors, TrustBundleError> {
        if (char const* env = std::getenv("SSL_CERT_FILE"); env && env[0] == '/')
            if (auto loaded = load_shared_file(env, true); loaded && !(*loaded)->certificates.empty()) return loaded;
        auto& cache = detail::trust_bundle_cache(); std::lock_guard lock(cache.mutex);
        if (!cache.os_system_pin) cache.os_system_pin = detail::make_os_delegated_trust_anchors();
        return cache.os_system_pin;
    }

    auto load_system_trust_bundle() -> std::expected<std::vector<std::vector<std::uint8_t>>, TrustBundleError> {
        auto loaded = load_shared_system_trust_bundle();
        if (!loaded) return std::unexpected(loaded.error());
        if (!(*loaded)->certificates.empty()) return (*loaded)->certificates;
        return detail::load_os_system_trust_bundle_raw();
    }
}
