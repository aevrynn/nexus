module tls.certificate_trust;
import std;

namespace tls::detail {
    auto load_os_system_trust_bundle_raw() -> std::expected<std::vector<std::vector<std::uint8_t>>, TrustBundleError> {
        return std::unexpected(TrustBundleError::io_error);
    }

    auto os_delegated_trust_fingerprint() -> std::optional<std::array<std::uint8_t, 32>> {
        return std::nullopt;
    }
}
