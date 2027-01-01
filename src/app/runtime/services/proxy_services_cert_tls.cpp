module cli.proxy_services;
import std;
import tls.server_credential;

namespace cli::cert_provider_detail {
    auto make_credential_erased() -> std::shared_ptr<void> {
        return std::static_pointer_cast<void>(std::make_shared<tls::AtomicServerCredential>());
    }

    auto validate_credential_pem(std::string_view cert_pem, std::string_view key_pem)
        -> std::expected<void, std::string> {
        tls::AtomicServerCredential probe;
        if (!probe.update_pem(cert_pem, key_pem))
            return std::unexpected("invalid TLS certificate or private key PEM");
        return {};
    }

    auto update_credential_pem(std::shared_ptr<void> const& erased, std::string_view cert_pem, std::string_view key_pem)
        -> std::expected<std::uint64_t, std::string> {
        if (!erased) return std::unexpected("TLS certificate-provider credential slot is null");
        auto atomic = std::static_pointer_cast<tls::AtomicServerCredential>(erased);
        auto updated = atomic->update_pem(cert_pem, key_pem);
        if (!updated) return std::unexpected("invalid TLS certificate or private key PEM");
        return *updated;
    }

    auto credential_generation(std::shared_ptr<void> const& erased) noexcept -> std::uint64_t {
        if (!erased) return 0;
        return std::static_pointer_cast<tls::AtomicServerCredential>(erased)->generation();
    }
}
