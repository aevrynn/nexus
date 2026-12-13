module;
#include <openssl/bytestring.h>
#include <openssl/evp.h>
#include <openssl/mem.h>
#include <openssl/x509.h>
module tls.certificate_trust;
import crypto.backend_errors;
import crypto;
import crypto.spki;
import encoding.base64;
import std;

namespace tls {
    namespace {
        auto extract_raw_leaf_spki_der(std::span<std::uint8_t const> certificate_der, bool decode_pubkey)
            -> std::expected<std::vector<std::uint8_t>, CertificateTrustError> {
            constexpr std::size_t max_cert = 1048576;
            if (certificate_der.empty() || certificate_der.size() > max_cert)
                return std::unexpected(CertificateTrustError::invalid_input);
            crypto::BackendErrors backend_errors;
            auto const* cursor = certificate_der.data();
            std::unique_ptr<X509, decltype(&X509_free)> cert(
                d2i_X509(nullptr, &cursor, static_cast<long>(certificate_der.size())), X509_free);
            if (backend_errors.allocation_failed()) return std::unexpected(CertificateTrustError::crypto_error);
            if (!cert || cursor != certificate_der.data() + certificate_der.size())
                return std::unexpected(CertificateTrustError::invalid_certificate);
            auto* spki = X509_get_X509_PUBKEY(cert.get());
            if (!spki) return std::unexpected(CertificateTrustError::invalid_certificate);
            std::uint8_t* bytes = nullptr;
            auto size = i2d_X509_PUBKEY(spki, &bytes);
            std::unique_ptr<std::uint8_t, decltype(&OPENSSL_free)> memory(bytes, OPENSSL_free);
            if (backend_errors.allocation_failed()) return std::unexpected(CertificateTrustError::crypto_error);
            if (size <= 0 || !bytes) return std::unexpected(CertificateTrustError::invalid_certificate);
            if (decode_pubkey) {
                CBS pub_cbs;
                CBS_init(&pub_cbs, bytes, static_cast<std::size_t>(size));
                std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> key(
                    EVP_parse_public_key(&pub_cbs), EVP_PKEY_free);
                if (backend_errors.allocation_failed()) return std::unexpected(CertificateTrustError::crypto_error);
                if (!key || CBS_len(&pub_cbs) != 0)
                    return std::unexpected(CertificateTrustError::invalid_certificate);
            }
            return std::vector<std::uint8_t>(bytes, bytes + static_cast<std::size_t>(size));
        }
    }

    auto PinnedSpki::from_der(std::span<std::uint8_t const> spki_der)
        -> std::expected<PinnedSpki, CertificateTrustError> {
        auto scheme = spki_required_signature_scheme(spki_der);
        if (!scheme) return std::unexpected(scheme.error());
        return PinnedSpki(std::vector<std::uint8_t>(spki_der.begin(), spki_der.end()), *scheme);
    }

    auto PinnedSpki::parse(std::string_view input)
        -> std::expected<PinnedSpki, CertificateTrustError> {
        auto der = parse_spki_public_key_der(input);
        if (!der) return std::unexpected(der.error());
        return from_der(*der);
    }

    auto spki_required_signature_scheme(std::span<std::uint8_t const> spki_der)
        -> std::expected<std::uint16_t, CertificateTrustError> {
        auto res = crypto::validate_spki_der_scheme(spki_der);
        if (!res) {
            return std::unexpected(res.error() == crypto::SpkiError::crypto_error
                ? CertificateTrustError::crypto_error : CertificateTrustError::invalid_input);
        }
        return *res;
    }

    auto validate_spki_public_key_der(std::span<std::uint8_t const> spki_der)
        -> std::expected<void, CertificateTrustError> {
        auto scheme = spki_required_signature_scheme(spki_der);
        if (!scheme) return std::unexpected(scheme.error());
        return {};
    }

    auto parse_spki_public_key_der(std::string_view input)
        -> std::expected<std::vector<std::uint8_t>, CertificateTrustError> {
        constexpr std::size_t max_spki_bytes = 16384;
        constexpr std::string_view begin = "-----BEGIN PUBLIC KEY-----";
        constexpr std::string_view end = "-----END PUBLIC KEY-----";
        if (input.empty() || input.size() > max_spki_bytes || input.find('\0') != std::string_view::npos)
            return std::unexpected(CertificateTrustError::invalid_input);
        auto is_ws = [](char c) noexcept { return c == ' ' || c == '\t' || c == '\r' || c == '\n'; };
        while (!input.empty() && is_ws(input.front())) input.remove_prefix(1);
        while (!input.empty() && is_ws(input.back())) input.remove_suffix(1);
        if (input.empty()) return std::unexpected(CertificateTrustError::invalid_input);
        std::vector<std::uint8_t> der;
        if (input.find("-----") != std::string_view::npos) {
            if (!input.starts_with(begin))
                return std::unexpected(CertificateTrustError::invalid_input);
            auto end_pos = input.find(end, begin.size());
            if (end_pos == std::string_view::npos || end_pos + end.size() != input.size())
                return std::unexpected(CertificateTrustError::invalid_input);
            auto body = input.substr(begin.size(), end_pos - begin.size());
            while (!body.empty() && (body.front() == ' ' || body.front() == '\t')) body.remove_prefix(1);
            if (body.empty() || (body.front() != '\n' && body.front() != '\r') ||
                (body.back() != '\n' && body.back() != '\r'))
                return std::unexpected(CertificateTrustError::invalid_input);
            std::string compact;
            compact.reserve(body.size());
            for (char c : body) {
                if (!is_ws(c)) compact.push_back(c);
            }
            if (!encoding::decode_base64_strict(compact, der))
                return std::unexpected(CertificateTrustError::invalid_input);
        } else {
            if (!encoding::decode_base64_strict(input, der))
                return std::unexpected(CertificateTrustError::invalid_input);
        }
        if (auto ok = validate_spki_public_key_der(der); !ok)
            return std::unexpected(ok.error());
        return der;
    }

    auto extract_certificate_spki_der(std::span<std::uint8_t const> certificate_der)
        -> std::expected<std::vector<std::uint8_t>, CertificateTrustError> {
        return extract_raw_leaf_spki_der(certificate_der, true);
    }

    auto verify_server_certificate_spki(
        std::span<std::span<std::uint8_t const> const> chain,
        PinnedSpki const& expected_spki)
        -> std::expected<void, CertificateTrustError> {
        constexpr std::size_t max_cert = 1048576, max_total = 4194304;
        if (chain.empty() || chain.size() > 16 || expected_spki.der().empty())
            return std::unexpected(CertificateTrustError::invalid_input);
        std::size_t total = 0;
        for (auto der : chain) {
            if (der.empty() || der.size() > max_cert || der.size() > max_total - total)
                return std::unexpected(CertificateTrustError::invalid_input);
            total += der.size();
        }
        auto leaf_spki = extract_raw_leaf_spki_der(chain[0], false);
        if (!leaf_spki) return std::unexpected(leaf_spki.error());
        if (!crypto::constant_time_equal(*leaf_spki, expected_spki.der()))
            return std::unexpected(CertificateTrustError::verification_failed);
        return {};
    }

    auto verify_server_certificate_spki(
        std::span<std::span<std::uint8_t const> const> chain,
        std::span<std::uint8_t const> expected_spki_der)
        -> std::expected<void, CertificateTrustError> {
        auto pinned = PinnedSpki::from_der(expected_spki_der);
        if (!pinned) return std::unexpected(pinned.error());
        return verify_server_certificate_spki(chain, *pinned);
    }
}
