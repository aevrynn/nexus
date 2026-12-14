module;
#include <openssl/asn1.h>
#include <openssl/mem.h>
#include <openssl/nid.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

module tls.mtls;
import crypto.backend_errors;
import tls.handshake;
import tls.signature;
import std;

namespace tls {
    namespace {
        auto u16(std::span<std::uint8_t const> s, std::size_t pos) noexcept -> std::uint16_t {
            return static_cast<std::uint16_t>((std::uint16_t{s[pos]} << 8) | s[pos + 1]);
        }
        auto u24(std::span<std::uint8_t const> s, std::size_t pos) noexcept -> std::size_t {
            return (std::size_t{s[pos]} << 16) | (std::size_t{s[pos + 1]} << 8) | s[pos + 2];
        }
        auto put16(crypto::Bytes& out, std::size_t v) -> void {
            out.push_back(static_cast<std::uint8_t>(v >> 8));
            out.push_back(static_cast<std::uint8_t>(v));
        }
    }

    auto default_client_signature_schemes() noexcept -> std::span<std::uint16_t const> {
        static constexpr std::array<std::uint16_t, 7> schemes{
            0x0403, 0x0503, 0x0603, 0x0807, 0x0804, 0x0805, 0x0806
        };
        return schemes;
    }

    auto ServerClientAuthConfig::valid() const noexcept -> bool {
        if (mode == ClientCertMode::none)
            return !client_ca_anchors && !verifier && certificate_pins.empty();
        if (mode != ClientCertMode::optional && mode != ClientCertMode::require) return false;
        bool const has_anchors = client_ca_anchors && client_ca_anchors->valid_limits;
        if (client_ca_anchors && !client_ca_anchors->valid_limits) return false;
        if (!has_anchors && !verifier && certificate_pins.empty()) return false;
        if (signature_algorithms.size() > 128) return false;
        for (auto scheme : signature_algorithms) {
            if (!signature_parameters(scheme).has_value()) return false;
        }
        std::size_t const sig_count = signature_algorithms.empty()
            ? default_client_signature_schemes().size() : signature_algorithms.size();
        std::size_t const sig_ext_bytes = 6 + sig_count * 2;
        std::size_t const max_ca_list = 65535 - sig_ext_bytes - 6;
        std::size_t ca_total = 0;
        for (auto const& dn : certificate_authorities) {
            if (dn.empty() || dn.size() > 65533 || dn.size() + 2 > max_ca_list - ca_total) return false;
            ca_total += dn.size() + 2;
        }
        return true;
    }

    auto parse_tls13_certificate_request(std::span<std::uint8_t const> wire)
        -> std::expected<Tls13CertificateRequest, CertificateRequestError> {
        using E = CertificateRequestError;
        if (wire.size() < 7 || wire.size() > 65797 || wire[0] != 13 || u24(wire, 1) != wire.size() - 4)
            return std::unexpected(E::malformed);
        std::size_t const ctx_len = wire[4];
        if (5 + ctx_len + 2 > wire.size()) return std::unexpected(E::malformed);
        Tls13CertificateRequest result;
        result.context.assign(wire.begin() + 5, wire.begin() + static_cast<std::ptrdiff_t>(5 + ctx_len));
        std::size_t pos = 5 + ctx_len;
        std::size_t const ext_len = u16(wire, pos);
        pos += 2;
        if (ext_len < 2 || pos + ext_len != wire.size()) return std::unexpected(E::malformed);

        std::bitset<65536> seen;
        while (pos < wire.size()) {
            if (wire.size() - pos < 4) return std::unexpected(E::malformed);
            auto const ext_type = u16(wire, pos);
            std::size_t const len = u16(wire, pos + 2);
            pos += 4;
            if (len > wire.size() - pos) return std::unexpected(E::malformed);
            if (seen.test(ext_type)) return std::unexpected(E::duplicate_extension);
            seen.set(ext_type);
            auto const data = wire.subspan(pos, len);
            pos += len;

            if (ext_type == 13) {
                if (data.size() < 4 || u16(data, 0) != data.size() - 2 || ((data.size() - 2) % 2) != 0)
                    return std::unexpected(E::malformed);
                result.signature_algorithms.reserve((data.size() - 2) / 2);
                for (std::size_t i = 2; i < data.size(); i += 2)
                    result.signature_algorithms.push_back(u16(data, i));
            } else if (ext_type == 50) {
                if (data.size() < 4 || u16(data, 0) != data.size() - 2 || ((data.size() - 2) % 2) != 0)
                    return std::unexpected(E::malformed);
            } else if (ext_type == 47) {
                if (data.size() < 5 || u16(data, 0) != data.size() - 2)
                    return std::unexpected(E::malformed);
                for (std::size_t j = 2; j < data.size();) {
                    if (data.size() - j < 2 || result.certificate_authorities.size() >= 1024)
                        return std::unexpected(E::malformed);
                    std::size_t const dn_len = u16(data, j);
                    j += 2;
                    if (!dn_len || dn_len > data.size() - j) return std::unexpected(E::malformed);
                    result.certificate_authorities.emplace_back(
                        data.begin() + static_cast<std::ptrdiff_t>(j),
                        data.begin() + static_cast<std::ptrdiff_t>(j + dn_len));
                    j += dn_len;
                }
            }
        }
        if (!seen.test(13) || result.signature_algorithms.empty())
            return std::unexpected(E::missing_signature_algorithms);
        return result;
    }

    auto encode_tls13_certificate_request(
        std::span<std::uint16_t const> signature_algorithms,
        std::span<crypto::Bytes const> certificate_authorities,
        std::span<std::uint8_t const> context)
        -> std::expected<crypto::Bytes, CertificateRequestError> {
        using E = CertificateRequestError;
        if (context.size() > 255) return std::unexpected(E::too_large);
        if (signature_algorithms.empty() || signature_algorithms.size() > 128)
            return std::unexpected(E::missing_signature_algorithms);
        for (auto scheme : signature_algorithms) {
            if (!signature_parameters(scheme).has_value()) return std::unexpected(E::unsupported_scheme);
        }
        std::size_t const sig_list_bytes = signature_algorithms.size() * 2;
        std::size_t const sig_ext_bytes = 4 + 2 + sig_list_bytes;
        std::size_t ca_list_bytes = 0;
        for (auto const& dn : certificate_authorities) {
            if (dn.empty() || dn.size() > 65533) return std::unexpected(E::malformed);
            if (dn.size() + 2 > 65535 - ca_list_bytes) return std::unexpected(E::too_large);
            ca_list_bytes += dn.size() + 2;
        }
        std::size_t const ca_ext_bytes = ca_list_bytes ? (4 + 2 + ca_list_bytes) : 0;
        if (ca_ext_bytes > 65535 - sig_ext_bytes) return std::unexpected(E::too_large);
        std::size_t const ext_total = sig_ext_bytes + ca_ext_bytes;

        crypto::Bytes body;
        body.reserve(1 + context.size() + 2 + ext_total);
        body.push_back(static_cast<std::uint8_t>(context.size()));
        body.insert(body.end(), context.begin(), context.end());
        put16(body, ext_total);
        // Extension 13: signature_algorithms
        put16(body, 13);
        put16(body, 2 + sig_list_bytes);
        put16(body, sig_list_bytes);
        for (auto scheme : signature_algorithms) put16(body, scheme);
        // Optional Extension 47: certificate_authorities
        if (ca_list_bytes) {
            put16(body, 47);
            put16(body, 2 + ca_list_bytes);
            put16(body, ca_list_bytes);
            for (auto const& dn : certificate_authorities) {
                put16(body, dn.size());
                body.insert(body.end(), dn.begin(), dn.end());
            }
        }
        auto wire = HandshakeDecoder::encode(13, body, 65793);
        if (!wire) return std::unexpected(E::too_large);
        return std::move(*wire);
    }

    auto parse_tls12_certificate_request(std::span<std::uint8_t const> body)
        -> std::expected<Tls12CertificateRequest, CertificateRequestError> {
        using E = CertificateRequestError;
        if (body.size() < 8) return std::unexpected(E::malformed);
        std::size_t const types_len = body[0];
        if (!types_len || 1 + types_len + 4 > body.size()) return std::unexpected(E::malformed);
        Tls12CertificateRequest result;
        result.certificate_types.assign(body.begin() + 1, body.begin() + static_cast<std::ptrdiff_t>(1 + types_len));
        std::size_t pos = 1 + types_len;
        std::size_t const sig_len = u16(body, pos);
        pos += 2;
        if (sig_len < 2 || (sig_len % 2) != 0 || pos + sig_len + 2 > body.size())
            return std::unexpected(E::malformed);
        result.signature_algorithms.reserve(sig_len / 2);
        for (std::size_t i = 0; i < sig_len; i += 2)
            result.signature_algorithms.push_back(u16(body, pos + i));
        pos += sig_len;
        std::size_t const ca_len = u16(body, pos);
        pos += 2;
        if (pos + ca_len != body.size()) return std::unexpected(E::malformed);
        while (pos < body.size()) {
            if (body.size() - pos < 2 || result.certificate_authorities.size() >= 1024)
                return std::unexpected(E::malformed);
            std::size_t const dn_len = u16(body, pos);
            pos += 2;
            if (!dn_len || dn_len > body.size() - pos) return std::unexpected(E::malformed);
            result.certificate_authorities.emplace_back(
                body.begin() + static_cast<std::ptrdiff_t>(pos),
                body.begin() + static_cast<std::ptrdiff_t>(pos + dn_len));
            pos += dn_len;
        }
        return result;
    }

    auto encode_tls12_certificate_request(
        std::span<std::uint8_t const> certificate_types,
        std::span<std::uint16_t const> signature_algorithms,
        std::span<crypto::Bytes const> certificate_authorities)
        -> std::expected<crypto::Bytes, CertificateRequestError> {
        using E = CertificateRequestError;
        if (certificate_types.empty() || certificate_types.size() > 255) return std::unexpected(E::malformed);
        if (signature_algorithms.empty() || signature_algorithms.size() > 32767) return std::unexpected(E::malformed);
        std::size_t ca_len = 0;
        for (auto const& dn : certificate_authorities) {
            if (dn.empty() || dn.size() > 65533) return std::unexpected(E::malformed);
            if (dn.size() + 2 > 65535 - ca_len) return std::unexpected(E::too_large);
            ca_len += dn.size() + 2;
        }
        crypto::Bytes body;
        body.reserve(1 + certificate_types.size() + 2 + signature_algorithms.size() * 2 + 2 + ca_len);
        body.push_back(static_cast<std::uint8_t>(certificate_types.size()));
        body.insert(body.end(), certificate_types.begin(), certificate_types.end());
        put16(body, signature_algorithms.size() * 2);
        for (auto scheme : signature_algorithms) put16(body, scheme);
        put16(body, ca_len);
        for (auto const& dn : certificate_authorities) {
            put16(body, dn.size());
            body.insert(body.end(), dn.begin(), dn.end());
        }
        auto wire = HandshakeDecoder::encode(13, body, 131584);
        if (!wire) return std::unexpected(E::too_large);
        return std::move(*wire);
    }

    auto verify_client_certificate_chain(
        std::span<std::span<std::uint8_t const> const> chain,
        std::span<std::span<std::uint8_t const> const> anchors,
        std::int64_t verification_time,
        std::span<std::array<std::uint8_t, 32> const> pins)
        -> std::expected<void, CertificateTrustError> {
        constexpr std::size_t max_cert = 1048576, max_total = 4194304;
        if (chain.empty() || chain.size() > 16 || anchors.empty() || anchors.size() > 1024)
            return std::unexpected(CertificateTrustError::invalid_input);
        std::size_t total = 0;
        for (auto group : {chain, anchors}) {
            for (auto der : group) {
                if (der.empty() || der.size() > max_cert || der.size() > max_total - total)
                    return std::unexpected(CertificateTrustError::invalid_input);
                total += der.size();
            }
        }
        crypto::BackendErrors backend_errors;
        using Cert = std::unique_ptr<X509, decltype(&X509_free)>;
        std::vector<Cert> certs;
        certs.reserve(chain.size() + anchors.size());
        bool parse_alloc_failed = false;
        auto parse = [&](std::span<std::uint8_t const> der) {
            auto cursor = der.data();
            Cert cert(d2i_X509(nullptr, &cursor, static_cast<long>(der.size())), X509_free);
            parse_alloc_failed = backend_errors.allocation_failed();
            if (parse_alloc_failed || !cert || cursor != der.data() + der.size()) return false;
            certs.push_back(std::move(cert));
            return true;
        };
        for (auto der : chain) {
            if (!parse(der))
                return std::unexpected(parse_alloc_failed || backend_errors.allocation_failed()
                    ? CertificateTrustError::crypto_error : CertificateTrustError::invalid_certificate);
        }
        auto const chain_size = certs.size();
        for (auto der : anchors) {
            if (!parse(der))
                return std::unexpected(parse_alloc_failed || backend_errors.allocation_failed()
                    ? CertificateTrustError::crypto_error : CertificateTrustError::invalid_certificate);
        }
        std::unique_ptr<X509_STORE, decltype(&X509_STORE_free)> store(X509_STORE_new(), X509_STORE_free);
        std::unique_ptr<STACK_OF(X509), decltype(&sk_X509_free)> intermediates(sk_X509_new_null(), sk_X509_free);
        std::unique_ptr<X509_STORE_CTX, decltype(&X509_STORE_CTX_free)> ctx(X509_STORE_CTX_new(), X509_STORE_CTX_free);
        if (!store || !intermediates || !ctx) return std::unexpected(CertificateTrustError::crypto_error);
        for (std::size_t i = chain_size; i < certs.size(); ++i)
            if (X509_STORE_add_cert(store.get(), certs[i].get()) != 1)
                return std::unexpected(CertificateTrustError::crypto_error);
        for (std::size_t i = 1; i < chain_size; ++i)
            if (!sk_X509_push(intermediates.get(), certs[i].get()))
                return std::unexpected(CertificateTrustError::crypto_error);
        if (X509_STORE_CTX_init(ctx.get(), store.get(), certs[0].get(), intermediates.get()) != 1)
            return std::unexpected(CertificateTrustError::crypto_error);
        auto* param = X509_STORE_CTX_get0_param(ctx.get());
        X509_VERIFY_PARAM_set_depth(param, 8);
        X509_VERIFY_PARAM_set_time_posix(param, verification_time);
        if (X509_VERIFY_PARAM_set_purpose(param, X509_PURPOSE_SSL_CLIENT) != 1)
            return std::unexpected(CertificateTrustError::crypto_error);
        if (X509_verify_cert(ctx.get()) != 1) {
            return std::unexpected(
                X509_STORE_CTX_get_error(ctx.get()) == X509_V_ERR_OUT_OF_MEM || backend_errors.allocation_failed()
                    ? CertificateTrustError::crypto_error : CertificateTrustError::verification_failed);
        }
        if (!pins.empty()) {
            auto* verified = X509_STORE_CTX_get0_chain(ctx.get());
            if (!verified) return std::unexpected(CertificateTrustError::crypto_error);
            bool matched = false;
            auto match = [&](auto encode, auto* value) -> bool {
                std::uint8_t* bytes = nullptr;
                auto size = encode(value, &bytes);
                std::unique_ptr<std::uint8_t, decltype(&OPENSSL_free)> memory(bytes, OPENSSL_free);
                if (size <= 0 || !bytes) return false;
                auto hash = crypto::digest(crypto::Hash::sha256, {bytes, static_cast<std::size_t>(size)});
                if (!hash) return false;
                for (auto const& pin : pins) matched |= crypto::constant_time_equal(pin, *hash);
                return true;
            };
            for (std::size_t i = 0; i < sk_X509_num(verified); ++i) {
                auto* cert = sk_X509_value(verified, i);
                if (!match(i2d_X509, cert) || !match(i2d_X509_PUBKEY, X509_get_X509_PUBKEY(cert)))
                    return std::unexpected(CertificateTrustError::crypto_error);
            }
            if (!matched) return std::unexpected(CertificateTrustError::verification_failed);
        }
        return {};
    }

    auto verify_client_certificate_pins(
        std::span<std::span<std::uint8_t const> const> chain,
        std::span<std::array<std::uint8_t, 32> const> pins,
        std::optional<std::int64_t> verification_time)
        -> std::expected<void, CertificateTrustError> {
        if (pins.empty()) return {};
        constexpr std::size_t max_cert = 1048576;
        if (chain.empty() || chain.size() > 16 || chain[0].empty() || chain[0].size() > max_cert)
            return std::unexpected(CertificateTrustError::invalid_input);
        crypto::BackendErrors backend_errors;
        bool matched = false;
        auto match_hash = [&](auto encode, auto* value) -> bool {
            std::uint8_t* bytes = nullptr;
            auto size = encode(value, &bytes);
            std::unique_ptr<std::uint8_t, decltype(&OPENSSL_free)> memory(bytes, OPENSSL_free);
            if (size <= 0 || !bytes) return false;
            auto hash = crypto::digest(crypto::Hash::sha256, {bytes, static_cast<std::size_t>(size)});
            if (!hash) return false;
            for (auto const& pin : pins) matched |= crypto::constant_time_equal(pin, *hash);
            return true;
        };
        auto const leaf = chain[0];
        auto cursor = leaf.data();
        std::unique_ptr<X509, decltype(&X509_free)> cert(
            d2i_X509(nullptr, &cursor, static_cast<long>(leaf.size())), X509_free);
        if (backend_errors.allocation_failed()) return std::unexpected(CertificateTrustError::crypto_error);
        if (!cert || cursor != leaf.data() + leaf.size())
            return std::unexpected(CertificateTrustError::invalid_certificate);
        auto const now = verification_time.value_or(
            std::chrono::duration_cast<std::chrono::seconds>(
                std::chrono::system_clock::now().time_since_epoch()).count());
        if (X509_cmp_time_posix(X509_get0_notBefore(cert.get()), now) >= 0 ||
            X509_cmp_time_posix(X509_get0_notAfter(cert.get()), now) <= 0)
            return std::unexpected(CertificateTrustError::verification_failed);
        if (!match_hash(i2d_X509, cert.get()) || !match_hash(i2d_X509_PUBKEY, X509_get_X509_PUBKEY(cert.get())))
            return std::unexpected(CertificateTrustError::crypto_error);
        if (!matched) return std::unexpected(CertificateTrustError::verification_failed);
        return {};
    }

    auto extract_peer_certificate_info(std::span<std::span<std::uint8_t const> const> chain)
        -> std::expected<VerifiedPeerCertificate, CertificateTrustError> {
        if (chain.empty() || chain[0].empty() || chain[0].size() > 1048576)
            return std::unexpected(CertificateTrustError::invalid_input);
        auto fp = crypto::digest(crypto::Hash::sha256, chain[0]);
        if (!fp || fp->size() != 32) return std::unexpected(CertificateTrustError::crypto_error);
        crypto::BackendErrors backend_errors;
        auto cursor = chain[0].data();
        std::unique_ptr<X509, decltype(&X509_free)> cert(
            d2i_X509(nullptr, &cursor, static_cast<long>(chain[0].size())), X509_free);
        if (backend_errors.allocation_failed()) return std::unexpected(CertificateTrustError::crypto_error);
        if (!cert || cursor != chain[0].data() + chain[0].size())
            return std::unexpected(CertificateTrustError::invalid_certificate);

        VerifiedPeerCertificate info;
        info.leaf_der.assign(chain[0].begin(), chain[0].end());
        info.chain_der.reserve(chain.size() - 1);
        for (std::size_t i = 1; i < chain.size(); ++i)
            info.chain_der.emplace_back(chain[i].begin(), chain[i].end());
        std::ranges::copy(*fp, info.sha256_fingerprint.begin());

        if (auto* subject = X509_get_subject_name(cert.get())) {
            int const dn_len = i2d_X509_NAME(subject, nullptr);
            if (dn_len > 0 && static_cast<std::size_t>(dn_len) <= 65535) {
                info.subject_der.resize(static_cast<std::size_t>(dn_len));
                auto* out = info.subject_der.data();
                if (i2d_X509_NAME(subject, &out) != dn_len) info.subject_der.clear();
            }
            int const idx = X509_NAME_get_index_by_NID(subject, NID_commonName, -1);
            if (idx >= 0) {
                if (auto* entry = X509_NAME_get_entry(subject, idx)) {
                    if (auto* asn1 = X509_NAME_ENTRY_get_data(entry)) {
                        unsigned char* utf8 = nullptr;
                        int const utf8_len = ASN1_STRING_to_UTF8(&utf8, asn1);
                        std::unique_ptr<unsigned char, decltype(&OPENSSL_free)> utf8_guard(utf8, OPENSSL_free);
                        if (utf8_len > 0 && utf8) {
                            std::string_view sv(reinterpret_cast<char const*>(utf8), static_cast<std::size_t>(utf8_len));
                            if (sv.find('\0') == std::string_view::npos) info.common_name.assign(sv);
                        }
                    }
                }
            }
        }
        return info;
    }

    auto extract_ca_subject_dns(SharedTrustAnchors const& anchors) -> std::vector<crypto::Bytes> {
        std::vector<crypto::Bytes> result;
        if (!anchors || !anchors->valid_limits) return result;
        std::size_t total = 0;
        for (auto const& der : anchors->certificates) {
            auto cursor = der.data();
            std::unique_ptr<X509, decltype(&X509_free)> cert(
                d2i_X509(nullptr, &cursor, static_cast<long>(der.size())), X509_free);
            if (!cert || cursor != der.data() + der.size()) continue;
            auto* subject = X509_get_subject_name(cert.get());
            if (!subject) continue;
            int const len = i2d_X509_NAME(subject, nullptr);
            if (len <= 0 || static_cast<std::size_t>(len) > 65533) continue;
            if (static_cast<std::size_t>(len) + 2 > 60000 - total) break;
            crypto::Bytes dn(static_cast<std::size_t>(len));
            auto* out = dn.data();
            if (i2d_X509_NAME(subject, &out) != len) continue;
            if (std::ranges::find(result, dn) != result.end()) continue;
            total += dn.size() + 2;
            result.push_back(std::move(dn));
        }
        return result;
    }
}
