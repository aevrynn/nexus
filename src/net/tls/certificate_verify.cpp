module tls.certificate_verify;
import boringssl;
import tls.signature;
import crypto.backend_errors;
import std;
using namespace boringssl;

namespace tls {
    auto ed25519_certificate_fields(std::span<std::uint8_t const> der) -> std::expected<Ed25519CertificateFields,CertificateVerifyError> {
        if (der.empty() || der.size()>1048576) return std::unexpected(CertificateVerifyError::invalid_certificate);
        crypto::BackendErrors backend_errors;
        auto cursor=der.data(); std::unique_ptr<X509,decltype(&X509_free)> cert(d2i_X509(nullptr,&cursor,static_cast<long>(der.size())),X509_free);
        if (backend_errors.allocation_failed()) return std::unexpected(CertificateVerifyError::crypto_error);
        if (!cert || cursor!=der.data()+der.size()) return std::unexpected(CertificateVerifyError::invalid_certificate);
        std::unique_ptr<EVP_PKEY,decltype(&EVP_PKEY_free)> key(X509_get_pubkey(cert.get()),EVP_PKEY_free);
        if (!key || EVP_PKEY_id(key.get())!=evp_pkey_ed25519) return std::unexpected(backend_errors.allocation_failed() ? CertificateVerifyError::crypto_error : CertificateVerifyError::invalid_certificate);
        Ed25519CertificateFields result{}; std::size_t size=result.public_key.size();
        if (EVP_PKEY_get_raw_public_key(key.get(),result.public_key.data(),&size)!=1 || size!=result.public_key.size()) return std::unexpected(CertificateVerifyError::invalid_certificate);
        ASN1_BIT_STRING const* sig=nullptr; X509_get0_signature(&sig,nullptr,cert.get());
        if (!sig || ASN1_BIT_STRING_unused_bits(sig)!=0 || ASN1_STRING_get_length(sig)!=64) return std::unexpected(CertificateVerifyError::invalid_certificate);
        std::copy_n(ASN1_STRING_get0_data(sig),result.signature.size(),result.signature.begin());
        if (X509_get_ext_count(cert.get())>0) {
            if (auto const* ext=X509_get_ext(cert.get(),0)) {
                if (auto const* data=X509_EXTENSION_get_data(ext); data && ASN1_STRING_get_length(data)==3309) {
                    auto& dst=result.mldsa65_extension.emplace();
                    std::copy_n(ASN1_STRING_get0_data(data),dst.size(),dst.begin());
                }
            }
        }
        return result;
    }
    namespace {
        auto verify_key_digest_signature(EVP_PKEY* key, SignatureParameters const& parameters,
            std::span<std::uint8_t const> message_bytes, std::span<std::uint8_t const> signature_bytes,
            crypto::BackendErrors& backend_errors) -> std::expected<void,CertificateVerifyError> {
            if (!signature_key_matches(parameters, key)) return std::unexpected(CertificateVerifyError::invalid_certificate);
            ScopedEVP_MD_CTX ctx; EVP_PKEY_CTX* pctx=nullptr;
            auto md=parameters.digest;
            if (EVP_DigestVerifyInit(ctx.get(),&pctx,md,nullptr,key)!=1 || !pctx)
                return std::unexpected(CertificateVerifyError::crypto_error);
            if (parameters.pss_salt && (EVP_PKEY_CTX_set_rsa_padding(pctx,rsa_pkcs1_pss_padding)!=1 ||
                EVP_PKEY_CTX_set_rsa_pss_saltlen(pctx,parameters.pss_salt)!=1 || EVP_PKEY_CTX_set_rsa_mgf1_md(pctx,md)!=1))
                return std::unexpected(CertificateVerifyError::crypto_error);
            if (EVP_DigestVerify(ctx.get(),signature_bytes.data(),signature_bytes.size(),message_bytes.data(),message_bytes.size())!=1)
                return std::unexpected(backend_errors.allocation_failed() ? CertificateVerifyError::crypto_error : CertificateVerifyError::invalid_signature);
            return {};
        }

        auto verify_tls13_key_signature(EVP_PKEY* key, crypto::Hash hash,
            std::span<std::uint8_t const> transcript_hash, std::span<std::uint16_t const> offered,
            std::span<std::uint8_t const> message, std::string_view context,
            crypto::BackendErrors& backend_errors) -> std::expected<void,CertificateVerifyError> {
            auto digest_size=hash==crypto::Hash::sha256 ? 32u : hash==crypto::Hash::sha384 ? 48u : 0u;
            if (!digest_size || transcript_hash.size()!=digest_size) return std::unexpected(CertificateVerifyError::invalid_transcript);
            if (message.size()<8 || message[0]!=15) return std::unexpected(CertificateVerifyError::invalid_message);
            auto length=(std::size_t{message[1]}<<16)|(std::size_t{message[2]}<<8)|message[3];
            auto signature_length=(std::size_t{message[6]}<<8)|message[7];
            if (length!=message.size()-4 || signature_length==0 || signature_length!=message.size()-8) return std::unexpected(CertificateVerifyError::invalid_message);
            auto scheme=static_cast<std::uint16_t>((std::uint16_t{message[4]}<<8)|message[5]);
            auto parameters=signature_parameters(scheme);
            if (!parameters) return std::unexpected(CertificateVerifyError::unsupported_scheme);
            if (!std::ranges::contains(offered,scheme)) return std::unexpected(CertificateVerifyError::unoffered_scheme);
            if (context.size()>33) return std::unexpected(CertificateVerifyError::invalid_message);
            std::array<std::uint8_t,64+33+1+48> input{};
            std::fill_n(input.begin(),64,0x20);
            std::ranges::copy(context,input.begin()+64);
            input[64+context.size()]=0;
            std::ranges::copy(transcript_hash,input.begin()+64+static_cast<std::ptrdiff_t>(context.size())+1);
            auto const input_size=64+context.size()+1+transcript_hash.size();
            return verify_key_digest_signature(key, *parameters, std::span(input).first(input_size),
                message.subspan(8, signature_length), backend_errors);
        }

        auto verify_tls13_certificate_signature(std::span<std::uint8_t const> der, crypto::Hash hash,
            std::span<std::uint8_t const> transcript_hash, std::span<std::uint16_t const> offered,
            std::span<std::uint8_t const> message, std::string_view context) -> std::expected<void,CertificateVerifyError> {
            if (der.empty() || der.size()>1048576) return std::unexpected(CertificateVerifyError::invalid_certificate);
            crypto::BackendErrors backend_errors;
            auto cursor=der.data(); std::unique_ptr<X509,decltype(&X509_free)> cert(d2i_X509(nullptr,&cursor,static_cast<long>(der.size())),X509_free);
            if (backend_errors.allocation_failed()) return std::unexpected(CertificateVerifyError::crypto_error);
            if (!cert || cursor!=der.data()+der.size()) return std::unexpected(CertificateVerifyError::invalid_certificate);
            std::unique_ptr<EVP_PKEY,decltype(&EVP_PKEY_free)> key(X509_get_pubkey(cert.get()),EVP_PKEY_free);
            if (!key) return std::unexpected(backend_errors.allocation_failed() ? CertificateVerifyError::crypto_error : CertificateVerifyError::invalid_certificate);
            return verify_tls13_key_signature(key.get(), hash, transcript_hash, offered, message, context, backend_errors);
        }
    }
    auto verify_server_delegated_credential(std::span<std::uint8_t const> der,
        std::span<std::uint8_t const> dc_ext, std::span<std::uint16_t const> offered_dc,
        std::span<std::uint16_t const> offered_cert, std::optional<std::int64_t> verification_time)
        -> std::expected<VerifiedDelegatedCredential,CertificateVerifyError> {
        constexpr std::uint32_t kMaxValidSeconds = 7u * 24u * 60u * 60u;
        constexpr std::size_t kMaxSpkiBytes = 16384;
        if (der.empty() || der.size()>1048576) return std::unexpected(CertificateVerifyError::invalid_certificate);
        if (dc_ext.size()<14 || dc_ext.size()>65535) return std::unexpected(CertificateVerifyError::invalid_message);
        std::uint32_t const valid_time = (std::uint32_t{dc_ext[0]}<<24)|(std::uint32_t{dc_ext[1]}<<16)|(std::uint32_t{dc_ext[2]}<<8)|dc_ext[3];
        auto const expected_alg = static_cast<std::uint16_t>((std::uint16_t{dc_ext[4]}<<8)|dc_ext[5]);
        auto const spki_len = (std::size_t{dc_ext[6]}<<16)|(std::size_t{dc_ext[7]}<<8)|dc_ext[8];
        if (spki_len == 0 || spki_len > kMaxSpkiBytes || 9 + spki_len + 4 > dc_ext.size())
            return std::unexpected(CertificateVerifyError::invalid_message);
        auto const cred_bytes = dc_ext.first(9 + spki_len);
        auto const spki = dc_ext.subspan(9, spki_len);
        std::size_t const sig_pos = 9 + spki_len;
        auto const dc_alg = static_cast<std::uint16_t>((std::uint16_t{dc_ext[sig_pos]}<<8)|dc_ext[sig_pos + 1]);
        auto const sig_len = (std::size_t{dc_ext[sig_pos + 2]}<<8)|dc_ext[sig_pos + 3];
        if (sig_len == 0 || sig_pos + 4 + sig_len != dc_ext.size())
            return std::unexpected(CertificateVerifyError::invalid_message);
        auto const sig_bytes = dc_ext.subspan(sig_pos + 4, sig_len);

        auto expected_params = signature_parameters(expected_alg);
        auto dc_params = signature_parameters(dc_alg);
        if (!expected_params || !dc_params) return std::unexpected(CertificateVerifyError::unsupported_scheme);
        if (!std::ranges::contains(offered_dc, expected_alg) || !std::ranges::contains(offered_cert, dc_alg))
            return std::unexpected(CertificateVerifyError::unoffered_scheme);

        crypto::BackendErrors backend_errors;
        auto const* cursor = der.data();
        std::unique_ptr<X509,decltype(&X509_free)> cert(d2i_X509(nullptr,&cursor,static_cast<long>(der.size())),X509_free);
        if (backend_errors.allocation_failed()) return std::unexpected(CertificateVerifyError::crypto_error);
        if (!cert || cursor!=der.data()+der.size()) return std::unexpected(CertificateVerifyError::invalid_certificate);

        // RFC 9345 §4.1.1: leaf MUST have digitalSignature KeyUsage and non-critical empty delegationUsage extension.
        if (X509_get_ext_by_NID(cert.get(), nid_key_usage, -1) < 0 ||
            (X509_get_key_usage(cert.get()) & x509v3_ku_digital_signature) == 0)
            return std::unexpected(CertificateVerifyError::invalid_certificate);
        std::unique_ptr<ASN1_OBJECT,decltype(&ASN1_OBJECT_free)> du_oid(OBJ_txt2obj("1.3.6.1.4.1.44363.44", 1), ASN1_OBJECT_free);
        if (!du_oid) return std::unexpected(CertificateVerifyError::crypto_error);
        int const du_idx = X509_get_ext_by_OBJ(cert.get(), du_oid.get(), -1);
        if (du_idx < 0 || X509_get_ext_by_OBJ(cert.get(), du_oid.get(), du_idx) >= 0)
            return std::unexpected(CertificateVerifyError::invalid_certificate);
        auto const* du_ext = X509_get_ext(cert.get(), du_idx);
        auto const* du_data = du_ext ? X509_EXTENSION_get_data(du_ext) : nullptr;
        if (!du_ext || X509_EXTENSION_get_critical(du_ext) != 0 || !du_data || ASN1_STRING_get_length(du_data) != 0)
            return std::unexpected(CertificateVerifyError::invalid_certificate);

        if (!verification_time) return std::unexpected(CertificateVerifyError::invalid_certificate);
        std::int64_t not_before = 0;
        if (ASN1_TIME_to_posix(X509_get0_notBefore(cert.get()), &not_before) != 1)
            return std::unexpected(CertificateVerifyError::invalid_certificate);
        if (*verification_time < not_before)
            return std::unexpected(CertificateVerifyError::invalid_certificate);
        std::uint64_t const elapsed = static_cast<std::uint64_t>(*verification_time) - static_cast<std::uint64_t>(not_before);
        if (elapsed > static_cast<std::uint64_t>(valid_time) ||
            static_cast<std::uint64_t>(valid_time) - elapsed > static_cast<std::uint64_t>(kMaxValidSeconds))
            return std::unexpected(CertificateVerifyError::invalid_certificate);

        auto const* spki_cur = spki.data();
        std::unique_ptr<EVP_PKEY,decltype(&EVP_PKEY_free)> dc_key(d2i_PUBKEY(nullptr, &spki_cur, static_cast<long>(spki.size())), EVP_PKEY_free);
        if (backend_errors.allocation_failed()) return std::unexpected(CertificateVerifyError::crypto_error);
        if (!dc_key || spki_cur != spki.data() + spki.size() || !signature_key_matches(*expected_params, dc_key.get()))
            return std::unexpected(CertificateVerifyError::invalid_certificate);

        std::unique_ptr<EVP_PKEY,decltype(&EVP_PKEY_free)> leaf_key(X509_get_pubkey(cert.get()), EVP_PKEY_free);
        if (!leaf_key) return std::unexpected(backend_errors.allocation_failed() ? CertificateVerifyError::crypto_error : CertificateVerifyError::invalid_certificate);

        constexpr std::string_view kContext = "TLS, server delegated credentials";
        crypto::Bytes signed_msg;
        signed_msg.reserve(64 + kContext.size() + 1 + der.size() + 2 + cred_bytes.size());
        signed_msg.insert(signed_msg.end(), 64, 0x20);
        signed_msg.insert(signed_msg.end(), kContext.begin(), kContext.end());
        signed_msg.push_back(0x00);
        signed_msg.insert(signed_msg.end(), der.begin(), der.end());
        signed_msg.insert(signed_msg.end(), cred_bytes.begin(), cred_bytes.end());
        signed_msg.push_back(static_cast<std::uint8_t>(dc_alg >> 8));
        signed_msg.push_back(static_cast<std::uint8_t>(dc_alg & 0xff));

        auto verified = verify_key_digest_signature(leaf_key.get(), *dc_params, signed_msg, sig_bytes, backend_errors);
        if (!verified) return std::unexpected(verified.error());
        return VerifiedDelegatedCredential{expected_alg, crypto::Bytes(spki.begin(), spki.end())};
    }
    auto verify_server_spki_certificate_signature(std::span<std::uint8_t const> spki, crypto::Hash hash,
        std::span<std::uint8_t const> transcript_hash, std::uint16_t required_scheme,
        std::span<std::uint8_t const> message) -> std::expected<void,CertificateVerifyError> {
        if (spki.empty() || spki.size() > 16384) return std::unexpected(CertificateVerifyError::invalid_certificate);
        crypto::BackendErrors backend_errors;
        auto const* cur = spki.data();
        std::unique_ptr<EVP_PKEY,decltype(&EVP_PKEY_free)> key(d2i_PUBKEY(nullptr, &cur, static_cast<long>(spki.size())), EVP_PKEY_free);
        if (backend_errors.allocation_failed()) return std::unexpected(CertificateVerifyError::crypto_error);
        if (!key || cur != spki.data() + spki.size()) return std::unexpected(CertificateVerifyError::invalid_certificate);
        std::array<std::uint16_t, 1> allowed{required_scheme};
        return verify_tls13_key_signature(key.get(), hash, transcript_hash, allowed, message, "TLS 1.3, server CertificateVerify", backend_errors);
    }
    auto verify_server_certificate_signature(std::span<std::uint8_t const> der, crypto::Hash hash,
        std::span<std::uint8_t const> transcript_hash, std::span<std::uint16_t const> offered,
        std::span<std::uint8_t const> message) -> std::expected<void,CertificateVerifyError> {
        return verify_tls13_certificate_signature(der,hash,transcript_hash,offered,message,"TLS 1.3, server CertificateVerify");
    }
    auto verify_client_certificate_signature(std::span<std::uint8_t const> der, crypto::Hash hash,
        std::span<std::uint8_t const> transcript_hash, std::span<std::uint16_t const> offered,
        std::span<std::uint8_t const> message) -> std::expected<void,CertificateVerifyError> {
        return verify_tls13_certificate_signature(der,hash,transcript_hash,offered,message,"TLS 1.3, client CertificateVerify");
    }
}
