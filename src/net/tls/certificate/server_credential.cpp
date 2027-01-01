module tls.server_credential;
import boringssl;
import std;
import tls.signature;
using namespace boringssl;
namespace tls {
    ServerCredential::ServerCredential(EVP_PKEY* key, std::uint16_t scheme, Certificates&& certificates) noexcept
        : key_(key), scheme_(scheme), certificates_(std::move(certificates)) {}
    ServerCredential::~ServerCredential() { EVP_PKEY_free(key_); }
    ServerCredential::ServerCredential(ServerCredential&& other) noexcept
        : key_(std::exchange(other.key_,nullptr)), scheme_(other.scheme_), certificates_(std::move(other.certificates_)) {}
    auto ServerCredential::operator=(ServerCredential&& other) noexcept -> ServerCredential& {
        if (this!=&other) {
            EVP_PKEY_free(key_); key_=std::exchange(other.key_,nullptr);
            scheme_=other.scheme_; certificates_=std::move(other.certificates_);
        }
        return *this;
    }
    auto ServerCredential::generate_ed25519() -> std::expected<ServerCredential,ServerCredentialError> {
        std::unique_ptr<EVP_PKEY,decltype(&EVP_PKEY_free)> key(EVP_PKEY_generate_from_alg(EVP_pkey_ed25519()),EVP_PKEY_free);
        if (!key) return std::unexpected(ServerCredentialError::crypto_error);
        std::unique_ptr<X509,decltype(&X509_free)> certificate(X509_new(),X509_free);
        if (!certificate || X509_set_version(certificate.get(),2)!=1 || ASN1_INTEGER_set_uint64(X509_get_serialNumber(certificate.get()),1)!=1 ||
            !X509_gmtime_adj(X509_getm_notBefore(certificate.get()),-60) ||
            !X509_gmtime_adj(X509_getm_notAfter(certificate.get()),31536000) ||
            X509_set_pubkey(certificate.get(),key.get())!=1 ||
            X509_set_issuer_name(certificate.get(),X509_get_subject_name(certificate.get()))!=1 ||
            X509_sign(certificate.get(),key.get(),nullptr)<=0) return std::unexpected(ServerCredentialError::crypto_error);
        auto size=i2d_X509(certificate.get(),nullptr);
        if (size<=0 || static_cast<std::size_t>(size)>max_certificate_list_size-5) return std::unexpected(ServerCredentialError::invalid_certificate);
        crypto::Bytes encoded(size); auto cursor=encoded.data();
        if (i2d_X509(certificate.get(),&cursor)!=size) return std::unexpected(ServerCredentialError::crypto_error);
        return ServerCredential(key.release(),0x0807,Certificates{std::move(encoded),{}});
    }
    auto ServerCredential::generate_ed25519_mldsa65_template() -> std::expected<ServerCredential,ServerCredentialError> {
        std::unique_ptr<EVP_PKEY,decltype(&EVP_PKEY_free)> key(EVP_PKEY_generate_from_alg(EVP_pkey_ed25519()),EVP_PKEY_free);
        if (!key) return std::unexpected(ServerCredentialError::crypto_error);
        std::unique_ptr<X509,decltype(&X509_free)> certificate(X509_new(),X509_free);
        std::unique_ptr<ASN1_OBJECT,decltype(&ASN1_OBJECT_free)> oid(OBJ_txt2obj("0.0",1),ASN1_OBJECT_free);
        std::unique_ptr<ASN1_OCTET_STRING,decltype(&ASN1_OCTET_STRING_free)> val(ASN1_OCTET_STRING_new(),ASN1_OCTET_STRING_free);
        std::array<std::uint8_t,3309> zeros{};
        if (!certificate || !oid || !val || ASN1_OCTET_STRING_set(val.get(),zeros.data(),static_cast<int>(zeros.size()))!=1)
            return std::unexpected(ServerCredentialError::crypto_error);
        std::unique_ptr<X509_EXTENSION,decltype(&X509_EXTENSION_free)> ext(
            X509_EXTENSION_create_by_OBJ(nullptr,oid.get(),0,val.get()),X509_EXTENSION_free);
        if (!ext || X509_set_version(certificate.get(),2)!=1 ||
            ASN1_INTEGER_set_uint64(X509_get_serialNumber(certificate.get()),1)!=1 ||
            !X509_gmtime_adj(X509_getm_notBefore(certificate.get()),-60) ||
            !X509_gmtime_adj(X509_getm_notAfter(certificate.get()),31536000) ||
            X509_set_pubkey(certificate.get(),key.get())!=1 ||
            X509_set_issuer_name(certificate.get(),X509_get_subject_name(certificate.get()))!=1 ||
            X509_add_ext(certificate.get(),ext.get(),-1)!=1 ||
            X509_sign(certificate.get(),key.get(),nullptr)<=0)
            return std::unexpected(ServerCredentialError::crypto_error);
        auto size=i2d_X509(certificate.get(),nullptr);
        if (size<=0 || static_cast<std::size_t>(size)>max_certificate_list_size-5)
            return std::unexpected(ServerCredentialError::invalid_certificate);
        crypto::Bytes encoded(size); auto cursor=encoded.data();
        if (i2d_X509(certificate.get(),&cursor)!=size) return std::unexpected(ServerCredentialError::crypto_error);
        return ServerCredential(key.release(),0x0807,Certificates{std::move(encoded),{}});
    }
    auto ServerCredential::generate_mldsa(std::uint16_t scheme) -> std::expected<ServerCredential,ServerCredentialError> {
        EVP_PKEY_ALG const* alg=scheme==0x0904 ? EVP_pkey_ml_dsa_44() : scheme==0x0905 ? EVP_pkey_ml_dsa_65() : scheme==0x0906 ? EVP_pkey_ml_dsa_87() : nullptr;
        if (!alg) return std::unexpected(ServerCredentialError::unsupported_key);
        std::unique_ptr<EVP_PKEY,decltype(&EVP_PKEY_free)> key(EVP_PKEY_generate_from_alg(alg),EVP_PKEY_free);
        if (!key) return std::unexpected(ServerCredentialError::crypto_error);
        std::unique_ptr<X509,decltype(&X509_free)> certificate(X509_new(),X509_free);
        if (!certificate || X509_set_version(certificate.get(),2)!=1 || ASN1_INTEGER_set_uint64(X509_get_serialNumber(certificate.get()),1)!=1 ||
            !X509_gmtime_adj(X509_getm_notBefore(certificate.get()),-60) ||
            !X509_gmtime_adj(X509_getm_notAfter(certificate.get()),31536000) ||
            X509_set_pubkey(certificate.get(),key.get())!=1 ||
            X509_set_issuer_name(certificate.get(),X509_get_subject_name(certificate.get()))!=1 ||
            X509_sign(certificate.get(),key.get(),nullptr)<=0) return std::unexpected(ServerCredentialError::crypto_error);
        auto size=i2d_X509(certificate.get(),nullptr);
        if (size<=0 || static_cast<std::size_t>(size)>max_certificate_list_size-5) return std::unexpected(ServerCredentialError::invalid_certificate);
        crypto::Bytes encoded(size); auto cursor=encoded.data();
        if (i2d_X509(certificate.get(),&cursor)!=size) return std::unexpected(ServerCredentialError::crypto_error);
        return ServerCredential(key.release(),scheme,Certificates{std::move(encoded),{}});
    }
    auto ServerCredential::with_certificate(std::span<std::uint8_t const> certificate) const -> std::expected<ServerCredential,ServerCredentialError> {
        if (!key_) return std::unexpected(ServerCredentialError::invalid_state);
        if (certificate.empty() || certificate.size()>max_certificate_list_size-5) return std::unexpected(ServerCredentialError::invalid_certificate);
        auto cursor=certificate.data();
        std::unique_ptr<X509,decltype(&X509_free)> cert(d2i_X509(nullptr,&cursor,static_cast<long>(certificate.size())),X509_free);
        if (!cert || cursor!=certificate.data()+certificate.size()) return std::unexpected(ServerCredentialError::invalid_certificate);
        if (X509_check_private_key(cert.get(),key_)!=1) return std::unexpected(ServerCredentialError::key_mismatch);
        Certificates certificates{crypto::Bytes(certificate.begin(),certificate.end()),{}};
        if (EVP_PKEY_up_ref(key_)!=1) return std::unexpected(ServerCredentialError::crypto_error);
        return ServerCredential(key_,scheme_,std::move(certificates));
    }
    auto ServerCredential::create(std::span<std::uint8_t const> certificate, std::span<std::uint8_t const> private_key)
        -> std::expected<ServerCredential,ServerCredentialError> {
        if (certificate.empty() || certificate.size()>max_certificate_list_size-5) return std::unexpected(ServerCredentialError::invalid_certificate);
        if (private_key.empty() || private_key.size()>1048576) return std::unexpected(ServerCredentialError::invalid_private_key);
        auto cursor=certificate.data();
        std::unique_ptr<X509,decltype(&X509_free)> cert(d2i_X509(nullptr,&cursor,static_cast<long>(certificate.size())),X509_free);
        if (!cert || cursor!=certificate.data()+certificate.size()) return std::unexpected(ServerCredentialError::invalid_certificate);
        cursor=private_key.data();
        std::unique_ptr<EVP_PKEY,decltype(&EVP_PKEY_free)> key(d2i_AutoPrivateKey(nullptr,&cursor,static_cast<long>(private_key.size())),EVP_PKEY_free);
        if (!key || cursor!=private_key.data()+private_key.size()) return std::unexpected(ServerCredentialError::invalid_private_key);
        if (X509_check_private_key(cert.get(),key.get())!=1) return std::unexpected(ServerCredentialError::key_mismatch);
        std::uint16_t scheme=0;
        if (EVP_PKEY_id(key.get())==evp_pkey_rsa && EVP_PKEY_bits(key.get())>=2048) scheme=0x0804;
        else if (EVP_PKEY_id(key.get())==evp_pkey_ed25519) scheme=0x0807;
        else if (EVP_PKEY_id(key.get())==evp_pkey_ml_dsa_44) scheme=0x0904;
        else if (EVP_PKEY_id(key.get())==evp_pkey_ml_dsa_65) scheme=0x0905;
        else if (EVP_PKEY_id(key.get())==evp_pkey_ml_dsa_87) scheme=0x0906;
        else if (EVP_PKEY_id(key.get())==evp_pkey_ec) {
            auto ec=EVP_PKEY_get0_EC_KEY(key.get()); auto group=ec ? EC_KEY_get0_group(ec) : nullptr;
            if (group) {
                auto curve=EC_GROUP_get_curve_name(group);
                if (curve==nid_x9_62_prime256v1) scheme=0x0403;
                else if (curve==nid_secp384r1) scheme=0x0503;
                else if (curve==nid_secp521r1) scheme=0x0603;
            }
        }
        if (!scheme) return std::unexpected(ServerCredentialError::unsupported_key);
        crypto::Bytes encoded(certificate.begin(),certificate.end());
        Certificates certificates{std::move(encoded),{}};
        return ServerCredential(key.release(),scheme,std::move(certificates));
    }
    auto ServerCredential::create_file_contents(std::span<std::uint8_t const> certificate,
            std::span<std::uint8_t const> private_key) -> std::expected<ServerCredential,ServerCredentialError> {
        constexpr std::size_t limit=1048576;
        if (certificate.empty() || certificate.size()>limit) return std::unexpected(ServerCredentialError::invalid_certificate);
        if (private_key.empty() || private_key.size()>limit) return std::unexpected(ServerCredentialError::invalid_private_key);
        auto text=[](std::span<std::uint8_t const> data) { return std::string_view(reinterpret_cast<char const*>(data.data()),data.size()); };
        auto trim=[](std::string_view value) {
            auto whitespace=[](char c) { return c==' ' || c=='\t' || c=='\r' || c=='\n'; };
            while (!value.empty() && whitespace(value.front())) value.remove_prefix(1);
            while (!value.empty() && whitespace(value.back())) value.remove_suffix(1);
            return value;
        };
        auto cert_text=trim(text(certificate)), key_text=trim(text(private_key));
        crypto::Bytes cert_der, key_der;
        struct Wipe { crypto::Bytes& bytes; ~Wipe() { if (!bytes.empty()) crypto::cleanse(bytes); } } wipe{key_der};
        std::vector<crypto::Bytes> chain;
        if (cert_text.starts_with("-----BEGIN CERTIFICATE-----")) {
            constexpr std::string_view begin="-----BEGIN CERTIFICATE-----", end="-----END CERTIFICATE-----";
            while (!cert_text.empty()) {
                cert_text=trim(cert_text);
                if (!cert_text.starts_with(begin) || chain.size()>=16) return std::unexpected(ServerCredentialError::invalid_certificate);
                auto at=cert_text.find(end,begin.size());
                if (at==std::string_view::npos) return std::unexpected(ServerCredentialError::invalid_certificate);
                auto block=cert_text.substr(0,at+end.size());
                std::unique_ptr<BIO,decltype(&BIO_free)> bio(BIO_new_mem_buf(block.data(),static_cast<int>(block.size())),BIO_free);
                std::unique_ptr<X509,decltype(&X509_free)> cert(bio ? PEM_read_bio_X509(bio.get(),nullptr,nullptr,nullptr) : nullptr,X509_free);
                if (!cert || BIO_ctrl_pending(bio.get())!=0) return std::unexpected(ServerCredentialError::invalid_certificate);
                auto size=i2d_X509(cert.get(),nullptr);
                if (size<=0 || static_cast<std::size_t>(size)>limit) return std::unexpected(ServerCredentialError::invalid_certificate);
                crypto::Bytes der(size); auto cursor=der.data();
                if (i2d_X509(cert.get(),&cursor)!=size || std::ranges::find(chain,der)!=chain.end()) return std::unexpected(ServerCredentialError::invalid_certificate);
                chain.push_back(std::move(der)); cert_text.remove_prefix(block.size());
            }
            cert_der=std::move(chain.front()); chain.erase(chain.begin()); certificate=cert_der;
        }
        if (key_text.starts_with("-----BEGIN ")) {
            constexpr std::array labels{std::string_view{"PRIVATE KEY"},std::string_view{"RSA PRIVATE KEY"},std::string_view{"EC PRIVATE KEY"}};
            bool valid=false;
            for (auto label:labels) {
                auto begin=std::string("-----BEGIN ")+std::string(label)+"-----";
                auto end=std::string("-----END ")+std::string(label)+"-----";
                if (key_text.starts_with(begin) && key_text.ends_with(end) && key_text.find(end)==key_text.size()-end.size()) { valid=true; break; }
            }
            if (!valid) return std::unexpected(ServerCredentialError::invalid_private_key);
            std::unique_ptr<BIO,decltype(&BIO_free)> bio(BIO_new_mem_buf(key_text.data(),static_cast<int>(key_text.size())),BIO_free);
            auto no_password=[](char*,int,int,void*) -> int { return 0; };
            std::unique_ptr<EVP_PKEY,decltype(&EVP_PKEY_free)> key(bio ? PEM_read_bio_PrivateKey(bio.get(),nullptr,no_password,nullptr) : nullptr,EVP_PKEY_free);
            if (!key || BIO_ctrl_pending(bio.get())!=0) return std::unexpected(ServerCredentialError::invalid_private_key);
            std::array<std::uint8_t, 4096> stack_buf{};
            struct CleanseStack { std::array<std::uint8_t, 4096>& b; ~CleanseStack() { OPENSSL_cleanse(b.data(), b.size()); } } cleanse_stack{stack_buf};
            ScopedCBB cbb;
            if (CBB_init_fixed(cbb.get(), stack_buf.data(), stack_buf.size()) &&
                EVP_marshal_private_key(cbb.get(), key.get()) && CBB_flush(cbb.get())) {
                auto raw_len = CBB_len(cbb.get());
                if (raw_len == 0 || raw_len > limit) return std::unexpected(ServerCredentialError::invalid_private_key);
                key_der.assign(CBB_data(cbb.get()), CBB_data(cbb.get()) + raw_len);
            } else {
                cbb.Reset();
                if (!CBB_init(cbb.get(), 256)) return std::unexpected(ServerCredentialError::invalid_private_key);
                std::uint8_t* raw_buf = nullptr; std::size_t raw_len = 0;
                if (!EVP_marshal_private_key(cbb.get(), key.get()) || !CBB_finish(cbb.get(), &raw_buf, &raw_len))
                    return std::unexpected(ServerCredentialError::invalid_private_key);
                struct FreeRaw { std::uint8_t* p; std::size_t n; ~FreeRaw() { if (p) { OPENSSL_cleanse(p, n); OPENSSL_free(p); } } } free_raw{raw_buf, raw_len};
                if (raw_len == 0 || raw_len > limit) return std::unexpected(ServerCredentialError::invalid_private_key);
                key_der.assign(raw_buf, raw_buf + raw_len);
            }
            private_key = key_der;
        }
        std::size_t list_size=certificate.size()+5;
        if (list_size>max_certificate_list_size) return std::unexpected(ServerCredentialError::invalid_certificate);
        for (auto const& item:chain) {
            if (item.empty() || item.size()>max_certificate_list_size-5 || list_size>max_certificate_list_size-item.size()-5)
                return std::unexpected(ServerCredentialError::invalid_certificate);
            list_size+=item.size()+5;
        }
        auto result=create(certificate,private_key);
        if (result) result->certificates_.chain=std::move(chain);
        return result;
    }
    auto ServerCredential::clone() const -> std::expected<ServerCredential,ServerCredentialError> {
        if (!key_) return std::unexpected(ServerCredentialError::invalid_state);
        Certificates copy=certificates_;
        if (EVP_PKEY_up_ref(key_)!=1) return std::unexpected(ServerCredentialError::crypto_error);
        return ServerCredential(key_,scheme_,std::move(copy));
    }
    auto ServerCredential::scheme() const noexcept -> std::optional<std::uint16_t> {
        if (!key_) return {}; return scheme_;
    }
    auto ServerCredential::signature_schemes() const noexcept -> std::span<std::uint16_t const> {
        if (!key_) return {};
        static constexpr std::array<std::uint16_t,3> rsa{0x0804,0x0805,0x0806};
        if (scheme_==0x0804) return rsa;
        return {&scheme_,1};
    }
    auto ServerCredential::tls12_signature_schemes() const noexcept -> std::span<std::uint16_t const> {
        if (!key_) return {};
        static constexpr std::array<std::uint16_t,6> rsa{0x0804,0x0805,0x0806,0x0401,0x0501,0x0601};
        static constexpr std::array<std::uint16_t,3> p256{0x0403,0x0503,0x0603};
        static constexpr std::array<std::uint16_t,3> p384{0x0503,0x0403,0x0603};
        static constexpr std::array<std::uint16_t,3> p521{0x0603,0x0503,0x0403};
        static constexpr std::array<std::uint16_t,1> ed25519{0x0807};
        switch (scheme_) {
        case 0x0804: return rsa;
        case 0x0403: return p256;
        case 0x0503: return p384;
        case 0x0603: return p521;
        case 0x0807: return ed25519;
        default: return {};
        }
    }
    auto ServerCredential::tls12_certificate_type() const noexcept -> std::uint8_t {
        if (!key_) return 0;
        switch (scheme_) {
        case 0x0804: return 1;  // rsa_sign
        case 0x0403:
        case 0x0503:
        case 0x0603:
        case 0x0807: return 64; // ecdsa_sign (RFC 8422 §5.1 covers Ed25519)
        default: return 0;
        }
    }
    auto ServerCredential::max_signature_size() const noexcept -> std::optional<std::size_t> {
        if (!key_) return {};
        auto size=EVP_PKEY_size(key_);
        if (size<=0 || size>65535) return {};
        return static_cast<std::size_t>(size);
    }
    auto ServerCredential::certificate() const noexcept -> std::span<std::uint8_t const> {
        return key_ ? std::span<std::uint8_t const>{certificates_.leaf} : std::span<std::uint8_t const>{};
    }
    auto ServerCredential::chain() const noexcept -> std::span<crypto::Bytes const> { return key_ ? std::span<crypto::Bytes const>{certificates_.chain} : std::span<crypto::Bytes const>{}; }
    namespace {
        auto sign_tls13_cv(EVP_PKEY* key,std::uint16_t scheme,crypto::Hash hash,
            std::span<std::uint8_t const> transcript_hash,std::string_view context)
            -> std::expected<crypto::Bytes,ServerCredentialError> {
            if (!key) return std::unexpected(ServerCredentialError::invalid_state);
            auto parameters=signature_parameters(scheme);
            if (!parameters || !signature_key_matches(*parameters,key)) return std::unexpected(ServerCredentialError::unsupported_key);
            auto length=hash==crypto::Hash::sha256 ? 32u : hash==crypto::Hash::sha384 ? 48u : 0u;
            if (!length || transcript_hash.size()!=length) return std::unexpected(ServerCredentialError::invalid_transcript);
            ScopedEVP_MD_CTX ctx; EVP_PKEY_CTX* pctx=nullptr;
            auto md=parameters->digest;
            if (EVP_DigestSignInit(ctx.get(),&pctx,md,nullptr,key)!=1 || !pctx)
                return std::unexpected(ServerCredentialError::crypto_error);
            if (parameters->pss_salt && (EVP_PKEY_CTX_set_rsa_padding(pctx,rsa_pkcs1_pss_padding)!=1 ||
                EVP_PKEY_CTX_set_rsa_pss_saltlen(pctx,parameters->pss_salt)!=1 || EVP_PKEY_CTX_set_rsa_mgf1_md(pctx,md)!=1))
                return std::unexpected(ServerCredentialError::crypto_error);
            std::array<std::uint8_t,64+33+1+48> input{};
            if (context.size()>33) return std::unexpected(ServerCredentialError::invalid_state);
            std::fill_n(input.begin(),64,0x20);
            std::ranges::copy(context,input.begin()+64);
            input[64+context.size()]=0;
            std::ranges::copy(transcript_hash,input.begin()+64+static_cast<std::ptrdiff_t>(context.size())+1);
            auto input_size=64+context.size()+1+transcript_hash.size();
            std::size_t size=0;
            if (EVP_DigestSign(ctx.get(),nullptr,&size,input.data(),input_size)!=1 || size==0 || size>65535)
                return std::unexpected(ServerCredentialError::crypto_error);
            crypto::Bytes message(8+size);
            auto capacity=size;
            if (EVP_DigestSign(ctx.get(),message.data()+8,&size,input.data(),input_size)!=1 || size==0 || size>capacity)
                return std::unexpected(ServerCredentialError::crypto_error);
            message.resize(8+size); auto body_size=4+size;
            message[0]=15; message[1]=static_cast<std::uint8_t>(body_size>>16); message[2]=static_cast<std::uint8_t>(body_size>>8); message[3]=static_cast<std::uint8_t>(body_size);
            message[4]=static_cast<std::uint8_t>(scheme>>8); message[5]=static_cast<std::uint8_t>(scheme); message[6]=static_cast<std::uint8_t>(size>>8); message[7]=static_cast<std::uint8_t>(size);
            return message;
        }
    }
    auto ServerCredential::sign(crypto::Hash hash, std::span<std::uint8_t const> transcript_hash) const
        -> std::expected<crypto::Bytes,ServerCredentialError> {
        return sign(scheme_,hash,transcript_hash);
    }
    auto ServerCredential::sign(std::uint16_t scheme,crypto::Hash hash,std::span<std::uint8_t const> transcript_hash) const
        -> std::expected<crypto::Bytes,ServerCredentialError> {
        return sign_tls13_cv(key_,scheme,hash,transcript_hash,"TLS 1.3, server CertificateVerify");
    }
    auto ServerCredential::sign_client(std::uint16_t scheme,crypto::Hash hash,std::span<std::uint8_t const> transcript_hash) const
        -> std::expected<crypto::Bytes,ServerCredentialError> {
        return sign_tls13_cv(key_,scheme,hash,transcript_hash,"TLS 1.3, client CertificateVerify");
    }
    auto ServerCredential::sign_tls12_client(std::uint16_t scheme,std::span<std::uint8_t const> handshake_messages) const
        -> std::expected<crypto::Bytes,ServerCredentialError> {
        if (!key_) return std::unexpected(ServerCredentialError::invalid_state);
        if (handshake_messages.empty()) return std::unexpected(ServerCredentialError::invalid_transcript);
        if (!std::ranges::contains(tls12_signature_schemes(),scheme))
            return std::unexpected(ServerCredentialError::unsupported_key);
        EVP_MD const* md=nullptr;
        int pss_salt=0;
        switch (scheme) {
        case 0x0804: md=EVP_sha256(); pss_salt=32; break;
        case 0x0805: md=EVP_sha384(); pss_salt=48; break;
        case 0x0806: md=EVP_sha512(); pss_salt=64; break;
        case 0x0401:
        case 0x0403: md=EVP_sha256(); break;
        case 0x0501:
        case 0x0503: md=EVP_sha384(); break;
        case 0x0601:
        case 0x0603: md=EVP_sha512(); break;
        case 0x0807: md=nullptr; break;
        default: return std::unexpected(ServerCredentialError::unsupported_key);
        }
        ScopedEVP_MD_CTX ctx; EVP_PKEY_CTX* pctx=nullptr;
        if (EVP_DigestSignInit(ctx.get(),&pctx,md,nullptr,key_)!=1 || !pctx)
            return std::unexpected(ServerCredentialError::crypto_error);
        if (pss_salt && (EVP_PKEY_CTX_set_rsa_padding(pctx,rsa_pkcs1_pss_padding)!=1 ||
            EVP_PKEY_CTX_set_rsa_pss_saltlen(pctx,pss_salt)!=1 || EVP_PKEY_CTX_set_rsa_mgf1_md(pctx,md)!=1))
            return std::unexpected(ServerCredentialError::crypto_error);
        std::size_t size=0;
        if (EVP_DigestSign(ctx.get(),nullptr,&size,handshake_messages.data(),handshake_messages.size())!=1 || size==0 || size>65535)
            return std::unexpected(ServerCredentialError::crypto_error);
        crypto::Bytes message(8+size);
        auto capacity=size;
        if (EVP_DigestSign(ctx.get(),message.data()+8,&size,handshake_messages.data(),handshake_messages.size())!=1 || size==0 || size>capacity)
            return std::unexpected(ServerCredentialError::crypto_error);
        message.resize(8+size); auto body_size=4+size;
        message[0]=15; message[1]=static_cast<std::uint8_t>(body_size>>16); message[2]=static_cast<std::uint8_t>(body_size>>8); message[3]=static_cast<std::uint8_t>(body_size);
        message[4]=static_cast<std::uint8_t>(scheme>>8); message[5]=static_cast<std::uint8_t>(scheme); message[6]=static_cast<std::uint8_t>(size>>8); message[7]=static_cast<std::uint8_t>(size);
        return message;
    }

    auto AtomicServerCredential::next_instance_id() noexcept -> std::uint64_t {
        static std::atomic<std::uint64_t> next_id{1};
        return next_id.fetch_add(1, std::memory_order_relaxed);
    }

    auto AtomicServerCredential::update(ServerCredential credential) -> std::uint64_t {
        auto next = std::make_shared<ServerCredential const>(std::move(credential));
        std::lock_guard lock(mutex_);
        current_ = std::move(next);
        return generation_.fetch_add(1, std::memory_order_acq_rel) + 1;
    }

    auto AtomicServerCredential::update_pem(std::string_view cert_pem, std::string_view key_pem)
        -> std::expected<std::uint64_t, ServerCredentialError> {
        auto parsed = ServerCredential::create_file_contents(
            {reinterpret_cast<std::uint8_t const*>(cert_pem.data()), cert_pem.size()},
            {reinterpret_cast<std::uint8_t const*>(key_pem.data()), key_pem.size()});
        if (!parsed) return std::unexpected(parsed.error());
        return update(std::move(*parsed));
    }

    auto AtomicServerCredential::clone_current() const -> std::expected<ServerCredential, ServerCredentialError> {
        auto const gen = generation_.load(std::memory_order_acquire);
        if (gen == 0) return std::unexpected(ServerCredentialError::invalid_state);

        struct CacheEntry {
            std::uint64_t instance_id = 0;
            std::uint64_t generation = 0;
            std::weak_ptr<ServerCredential const> weak;
        };
        thread_local CacheEntry cache{};

        if (cache.instance_id == instance_id_ && cache.generation == gen) {
            if (auto snap = cache.weak.lock()) return snap->clone();
        }

        std::shared_ptr<ServerCredential const> snap;
        std::uint64_t observed_gen = 0;
        {
            std::lock_guard lock(mutex_);
            snap = current_;
            observed_gen = generation_.load(std::memory_order_relaxed);
        }
        if (!snap) return std::unexpected(ServerCredentialError::invalid_state);
        cache.instance_id = instance_id_;
        cache.generation = observed_gen;
        cache.weak = snap;
        return snap->clone();
    }
}
