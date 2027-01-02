module reality.client;
import std;
import tls.certificate_trust;

namespace reality {
    namespace {
        struct PolicyState {
            std::shared_ptr<crypto::Mldsa65Public const> mldsa65_verify;
            FallbackWebPkiConfig fallback;
        };

        auto verify_cover_webpki(std::span<std::span<std::uint8_t const> const> chain,
                                 FallbackWebPkiConfig const& fb) -> bool {
            if (!fb.anchors || fb.server_name.empty()) return false;
            auto const name = std::span<std::uint8_t const>(
                reinterpret_cast<std::uint8_t const*>(fb.server_name.data()), fb.server_name.size());
            auto ok = tls::verify_server_certificate_chain(
                chain, fb.anchors, tls::PeerNameKind::dns, name, fb.verification_time);
            if (!ok) return false;
            if (fb.status) fb.status->webpki_fallback.store(true, std::memory_order_release);
            return true;
        }

        struct CertificatePolicy {
            AuthKey key;
            std::shared_ptr<PolicyState const> state;
            auto bind_hellos(std::span<std::uint8_t const> client_hello, std::span<std::uint8_t const> server_hello) &&
                -> tls::CertificateVerifier {
                if (!state || !state->mldsa65_verify) {
                    return [k=std::move(key), st=std::move(state)](std::span<std::span<std::uint8_t const> const> chain) -> bool {
                        if (chain.empty()) return false;
                        if (k.verify_certificate(chain.front()).has_value()) {
                            if (st && st->fallback.status)
                                st->fallback.status->reality_verified.store(true, std::memory_order_release);
                            return true;
                        }
                        return st && verify_cover_webpki(chain, st->fallback);
                    };
                }
                crypto::Bytes ch(client_hello.begin(), client_hello.end());
                crypto::Bytes sh(server_hello.begin(), server_hello.end());
                return [k=std::move(key), st=std::move(state), ch=std::move(ch), sh=std::move(sh)](
                    std::span<std::span<std::uint8_t const> const> chain) -> bool {
                    if (chain.empty()) return false;
                    if (k.verify_certificate_mldsa65(chain.front(), *st->mldsa65_verify, ch, sh).has_value()) {
                        if (st->fallback.status)
                            st->fallback.status->reality_verified.store(true, std::memory_order_release);
                        return true;
                    }
                    return verify_cover_webpki(chain, st->fallback);
                };
            }
        };
        static_assert(tls::PendingCertificateVerifier::stores_inline<CertificatePolicy>);

        // Called synchronously while the driver still owns its initial share.
        struct ClientHelloAuthenticator {
            std::span<std::uint8_t const> server_public;
            Identity identity;
            std::shared_ptr<PolicyState const> state;
            auto operator()(std::span<std::uint8_t const> wire,crypto::X25519Private const& share) const
                -> std::expected<tls::ClientHelloAuthentication,tls::ClientHelloDriverError> {
                auto sealed=seal_client_hello(wire,share,server_public,identity);
                if (!sealed || sealed->wire.size()<71) return std::unexpected(tls::ClientHelloDriverError::crypto_error);
                tls::ClientHelloAuthentication result;
                result.session_id_size=32;
                std::copy_n(sealed->wire.begin()+39,32,result.session_id.begin());
                result.verifier=CertificatePolicy{std::move(sealed->key),state};
                return result;
            }
        };
    }
    auto authenticate_client_hello(tls::ClientHelloDriver& driver,
        std::span<std::uint8_t const> server_public,Identity identity,
        std::shared_ptr<crypto::Mldsa65Public const> mldsa65_verify,
        FallbackWebPkiConfig fallback) -> std::expected<void,tls::ClientHelloDriverError> {
        std::shared_ptr<PolicyState const> state;
        if (mldsa65_verify || fallback.anchors || fallback.status)
            state = std::make_shared<PolicyState const>(PolicyState{std::move(mldsa65_verify), std::move(fallback)});
        return driver.authenticate_first(ClientHelloAuthenticator{server_public,identity,std::move(state)});
    }
    auto create_client_session(tls::ClientHello hello,std::span<std::uint8_t const> server_public,
        Identity identity,std::uint16_t initial_group,
        std::shared_ptr<crypto::Mldsa65Public const> mldsa65_verify,
        FallbackWebPkiConfig fallback)
        -> std::expected<tls::ClientSessionHandshake,tls::ClientSessionHandshakeError> {
        return create_client_session(std::move(hello),std::span<std::uint16_t const>(&initial_group,1),
            server_public,identity,std::move(mldsa65_verify),std::move(fallback));
    }
    auto create_client_session(tls::ClientHello hello,std::span<std::uint16_t const> groups,std::span<std::uint8_t const> server_public,
        Identity identity,std::shared_ptr<crypto::Mldsa65Public const> mldsa65_verify,
        FallbackWebPkiConfig fallback)
        -> std::expected<tls::ClientSessionHandshake,tls::ClientSessionHandshakeError> {
        if (groups.empty() || groups.size()>5) return std::unexpected(tls::ClientSessionHandshakeError::invalid_configuration);
        if (!std::ranges::any_of(groups,[](std::uint16_t g) { return g==0x001d || g==0x11ec; }))
            return std::unexpected(tls::ClientSessionHandshakeError::invalid_configuration);
        if (server_public.size()!=32) return std::unexpected(tls::ClientSessionHandshakeError::invalid_configuration);
        if (!crypto::random_bytes(hello.random)) return std::unexpected(tls::ClientSessionHandshakeError::invalid_configuration);
        hello.session_id.assign(32,0);
        auto driver=tls::ClientHelloDriver::create(std::move(hello),groups);
        if (!driver || !authenticate_client_hello(*driver,server_public,identity,std::move(mldsa65_verify),std::move(fallback)))
            return std::unexpected(tls::ClientSessionHandshakeError::invalid_configuration);
        return tls::ClientSessionHandshake::create_authenticated(std::move(*driver));
    }
}
