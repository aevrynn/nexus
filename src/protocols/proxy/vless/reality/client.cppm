export module reality.client;
export import reality.auth;
export import tls.client_session_handshake;
import tls.certificate_trust;
import std;

export namespace reality {
    struct ClientVerifyStatus {
        std::atomic<bool> reality_verified{false};
        std::atomic<bool> webpki_fallback{false};
    };

    struct FallbackWebPkiConfig {
        std::string server_name;
        tls::SharedTrustAnchors anchors;
        std::int64_t verification_time = 0;
        std::shared_ptr<ClientVerifyStatus> status;
    };

    // Authenticates only the driver's first Hello and binds its certificate
    // verifier to the private key matching the transmitted initial share.
    [[nodiscard]] auto authenticate_client_hello(tls::ClientHelloDriver& driver,
        std::span<std::uint8_t const> server_public,Identity identity,
        std::shared_ptr<crypto::Mldsa65Public const> mldsa65_verify={},
        FallbackWebPkiConfig fallback={}) -> std::expected<void,tls::ClientHelloDriverError>;
    // Generates a fresh random and initial share for every attempt; the
    // server's public key is borrowed only during this synchronous call.
    [[nodiscard]] auto create_client_session(tls::ClientHello hello,std::span<std::uint8_t const> server_public,
        Identity identity,std::uint16_t initial_group=0x001d,
        std::shared_ptr<crypto::Mldsa65Public const> mldsa65_verify={},
        FallbackWebPkiConfig fallback={})
        -> std::expected<tls::ClientSessionHandshake,tls::ClientSessionHandshakeError>;
    [[nodiscard]] auto create_client_session(tls::ClientHello hello,std::span<std::uint16_t const> initial_groups,
        std::span<std::uint8_t const> server_public,Identity identity,
        std::shared_ptr<crypto::Mldsa65Public const> mldsa65_verify={},
        FallbackWebPkiConfig fallback={})
        -> std::expected<tls::ClientSessionHandshake,tls::ClientSessionHandshakeError>;
}
