import std;
import tls.server_credential;
import tls.profiles;
import tls.fingerprint;
import tls.client_hello_exchange;
import tls.client_hello_driver;
import tls.client_session_handshake;
import quic.tls_client;

struct Pki {
    std::span<std::uint8_t const> anchor;
    auto operator()(std::span<std::span<std::uint8_t const> const>) const -> bool {return false;}
};
static_assert(!std::is_polymorphic_v<tls::ServerCredential>);
static_assert(!std::is_polymorphic_v<tls::ClientHello>);
static_assert(!std::is_polymorphic_v<tls::ClientHelloExchange>);
static_assert(!std::is_polymorphic_v<tls::ClientHelloDriver>);
static_assert(!std::is_polymorphic_v<tls::ClientSessionHandshake>);
static_assert(!std::is_polymorphic_v<tls::ClientProfile>);
static_assert(!std::is_polymorphic_v<quic::TlsClient<Pki>>);
static_assert(!std::is_polymorphic_v<tls::FingerprintConfig>);
static_assert(sizeof(tls::ServerCredential) > 0 && sizeof(tls::ServerCredential) <= 128);
static_assert(sizeof(tls::FingerprintConfig) > 0 && sizeof(tls::FingerprintConfig) <= 128);
static_assert(sizeof(tls::ClientHello) > 0 && sizeof(tls::ClientHello) <= 256);
static_assert(sizeof(tls::ClientHelloExchange) > 0 && sizeof(tls::ClientHelloExchange) <= 12288);
static_assert(sizeof(tls::ClientHelloDriver) > 0 && sizeof(tls::ClientHelloDriver) <= 12288);
static_assert(sizeof(tls::ClientSessionHandshake) > 0 && sizeof(tls::ClientSessionHandshake) <= 16384);
static_assert(sizeof(tls::ClientProfile) > 0 && sizeof(tls::ClientProfile) <= 256);
static_assert(sizeof(quic::TlsClient<Pki>) > 0 && sizeof(quic::TlsClient<Pki>) <= 12288);
int main() {
    std::println("Credential={} Hello={} Exchange={} Driver={} Session={} Profile={} QuicTlsClient={} FingerprintConfig={}",
        sizeof(tls::ServerCredential),sizeof(tls::ClientHello),sizeof(tls::ClientHelloExchange),sizeof(tls::ClientHelloDriver),
        sizeof(tls::ClientSessionHandshake),sizeof(tls::ClientProfile),sizeof(quic::TlsClient<Pki>),sizeof(tls::FingerprintConfig));
}
