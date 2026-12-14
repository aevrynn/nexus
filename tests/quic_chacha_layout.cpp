import std;
import quic.packet_keys;
import quic.packet_protection;
import quic.connection;
struct Handshake {};
struct Application {};
static_assert(!std::is_polymorphic_v<quic::PacketKeys>);
static_assert(!std::is_polymorphic_v<quic::PacketProtection<>>);
static_assert(!std::is_polymorphic_v<quic::Connection<Handshake, Application>>);
static_assert(sizeof(quic::PacketKeys) > 0 && sizeof(quic::PacketKeys) <= 1024);
static_assert(sizeof(quic::PacketProtection<>) > 0 && sizeof(quic::PacketProtection<>) <= 16384);
static_assert(sizeof(quic::Connection<Handshake, Application>) > 0 &&
              sizeof(quic::Connection<Handshake, Application>) <= 16384);
int main() {std::println("PacketKeys={} Protection={} Connection={}",sizeof(quic::PacketKeys),sizeof(quic::PacketProtection<>),sizeof(quic::Connection<Handshake,Application>));}
