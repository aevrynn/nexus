#pragma once
#include "masque_test_listener.hpp"

namespace masque_test {
    inline auto prepare_listener(std::string_view secret, std::shared_ptr<tls::AtomicServerCredential> const& atomic,
                                 std::shared_ptr<tls::EchServerKeys const> const& ech) -> bool {
        namespace h3 = relay::http3_datagrams;
        auto spec = inbound(secret, "m.test", "192.0.2.0/24");
        auto binding = h3::Binding::load(spec, h3::Role::inbound);
        auto server = relay::Server::create_routing_only();
        if (!binding || !server) return false;
        h3::ListenerConfig cfg{std::move(*binding), 8 << 20, std::chrono::seconds(5),
            relay::TrafficProtocol::masque_udp, relay::TrafficProtocol::masque_ip};
        corosio::io_context context;
        h3::Listener listener(context, cfg, nullptr, atomic, dns::system_local_snapshots(), nullptr, **server, ech);
        bool bound = listener.prepare({corosio::ipv4_address::loopback(), 0}).has_value();
        listener.stop();
        return bound;
    }
}
