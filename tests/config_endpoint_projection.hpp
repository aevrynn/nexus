#pragma once
#include "endpoint_options.hpp"

namespace {
    void check_endpoint_profiles(config::Config const& full) {
        using endpoint_options::Profile;
        auto const& wg = std::get<config::WireGuardEndpoint>(full.endpoints[0].config);
        Profile wg_options(wg.application);
        require(wg.l3.tag == "wg0" && wg.l3.system && wg.l3.interface_name == "nx-wg0" && wg.l3.mtu == 1400 &&
                wg.tcp_options.binding.udp_bind_port == 51820 && wg_options.count("route-exclude") == 1 &&
                wg_options.text("route-exclude") == "192.0.2.0/24" && wg.l3.on_demand && wg.l3.idle_timeout_s == 90,
                "WireGuard L3 options + tag");
        auto const& ts_a = std::get<config::TailscaleEndpoint>(full.endpoints[1].config);
        require(ts_a.l3.tag == "ts-a" && ts_a.control_url == "https://controlplane.tailscale.com" &&
                !Profile(ts_a.spec).count("control-key") && !ts_a.ca_file, "Tailscale zero-pin defaults + tag");
        auto const& ts_b = std::get<config::TailscaleEndpoint>(full.endpoints[2].config);
        require(ts_b.l3.tag == "ts-b" && !ts_b.l3.system && ts_b.l3.mtu == 1360, "Tailscale MTU + tag");

        auto const& ov_c = std::get<config::OpenVpnClientEndpoint>(full.endpoints[3].config);
        Profile client(ov_c.application);
        require(ov_c.l3.tag == "ovpn-c" && ov_c.application.library == "builtin:openvpn" &&
                client.remote_count() == 2 && client.remote_transport(0) == "udp" && client.remote_transport(1) == "tcp" &&
                client.enabled("remote-random") && client.arity("data-ciphers") == 2 &&
                client.text("tls-auth-mode") == "tls-crypt-v2" && client.count("pull-filter") == 3 &&
                client.property_number("keepalive", "interval") == 10 && client.property_number("keepalive", "timeout") == 65536 &&
                client.enabled("route-no-pull") && client.number("explicit-exit-notify") == 2 &&
                client.number("reneg-sec") == 1800 && client.number("mss-fix") == 1360, "OpenVPN client fields + tag");
        auto const& ov_s = std::get<config::IpListenerEndpoint>(full.endpoints[4].config);
        Profile server(ov_s.application);
        auto push = server.child("push");
        require(ov_s.l3.tag == "ovpn-s" && ov_s.application.library == "builtin:openvpn" &&
                server.number("max-clients") == 64 && ov_s.addresses.size() == 2 && server.child("users").count("user") == 1 &&
                ov_s.verify_client_certificate == config::ClientCertVerify::optional &&
                push.number("ping-restart") == 86400 && push.enabled("redirect-gateway") &&
                push.text("dns") == "10.90.0.1" && push.text("search-domains") == "corp.internal", "OpenVPN server fields + tag");
        auto const& oc_c = std::get<config::OpenConnectEndpoint>(full.endpoints[5].config);
        Profile oc(oc_c.application);
        auto auth = oc.child("authentication");
        require(oc_c.l3.tag == "oc-c" && oc_c.application.library == "builtin:openconnect" &&
                auth.text("token-mode") == "totp" && auth.text("token-secret-file").ends_with("totp.secret") &&
                oc.text("user-agent") == "AnyConnect Test 1.0", "OpenConnect fields + tag");

        auto const& mq_c = std::get<config::Http3ClientEndpoint>(full.endpoints[6].config);
        Profile connect(mq_c.application);
        require(mq_c.l3.tag == "mq-c" && mq_c.application.protocol == "masque-client" && connect.number("version") == 2 &&
                connect.enabled("disable-version-fallback") && connect.child("headers").text("x-tenant") == "acme" &&
                mq_c.advertise_routes == std::vector<std::string>{"10.70.0.0/24"}, "MASQUE client fields + tag");
        auto const& mq_s = std::get<config::Http3ServerEndpoint>(full.endpoints[7].config);
        Profile listen(mq_s.application);
        require(mq_s.l3.tag == "mq-s" && mq_s.application.protocol == "masque-server" && listen.arity("version") == 2 &&
                listen.number("version") == 3 && listen.number("version", 1) == 2 && mq_s.certificate_provider == "ts-cert" &&
                listen.text("allow-ip") == "10.71.0.0/24", "MASQUE server fields + tag");
    }
}
