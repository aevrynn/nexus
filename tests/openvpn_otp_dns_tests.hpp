#pragma once
#include "openconnect_token_tests.hpp"
#include "openconnect_auth_tests.hpp"

namespace ovpn_otp_dns_tests {
    inline auto check(bool ok, std::string_view msg) -> void {
        if (!ok) {
            std::cerr << "FAIL [otp/dns]: " << msg << '\n';
            std::exit(1);
        }
    }

    inline auto test_vpn_dns_registry() -> void {
        using namespace relay::endpoints;
        constexpr std::string_view kTag = "__unit_test_vpn_dns__";
        clear_vpn_dns(VpnDnsKind::openvpn, kTag);
        clear_vpn_dns(VpnDnsKind::openconnect, kTag);
        check(!lookup_vpn_dns(VpnDnsKind::openvpn, kTag).has_value(), "cleared snapshot missing");
        auto g1 = publish_vpn_dns(VpnDnsKind::openvpn, kTag, {"10.8.0.53", "1.1.1.1"}, {"corp.local"}, false);
        auto s1 = lookup_vpn_dns(VpnDnsKind::openvpn, kTag);
        check(g1 > 0 && s1 && s1->generation == g1 && s1->servers.size() == 2 && s1->search_domains.size() == 1 && !s1->is_default,
              "publish & lookup keyed openvpn snapshot");
        check(!lookup_vpn_dns(VpnDnsKind::openconnect, kTag).has_value(), "kind-isolated keyed lookup");
        auto g2 = publish_vpn_dns(VpnDnsKind::openvpn, kTag, {"9.9.9.9"}, {}, true);
        check(g2 > g1, "generation monotonic");
        // Stale generation clear must NOT erase newer snapshot!
        clear_vpn_dns_if_generation(VpnDnsKind::openvpn, kTag, g1);
        auto s2 = lookup_vpn_dns(VpnDnsKind::openvpn, kTag);
        check(s2 && s2->generation == g2 && s2->servers == std::vector<std::string>{"9.9.9.9"} && s2->is_default,
              "stale clear_if_generation preserves newer default snapshot");
        clear_vpn_dns_if_generation(VpnDnsKind::openvpn, kTag, g2);
        check(!lookup_vpn_dns(VpnDnsKind::openvpn, kTag).has_value(), "matching clear_if_generation clears snapshot");

        // Concurrent thread-safety stress across 4 threads.
        std::vector<std::jthread> workers;
        for (int t = 0; t < 4; ++t) {
            workers.emplace_back([t] {
                std::string k = "__unit_mt_" + std::to_string(t);
                auto const kind = (t % 2 == 0) ? VpnDnsKind::openvpn : VpnDnsKind::openconnect;
                for (int i = 0; i < 100; ++i) {
                    auto g = publish_vpn_dns(kind, k, {"10.0.0." + std::to_string(i & 255)}, {"t.local"}, false);
                    auto snap = lookup_vpn_dns(kind, k);
                    check(snap.has_value(), "mt lookup");
                    clear_vpn_dns_if_generation(kind, k, g);
                }
            });
        }
        workers.clear();
    }

    inline auto run_all() -> void {
        oc_test::configuration();
        oc_test::rfc4226();
        oc_test::rfc6238();
        oc_test::counter_locking();
        oc_test::challenge_retry();
        oc_test::xml_forms();
        oc_test::http_fragments();
        test_vpn_dns_registry();
    }
}
