// Round-2 Pass B2 regression tests for:
// H-4 (pure unique_ptr single ownership + zero-alloc UndrainedNode retention),
// M-12 (exclude synthetic loopback DNS placeholders from policy metadata + honor dns_disabled in TUN UDP).
#pragma once

namespace f3_reload_r2_b2_detail {
    template<class CheckFn>
    inline auto run_f3_reload_r2_b2_tests(CheckFn&& check) -> void {
        // 1) H-4a: TcpGeneration owns SharedDnsGeneration before Listeners so reverse destruction cleans up without shared_ptr!
        {
            auto srv = relay::Server::create();
            check(srv.has_value(), "H-4a create relay server");
            if (srv) {
                cli::run_detail::TcpGeneration gen;
                gen.dns = std::make_unique<relay::SharedDnsGeneration>(1, 1, 0);
                check((*srv)->bind_shared_dns(*gen.dns, 0, 0).has_value(), "H-4a bind shared dns");
                gen.dns->seal();
                config::InboundConfig in_cfg{};
                in_cfg.type = config::Inbound::socks5;
                in_cfg.port = 0;
                gen.listeners.push_back(cli::run_detail::make_listener(std::move(*srv), in_cfg));
                check(gen.dns != nullptr && gen.listeners.size() == 1 && gen.listeners[0].server != nullptr,
                      "H-4a TcpGeneration holds unique_ptr owners in reverse-destruction order");
            }
        }

        // 2) H-4b: ShadowsocksUdpRuntime pre-allocates retention_slot_ and takes unique_ptr owners with zero allocation!
        {
            auto sio = relay::make_shared_io_context();
            check(sio.has_value(), "H-4b create shared io_context");
            if (sio) {
                auto shared_io = std::move(*sio);
                auto dns_gen = std::make_unique<relay::SharedDnsGeneration>(2, 2, 0);
                auto srv = relay::Server::create_shared(*shared_io);
                check(srv.has_value(), "H-4b create shared server");
                if (srv) {
                    check((*srv)->bind_shared_dns(*dns_gen, 0, 0).has_value(), "H-4b bind server dns");
                    dns_gen->seal();
                    config::InboundConfig in_cfg{};
                    in_cfg.type = config::Inbound::socks5;
                    in_cfg.port = 0;
                    std::vector<cli::run_detail::Listener> listeners;
                    listeners.push_back(cli::run_detail::make_listener(std::move(*srv), in_cfg));

                    auto udp = std::make_unique<cli::ShadowsocksUdpRuntime>();
                    check(udp->prepare_retention_slot(listeners.size()), "H-4b prepare_retention_slot succeeds");
                    udp->retain_dns_owner(std::move(dns_gen));
                    udp->retain_server_owner(std::move(listeners[0].server));
                    check(!dns_gen && !listeners[0].server,
                          "H-4b unique_ptr owners transfer cleanly with noexcept move");
                    check(udp->stop(), "H-4b drained udp stops cleanly");
                    udp.reset();
                    check(!cli::ShadowsocksUdpRuntime::has_retained_shared_context(shared_io.get()),
                          "H-4b drained udp releases retained owners without holding shared_io");
                }
            }
        }

        // 3) M-12a: StackDnsContextScratch skips synthetic_placeholder (127.0.0.1:53) while retaining real upstreams!
        {
            relay::DnsRouting rt{};
            relay::DnsServer synth{};
            synth.name = "ts-dns";
            synth.address = {127, 0, 0, 1};
            synth.port = 53;
            synth.synthetic_placeholder = true;
            rt.servers.push_back(synth);

            relay::DnsServer real_srv{};
            real_srv.name = "quad9";
            real_srv.address = {9, 9, 9, 9};
            real_srv.port = 53;
            real_srv.synthetic_placeholder = false;
            rt.servers.push_back(real_srv);

            relay::StackDnsContextScratch scratch;
            policy::DnsContext dns_ctx{};
            scratch.populate(dns_ctx, rt, nullptr);
            bool saw_loopback = false, saw_quad9 = false;
            if (dns_ctx.dns_server_addresses) {
                for (auto const& item : *dns_ctx.dns_server_addresses) {
                    if (item.address.size == 4 && item.address.bytes[0] == 127 && item.address.bytes[3] == 1) saw_loopback = true;
                    if (item.address.size == 4 && item.address.bytes[0] == 9 && item.address.bytes[3] == 9) saw_quad9 = true;
                }
            }
            check(!saw_loopback && saw_quad9,
                  "M-12a StackDnsContextScratch excludes synthetic loopback placeholder and retains real server");
        }

        // 4) M-12b: build_relay_dns_routing marks endpoint DNS servers as synthetic_placeholder so 127.0.0.1 never leaks!
        {
            auto cfg = config::parse_kdl(R"kdl(
                schema-version 1
                role "client"
                dns {
                    servers {
                        tailscale "ts-dns" endpoint="ts0"
                        udp "real-dns" host="8.8.8.8" port=53
                    }
                    final "real-dns"
                }
                inbounds { inbound "s" type="socks5" { listen host="127.0.0.1" port=1080; authentication "none" } }
                outbounds { outbound "direct" type="direct" }
                endpoints { tailscale "ts0" { hostname "m12-node" } }
                routing { final "direct" }
            )kdl");
            check(cfg.has_value(), "M-12b parse config");
            if (cfg) {
                auto dns_rt = cli::build_relay_dns_routing(*cfg->dns, {});
                check(dns_rt.servers.size() == 2 && dns_rt.servers[0].synthetic_placeholder &&
                      !dns_rt.servers[1].synthetic_placeholder,
                      "M-12b endpoint DNS transport marked synthetic_placeholder=true, real UDP=false");
                relay::StackDnsContextScratch scratch;
                policy::DnsContext dns_ctx{};
                scratch.populate(dns_ctx, dns_rt, nullptr);
                bool has_loopback = dns_ctx.dns_server_addresses && std::ranges::any_of(*dns_ctx.dns_server_addresses, [](auto const& item) {
                    return item.address.size == 4 && item.address.bytes[0] == 127 && item.address.bytes[3] == 1;
                });
                bool has_8888 = dns_ctx.dns_server_addresses && std::ranges::any_of(*dns_ctx.dns_server_addresses, [](auto const& item) {
                    return item.address.size == 4 && item.address.bytes[0] == 8 && item.address.bytes[3] == 8;
                });
                check(!has_loopback && has_8888, "M-12b build_relay_dns_routing hides 127.0.0.1 placeholder from dns_server_addresses");
            }
        }

        // 5) R3 H-1: Unarmed RetiredTcpGeneration destructor leaves finalized UDP & VPN DNS generation untouched; armed retires them!
        {
            constexpr std::uint64_t kUnarmedGen = 91001;
            constexpr std::uint64_t kArmedGen = 91002;
            (void)relay::endpoints::publish_vpn_dns(relay::endpoints::VpnDnsKind::openvpn, "h1-unarmed", {"10.11.0.53:53"}, {}, false, kUnarmedGen);
            (void)relay::endpoints::publish_vpn_dns(relay::endpoints::VpnDnsKind::openvpn, "h1-armed", {"10.12.0.53:53"}, {}, false, kArmedGen);
            bool unarmed_finalized = false;
            {
                cli::run_detail::RetiredTcpGeneration ret{};
                check(!ret.armed, "R3 H-1 RetiredTcpGeneration defaults to armed=false");
                ret.vpn_dns_generation = kUnarmedGen;
                ret.manage_udp = [&](bool finalize, std::unique_ptr<relay::SharedDnsGeneration>&, std::vector<cli::run_detail::Listener>&) {
                    if (finalize) unarmed_finalized = true;
                    return true;
                };
            }
            check(!unarmed_finalized && cli::lookup_vpn_dns(config::DnsServerKind::openvpn, "h1-unarmed", kUnarmedGen).has_value(),
                  "R3 H-1 unarmed RetiredTcpGeneration destructor preserves UDP & VPN DNS snapshot");
            bool armed_finalized = false;
            {
                cli::run_detail::RetiredTcpGeneration ret{};
                ret.armed = true;
                ret.vpn_dns_generation = kArmedGen;
                ret.manage_udp = [&](bool finalize, std::unique_ptr<relay::SharedDnsGeneration>&, std::vector<cli::run_detail::Listener>&) {
                    if (finalize) armed_finalized = true;
                    return true;
                };
            }
            check(armed_finalized && !cli::lookup_vpn_dns(config::DnsServerKind::openvpn, "h1-armed", kArmedGen).has_value(),
                  "R3 H-1 armed RetiredTcpGeneration destructor finalizes UDP & retires VPN DNS snapshot");
            cli::retire_vpn_dns_generation(kUnarmedGen);
        }

        // 6) R3 H-2: prepare_dns_transport_snapshot rebuilds whenever SharedOutboundsHandle or config_generation changes!
        {
            auto cfg = config::parse_kdl(R"kdl(
                schema-version 1
                role "client"
                dns { servers { udp "d" host="127.0.0.1" port=53 detour="g"; }; final "d"; }
                inbounds { socks5 "s" { listen "127.0.0.1:1080"; authentication "none"; } }
                outbounds { direct "direct"; selector "g" { member "direct"; selected "direct"; } }
                routing { final "direct"; }
            )kdl");
            check(cfg.has_value(), "R3 H-2 parse config");
            if (cfg) {
                auto ob1 = cli::build_shared_outbounds(*cfg, {}, nullptr, 101);
                auto ob2 = cli::build_shared_outbounds(*cfg, {}, nullptr, 102);
                check(ob1 && ob2 && cli::outbounds_config_generation(*ob1) == 101 && cli::outbounds_config_generation(*ob2) == 102,
                      "R3 H-2 outbounds_config_generation tracks SharedOutbounds instance");
                if (ob1 && ob2) {
                    auto s1 = cli::prepare_dns_transport_snapshot(*cfg, 1, {}, false, *ob1, 101);
                    check(s1.has_value() && *s1 != nullptr, "R3 H-2 initial DNS transport snapshot");
                    if (s1 && *s1) {
                        auto s_same = cli::prepare_dns_transport_snapshot(*cfg, 2, *s1, false, *ob1, 101);
                        check(s_same && *s_same == *s1, "R3 H-2 matching SharedOutbounds & config_generation reuses snapshot");
                        auto s_new_ob = cli::prepare_dns_transport_snapshot(*cfg, 3, *s1, false, *ob2, 102);
                        check(s_new_ob && *s_new_ob && *s_new_ob != *s1,
                              "R3 H-2 new SharedOutbounds/config_generation forces DNS transport rebuild");
                    }
                }
            }
        }
    }
}
