// Round-2 Pass B2 regression tests for MASQUE reload consistency (M-4) & L3 detour validation (M-5).
#pragma once

namespace masque_r2_b2_detail {
    template<class Require>
    auto packet_device_rollback(Require require) -> void {
        namespace h3 = relay::http3_datagrams;
        struct FakeDevice {
            std::uint8_t& attached;
            auto open(h3::Network const& network) -> bool {
                auto host = network.addresses.front().address.bytes[3];
                if (host == 2) return false;
                attached = host;
                return true;
            }
            auto close() noexcept -> void { attached = 0; }
            auto healthy() const noexcept -> bool { return true; }
            auto read(std::span<std::uint8_t>) noexcept -> std::optional<std::size_t> { return 0; }
            auto write(h3::Bytes) noexcept -> h3::Write { return h3::Write::sent; }
            auto device_name() const -> std::string { return {}; }
            auto set_wake(void (*)(void*) noexcept, void*) noexcept -> void {}
        };
        std::uint8_t attached = 0;
        auto device = pro::make_proxy<h3::DeviceFacade, FakeDevice>(attached);
        h3::PacketPort port(&device, {}, {}, 1, NX_IP_SERVER);
        nx_ip_prefix address{.address = {.family = 4, .bytes = {10, 99, 0, 1}}, .prefix = 24};
        nx_ip_network network{.revision = 1, .mtu = 1280, .addresses = &address, .address_count = 1};
        auto publish = [&] { return port.api()->publish(port.api()->context, 1, &network); };
        require(publish() == 0 && attached == 1, "attach original packet device");
        ++network.revision;
        address.address.bytes[3] = 2;
        require(publish() < 0 && attached == 1 && port.network.revision == 1 && !port.failed,
                "failed device attachment restores the previous revision");
        address.address.bytes[3] = 3;
        require(publish() == 0 && attached == 3 && port.network.revision == 2,
                "retry failed packet device revision");
        ++network.revision;
        network.flags = NX_IP_WITHDRAWN;
        require(publish() == 0 && !attached && port.network.withdrawn, "withdraw packet device lease");
    }

    template<class EnvT, class RequireFn>
    inline auto run_masque_r2_b2_tests(EnvT const& env, RequireFn&& require) -> void {
        // Write two secret files so we can test secret rotation detection.
        auto secret_path = env.dir / "m4-hop.key";
        {
            std::ofstream out(secret_path, std::ios::binary | std::ios::trunc);
            out << "hop-secret-v1";
        }
        std::filesystem::permissions(secret_path, std::filesystem::perms::owner_read | std::filesystem::perms::owner_write);
        auto base_kdl = std::format(R"kdl(
            inbounds {{
                inbound "socks" type="socks5" {{ listen host="127.0.0.1" port=1080; authentication "none" }}
            }}
            outbounds {{
                outbound "direct" type="direct"
                outbound "hop-trojan" type="trojan" {{
                    server host="127.0.0.1" port=4430
                    authentication {{ password-file "{0}" }}
                    tls {{ server-name "hop.example"; ca-file "{1}"; verify #true }}
                }}
                outbound "unrelated" type="trojan" {{
                    server host="127.0.0.1" port=4431
                    authentication {{ password-file "{0}" }}
                    tls {{ server-name "other.example"; ca-file "{1}"; verify #true }}
                }}
            }}
            endpoints {{
                masque-server "msrv" {{
                    listen host="127.0.0.1" port=18443
                    address "10.99.0.1/24"
                    client-address "10.99.0.0/29"
                    tls {{ certificate-file "{1}"; private-key-file "{2}" }}
                    authentication bearer-file="{3}"
                }}
                masque-client "mcli-sys" {{
                    system #true
                    interface-name "msq-r2"
                    server host="127.0.0.1" port=18443
                    authority "masque.test"
                    detour "hop-trojan"
                    tls {{ server-name "localhost"; ca-file "{1}" }}
                    authentication bearer-file="{3}"
                }}
                masque-client "mcli-user" {{
                    system #false
                    server host="127.0.0.1" port=18443
                    authority "masque.test"
                    tls {{ server-name "localhost"; ca-file "{1}" }}
                    authentication bearer-file="{3}"
                }}
            }}
            routing {{
                rules {{
                    - action="route" to="unrelated" {{ domain-suffix "unused.test" }}
                }}
                final "direct"
            }}
        )kdl", secret_path.string(), env.cert_file, env.key_file, env.bearer_file);

        auto base_cfg = config::parse_kdl(base_kdl);
        require(base_cfg.has_value(), base_cfg ? "" : "M-4 parse base_kdl: " + base_cfg.error());

        // Identical config -> compatible.
        require(cli::system_endpoints_reload_compatible(*base_cfg, *base_cfg),
                "M-4 identical MASQUE config is reload-compatible");

        // Unrelated outbound change -> still compatible.
        auto cand_unrelated = *base_cfg;
        cand_unrelated.tcp_proxy_outbounds[1].config.port = 9999;
        require(cli::system_endpoints_reload_compatible(*base_cfg, cand_unrelated),
                "M-4 unrelated outbound mutation stays reload-compatible");

        // Non-system masque_client change -> still compatible (regular reloadable outbound).
        auto cand_user = *base_cfg;
        std::get<config::Http3ClientEndpoint>(cand_user.endpoints[2].config).port = 18444;
        require(cli::system_endpoints_reload_compatible(*base_cfg, cand_user),
                "M-4 non-system masque_client change stays reload-compatible");

        // Running masque_server modified -> MUST reject (restart_required)!
        auto cand_srv_mod = *base_cfg;
        std::get<config::Http3ServerEndpoint>(cand_srv_mod.endpoints[0].config).listen_port = 18445;
        require(!cli::system_endpoints_reload_compatible(*base_cfg, cand_srv_mod),
                "M-4 masque_server modification rejects reload");

        // Running masque_server removed -> MUST reject!
        auto cand_srv_rm = *base_cfg;
        cand_srv_rm.endpoints.erase(cand_srv_rm.endpoints.begin());
        require(!cli::system_endpoints_reload_compatible(*base_cfg, cand_srv_rm),
                "M-4 masque_server removal rejects reload");

        // System masque_client modified -> MUST reject!
        auto cand_sys_mod = *base_cfg;
        auto& block = std::get<config::Http3ClientEndpoint>(cand_sys_mod.endpoints[1].config).application.structured_options;
        auto options = block.encode().value();
        auto authority = options.find("masque.test");
        require(authority != std::string::npos, "system endpoint retained authority in structured options");
        options.replace(authority, std::string_view("masque.test").size(), "changed.test");
        block = config::PluginSpec::parse_options(options).value();
        require(!cli::system_endpoints_reload_compatible(*base_cfg, cand_sys_mod),
                "M-4 system masque_client modification rejects reload");

        // Lower-hop detour outbound modified -> MUST reject!
        auto cand_hop_mod = *base_cfg;
        cand_hop_mod.tcp_proxy_outbounds[0].config.port = 4439;
        require(!cli::system_endpoints_reload_compatible(*base_cfg, cand_hop_mod),
                "M-4 lower-hop detour outbound modification rejects reload");

        // Secret file rotation on lower-hop detour -> system_endpoint_secrets_fingerprint changes!
        auto fp1 = cli::system_endpoint_secrets_fingerprint(*base_cfg);
        require(fp1.has_value(), "M-4 initial system_endpoint_secrets_fingerprint");
        {
            std::ofstream out(secret_path, std::ios::binary | std::ios::trunc);
            out << "hop-secret-v2";
        }
        auto fp2 = cli::system_endpoint_secrets_fingerprint(*base_cfg);
        require(fp2.has_value() && *fp1 != *fp2,
                "M-4 rotating lower-hop detour secret changes system_endpoint_secrets_fingerprint");

        // M-5: tun_enabled::Runtime::configure_endpoint rejects unsupported L3 lower-hop detours!
        auto check_l3_reject = [&](std::string_view ep_decl, std::string_view label, std::string_view extra_outbounds = {}) {
            auto wg_key = env.dir / "m5-wg.key";
            {
                std::ofstream out(wg_key, std::ios::binary | std::ios::trunc);
                out << "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
            }
            auto kdl = std::format(R"kdl(
                inbounds {{ inbound "socks" type="socks5" {{ listen host="127.0.0.1" port=1080; authentication "none" }} }}
                outbounds {{ outbound "direct" type="direct"; {3} }}
                endpoints {{
                    {0}
                    masque-client "mcli-bad" {{
                        system #true
                        interface-name "msq-bad"
                        server host="127.0.0.1" port=18443
                        authority "masque.test"
                        detour "bad-hop"
                        tls {{ server-name "localhost"; ca-file "{1}" }}
                        authentication bearer-file="{2}"
                    }}
                }}
                routing {{ final "direct" }}
            )kdl", ep_decl, env.cert_file, env.bearer_file, extra_outbounds);
            auto parsed = config::parse_kdl(kdl);
            require(parsed.has_value(), parsed ? "" : std::string(label) + ": " + parsed.error());
            cli::tun_enabled::Runtime tun_rt;
            auto res = tun_rt.configure_endpoint(parsed->endpoints.back(), *parsed);
            require(!res.has_value(), std::string("M-5 must reject ") + std::string(label));
        };

        auto wg_key = env.dir / "m5-wg.key";
        {
            std::ofstream out(wg_key, std::ios::binary | std::ios::trunc);
            out << "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
        }
        check_l3_reject(std::format(R"kdl(
            wireguard "bad-hop" {{
                interface-name "wg-m5"
                server host="127.0.0.1" port=51820
                private-key-file "{0}"
                peer-public-key-file "{0}"
            }}
        )kdl", wg_key.string()), "wireguard detour");

        check_l3_reject(std::format(R"kdl(
            masque-client "bad-hop" {{
                server host="127.0.0.1" port=18443
                authority "masque.test"
                tls {{ server-name "localhost"; ca-file "{0}" }}
                authentication bearer-file="{1}"
            }}
        )kdl", env.cert_file, env.bearer_file), "masque_client detour");

        check_l3_reject(R"kdl(
            tailscale "bad-hop" {
                hostname "m5-ts"
            }
        )kdl", "tailscale detour");

        check_l3_reject(std::format(R"kdl(
            openconnect "bad-hop" {{
                server host="127.0.0.1" port=18443
                detour "hop-s"
                tls {{ server-name "localhost"; ca-file "{0}" }}
                authentication cookie-file="{1}"
            }}
        )kdl", env.cert_file, env.bearer_file), "chained openconnect detour", R"kdl(socks5 "hop-s" { server "127.0.0.1:1089"; })kdl");
    }
}
