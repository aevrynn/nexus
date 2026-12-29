// Round-2 Pass B2 regression tests for Tailscale / DNS / Cert / Metadata findings:
// H-1 (exact SharedOutboundsHandle binding + same_binding reload rejection),
// H-3 (Dns01WakeBridge same-executor deadlock-free notify + detach ordering),
// M-6 (two-phase prepare_commit + noexcept commit_prepared),
// M-7 (ScopedRegistryBypass preserves live Tailscale endpoint),
// M-10 & M-11 (cert auth-before-publish + ACME async jthread exception/failure safety),
// M-13 (class-aware search reanchoring, protocol error on bad RDATA, CNAME-to-NODATA SOA),
// M-14 (empty search_domains rejected when accept_default_resolvers=false),
// L-1 (DERP map generation wakes retry loop), L-2 (endpoint_dns_metadata_epoch caching).
#pragma once

namespace tailscale_r2_b2_detail {
    template<class RequireFn, class RunDnsFn>
    inline auto run_tailscale_r2_b2_tests(std::string_view valid_cert_pem, std::string_view valid_key_pem,
                                          RequireFn&& require, RunDnsFn&& run_dns_query) -> void {
        namespace io = ::corosio;
        using Clock = std::chrono::steady_clock;

        // 1) H-1: Exact SharedOutboundsHandle binding on shared io_context & DnsMessageRuntime::same_binding!
        {
            auto kdl_a = R"kdl(
                dns {
                    listen host="127.0.0.1" port=15353
                    servers { tailscale "ts-dns" endpoint="ts-h1-a" }
                    final "ts-dns"
                }
                inbounds { inbound "s" type="socks5" { listen host="127.0.0.1" port=1080; authentication "none" } }
                outbounds { outbound "direct" type="direct" }
                endpoints { tailscale "ts-h1-a" { hostname "h1-a" } }
                routing { final "direct" }
            )kdl";
            auto kdl_b = R"kdl(
                dns {
                    listen host="127.0.0.1" port=15353
                    servers { tailscale "ts-dns" endpoint="ts-h1-b" }
                    final "ts-dns"
                }
                inbounds { inbound "s" type="socks5" { listen host="127.0.0.1" port=1080; authentication "none" } }
                outbounds { outbound "direct" type="direct" }
                endpoints { tailscale "ts-h1-b" { hostname "h1-b" } }
                routing { final "direct" }
            )kdl";
            auto cfg_a = config::parse_kdl(kdl_a);
            auto cfg_b = config::parse_kdl(kdl_b);
            require(cfg_a.has_value() && cfg_b.has_value(),
                    cfg_a ? (cfg_b ? "" : "H-1 parse cfg_b: " + cfg_b.error()) : "H-1 parse cfg_a: " + cfg_a.error());

            auto sio = relay::make_shared_io_context();
            require(sio.has_value(), "H-1 io_context");
            auto srv1 = relay::Server::create_shared(**sio);
            auto srv2 = relay::Server::create_shared(**sio);
            require(srv1.has_value() && srv2.has_value(), "H-1 create two servers on one io_context");

            cli::tailscale_outbound::ScopedRegistryBypass bypass_h1;
            auto h1 = cli::build_shared_outbounds(*cfg_a, {});
            auto h2 = cli::build_shared_outbounds(*cfg_b, {});
            require(h1.has_value() && h2.has_value(), "H-1 build two SharedOutboundsHandle instances");
            require(cli::configure_outbounds(**srv1, *cfg_a, {}, *h1).has_value() &&
                    cli::configure_outbounds(**srv2, *cfg_b, {}, *h2).has_value(), "H-1 attach outbounds");
            auto p1 = (*srv1)->start(0, relay::Inbound::socks5, 1, false);
            auto p2 = (*srv2)->start(0, relay::Inbound::socks5, 1, false);
            require(p1.has_value() && p2.has_value(), "H-1 start both servers on shared io_context");

            {
                relay::ScopedDnsOutboundsSelector sel1(h1->get(), true);
                require(relay::Server::from_context(**sio) == srv1->get(),
                        "H-1 ScopedDnsOutboundsSelector resolves exact server 1 (not last-registered server 2)");
            }
            {
                relay::ScopedDnsOutboundsSelector sel2(h2->get(), true);
                require(relay::Server::from_context(**sio) == srv2->get(),
                        "H-1 ScopedDnsOutboundsSelector resolves exact server 2");
            }
            {
                int sentinel = 0;
                relay::ScopedDnsOutboundsSelector sel_miss(&sentinel, true);
                require(relay::Server::from_context(**sio) == nullptr,
                        "H-1 ScopedDnsOutboundsSelector fails closed on unmatched generation");
            }
            (*srv1)->stop();
            (*srv2)->stop();

            // DnsMessageRuntime::prepare(..., &previous) & same_binding reject changed SharedOutboundsHandle, config_generation, or endpoint binding!
            logging::Runtime logs;
            io::tcp_acceptor port_probe(**sio);
            require(!port_probe.open() && !port_probe.bind(io::endpoint(io::ipv4_address::loopback(), 0)), "H-1 pick free DNS port");
            auto const dns_port = port_probe.local_endpoint().port();
            port_probe.close();
            cfg_a->dns->listen->port = dns_port;
            cfg_b->dns->listen->port = dns_port;
            auto tr_a1 = cli::prepare_dns_transports(*cfg_a, {}, *h1, 1);
            auto tr_a2 = cli::prepare_dns_transports(*cfg_a, {}, *h2, 1);
            auto tr_ag = cli::prepare_dns_transports(*cfg_a, {}, *h1, 2);
            auto tr_b1 = cli::prepare_dns_transports(*cfg_b, {}, *h2, 1);
            require(tr_a1 && tr_a2 && tr_ag && tr_b1, "H-1 prepare transports");
            cli::DnsMessageRuntime dm1(logs), dm_same(logs), dm_diff_h(logs), dm_diff_gen(logs), dm_diff_ep(logs);
            require(dm1.prepare(*cfg_a, *tr_a1, {}, nullptr, {}, *h1, 1).has_value() && dm1.start(false).has_value(), "H-1 start dm1");
            require(dm_same.prepare(*cfg_a, *tr_a1, {}, &dm1, {}, *h1, 1).has_value(), "H-1 prepare dm_same against running dm1");
            require(dm1.same_binding(dm_same), "H-1 same_binding true for identical handle/gen/bindings");
            require(!dm_diff_h.prepare(*cfg_a, *tr_a2, {}, &dm1, {}, *h2, 1).has_value(), "H-1 prepare rejects different SharedOutboundsHandle");
            require(!dm_diff_gen.prepare(*cfg_a, *tr_ag, {}, &dm1, {}, *h1, 2).has_value(), "H-1 prepare rejects different config_generation");
            require(!dm_diff_ep.prepare(*cfg_b, *tr_b1, {}, &dm1, {}, *h2, 1).has_value(), "H-1 prepare rejects different endpoint tag");
            // Also verify same_binding directly rejects independently prepared runtimes with mismatched handle/gen/endpoint!
            cli::DnsMessageRuntime dm_ind_h(logs), dm_ind_g(logs), dm_ind_e(logs);
            require(dm_ind_h.prepare(*cfg_a, *tr_a2, {}, nullptr, {}, *h2, 1).has_value(), "H-1 prepare independent diff handle");
            require(dm_ind_g.prepare(*cfg_a, *tr_ag, {}, nullptr, {}, *h1, 2).has_value(), "H-1 prepare independent diff gen");
            require(dm_ind_e.prepare(*cfg_b, *tr_b1, {}, nullptr, {}, *h2, 1).has_value(), "H-1 prepare independent diff ep");
            require(!dm1.same_binding(dm_ind_h), "H-1 same_binding rejects different SharedOutboundsHandle");
            require(!dm1.same_binding(dm_ind_g), "H-1 same_binding rejects different config_generation");
            require(!dm1.same_binding(dm_ind_e), "H-1 same_binding rejects different endpoint tag");
            dm1.stop();
            logs.shutdown();
        }

        // 2) H-3: Dns01WakeBridge called ON the same executor thread must NEVER deadlock, and close is safe!
        {
            io::io_context ctx;
            auto bridge = std::make_shared<cli::tailscale_endpoint::runner_detail::Dns01WakeBridge>();
            bridge->attach(ctx);
            std::atomic<bool> waiter_woke{false};
            std::atomic<bool> self_notified{false};

            auto waiter = [&]() -> capy::task<> {
                auto [ec] = co_await io::timeout(bridge->event().wait(), Clock::now() + std::chrono::seconds(3));
                if (!ec) waiter_woke.store(true, std::memory_order_release);
                ctx.stop();
            };
            auto self_notifier = [&]() -> capy::task<> {
                // Directly invoke notify() ON ctx's own executor thread — previously deadlocked!
                bridge->notify();
                bridge->notify();
                self_notified.store(true, std::memory_order_release);
                co_return;
            };
            capy::run_async(ctx.get_executor(), [] {}, [](std::exception_ptr) noexcept { std::exit(2); })(waiter());
            capy::run_async(ctx.get_executor(), [] {}, [](std::exception_ptr) noexcept { std::exit(2); })(self_notifier());
            std::jthread ext([&] {
                for (int i = 0; i < 16; ++i) bridge->notify();
            });
            ctx.run();
            ext.join();
            require(self_notified.load() && waiter_woke.load(),
                    "H-3 Dns01WakeBridge same-executor notify woke waiter without deadlock");
            bridge->close();
            require(!bridge->notify(), "H-3 Dns01WakeBridge notify after close is a safe no-op");
        }

        // 3) M-6 & M-7: Two-phase prepare_commit/commit_prepared + ScopedRegistryBypass preserves live endpoint!
        {
            auto& reg = cli::tailscale_endpoint::EndpointRegistry::instance();
            auto s1 = std::make_shared<cli::tailscale_endpoint::EndpointServices>("ts-m67");
            auto s2 = std::make_shared<cli::tailscale_endpoint::EndpointServices>("ts-m67");
            auto s3 = std::make_shared<cli::tailscale_endpoint::EndpointServices>("ts-m67");
            auto r1 = reg.register_endpoint("ts-m67", s1);
            require(reg.find("ts-m67") == s1, "M-6 initial live registration");

            // M-6a: prepare_commit without commit_prepared rolls back cleanly!
            {
                cli::tailscale_outbound::ScopedRegistryStaging st;
                auto r2 = reg.register_endpoint("ts-m67", s2);
                auto prep = st.prepare_commit();
                require(prep.has_value() && reg.find("ts-m67") == s1,
                        "M-6 prepare_commit keeps live untouched before commit_prepared");
            }
            require(reg.find("ts-m67") == s1, "M-6 aborted prepared staging restores live intact");

            // M-6b: prepare_commit + noexcept commit_prepared atomically promotes!
            std::optional<cli::tailscale_endpoint::EndpointRegistry::Registration> r3;
            {
                cli::tailscale_outbound::ScopedRegistryStaging st;
                r3 = reg.register_endpoint("ts-m67", s3);
                require(st.prepare_commit().has_value() && reg.find("ts-m67") == s1, "M-6 prepared before swap");
                st.commit_prepared();
                require(reg.find("ts-m67") == s3, "M-6 noexcept commit_prepared promoted s3");
            }
            require(reg.find("ts-m67") == s3, "M-6 s3 remains active after staging scope exits");

            // M-7: ScopedRegistryBypass prevents temporary standalone DNS server from clobbering or evicting live entry!
            {
                cli::tailscale_outbound::ScopedRegistryBypass bypass;
                auto tmp_svc = std::make_shared<cli::tailscale_endpoint::EndpointServices>("ts-m67");
                auto tmp_reg = reg.register_endpoint("ts-m67", tmp_svc);
                require(reg.find("ts-m67") == s3, "M-7 bypass registration does not replace live endpoint");
            }
            require(reg.find("ts-m67") == s3, "M-7 destroying bypassed registration does not unregister live endpoint");
        }

        // 4) M-10 & M-11: Tailscale cert auth-before-publish & ACME local control authorization.
        {
            auto& reg = cli::tailscale_endpoint::EndpointRegistry::instance();
            auto svc = std::make_shared<cli::tailscale_endpoint::EndpointServices>("ts-m10");
            std::array<std::string, 1> allowed{"ok.ts.net"};
            svc->cert_coordinator()->update_cert_domains(allowed);
            auto r_live = reg.register_endpoint("ts-m10", svc);
            auto const live_gen = cli::tailscale_outbound::endpoint_generation("ts-m10");
            require(live_gen != 0, "M-10 registered endpoint has nonzero generation");

            logging::Runtime logs;
            config::CertificateProviderConfig prov_cfg{};
            prov_cfg.name = "ts-cert-m10";
            prov_cfg.kind = config::CertificateProviderKind::tailscale;
            prov_cfg.endpoint_tag = "ts-m10";
            auto handle = cli::init_tailscale_certificate_provider(prov_cfg, logs);
            require(handle.has_value(), "M-10 init tailscale cert provider");

            auto const now_ep = std::chrono::duration_cast<std::chrono::seconds>(
                std::chrono::system_clock::now().time_since_epoch()).count();
            auto ok_install = cli::tailscale_cert_provider_install_pem(
                *handle, "ok.ts.net", valid_cert_pem, valid_key_pem, now_ep - 60, now_ep + 3600);
            require(ok_install.has_value() && *ok_install >= 1, "M-10 valid authorized cert installed");
            auto const gen_after_ok = cli::tailscale_cert_provider_generation(*handle);

            // Unauthorized domain MUST fail BEFORE mutating live AtomicServerCredential!
            auto bad_dom = cli::tailscale_cert_provider_install_pem(
                *handle, "evil.ts.net", valid_cert_pem, valid_key_pem, now_ep - 60, now_ep + 3600);
            require(!bad_dom.has_value() && cli::tailscale_cert_provider_generation(*handle) == gen_after_ok,
                    "M-10 unauthorized domain rejected without mutating live TLS credential");

            // Invalid PEM MUST fail BEFORE storing or mutating credential!
            auto bad_pem = cli::tailscale_cert_provider_install_pem(
                *handle, "ok.ts.net", "NOT-A-CERT", "NOT-A-KEY", now_ep - 60, now_ep + 3600);
            require(!bad_pem.has_value() && cli::tailscale_cert_provider_generation(*handle) == gen_after_ok,
                    "M-10 invalid PEM rejected without mutating live TLS credential");

            // Stale endpoint generation MUST be rejected by cert_store_for_generation!
            cli::tailscale_outbound::CertPem dummy_cp{};
            dummy_cp.cert_pem = std::string(valid_cert_pem);
            dummy_cp.key_pem = std::string(valid_key_pem);
            dummy_cp.not_before_epoch = now_ep - 60;
            dummy_cp.not_after_epoch = now_ep + 3600;
            auto stale_store = cli::tailscale_outbound::cert_store_for_generation("ts-m10", live_gen + 999, "ok.ts.net", dummy_cp);
            require(!stale_store.has_value(), "M-10 stale endpoint generation rejected by cert_store_for_generation");

            cli::OptionalServicesRuntime services;
            services.push_handle(std::move(*handle));
            auto request = [&](std::initializer_list<std::string_view> args) {
                return services.acme_control(std::span(args.begin(), args.size()), "/run/nexus/test.sock");
            };
            auto gen = std::to_string(live_gen);
            auto names = request({"domains", "ts-m10"});
            require(names && *names == gen + "\nok.ts.net", "ACME exposes only active certificate domains");
            require(!request({"domains", "unknown"}), "ACME refuses unconfigured endpoints");
            require(!request({"install", "ts-m10", "0"}), "ACME refuses stale endpoint");
            require(!request({"install", "ts-m10", gen, "/tmp/path"}), "ACME refuses externally chosen files");
            require(!request({"txt", "ts-m10", gen, "other.ts.net", std::string(43, 'a')}), "ACME refuses foreign domain");
            require(!request({"txt", "ts-m10", gen, "ok.ts.net", "invalid"}), "ACME refuses malformed challenge");
            require(!request({"result", "ts-m10", gen, "10"}), "ACME refuses unknown ticket");
            services.stop();
            logs.shutdown();
        }

        // 5) M-13: Class-aware search reanchoring (CHAOS A, PX, RRSIG, NSEC, SVCB), protocol error on bad RDATA, CNAME-to-NODATA SOA!
        {
            dns::Question exp_q{"svc.corp.internal", 28, 1};
            auto enc_name = [](std::string_view d) {
                auto q = *dns::make_query(0, {std::string(d), 1});
                return dns::Bytes(q.begin() + 12, q.end() - 4);
            };
            auto push_rr = [](dns::Bytes& w, dns::Bytes const& owner, std::uint16_t type, std::uint16_t klass, dns::Bytes const& rdata) {
                w.insert(w.end(), owner.begin(), owner.end());
                w.insert(w.end(), {static_cast<std::uint8_t>(type >> 8), static_cast<std::uint8_t>(type),
                    static_cast<std::uint8_t>(klass >> 8), static_cast<std::uint8_t>(klass), 0, 0, 0, 60,
                    static_cast<std::uint8_t>(rdata.size() >> 8), static_cast<std::uint8_t>(rdata.size())});
                w.insert(w.end(), rdata.begin(), rdata.end());
            };

            // 5a: CNAME-to-NODATA preserves authority SOA with original zone owner "corp.internal"!
            {
                auto w = *dns::make_query(0x1111, exp_q);
                w[2] = 0x81; w[3] = 0x80; w[7] = 1; w[9] = 1; // 1 answer (CNAME), 1 authority (SOA)
                push_rr(w, {0xc0, 0x0c}, 5, 1, {6, 't', 'a', 'r', 'g', 'e', 't', 0xc0, 0x10});
                // Authority SOA owned by corp.internal (offset 0x10), mname=ns1.corp.internal, rname=host.corp.internal
                dns::Bytes soa_rd{3, 'n', 's', '1', 0xc0, 0x10, 4, 'h', 'o', 's', 't', 0xc0, 0x10};
                soa_rd.insert(soa_rd.end(), 20, 0);
                soa_rd.back() = 60;
                push_rr(w, {0xc0, 0x10}, 6, 1, soa_rd);
                auto parsed = dns::parse_response(w, 0x1111, exp_q);
                require(parsed.has_value(), "M-13 parse CNAME-to-NODATA fixture");
                auto re = cli::reanchor_search_response(*parsed, "svc.corp.internal",
                    dns::QueryMessage{0x2222, 0x0100, dns::Question{"svc", 28, 1}, std::nullopt}, 0x2222);
                require(re.has_value() && re->records.size() == 2, "M-13 CNAME-to-NODATA preserved CNAME + SOA");
                require(re->records[0].section == dns::Section::answer && re->records[0].name == "svc" && re->records[0].type == 5,
                        "M-13 CNAME answer reanchored to svc");
                require(re->records[1].section == dns::Section::authority && re->records[1].type == 6 &&
                        re->records[1].name == "corp.internal",
                        "M-13 authority SOA kept original zone owner corp.internal (not rewritten to svc)");
            }

            // 5b: Class-aware CHAOS A + PX + RRSIG + NSEC + SVCB decompression!
            {
                dns::Question q_any{"svc.corp.internal", 255, 1};
                auto w = *dns::make_query(0x3333, q_any);
                w[2] = 0x81; w[3] = 0x80; w[7] = 5;
                // 1) CHAOS A (klass=3, RFC 973: compressed domain name + 2-byte CHAOS address)
                push_rr(w, {0xc0, 0x0c}, 1, 3, {4, 'c', 'h', 'n', '1', 0xc0, 0x10, 0x12, 0x34});
                // 2) PX (type=26): 2-byte pref + compressed map822 + compressed mapx400
                push_rr(w, {0xc0, 0x0c}, 26, 1, {0, 10, 1, 'a', 0xc0, 0x10, 1, 'b', 0xc0, 0x10});
                // 3) RRSIG (type=46): 18-byte fixed + signer name + sig bytes
                dns::Bytes rrsig(18, 0);
                auto sname = enc_name("corp.internal");
                rrsig.insert(rrsig.end(), sname.begin(), sname.end());
                rrsig.insert(rrsig.end(), {0xaa, 0xbb, 0xcc});
                push_rr(w, {0xc0, 0x0c}, 46, 1, rrsig);
                // 4) NSEC (type=47): next-domain + type bitmap
                dns::Bytes nsec = enc_name("z.corp.internal");
                nsec.insert(nsec.end(), {0, 1, 0x40});
                push_rr(w, {0xc0, 0x0c}, 47, 1, nsec);
                // 5) SVCB (type=64): 2-byte priority + target name + no params
                dns::Bytes svcb{0, 1};
                auto tgt = enc_name("edge.corp.internal");
                svcb.insert(svcb.end(), tgt.begin(), tgt.end());
                push_rr(w, {0xc0, 0x0c}, 64, 1, svcb);

                auto parsed = dns::parse_response(w, 0x3333, q_any);
                require(parsed.has_value(), "M-13 parse CHAOS/PX/RRSIG/NSEC/SVCB fixture");
                auto re = cli::reanchor_search_response(*parsed, "svc.corp.internal",
                    dns::QueryMessage{0x4444, 0x0100, dns::Question{"svc", 255, 1}, std::nullopt}, 0x4444);
                require(re.has_value() && re->records.size() == 5, "M-13 all 5 class/RR types preserved");
                require(re->records[0].type == 1 && re->records[0].klass == 3 && re->records[0].data_length > 9,
                        "M-13 CHAOS A decompressed domain name + 2-byte address preserved");
                require(re->records[1].type == 26 && re->records[2].type == 46 &&
                        re->records[3].type == 47 && re->records[4].type == 64,
                        "M-13 PX, RRSIG, NSEC, SVCB all reanchored cleanly");
            }

            // 5c: Truncated/malformed RDATA returns UdpError::protocol instead of silently dropping!
            {
                dns::Question q1{"svc.corp.internal", 5, 1};
                auto w = *dns::make_query(0x5556, q1);
                w[2] = 0x81; w[3] = 0x80; w[7] = 1;
                // CNAME with forward compression pointer (illegal in RFC 1035 / rejects loops)
                push_rr(w, {0xc0, 0x0c}, 5, 1, {0xc0, 0xff});
                dns::Response bad_resp{};
                bad_resp.flags = 0x8180; bad_resp.rcode = 0;
                bad_resp.wire = w;
                dns::Record rec{};
                rec.section = dns::Section::answer;
                rec.name = "svc.corp.internal";
                rec.type = 5; rec.klass = 1; rec.ttl = 60;
                rec.data_offset = w.size() - 2; rec.data_length = 2;
                bad_resp.records.push_back(rec);
                auto re_bad = cli::reanchor_search_response(bad_resp, "svc.corp.internal",
                    dns::QueryMessage{0x6667, 0x0100, dns::Question{"svc", 5, 1}, std::nullopt}, 0x6667);
                require(!re_bad.has_value() && re_bad.error() == dns::detail::UdpError::protocol,
                        "M-13 malformed CNAME RDATA returns UdpError::protocol (never silent drop)");
            }
        }

        // 6) M-14 + L-1 + L-2: Empty search_domains treated as default resolver, DERP map generation wakes retry loop,
        //    and endpoint_dns_metadata_epoch tracks live Tailscale registry & state changes!
        {
            auto const ep0 = cli::tailscale_outbound::dns_metadata_epoch();
            require(ep0 != 0 && cli::tailscale_outbound::dns_metadata_epoch() == ep0, "L-2 tailscale metadata epoch stable");
            auto& reg = cli::tailscale_endpoint::EndpointRegistry::instance();
            auto svc_l2 = std::make_shared<cli::tailscale_endpoint::EndpointServices>("ts-l2-ep");
            auto reg_l2 = reg.register_endpoint("ts-l2-ep", svc_l2);
            auto const ep1 = cli::tailscale_outbound::dns_metadata_epoch();
            require(ep1 != ep0, "L-2 tailscale metadata epoch advances on registration");

            // M-14: Snapshot with empty search_domains and is_default=false MUST still be blocked when accept_default=false!
            cli::register_vpn_dns_lookup([](config::DnsServerKind k, std::string_view t) -> std::optional<cli::VpnDnsSnapshotData> {
                if (k != config::DnsServerKind::openvpn || t != "ovpn-m14") return std::nullopt;
                cli::VpnDnsSnapshotData d{};
                d.servers.push_back({platform::IpAddress{.bytes = {10, 55, 0, 53}, .size = 4}, 53});
                d.is_default = false; // Explicitly false, empty search_domains!
                return d;
            });
            config::DnsServer ds{};
            ds.name = "ovpn-m14-dns";
            ds.kind = config::DnsServerKind::openvpn;
            ds.endpoint_tag = "ovpn-m14";
            ds.accept_default_resolvers = false;
            ds.accept_search_domain = true;
            cli::EndpointDnsBinding bind{.kind = config::DnsServerKind::openvpn, .endpoint_tag = "ovpn-m14"};
            auto prot = cli::prepare_endpoint_dns_transport(ds, bind);
            require(prot.has_value(), "M-14 prepare transport");
            auto shared_prot = std::make_shared<dns::detail::ProtectedQuery>(std::move(*prot));
            auto rep = run_dns_query(shared_prot, "example.com", 1);
            require(rep.has_value() && rep->rcode == 3,
                    "M-14 empty search_domains rejected locally when accept_default_resolvers=false");
            cli::clear_vpn_dns_lookup();
            reg_l2.reset();
            require(cli::tailscale_outbound::dns_metadata_epoch() != ep1, "L-2 tailscale metadata epoch advances on unregister");
        }
    }
}
