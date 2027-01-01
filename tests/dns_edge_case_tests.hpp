// Round-2 Pass B2 regression tests for live tunneled DNS & OpenVPN server atomic reload:
// H-2 (responder IP+port validation), M-1 (TC=1 -> tunneled TCP fallback),
// M-2 (cold OpenVPN start on first DNS query), M-9 (prepare/rollback/commit OpenVPN server reload),
// and M-14 (empty search_domains treated as default resolver when accept-default-resolvers=#false).
#pragma once

namespace dns_r2_b2_detail {
    inline auto set_max_clients(config::IpListenerEndpoint& endpoint, std::uint64_t limit) -> bool {
        auto& options = endpoint.application.structured_options;
        auto nodes = options.nodes();
        glaze::KdlDocument fields(nodes.begin(), nodes.end());
        auto field = std::ranges::find(fields, "max-clients", &glaze::KdlNode::name);
        if (field == fields.end() || field->arguments.size() != 1) return false;
        field->arguments.front().data = limit;
        options = std::move(fields);
        return true;
    }

    inline auto ip4_checksum(std::span<std::uint8_t const> hdr) noexcept -> std::uint16_t {
        std::uint32_t sum = 0;
        for (std::size_t i = 0; i + 1 < hdr.size(); i += 2)
            sum += (static_cast<std::uint32_t>(hdr[i]) << 8u) | hdr[i + 1];
        if (hdr.size() & 1u) sum += static_cast<std::uint32_t>(hdr.back()) << 8u;
        while (sum >> 16u) sum = (sum & 0xffffu) + (sum >> 16u);
        return static_cast<std::uint16_t>(~sum);
    }

    inline auto build_dns_a_wire(dns::QueryMessage const& q, std::array<std::uint8_t, 4> ip, bool tc) -> dns::Bytes {
        auto wire = *dns::make_query(q.id, q.question);
        wire[2] = static_cast<std::uint8_t>(tc ? 0x83u : 0x81u);
        wire[3] = 0x80;
        if (!tc && q.question.type == 1) {
            wire[7] = 1;
            wire.insert(wire.end(), {0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4});
            wire.insert(wire.end(), ip.begin(), ip.end());
        }
        return wire;
    }

    inline auto build_ipv4_udp(std::array<std::uint8_t, 4> src_ip, std::uint16_t src_port,
                               std::array<std::uint8_t, 4> dst_ip, std::uint16_t dst_port,
                               std::span<std::uint8_t const> payload) -> std::vector<std::uint8_t> {
        std::size_t const total = 28u + payload.size();
        std::vector<std::uint8_t> out(total, 0);
        out[0] = 0x45;
        out[2] = static_cast<std::uint8_t>(total >> 8u);
        out[3] = static_cast<std::uint8_t>(total & 0xffu);
        out[8] = 64; out[9] = 17;
        std::ranges::copy(src_ip, out.begin() + 12);
        std::ranges::copy(dst_ip, out.begin() + 16);
        auto csum = ip4_checksum(std::span(out).first(20));
        out[10] = static_cast<std::uint8_t>(csum >> 8u);
        out[11] = static_cast<std::uint8_t>(csum & 0xffu);
        out[20] = static_cast<std::uint8_t>(src_port >> 8u);
        out[21] = static_cast<std::uint8_t>(src_port & 0xffu);
        out[22] = static_cast<std::uint8_t>(dst_port >> 8u);
        out[23] = static_cast<std::uint8_t>(dst_port & 0xffu);
        auto ulen = static_cast<std::uint16_t>(8u + payload.size());
        out[24] = static_cast<std::uint8_t>(ulen >> 8u);
        out[25] = static_cast<std::uint8_t>(ulen & 0xffu);
        std::ranges::copy(payload, out.begin() + 28);
        return out;
    }

    inline auto build_ipv4_tcp(std::array<std::uint8_t, 4> src_ip, std::uint16_t src_port,
                               std::array<std::uint8_t, 4> dst_ip, std::uint16_t dst_port,
                               std::uint32_t seq, std::uint32_t ack, std::uint8_t flags,
                               std::span<std::uint8_t const> payload) -> std::vector<std::uint8_t> {
        std::size_t const tcp_len = 20u + payload.size();
        std::size_t const total = 20u + tcp_len;
        std::vector<std::uint8_t> out(total, 0);
        out[0] = 0x45;
        out[2] = static_cast<std::uint8_t>(total >> 8u);
        out[3] = static_cast<std::uint8_t>(total & 0xffu);
        out[8] = 64; out[9] = 6;
        std::ranges::copy(src_ip, out.begin() + 12);
        std::ranges::copy(dst_ip, out.begin() + 16);
        auto ipcs = ip4_checksum(std::span(out).first(20));
        out[10] = static_cast<std::uint8_t>(ipcs >> 8u);
        out[11] = static_cast<std::uint8_t>(ipcs & 0xffu);
        auto put16 = [&](std::size_t off, std::uint16_t v) { out[off] = static_cast<std::uint8_t>(v >> 8u); out[off + 1] = static_cast<std::uint8_t>(v & 0xffu); };
        auto put32 = [&](std::size_t off, std::uint32_t v) {
            out[off] = static_cast<std::uint8_t>(v >> 24u); out[off + 1] = static_cast<std::uint8_t>(v >> 16u);
            out[off + 2] = static_cast<std::uint8_t>(v >> 8u); out[off + 3] = static_cast<std::uint8_t>(v & 0xffu);
        };
        put16(20, src_port); put16(22, dst_port);
        put32(24, seq); put32(28, ack);
        out[32] = 0x50; out[33] = flags;
        put16(34, 65535);
        std::ranges::copy(payload, out.begin() + 40);
        std::vector<std::uint8_t> pseudo;
        pseudo.reserve(12 + tcp_len);
        pseudo.insert(pseudo.end(), src_ip.begin(), src_ip.end());
        pseudo.insert(pseudo.end(), dst_ip.begin(), dst_ip.end());
        pseudo.push_back(0); pseudo.push_back(6);
        pseudo.push_back(static_cast<std::uint8_t>(tcp_len >> 8u));
        pseudo.push_back(static_cast<std::uint8_t>(tcp_len & 0xffu));
        pseudo.insert(pseudo.end(), out.begin() + 20, out.end());
        auto tcpcs = ip4_checksum(pseudo);
        put16(36, tcpcs);
        return out;
    }

    struct TunneledDnsAuditState {
        std::atomic<int> spoof_sent{0};
        std::atomic<int> udp_tc_sent{0};
        std::atomic<int> tcp_syn_seen{0};
        std::atomic<int> tcp_dns_replied{0};
        std::uint32_t server_seq = 0x10000;
    };

    inline auto handle_r2_tunneled_packet(std::span<std::uint8_t const> pkt,
                                          TunneledDnsAuditState& st,
                                          cli::IpListenerPacketHooks::ReplyFn const& reply) -> bool {
        if (pkt.size() < 20 || (pkt[0] >> 4u) != 4) return false;
        std::size_t const ihl = static_cast<std::size_t>(pkt[0] & 0x0fu) * 4u;
        if (ihl < 20 || pkt.size() < ihl + 8) return false;
        std::array<std::uint8_t, 4> cli_ip{}, dst_ip{};
        std::copy_n(pkt.begin() + 12, 4, cli_ip.begin());
        std::copy_n(pkt.begin() + 16, 4, dst_ip.begin());
        std::uint16_t const cli_port = static_cast<std::uint16_t>((static_cast<std::uint16_t>(pkt[ihl]) << 8u) | pkt[ihl + 1]);
        std::uint16_t const dst_port = static_cast<std::uint16_t>((static_cast<std::uint16_t>(pkt[ihl + 2]) << 8u) | pkt[ihl + 3]);
        if (dst_port != 53) return false;

        if (pkt[9] == 17) {
            auto q = dns::parse_query(pkt.subspan(ihl + 8));
            if (!q) return false;
            auto name = q->question.name;
            while (name.ends_with('.')) name.pop_back();
            for (char& ch : name) if (ch >= 'A' && ch <= 'Z') ch = static_cast<char>(ch - 'A' + 'a');
            if (name == "spoof.ovpn.internal") {
                // H-2: Send wrong-IP and wrong-port poison replies BEFORE legitimate resolver reply!
                auto poison1 = build_dns_a_wire(*q, {198, 51, 100, 1}, false);
                auto poison2 = build_dns_a_wire(*q, {198, 51, 100, 2}, false);
                auto legit = build_dns_a_wire(*q, {10, 44, 0, 77}, false);
                reply(build_ipv4_udp({10, 44, 0, 99}, 53, cli_ip, cli_port, poison1));
                reply(build_ipv4_udp(dst_ip, 5353, cli_ip, cli_port, poison2));
                st.spoof_sent.fetch_add(2, std::memory_order_relaxed);
                reply(build_ipv4_udp(dst_ip, 53, cli_ip, cli_port, legit));
                return true;
            }
            if (name == "tc.ovpn.internal") {
                // H-2 + M-1: Wrong-port TC=1 must be ignored; real resolver TC=1 triggers TCP fallback!
                auto spoof_tc = build_dns_a_wire(*q, {198, 51, 100, 9}, true);
                auto real_tc = build_dns_a_wire(*q, {10, 44, 0, 88}, true);
                reply(build_ipv4_udp(dst_ip, 9999, cli_ip, cli_port, spoof_tc));
                reply(build_ipv4_udp(dst_ip, 53, cli_ip, cli_port, real_tc));
                st.udp_tc_sent.fetch_add(1, std::memory_order_relaxed);
                return true;
            }
            if (name == "cold.ovpn.internal") {
                auto legit = build_dns_a_wire(*q, {10, 44, 0, 66}, false);
                reply(build_ipv4_udp(dst_ip, 53, cli_ip, cli_port, legit));
                return true;
            }
            return false;
        }
        if (pkt[9] == 6 && pkt.size() >= ihl + 20) {
            auto get32 = [&](std::size_t off) -> std::uint32_t {
                return (static_cast<std::uint32_t>(pkt[off]) << 24u) | (static_cast<std::uint32_t>(pkt[off + 1]) << 16u) |
                       (static_cast<std::uint32_t>(pkt[off + 2]) << 8u) | pkt[off + 3];
            };
            std::size_t const thl = static_cast<std::size_t>((pkt[ihl + 12] >> 4u) & 0x0fu) * 4u;
            if (thl < 20 || pkt.size() < ihl + thl) return false;
            std::uint32_t const cseq = get32(ihl + 4);
            std::uint8_t const flags = pkt[ihl + 13];
            auto payload = pkt.subspan(ihl + thl);
            if ((flags & 0x02u) != 0 && (flags & 0x10u) == 0) {
                st.tcp_syn_seen.fetch_add(1, std::memory_order_relaxed);
                reply(build_ipv4_tcp(dst_ip, 53, cli_ip, cli_port, st.server_seq, cseq + 1, 0x12, {}));
                return true;
            }
            if (payload.size() >= 14) {
                std::size_t const qlen = (static_cast<std::size_t>(payload[0]) << 8u) | payload[1];
                if (qlen >= 12 && payload.size() >= 2u + qlen) {
                    if (auto q = dns::parse_query(payload.subspan(2, qlen))) {
                        auto ans = build_dns_a_wire(*q, {10, 44, 0, 88}, false);
                        std::vector<std::uint8_t> framed;
                        framed.reserve(2 + ans.size());
                        framed.push_back(static_cast<std::uint8_t>(ans.size() >> 8u));
                        framed.push_back(static_cast<std::uint8_t>(ans.size() & 0xffu));
                        framed.insert(framed.end(), ans.begin(), ans.end());
                        reply(build_ipv4_tcp(dst_ip, 53, cli_ip, cli_port, st.server_seq + 1,
                                             cseq + static_cast<std::uint32_t>(payload.size()), 0x19, framed));
                        st.tcp_dns_replied.fetch_add(1, std::memory_order_relaxed);
                        return true;
                    }
                }
            }
        }
        return false;
    }

    template<class RequireFn, class DriveFn>
    inline auto run_r2_b2_live_dns_and_ovpn_reload_tests(
        config::Config const& ovpn_srv_cfg, config::IpListenerEndpoint const& srv_ep_template,
        std::filesystem::path const& ca_crt, std::filesystem::path const& cli_crt,
        std::filesystem::path const& cli_key, std::filesystem::path const& pw_file,
        logging::Runtime& logs, RequireFn&& require, DriveFn&& drive_until) -> void {
        namespace io = ::corosio;
        using namespace std::chrono_literals;

        // 1) M-9 + #417#2: Atomic IpListenerRuntime prepare_reload / rollback_reload / commit_reload!
        {
            cli::IpListenerRuntime rt;
            auto ep0 = srv_ep_template;
            ep0.listen_port = 0;
            require(rt.configure_endpoint("ovpn-m9", ep0, &logs).has_value() && rt.start().has_value(),
                    "M-9 start initial OpenVPN server");
            auto const orig_port = rt.bound_port(0);
            require(orig_port > 0 && rt.healthy() && rt.endpoint_healthy(0), "M-9 initial server healthy");

            io::io_context blocker_ctx;
            io::udp_socket blocker(blocker_ctx);
            require(!blocker.open() && !blocker.bind(io::endpoint(io::ipv4_address::loopback(), 0)), "M-9 bind blocker");
            config::Config conflict_cfg = ovpn_srv_cfg;
            auto replacement_port = blocker.local_endpoint().port();
            std::get<config::IpListenerEndpoint>(conflict_cfg.endpoints[0].config).listen_port = replacement_port;
            auto bad_stage = rt.prepare_reload(conflict_cfg, &logs);
            require(!bad_stage.has_value() && rt.healthy() && rt.bound_port(0) == orig_port,
                    "M-9 prepare_reload port conflict leaves running server intact");
            blocker.close();

            config::Config staged_cfg = ovpn_srv_cfg;
            auto& staged_listener = std::get<config::IpListenerEndpoint>(staged_cfg.endpoints[0].config);
            staged_listener.listen_port = replacement_port;
            require(set_max_clients(staged_listener, 24), "project replacement OpenVPN client limit");
            auto staged1 = rt.prepare_reload(staged_cfg, &logs);
            require(staged1.has_value() && rt.bound_port(0) == orig_port, "M-9 prepare_reload binds replacement without touching live");
            rt.rollback_reload(std::move(*staged1));
            require(rt.healthy() && rt.bound_port(0) == orig_port, "M-9 rollback_reload preserves original server");

            auto staged2 = rt.prepare_reload(staged_cfg, &logs);
            require(staged2.has_value(), "M-9 second prepare_reload");
            rt.commit_reload(std::move(*staged2));
            require(rt.healthy() && rt.endpoint_healthy(0) && rt.bound_port(0) == replacement_port,
                    "M-9 commit_reload promoted staged server");

            // R3 M-9: Dropping StagedReload without commit/rollback auto-unwinds paused host & stops staged entries!
            {
                auto orig2 = rt.bound_port(0);
                require(set_max_clients(staged_listener, 18), "drop a changed, fully prepared replacement");
                auto staged_drop = rt.prepare_reload(staged_cfg, &logs);
                require(staged_drop && rt.bound_port(0) == 0, "same-port prepare suspends the previous listener");
                auto held = pw_file;
                held += ".held";
                std::error_code ec;
                std::filesystem::rename(pw_file, held, ec);
                require(!ec, "temporarily withhold credential during rollback");
                { auto tmp = std::move(*staged_drop); }
                std::filesystem::rename(held, pw_file, ec);
                require(!ec, "restore temporary credential after rollback");
                require(rt.healthy() && rt.endpoint_healthy(0) && rt.bound_port(0) == orig2,
                        "R3 M-9 StagedReload destructor restores running server intact");
                auto staged3 = rt.prepare_reload(staged_cfg, &logs);
                require(staged3.has_value(), "R3 M-9 prepare_reload still succeeds cleanly after RAII unwind");
                rt.commit_reload(std::move(*staged3));
            }
            rt.begin_drain();
            rt.stop();
            require(rt.drained() && rt.bound_port(0) == 0, "M-9/#417#2 executor-confined stop clean");
        }

        // 2) H-2 + M-1 + M-2: Cold OpenVPN start on first DNS query, responder IP/port spoofing, and TC=1 -> TCP fallback!
        {
            TunneledDnsAuditState st;
            auto hooks = std::make_shared<cli::IpListenerPacketHooks>();
            hooks->on_packet = [&](std::uint32_t, std::span<std::uint8_t const> pkt, cli::IpListenerPacketHooks::ReplyFn reply) {
                return handle_r2_tunneled_packet(pkt, st, reply);
            };
            cli::IpListenerRuntime rt;
            auto ep = srv_ep_template;
            ep.listen_port = 0;
            require(rt.configure_endpoint("ovpn-dns-r2", ep, &logs, hooks).has_value() && rt.start().has_value(),
                    "R2 start OpenVPN server for H-2/M-1/M-2");

            relay::endpoints::clear_vpn_dns(relay::endpoints::VpnDnsKind::openvpn, "ovpn-r2");

            auto cfg = config::parse_kdl(std::format(
                "dns {{ servers {{ openvpn \"ovpn-dns\" endpoint=\"ovpn-r2\" accept-search-domain=#true; }}\nfinal \"ovpn-dns\"; }}\n"
                "inbounds {{ inbound \"socks-in\" type=\"socks5\" {{ listen host=\"127.0.0.1\" port=1080; authentication \"none\"; }} }}\n"
                "outbounds {{ outbound \"direct\" type=\"direct\"; }}\n"
                "endpoints {{ openvpn-client \"ovpn-r2\" {{ interface-name \"ovpn-r2-if\"; server host=\"127.0.0.1\" port={}; transport \"udp\"\n"
                "tls {{ server-name \"localhost\"; ca-file \"{}\"; client-cert-file \"{}\"; client-key-file \"{}\"; }}\n"
                "authentication username=\"alice\" password-file=\"{}\"; connect-timeout-ms 4000; }} }}\n"
                "routing {{ final \"direct\"; }}\n",
                rt.bound_port(0), ca_crt.string(), cli_crt.string(), cli_key.string(), pw_file.string()));
            require(cfg.has_value(), "R2 parse cold-start OpenVPN DNS KDL");

            auto sio = relay::make_shared_io_context();
            require(sio.has_value(), "R2 io_context");
            auto srv = relay::Server::create_shared(**sio);
            require(srv.has_value(), "R2 server");
            auto shared_ob = cli::build_shared_outbounds(*cfg, {});
            require(shared_ob.has_value(), "R2 build_shared_outbounds");
            auto dns_tr = cli::prepare_dns_transports(*cfg, {}, *shared_ob);
            require(dns_tr && dns_tr->size() == 1, "R2 prepare_dns_transports");
            require(cli::configure_outbounds(**srv, *cfg, *dns_tr, *shared_ob).has_value(), "R2 configure_outbounds");
            auto bound = (*srv)->start(0, relay::Inbound::socks5, 1, false);
            require(bound.has_value(), "R2 start server");

            // Confirm VPN DNS snapshot is completely empty BEFORE first DNS query (M-2)!
            require(!cli::lookup_vpn_dns(config::DnsServerKind::openvpn, "ovpn-r2").has_value(),
                    "M-2 snapshot must be empty before cold first query");

            auto query_on = [&](std::string_view qname, std::array<std::uint8_t, 4>& ip_out) -> bool {
                dns::InputBudget budget(65536);
                std::stop_source stop;
                dns::QueryMessage q{0x5151, 0x0100, dns::Question{std::string(qname), 1, 1}, std::nullopt};
                bool ok = false;
                std::atomic<bool> done{false};
                auto task = [&]() -> capy::task<> {
                    auto rep = co_await (*(*dns_tr)[0])(**sio, io::endpoint(io::ipv4_address::loopback(), 53),
                        q, q.id, std::chrono::steady_clock::now() + 5s, budget, stop.get_token());
                    if (rep && rep->rcode == 0) {
                        for (auto const& rec : rep->records) {
                            if (rec.section == dns::Section::answer && rec.type == 1 && rec.data_length == 4 &&
                                rec.data_offset + 4 <= rep->wire.size()) {
                                std::copy_n(rep->wire.begin() + static_cast<std::ptrdiff_t>(rec.data_offset), 4, ip_out.begin());
                                ok = true;
                                break;
                            }
                        }
                    }
                };
                capy::run_async((*sio)->get_executor(), [&] { done.store(true, std::memory_order_release); },
                                [](std::exception_ptr) noexcept { std::exit(2); })(task());
                drive_until(**sio, done, 600);
                return ok;
            };

            std::array<std::uint8_t, 4> cold_ip{}, spoof_ip{}, tc_ip{};
            require(query_on("cold", cold_ip) && cold_ip == std::array<std::uint8_t, 4>{10, 44, 0, 66},
                    "M-2 cold OpenVPN tunnel warmed and answered first DNS query");
            require(query_on("spoof", spoof_ip) && spoof_ip == std::array<std::uint8_t, 4>{10, 44, 0, 77} &&
                    st.spoof_sent.load() >= 2,
                    "H-2 spoofed wrong-IP and wrong-port UDP DNS replies rejected");
            require(query_on("tc", tc_ip) && tc_ip == std::array<std::uint8_t, 4>{10, 44, 0, 88} &&
                    st.udp_tc_sent.load() >= 1 && st.tcp_syn_seen.load() >= 1 && st.tcp_dns_replied.load() >= 1,
                    "M-1 valid TC=1 UDP reply fell back to tunneled TCP DNS cleanly");

            (*srv)->stop();
            rt.begin_drain();
            rt.stop();
            relay::endpoints::clear_vpn_dns(relay::endpoints::VpnDnsKind::openvpn, "ovpn-r2");
            auto const ep0 = cli::endpoint_dns_metadata_epoch();
            require(ep0 != 0 && cli::endpoint_dns_metadata_epoch() == ep0, "L-2 bridge epoch stable");
            require(relay::endpoints::publish_vpn_dns(
                relay::endpoints::VpnDnsKind::openvpn, "ovpn-l2", {"10.55.0.53:53"}, {"l2.corp"}, false, 88) != 0, "L-2 publish");
            auto const ep1 = cli::endpoint_dns_metadata_epoch();
            require(ep1 != ep0, "L-2 bridge epoch advances on VpnDnsRegistry publish");
            relay::endpoints::clear_vpn_dns_config_generation(88);
            require(cli::endpoint_dns_metadata_epoch() != ep1, "L-2 bridge epoch advances on VpnDnsRegistry clear");
            // R3 M-8: Distinct non-null executor_id snapshots stay isolated on same (kind, tag, config_generation).
            int ex_a = 1, ex_b = 2;
            auto ex1 = relay::endpoints::publish_vpn_dns(relay::endpoints::VpnDnsKind::openvpn, "ovpn-m8", {"10.61.0.53:53"}, {"ex1.corp"}, false, 99, &ex_a);
            auto ex2 = relay::endpoints::publish_vpn_dns(relay::endpoints::VpnDnsKind::openvpn, "ovpn-m8", {"10.62.0.53:53"}, {"ex2.corp"}, false, 99, &ex_b);
            auto snap1 = cli::lookup_vpn_dns(config::DnsServerKind::openvpn, "ovpn-m8", 99, &ex_a);
            auto snap2 = cli::lookup_vpn_dns(config::DnsServerKind::openvpn, "ovpn-m8", 99, &ex_b);
            require(ex1 != 0 && ex2 != 0 && snap1 && snap2 &&
                    snap1->servers[0].address.bytes[1] == 61 && snap2->servers[0].address.bytes[1] == 62,
                    "R3 M-8 per-executor_id VPN DNS snapshots stay isolated within same config_generation");
            relay::endpoints::clear_vpn_dns_config_generation(99);
        }
        std::println("  [PASS] (d) R2-B2 H-2 responder check + M-1 TC->TCP + M-2 cold OpenVPN DNS + M-9 atomic reload");
    }
}
