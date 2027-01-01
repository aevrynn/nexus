#include "../include/nexus/protocol_wireguard.h"
#include "../include/nexus/protocol_mesh.h"

import std;
import plugin.tailscale.services;
import relay.plugin_keys;
import relay.module_loader;
import config;
import config.kdl_common;
import glaze;
import cli.tailscale_endpoint;
import cli.tailscale_mesh_link;
import crypto;
import relay;
import relay.plugin_options;
import plugin.tailscale.config;
import plugin.tailscale.packet_filter;
import plugin.tailscale.control;
import plugin.tailscale.discovery;
import plugin.tailscale.stun_queries;
import plugin.sdk.stun;
import plugin.tailscale.control_messages;
import plugin.tailscale.magic_dns;
import plugin.tailscale.map_session;
import cli.tailscale_workers;
import cli.tailscale_registry;
import plugin.tailscale.snapshot;
import plugin.tailscale.wireguard_routes;
import plugin.tailscale.device;
import plugin.tailscale.replies;

#include "support/tailscale_fixture.hpp"
#include "support/tailscale_workers.hpp"
#include "support/tailscale_device.hpp"

namespace {
    auto require(bool cond, std::string_view msg) -> void { if (!cond) { std::cerr << "FAIL: " << msg << '\n'; std::exit(1); } }
    auto hex_key(std::span<std::uint8_t const, 32> key) -> std::string {
        constexpr char kHex[] = "0123456789abcdef";
        std::string out; out.reserve(64);
        for (auto b : key) { out.push_back(kHex[b >> 4]); out.push_back(kHex[b & 0x0f]); }
        return out;
    }
    auto frame_map_json(std::string_view json) -> std::vector<std::uint8_t> {
        std::vector<std::uint8_t> out(4 + json.size());
        auto n = static_cast<std::uint32_t>(json.size());
        out[0] = static_cast<std::uint8_t>(n); out[1] = static_cast<std::uint8_t>(n >> 8);
        out[2] = static_cast<std::uint8_t>(n >> 16); out[3] = static_cast<std::uint8_t>(n >> 24);
        std::copy(json.begin(), json.end(), out.begin() + 4); return out;
    }

    auto make_ipv4_udp(std::array<std::uint8_t, 4> src, std::array<std::uint8_t, 4> dst,
                       std::uint16_t sport, std::uint16_t dport, std::string_view payload)
        -> std::vector<std::uint8_t> {
        auto ulen = static_cast<std::uint16_t>(8 + payload.size()), tot = static_cast<std::uint16_t>(20 + ulen);
        std::vector<std::uint8_t> pkt(tot, 0);
        pkt[0] = 0x45; pkt[2] = static_cast<std::uint8_t>(tot >> 8); pkt[3] = static_cast<std::uint8_t>(tot);
        pkt[8] = 64; pkt[9] = 17;
        std::ranges::copy(src, pkt.begin() + 12); std::ranges::copy(dst, pkt.begin() + 16);
        pkt[20] = static_cast<std::uint8_t>(sport >> 8); pkt[21] = static_cast<std::uint8_t>(sport);
        pkt[22] = static_cast<std::uint8_t>(dport >> 8); pkt[23] = static_cast<std::uint8_t>(dport);
        pkt[24] = static_cast<std::uint8_t>(ulen >> 8); pkt[25] = static_cast<std::uint8_t>(ulen);
        std::copy(payload.begin(), payload.end(), pkt.begin() + 28);
        return pkt;
    }

    auto test_advertised_endpoints() -> void {
        namespace disco = tailscale::discovery;
        disco::AdvertisedEndpoints output;
        auto wire = disco::encode_call_me_maybe(output, {}, std::nullopt);
        auto decoded = disco::decode_call_me_maybe(wire);
        require(wire.size() == 2 && decoded && decoded->empty(), "empty Disco advertisement");
        disco::Address v4{4,{192,0,2,3},41641}, v6{6,{0x20,1,0x0d,0xb8},41642}, mapped{4,{192,0,2,4},41643};
        auto duplicate = v4;
        duplicate.address.back() = 1;
        std::array local{v4, disco::Address{}, duplicate, v6};
        wire = disco::encode_call_me_maybe(output, local, mapped);
        decoded = disco::decode_call_me_maybe(wire);
        require(wire.data() == output.data() && wire.size() == 2 + 3 * 18 && decoded &&
                std::ranges::equal(*decoded, std::array{v4, v6, mapped}), "normalize and deduplicate Disco addresses");
        wire = disco::encode_call_me_maybe(output, local, v4);
        require(wire.size() == 2 + 2 * 18, "suppress repeated mapped endpoint on buffer reuse");
        std::array<disco::Address, 33> many;
        for (auto& endpoint : many) { endpoint = v4; ++v4.port; }
        wire = disco::encode_call_me_maybe(output, many, mapped);
        decoded = disco::decode_call_me_maybe(wire);
        require(wire.size() == output.size() && decoded && std::ranges::equal(*decoded, std::span(many).first(32)),
                "retain first 32 local endpoints before the mapped address");
    }

    auto test_tailscale_advertise_exit_and_magic_dns() -> void {
        namespace cm = tailscale::control_messages;
        namespace ms = tailscale::map_session;
        namespace wr = tailscale::wireguard_routes;
        namespace md = tailscale::magic_dns;

        auto self_priv = crypto::X25519Private::generate();
        auto exit_priv = crypto::X25519Private::generate();
        auto peer_priv = crypto::X25519Private::generate();
        require(self_priv && exit_priv && peer_priv, "generate tailscale keys");
        auto self_pub_raw = self_priv->public_key();
        auto exit_pub_raw = exit_priv->public_key();
        auto peer_pub_raw = peer_priv->public_key();
        auto self_pub = tailscale::control::NodePublic::from_bytes(*self_pub_raw);
        auto exit_pub = tailscale::control::NodePublic::from_bytes(*exit_pub_raw);
        auto peer_pub = tailscale::control::NodePublic::from_bytes(*peer_pub_raw);
        require(self_pub && exit_pub && peer_pub, "NodePublic wrap");

        std::array<cm::Prefix, 2> adv_routes{{
            {{10, 20, 0, 0}, 4, 24},
            {{0xfd, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}, 6, 64},
        }};
        std::array<std::uint8_t, 4096> reg_buf{};
        cm::RegisterRequest reg{*self_pub, "tskey-auth-test", "nexus-gw", "linux", "Nexus-1.0", true, adv_routes};
        auto reg_wire = cm::encode_register(reg_buf, reg);
        require(reg_wire.has_value(), "encode_register with advertise_routes");
        std::string_view reg_sv(reinterpret_cast<char const*>(reg_wire->bytes().data()), reg_wire->bytes().size());
        require(reg_sv.contains(R"("RoutableIPs":["10.20.0.0/24","fd00::/64"])"), "RegisterRequest RoutableIPs JSON");

        auto map_req = cm::encode_map_request(*self_pub, cm::MapRequestMode::stream, {}, std::nullopt, adv_routes);
        require(map_req && map_req->contains(R"("RoutableIPs":["10.20.0.0/24","fd00::/64"])"), "MapRequest RoutableIPs JSON");

        auto map_json = std::format(
            R"({{"Node":{{"ID":1,"Name":"nexus-gw.tailnet.ts.net.","Key":"nodekey:{}","Addresses":["100.64.0.1/32","fd7a:115c:a1e0::1/128"],"AllowedIPs":["100.64.0.1/32","fd7a:115c:a1e0::1/128"],"MachineAuthorized":true,"Expired":false}},"Peers":[{{"ID":2,"Name":"exit-us.tailnet.ts.net.","Key":"nodekey:{}","Addresses":["100.64.0.2/32","fd7a:115c:a1e0::2/128"],"AllowedIPs":["100.64.0.2/32","fd7a:115c:a1e0::2/128","0.0.0.0/0","::/0"],"Endpoints":["203.0.113.10:41641"],"MachineAuthorized":true,"Expired":false}},{{"ID":3,"Name":"db-srv.tailnet.ts.net.","Key":"nodekey:{}","Addresses":["100.64.0.3/32"],"AllowedIPs":["100.64.0.3/32","10.99.0.0/16","0.0.0.0/0"],"Endpoints":["203.0.113.20:41641"],"MachineAuthorized":true,"Expired":false}}],"Domain":"tailnet.ts.net","DNSConfig":{{"Proxied":true,"Domains":["tailnet.ts.net"],"Resolvers":[{{"Addr":"1.1.1.1:53","UseWithExitNode":true}}],"FallbackResolvers":[{{"Addr":"9.9.9.9"}}],"Routes":{{"corp.internal":[{{"Addr":"10.99.0.53:53"}}],"eng.corp.internal":[{{"Addr":"10.99.1.53:5353"}}]}}}},"PacketFilter":[{{"SrcIPs":["*"],"DstPorts":[{{"IP":"*","Ports":{{"First":0,"Last":65535}}}}]}}]}})",
            hex_key(*self_pub_raw), hex_key(*exit_pub_raw), hex_key(*peer_pub_raw));

        auto frame = frame_map_json(map_json);
        std::vector<std::uint8_t> storage(65536);
        auto candidate = std::make_unique<cm::MapCandidate>();
        auto state = std::make_unique<ms::State>();
        auto scratch = std::make_unique<tailscale::snapshot::Scratch>();
        ms::Session session({*self_pub, 1, 1}, storage, *candidate, *state, *scratch);
        auto fed = session.feed(frame);
        require(!fed.error && state->ready(), "map_session feed with DNSConfig + exit node");

        tailscale::SocketAddress ctrl_ep{4, {198, 51, 100, 1}, 443};
        std::array<tailscale::SocketAddress, 1> protected_eps{ctrl_ep};
        wr::Policy pol{
            .accept_routes = true,
            .exit_node_name = "exit-us",
            .advertise_routes = adv_routes,
        };
        auto planned = wr::plan(*state, pol, 1280, protected_eps, wr::Wall::now());
        require(planned.has_value(), "exit-node route plan succeeded");
        require(planned->exit_node_peer_id == 2, "selected exit-node peer ID == 2");
        require(planned->advertised_routes.size() == 2, "advertised routes recorded");
        require(!planned->bypass_endpoints.empty(), "bypass endpoints populated");
        bool saw_exit_v4_zero = false, saw_exit_v6_zero = false, saw_other_zero = false;
        for (auto const& p : planned->peers) {
            for (auto const& a : p.settings.allowed_ips) {
                if (a.prefix == 0) {
                    if (p.id == 2 && a.family == 4) saw_exit_v4_zero = true;
                    else if (p.id == 2 && a.family == 6) saw_exit_v6_zero = true;
                    else saw_other_zero = true;
                }
            }
        }
        require(saw_exit_v4_zero && saw_exit_v6_zero && !saw_other_zero, "default AllowedIPs only on chosen exit node");

        std::array<std::string, 3> exits{"exit-us", "100.64.0.3", "missing"};
        auto concurrent = wr::plan(*state, wr::Policy{.exit_nodes = exits}, 1280, protected_eps, wr::Wall::now());
        require(concurrent && !concurrent->exit_node_peer_id &&
                concurrent->exit_peers == std::vector<std::int64_t>{2, 3, 0},
                "explicit exits resolve independently without selecting a global default");
        wr::Policy missing_exit{.exit_node_name = "nonexistent-exit"};
        auto bad_plan = wr::plan(*state, missing_exit, 1280, protected_eps, wr::Wall::now());
        require(!bad_plan && bad_plan.error() == wr::Error::exit_node_not_found, "missing exit node fails closed");
        // P2-2: verify exit-node LAN bypass routes populated when allowed, empty when disallowed.
        {
            wr::Policy allow_lan{.accept_routes = true, .exit_node_name = "exit-us", .exit_node_allow_lan_access = true};
            auto p_lan = wr::plan(*state, allow_lan, 1280, protected_eps, wr::Wall::now());
            require(p_lan && !p_lan->lan_bypass_routes.empty(), "P2-2 lan bypass routes present");
            wr::Policy block_lan{.accept_routes = true, .exit_node_name = "exit-us", .exit_node_allow_lan_access = false};
            auto p_nolan = wr::plan(*state, block_lan, 1280, protected_eps, wr::Wall::now());
            require(p_nolan && p_nolan->lan_bypass_routes.empty(), "P2-2 lan bypass routes omitted when false");
        }
        // P2-6: verify URL resolver ports (http->80, tls->853, explicit :8443).
        {
            constexpr std::string_view kUrlDns =
                R"({"Proxied":true,"Resolvers":[{"Addr":"https://dns.example:8443/dns-query","UseWithExitNode":true},{"Addr":"http://10.0.0.53/dns"},{"Addr":"tls://dot.example"}]})";
            auto parsed_u = md::parse_dns_config({cm::Presence::value, kUrlDns}, {cm::Presence::missing, {}});
            require(parsed_u && *parsed_u && (*parsed_u)->resolvers.size() == 3 &&
                    (*parsed_u)->resolvers[0].port == 8443 && (*parsed_u)->resolvers[1].port == 80 &&
                    (*parsed_u)->resolvers[2].port == 853, "P2-6 MagicDNS URL ports");
        }

        auto resolver = std::make_shared<md::Resolver>();
        state->sync_magic_dns(*resolver);
        require(resolver->ready() && resolver->proxied(), "MagicDNS ready & proxied");

        auto r_fqdn = resolver->resolve("exit-us.tailnet.ts.net.", md::QueryType::any);
        require(r_fqdn.authoritative_local && !r_fqdn.nxdomain && r_fqdn.ipv4.size() == 1 && r_fqdn.ipv6.size() == 1,
                "MagicDNS FQDN A+AAAA resolution");
        require(r_fqdn.ipv4[0] == std::array<std::uint8_t, 4>{100, 64, 0, 2}, "MagicDNS A IPv4 value");

        auto r_short = resolver->resolve("db-srv", md::QueryType::a);
        require(r_short.authoritative_local && r_short.ipv4.size() == 1 &&
                r_short.ipv4[0] == std::array<std::uint8_t, 4>{100, 64, 0, 3}, "MagicDNS short-name A resolution");

        auto r_nx = resolver->resolve("ghost.tailnet.ts.net", md::QueryType::a);
        require(r_nx.authoritative_local && r_nx.nxdomain, "MagicDNS authoritative NXDOMAIN inside tailnet suffix");
        auto r_via = resolver->resolve("10-20-30-40-via-0x10a.tailnet.ts.net.", md::QueryType::aaaa);
        require(r_via.authoritative_local && !r_via.nxdomain && r_via.ipv6.size() == 1 &&
                r_via.ipv6[0] == std::array<std::uint8_t, 16>{0xfd, 0x7a, 0x11, 0x5c, 0xa1, 0xe0, 0x0b, 0x1a, 0, 0, 0x01, 0x0a, 10, 20, 30, 40}, "MagicDNS 4via6 AAAA");
        auto r_via_a = resolver->resolve("10-0-0-1-via-7", md::QueryType::a);
        auto r_via_bad = resolver->resolve("256-0-0-1-via-1.tailnet.ts.net", md::QueryType::aaaa);
        require(r_via_a.authoritative_local && !r_via_a.nxdomain && r_via_a.ipv4.empty() && r_via_a.ipv6.empty() &&
                r_via_bad.authoritative_local && r_via_bad.nxdomain, "MagicDNS 4via6 A NODATA & invalid octet NXDOMAIN");

        auto split_eng = resolver->select_upstreams("api.eng.corp.internal");
        require(split_eng.size() == 1 && split_eng[0].addr == "10.99.1.53" && split_eng[0].port == 5353,
                "MagicDNS split-DNS longest-suffix match");
        auto split_corp = resolver->select_upstreams("mail.corp.internal");
        require(split_corp.size() == 1 && split_corp[0].addr == "10.99.0.53", "MagicDNS split-DNS parent domain");
        auto global_dns = resolver->select_upstreams("example.com", true);
        require(global_dns.size() == 1 && global_dns[0].addr == "1.1.1.1", "MagicDNS global resolver fallback");

        // Multi-threaded reader/writer stress on MagicDNS Resolver.
        std::atomic<bool> stop_dns{false};
        std::vector<std::thread> dns_readers;
        for (int t = 0; t < 4; ++t) {
            dns_readers.emplace_back([&] {
                tailscale::ParseScope scope(mesh_fixture::keys());
                while (!stop_dns.load(std::memory_order_relaxed)) {
                    auto res = resolver->resolve("exit-us.tailnet.ts.net", md::QueryType::a);
                    require(!resolver->ready() || (res.authoritative_local && !res.ipv4.empty()), "concurrent MagicDNS read");
                }
            });
        }
        for (int i = 0; i < 32; ++i) state->sync_magic_dns(*resolver);
        stop_dns.store(true, std::memory_order_relaxed);
        for (auto& th : dns_readers) th.join();

        // P2-2: Delta MapResponse with Domain and omitted DNSConfig must preserve split-DNS/resolvers/proxied!
        {
            mesh_fixture::Host host;
            tailscale::Services services{mesh_fixture::keys(),mesh_fixture::port()};
            tailscale::DeviceOptions options{.exit_nodes={"exit-us","100.64.0.3","missing"}};
            auto device=std::make_unique<tailscale::Device>(services,host.ip,host.mesh,1,options,
                                                            std::array<std::uint8_t,32>{42});
            require(device->open() && device->install(*state,0),"install userspace device");
            auto installed=state->revision();
            auto original=host.revision;
            require(original.has_value(),"initial userspace network");
            using Send=tailscale::Device::SendResult;
            auto send=[&](auto const& packet,std::size_t exit) {
                return device->send(packet,exit,*original,tailscale::Clock::now());
            };
            auto packet=make_ipv4_udp({100,64,0,1},{203,0,113,99},33445,443,"exit");
            auto other=make_ipv4_udp({100,64,0,1},{203,0,113,99},33446,443,"other");
            auto peer=make_ipv4_udp({100,64,0,1},{100,64,0,3},33447,443,"specific");
            require(send(packet,1)==Send::accepted &&
                    send(other,2)==Send::accepted,
                    "both explicit exits can accept concurrent packets");
            require(send(packet,3)==Send::dropped &&
                    send(peer,1)==Send::dropped,
                    "no fallback on missing exits or more specific routes");
            auto publish_dns = [&] {
                require(state->dns_only_since(installed) && device->install(*state, installed),
                        "publish DNS-only update");
                state->sync_magic_dns(*resolver);
                auto current = host.revision;
                require(current && current == original, "DNS preserves active mesh generation");
                installed = state->revision();
            };
            auto d1 = frame_map_json(R"({"Domain":"renamed.ts.net"})");
            auto f1 = session.feed(d1);
            auto const* cfg1 = state->dns_config();
            require(!f1.error && cfg1 && cfg1->magic_dns_suffix == "renamed.ts.net" && cfg1->proxied &&
                    cfg1->resolvers.size() == 1 && cfg1->resolvers[0].addr == "1.1.1.1" &&
                    cfg1->fallback_resolvers.size() == 1 && cfg1->fallback_resolvers[0].addr == "9.9.9.9" &&
                    cfg1->search_domains.size() == 1 && cfg1->split_routes.size() == 2,
                    "P2-2 delta Domain preserves existing DNSConfig");
            publish_dns();
            auto sp = resolver->select_upstreams("api.eng.corp.internal");
            auto rn = resolver->resolve("ghost.renamed.ts.net", md::QueryType::a);
            auto rs = resolver->resolve("exit-us", md::QueryType::a);
            require(resolver->magic_dns_suffix() == "renamed.ts.net" && resolver->proxied() &&
                    sp.size() == 1 && sp[0].addr == "10.99.1.53" && sp[0].port == 5353 &&
                    rn.authoritative_local && rn.nxdomain && rs.authoritative_local && rs.ipv4.size() == 1,
                    "P2-2 synced MagicDNS split-DNS + new suffix");
            // Delta DNSConfig object without Domain preserves renamed.ts.net; explicit DNSConfig: null clears it!
            auto d2 = frame_map_json(R"({"DNSConfig":{"Proxied":true,"Domains":["corp.local"],"Resolvers":[{"Addr":"8.8.8.8:53"}]}})");
            auto f2 = session.feed(d2);
            publish_dns();
            auto const* cfg2 = state->dns_config();
            require(!f2.error && cfg2 && cfg2->magic_dns_suffix == "renamed.ts.net" &&
                    cfg2->resolvers.size() == 1 && cfg2->resolvers[0].addr == "8.8.8.8", "P2-2 delta DNSConfig keeps prior Domain");
            auto d3 = frame_map_json(R"({"DNSConfig":null})");
            auto f3 = session.feed(d3);
            require(!f3.error && state->dns_config() == nullptr, "P2-2 explicit DNSConfig null clears snapshot");
            publish_dns();
            auto combined = frame_map_json(R"({"PacketFilter":[]})");
            combined.append_range(d1);
            require(!session.feed(combined).error && !state->dns_only_since(installed),
                    "DNS tail cannot hide an earlier policy change");
            require(device->install(*state, installed), "apply policy and DNS together");
            auto updated = host.revision;
            require(updated && updated != original, "policy invalidates active mesh generation");
            require(send(packet,1)==Send::blocked,
                    "old packets cannot cross a policy generation");
            installed = state->revision();
            require(!session.feed(frame_map_json(R"({"DNSConfig":null,"PeersChanged":[]})")).error &&
                    !state->dns_only_since(installed), "explicit peer fields require full installation");
            device->revoke();
            require(!host.revision, "revoke withdraws network");
        }
    }

    auto test_detour_cancel() -> void {
        cli::tailscale_endpoint::DetourRelaySlot relay;
        std::stop_source cancelled;
        cancelled.request_stop();
        require(!relay.wait(cancelled.get_token()), "already cancelled detour");
        std::atomic_bool started=false;
        std::jthread worker([&](std::stop_token token) {
            started.store(true,std::memory_order_release);
            started.notify_one();
            require(!relay.wait(token), "detour cancellation before publish");
        });
        started.wait(false,std::memory_order_acquire);
        worker.request_stop();
        worker.join();
    }

    auto test_mesh_fragment_rejection() -> void {
        MeshHub frag_hub(2);
        frag_hub.update_network(MeshHub::Network{std::array<std::uint8_t, 4>{100, 64, 0, 1}, std::nullopt, 1});
        require(frag_hub.bind_worker()==0 && frag_hub.bind_worker()==1,"register fragment recipients");
        auto frag = make_ipv4_udp({1, 1, 1, 1}, {100, 64, 0, 1}, 443, 10005, "frag");
        frag[7] = 1; // non-zero fragment offset
        require(!dispatch(frag_hub,frag), "reject non-initial IPv4 fragment");
    }

    auto accepted_wireguard(config::WireGuardEndpoint const& ep) -> bool {
        auto descriptor=relay::module_descriptor("wireguard",NX_ENDPOINT);
        require(descriptor.has_value(),"WireGuard descriptor");
        auto* ip=nx_protocol_ip(*descriptor);
        require(nx_ip_port_valid(ip),"WireGuard IP extension");
        relay::plugin::Options source;
        require(source.assign(ep.application).has_value(),"parse peer options");
        auto options=*source.get();
        // Each assigned key file has a different deterministic 32-byte value.
        options.read_file=[](void*,std::size_t index,nx_option_text* result) {
            static constexpr std::string_view values[]={
                "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=",
                "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=",
                "AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM="};
            if (index>=std::size(values)) return -1;
            *result={values[index].data(),values[index].size()};
            return 0;
        };
        auto* prepared=ip->prepare(&mesh_fixture::keys(),&options,0);
        if (!prepared) return false;
        (*descriptor)->release(prepared);
        return true;
    }

    auto read_config(tailscale::Config& cfg,config::TailscaleEndpoint const& ep) -> bool {
        relay::plugin::Options options;
        if (!options.assign(ep.spec)) return false;
        cfg.name=ep.hostname.empty() ? "fixture" : ep.hostname;
        return cfg.read(*options.get());
    }
    auto test_kdl_tailscale_and_wireguard_config() -> void {
        std::string pin = "mkey:" + std::string(64, 'a');
        auto cfg = config::parse_kdl(std::format(
            "workers 4\n"
            "inbounds {{ inbound \"in\" type=\"socks5\" {{ listen host=\"127.0.0.1\" port=1080; authentication \"none\"; }}; }}\n"
            "outbounds {{ outbound \"direct\" type=\"direct\"; outbound \"sel\" type=\"selector\" {{ members \"ts\" \"ts-zero\" \"wg-mp\"; }}; }}\n"
            "endpoints {{\n"
            "  endpoint \"ts\" type=\"tailscale\" {{\n"
            "    control-url \"https://control.example.com\"; control-address \"198.51.100.10\"; control-key \"{0}\"\n"
            "    ca-file \"/etc/ssl/ca.pem\"; auth-key-file \"/etc/nexus/ts.key\"; interface-name \"ts0\"\n"
            "    ephemeral #true; accept-routes #true; exit-node \"exit-us\"; exit-node-allow-lan-access #false\n"
            "    advertise-routes \"10.20.0.0/24\" \"fd00::/64\"; listen host=\"127.0.0.1\" port=41641\n  }}\n"
            "  tailscale \"ts-zero\" {{ auth-key-file \"/etc/nexus/ts2.key\"; hostname \"laptop\"; }}\n"
            "  endpoint \"wg-mp\" type=\"wireguard\" {{ private-key-file \"/etc/nexus/wg.priv\"; local-address \"10.10.0.2/32\"; on-demand #true; idle-timeout-s 45\n"
            "    peer {{ server host=\"198.51.100.11\" port=51820; peer-public-key-file \"/etc/nexus/p1.pub\"; allowed-ips \"10.10.0.0/16\"; }}\n"
            "    peer {{ server host=\"198.51.100.22\" port=51821; peer-public-key-file \"/etc/nexus/p2.pub\"; allowed-ips \"10.10.5.0/24\" \"fd11::/64\"; reserved 1 2 3; keepalive-s 25; }}\n"
            "  }}\n}}\nrouting {{ final \"sel\"; }}\n", pin));
        require(cfg && cfg->workers == 4 && cfg->endpoints.size() == 3, cfg ? "ok" : cfg.error());
        auto const& ts1 = std::get<config::TailscaleEndpoint>(cfg->endpoints[0].config);
        auto const& ts2 = std::get<config::TailscaleEndpoint>(cfg->endpoints[1].config);
        auto const& wg = std::get<config::WireGuardEndpoint>(cfg->endpoints[2].config);
        tailscale::Services services{mesh_fixture::keys(),mesh_fixture::port()};
        tailscale::Config one(services,0),two(services,0);
        require(ts1.spec.library=="builtin:tailscale" && ts1.exit_node=="exit-us" && !ts1.exit_node_allow_lan_access &&
                read_config(one,ts1) && one.pin && one.device.advertised.size()==2 && one.device.accept_routes &&
                one.host=="198.51.100.10","Tailscale exit-node, control server and advertised routes");
        require(ts2.control_url=="https://controlplane.tailscale.com" && ts2.hostname=="laptop" &&
                read_config(two,ts2) && !two.pin && two.host=="controlplane.tailscale.com","Tailscale zero-pin defaults");
        auto nodes=wg.application.structured_options.nodes();
        auto peer=std::ranges::find_last(nodes,"peer",&glaze::KdlNode::name);
        require(wg.application.options.empty() && !peer.empty(),"structured WireGuard peer settings");
        auto const& fields=peer.front().children;
        auto routes=std::ranges::find(fields,"allowed-ips",&glaze::KdlNode::name);
        auto reserved=std::ranges::find(fields,"reserved",&glaze::KdlNode::name);
        require(routes!=fields.end() && routes->arguments.size()==2 && reserved!=fields.end() &&
                reserved->arguments.size()==3,"all peer arguments preserved");
        auto ipv6=config::kdl::string(routes->arguments[1]);
        require(wg.l3.on_demand && wg.l3.idle_timeout_s==45 && wg.peers.size()==2 &&
                wg.peers[1].host=="198.51.100.22" && ipv6 && *ipv6=="fd11::/64" &&
                config::kdl::integer(reserved->arguments[2])==3 && accepted_wireguard(wg),
                "WireGuard multi-peer and on-demand");
        auto wireguard = [](std::string_view extra, std::string_view peer = {}) {
            auto parsed=config::parse_kdl(std::format(R"kdl(
outbounds {{ direct; }}
endpoints {{
    wireguard "wg" {{
        private-key-file "/etc/nexus/wg.priv"
        {}
        peer {{ server host="198.51.100.10" port=51820; peer-public-key-file "/etc/nexus/p1.pub"; {} }}
    }}
}}
routing {{ final "wg"; }}
)kdl", extra, peer));
            return parsed && accepted_wireguard(std::get<config::WireGuardEndpoint>(parsed->endpoints.front().config));
        };
        require(wireguard("on-demand #true; idle-timeout-s 86400", "allowed-ips \"0.0.0.0/0\""),
                "WireGuard on-demand and canonical peer options");
        for (auto field : {"udp-mapping \"address-dependent\"", "udp-filtering \"endpoint-independent\"",
                           "udp-nat-max 16", "udp-timeout-ms 3000", "idle-timeout-s 60",
                           "listen-port 51820", "route-exclude \"192.0.2.0/24\"",
                           "on-demand #true; idle-timeout 60", "address \"10.0.0.2/32\"", "keepalive-s 15"})
            require(!wireguard(field), std::string("unused or ambiguous endpoint field rejected: ") + field);
        for (auto field : {"allowed-ip \"0.0.0.0/0\"", "persistent-keepalive 25", "persistent-keepalive-s 25"})
            require(!wireguard("", field), std::string("obsolete peer spelling rejected: ") + field);
        auto mesh_accepted=[&](std::string_view input) {
            auto parsed=config::parse_kdl(input);
            if (!parsed) return false;
            tailscale::Config cfg(services,0);
            return read_config(cfg,std::get<config::TailscaleEndpoint>(parsed->endpoints.front().config));
        };
        auto explicit_mesh=[](std::string_view fields) {
            return config::parse_kdl(std::format(R"(
libraries {{ library "package" builtin="tailscale"; }}
outbounds {{ direct; }}
endpoints {{ package "view" {{ transport "mesh"; {} }} }}
routing {{ final "view"; }}
)",fields));
        };
        auto external=explicit_mesh(R"(hostname "node"; options { accept-routes #true; exit-node "relay"; })");
        require(external && external->endpoints.size()==1,"explicit mesh application binding");
        auto const& ep=std::get<config::TailscaleEndpoint>(external->endpoints.front().config);
        tailscale::Config structured(services,0);
        require(ep.spec.library=="builtin:tailscale" && ep.spec.structured_options && ep.hostname=="node" &&
                read_config(structured,ep) && structured.device.accept_routes && structured.device.exit_node=="relay",
                "explicit mesh and native options use the same parser");
        for (auto invalid : {R"(transport "mesh"; options { accept-routes #true; })",
                             R"(host-stream "direct"; options { accept-routes #true; })",
                             R"(accept-routes #true; options { accept-routes #true; })",
                             R"(options "invalid")"})
            require(!explicit_mesh(invalid),"reject ambiguous or unstructured mesh settings");
        require(!mesh_accepted(R"(outbounds { direct; }
endpoints { tailscale "ts" { ephemeral #true; on-demand #true; }; }
routing { final "ts"; })"), "Tailscale rejects unsupported on-demand");
        constexpr std::string_view kIn = "inbounds { inbound \"in\" type=\"socks5\" { listen host=\"127.0.0.1\" port=1080; authentication \"none\"; }; }\n";
        require(!config::parse_kdl(std::format("{}workers 17\noutbounds {{ outbound \"direct\" type=\"direct\"; }}\nendpoints {{ endpoint \"ts\" type=\"tailscale\" {{ ephemeral #true; }}; }}\nrouting {{ final \"ts\"; }}\n", kIn)).has_value(), "P1-A reject Tailscale workers > 16");
        require(!config::parse_kdl(std::format("{}outbounds {{ outbound \"direct\" type=\"direct\"; }}\nendpoints {{ endpoint \"wg\" type=\"wireguard\" {{ private-key-file \"/etc/nexus/wg.priv\"; on-demand #true; detour \"direct\"; server host=\"198.51.100.11\" port=51820; peer-public-key-file \"/etc/nexus/p1.pub\"; }}; }}\nrouting {{ final \"wg\"; }}\n", kIn)).has_value(), "P1-C reject WireGuard detour + on-demand");
        require(!wireguard("",R"(allowed-ips "10.0.0.1/24")"),"reject non-canonical WireGuard allowed-ips CIDR");
        require(!mesh_accepted(std::format("{}outbounds {{ outbound \"direct\" type=\"direct\"; }}\nendpoints {{ endpoint \"ts-bad\" type=\"tailscale\" {{ advertise-routes \"10.20.0.1/24\"; }}; }}\nrouting {{ final \"ts-bad\"; }}\n", kIn)), "P1-D reject non-canonical Tailscale advertise-routes CIDR");
        require(!config::parse_kdl(std::format("{}outbounds {{ outbound \"direct\" type=\"direct\"; outbound \"ts\" type=\"tailscale\" {{ endpoint-file \"/etc/nexus/ts.kdl\"; }}; }}\nrouting {{ final \"ts\"; }}\n", kIn)).has_value(), "reject deleted outbound type=tailscale");
    }
}

#include "support/tailscale_mesh.hpp"
#include "support/tailscale_reply_table.hpp"

int main() {
    tailscale::ParseScope scope(mesh_fixture::keys());
    test_tailscale_reply_table();
    test_advertised_endpoints();
    test_discovery_reset();
    test_tailscale_advertise_exit_and_magic_dns();
    test_tailscale_multi_worker_hub();
    test_tailscale_mesh_pump();
    test_detour_cancel();
    test_mesh_fragment_rejection();
    test_kdl_tailscale_and_wireguard_config();
    std::cout << "tailscale_wg_unit: ALL PASSED\n";
    return 0;
}
