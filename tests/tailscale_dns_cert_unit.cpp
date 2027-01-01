#include "../include/nexus/protocol_wireguard.h"
#include "../include/nexus/protocol_mesh.h"

import std;
import plugin.tailscale.services;
import relay.plugin_keys;
import relay.module_loader;
import crypto;
import plugin.tailscale.http;
import plugin.tailscale.cert_client;
import plugin.tailscale.control;
import plugin.tailscale.control_messages;
import plugin.tailscale.dns_transport;
import plugin.tailscale.magic_dns;
import plugin.tailscale.map_session;
import plugin.tailscale.snapshot;

#include "support/tailscale_fixture.hpp"

namespace {
    namespace cc = tailscale::cert_client;
    namespace cm = tailscale::control_messages;
    namespace dt = tailscale::dns_transport;
    namespace md = tailscale::magic_dns;
    namespace ms = tailscale::map_session;
    namespace noise = tailscale::control;

    auto require(bool cond, std::string_view msg) -> void {
        if (!cond) {
            std::cerr << "FAIL: " << msg << '\n';
            std::exit(1);
        }
    }

    auto to_bytes(std::string_view s) -> std::span<std::uint8_t const> {
        return {reinterpret_cast<std::uint8_t const*>(s.data()), s.size()};
    }

    auto hex_of(std::span<std::uint8_t const, 32> key) -> std::string {
        constexpr std::string_view kHex = "0123456789abcdef";
        std::string out;
        out.reserve(64);
        for (auto b : key) { out.push_back(kHex[b >> 4]); out.push_back(kHex[b & 0x0f]); }
        return out;
    }

    auto frame_map(std::string_view json) -> std::vector<std::uint8_t> {
        std::vector<std::uint8_t> out(4 + json.size());
        auto n = static_cast<std::uint32_t>(json.size());
        out[0] = static_cast<std::uint8_t>(n);
        out[1] = static_cast<std::uint8_t>(n >> 8);
        out[2] = static_cast<std::uint8_t>(n >> 16);
        out[3] = static_cast<std::uint8_t>(n >> 24);
        std::ranges::copy(json, out.begin() + 4);
        return out;
    }

    struct MockChannel {
        std::string method, path, authority, body, reply="{}";
        std::size_t consumed{};
        bool released{}, can_release{};
        auto handle() noexcept -> nx_mesh_http* { return reinterpret_cast<nx_mesh_http*>(this); }
        static auto state(nx_mesh_http* p) noexcept -> MockChannel& { return *reinterpret_cast<MockChannel*>(p); }
        static auto submit(nx_mesh_http* p,nx_http_message const* msg,int end_stream,nx_mesh_request* ticket) -> int {
            auto& self=state(p);
            self.method.assign(msg->method.data,msg->method.size);
            self.path.assign(msg->target.data,msg->target.size);
            self.authority.assign(msg->authority.data,msg->authority.size);
            self.body.assign(msg->body.data,msg->body.size);
            self.consumed=0;
            self.released=false;
            *ticket={1,1,1};
            if (!end_stream || msg->version!=2 || !msg->has_length || msg->length!=msg->body.size) return -1;
            auto expected=std::to_string(msg->body.size);
            bool found=false;
            for (auto const& header:std::span(msg->headers,msg->count)) {
                if (std::string_view(header.name.data,header.name.size)!="content-length") continue;
                if (found || std::string_view(header.value.data,header.value.size)!=expected) return -1;
                found=true;
            }
            return found ? 0 : -1;
        }
        static auto response(nx_mesh_http* p,nx_mesh_request,nx_http_message* out) -> int {
            auto& self=state(p);
            auto remaining=std::string_view(self.reply).substr(self.consumed);
            out->status=200;
            out->body={remaining.data(),std::min<std::size_t>(3,remaining.size())};
            out->remote_end=remaining.empty();
            out->close=out->remote_end;
            return 0;
        }
        static auto consume(nx_mesh_http* p,nx_mesh_request,std::size_t n) -> int {
            auto& self=state(p);
            self.consumed+=n;
            return self.consumed<=self.reply.size() ? 0 : -1;
        }
        static auto release(nx_mesh_http* p,nx_mesh_request) -> int {
            auto& self=state(p);
            self.released=self.can_release;
            return self.released;
        }
        static inline constexpr nx_mesh_http_v2 api{
            .version=NX_MESH_HTTP_ABI,.size=sizeof(nx_mesh_http_v2),
            .submit=submit,.tx_consumed=[](nx_mesh_http*,nx_mesh_request){return 1;},.response=response,.consume=consume,.release=release};
    };

    auto test_batch_dns_delta() -> void {
        std::string input=R"({"Nameservers":["1.1.1.1","8.8.8.8"],"Resolvers":[{"Addr":"8.8.8.8"}],"Routes":{"Corp.Internal.":[)";
        for (unsigned i=0;i<67;++i) {
            if (i) input+=',';
            input+=R"({"Addr":"tls://resolver.test","UseWithExitNode":true})";
        }
        input+=R"(],"local.":[]},"ExtraRecords":[{"Name":"Host.TS.NET.","Type":"txt","Value":"a\u0020b"}]})";
        std::optional<md::DnsConfig> live;
        auto apply=[&](std::string_view json) {
            return md::apply_dns_delta(live,{cm::Presence::value,json},{});
        };
        require(apply(input) && live && live->resolvers.size()==2 && live->resolvers[0].addr=="8.8.8.8",
                "prioritize explicit resolvers and deduplicate legacy nameservers");
        require(live->split_routes.contains("local") && live->split_routes["local"].empty() &&
                live->split_routes["corp.internal"].size()==67 &&
                live->split_routes["corp.internal"].back().use_with_exit_node,"retain route groups across callback batches");
        require(live->extra_records.size()==1 && live->extra_records[0].type=="TXT" &&
                live->extra_records[0].value=="a b","decode escaped extra record");
        input.insert(input.size()-1,R"(,"Proxied":5)");
        require(!apply(input) && live && live->split_routes["corp.internal"].size()==67 &&
                live->extra_records.size()==1,"discard a partially staged DNS batch on failure");
        require(!apply(R"({"Resolvers":[{"BootstrapResolution":[123]}]})"),"reject invalid bootstrap list");
    }

    auto test_dns_transport_engine() -> void {
        auto self_priv = *crypto::X25519Private::generate();
        auto exit_priv = *crypto::X25519Private::generate();
        auto db_priv = *crypto::X25519Private::generate();
        auto expired_priv = *crypto::X25519Private::generate();
        auto self_pub = *noise::NodePublic::from_bytes(*self_priv.public_key());
        auto exit_pub = *noise::NodePublic::from_bytes(*exit_priv.public_key());
        auto db_pub = *noise::NodePublic::from_bytes(*db_priv.public_key());
        auto expired_pub = *noise::NodePublic::from_bytes(*expired_priv.public_key());

        auto map_json = std::format(R"({{
            "Node": {{"ID": 1, "Name": "nexus-gw.tailnet.ts.net.", "Key": "nodekey:{}",
                      "Addresses": ["100.64.0.1/32", "fd7a:115c:a1e0::1/128"], "MachineAuthorized": true}},
            "Peers": [
                {{"ID": 2, "Name": "exit-us.tailnet.ts.net.", "Key": "nodekey:{}",
                  "Addresses": ["100.64.0.2/32", "fd7a:115c:a1e0::2/128"], "MachineAuthorized": true}},
                {{"ID": 3, "Name": "db-srv.tailnet.ts.net.", "Key": "nodekey:{}",
                  "Addresses": ["100.64.0.3/32"], "MachineAuthorized": true}},
                {{"ID": 4, "Name": "old-box.tailnet.ts.net.", "Key": "nodekey:{}",
                  "Addresses": ["100.64.0.4/32"], "MachineAuthorized": true, "Expired": true}}
            ],
            "Domain": "tailnet.ts.net",
            "DNSConfig": {{
                "Proxied": true,
                "Domains": ["tailnet.ts.net", "corp.internal"],
                "Resolvers": [{{"Addr": "1.1.1.1:53", "UseWithExitNode": true}}, {{"Addr": "8.8.8.8:53"}}],
                "FallbackResolvers": [{{"Addr": "9.9.9.9:53"}}],
                "Routes": {{
                    "corp.internal": [{{"Addr": "10.99.0.53:53"}}],
                    "eng.corp.internal": [{{"Addr": "10.99.1.53:5353"}}],
                    "localonly.corp.internal": []
                }},
                "ExtraRecords": [
                    {{"Name": "portal.localonly.corp.internal.", "Type": "A", "Value": "10.200.0.10"}},
                    {{"Name": "portal.localonly.corp.internal", "Type": "AAAA", "Value": "fd00::10"}}
                ]
            }},
            "PacketFilter": []
        }})", hex_of(self_pub.view()), hex_of(exit_pub.view()), hex_of(db_pub.view()), hex_of(expired_pub.view()));

        std::vector<std::uint8_t> storage(65536);
        auto candidate = std::make_unique<cm::MapCandidate>();
        auto state = std::make_unique<ms::State>();
        auto scratch = std::make_unique<tailscale::snapshot::Scratch>();
        ms::Session session({self_pub, 1, 1}, storage, *candidate, *state, *scratch);
        require(!session.feed(frame_map(map_json)).error && state->ready(), "session fed DNSConfig");

        // 1. Default options: accept_default_resolvers=false, accept_search_domain=false.
        dt::TailscaleDnsEngine engine;
        auto resolve=[&](std::string_view name,std::uint16_t type) {
            auto opts=engine.options();
            return engine.resolve(name,type,opts.accept_default_resolvers,opts.accept_search_domain);
        };
        require(engine.sync_from_state(*state) == 1 && engine.ready(), "engine synced from MapSession");
        require(engine.search_domains().size() == 2 && engine.search_domains()[0] == "tailnet.ts.net" &&
                engine.search_domains()[1] == "corp.internal", "search_domains exposed");
        auto srv_addrs = engine.server_addresses();
        require(std::ranges::find(srv_addrs, "10.99.0.53") != srv_addrs.end() &&
                std::ranges::find(srv_addrs, "1.1.1.1") != srv_addrs.end(), "server_addresses collected");

        // MagicDNS A / AAAA / unsupported QTYPE (MX -> NOERROR/NODATA) + expired peer excluded!
        auto a_exit = resolve("EXIT-US.tailnet.ts.net.", dt::qtype_a);
        require(a_exit.action == dt::Action::answer_local && a_exit.ipv4.size() == 1 &&
                a_exit.ipv4[0] == std::array<std::uint8_t, 4>{100, 64, 0, 2} && a_exit.ipv6.empty(),
                "MagicDNS A lookup");
        auto aaaa_exit = resolve("exit-us.tailnet.ts.net", dt::qtype_aaaa);
        require(aaaa_exit.action == dt::Action::answer_local && aaaa_exit.ipv4.empty() && aaaa_exit.ipv6.size() == 1 &&
                aaaa_exit.ipv6[0] == std::array<std::uint8_t, 16>{0xfd, 0x7a, 0x11, 0x5c, 0xa1, 0xe0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2},
                "MagicDNS AAAA lookup");
        auto mx_exit = resolve("exit-us.tailnet.ts.net", 15 /*MX*/);
        require(mx_exit.action == dt::Action::answer_local && mx_exit.ipv4.empty() && mx_exit.ipv6.empty(),
                "existing MagicDNS host with MX qtype returns NOERROR/NODATA");
        auto exp_res = resolve("old-box.tailnet.ts.net", dt::qtype_a);
        require(exp_res.action == dt::Action::nxdomain, "expired peer excluded -> NXDOMAIN");

        // ExtraRecords under resolver-less local route answered locally; unknown under same route -> NXDOMAIN (not forwarded!).
        auto extra_a = resolve("portal.localonly.corp.internal", dt::qtype_any);
        require(extra_a.action == dt::Action::answer_local && extra_a.ipv4.size() == 1 && extra_a.ipv6.size() == 1 &&
                extra_a.ipv4[0] == std::array<std::uint8_t, 4>{10, 200, 0, 10}, "ExtraRecords A+AAAA");
        auto local_nx = resolve("missing.localonly.corp.internal", dt::qtype_a);
        require(local_nx.action == dt::Action::nxdomain && local_nx.forwards.empty(),
                "resolver-less route returns NXDOMAIN without forwarding to parent corp.internal");

        // 4via6 resolution.
        auto via = resolve("10-20-30-40-via-0x10a.tailnet.ts.net", dt::qtype_aaaa);
        require(via.action == dt::Action::answer_local && via.ipv6.size() == 1 &&
                via.ipv6[0] == std::array<std::uint8_t, 16>{0xfd, 0x7a, 0x11, 0x5c, 0xa1, 0xe0, 0x0b, 0x1a, 0, 0, 0x01, 0x0a, 10, 20, 30, 40},
                "4via6 AAAA resolution");

        // PTR reverse DNS lookups (IPv4 & IPv6 Tailnet peers + unassigned Tailnet IP -> NXDOMAIN).
        auto ptr4 = resolve("2.0.64.100.in-addr.arpa.", dt::qtype_ptr);
        require(ptr4.action == dt::Action::answer_local && ptr4.ptr_targets.size() == 1 &&
                ptr4.ptr_targets[0] == "exit-us.tailnet.ts.net.", "IPv4 PTR resolution");
        auto ptr6 = resolve("2.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.e.1.a.c.5.1.1.a.7.d.f.ip6.arpa.", dt::qtype_ptr);
        require(ptr6.action == dt::Action::answer_local && ptr6.ptr_targets.size() == 1 &&
                ptr6.ptr_targets[0] == "exit-us.tailnet.ts.net.", "IPv6 PTR resolution");
        auto ptr_nx = resolve("99.0.64.100.in-addr.arpa", dt::qtype_ptr);
        require(ptr_nx.action == dt::Action::nxdomain, "unassigned Tailscale CGNAT IP PTR -> authoritative NXDOMAIN");
        require(!dt::parse_reverse_ip("01.0.64.100.in-addr.arpa").has_value(), "reject leading-zero reverse IPv4");

        // Split-DNS longest suffix match.
        auto sp_eng = resolve("svc.eng.corp.internal", dt::qtype_a);
        require(sp_eng.action == dt::Action::forward && sp_eng.forwards.size() == 1 &&
                sp_eng.forwards[0].upstreams.size() == 1 && sp_eng.forwards[0].upstreams[0].addr == "10.99.1.53" &&
                sp_eng.forwards[0].upstreams[0].port == 5353 && !sp_eng.forwards[0].is_default_resolver,
                "split-DNS longest suffix eng.corp.internal");
        auto sp_corp = resolve("mail.corp.internal", dt::qtype_a);
        require(sp_corp.action == dt::Action::forward && sp_corp.forwards[0].upstreams[0].addr == "10.99.0.53",
                "split-DNS parent corp.internal");

        // External domain with accept_default_resolvers=false -> NXDOMAIN; single-label with accept_search_domain=false -> NXDOMAIN!
        require(resolve("example.com", dt::qtype_a).action == dt::Action::nxdomain,
                "external domain rejected when accept_default_resolvers=false");
        require(resolve("db-srv", dt::qtype_a).action == dt::Action::nxdomain,
                "single-label NOT expanded when accept_search_domain=false");
        require(!engine.preferred_domain("db-srv") && !engine.preferred_domain("example.com") &&
                engine.preferred_domain("db-srv.tailnet.ts.net") && engine.preferred_domain("svc.corp.internal") &&
                engine.preferred_domain("2.0.64.100.in-addr.arpa"), "preferred_domain without search expansion");

        // 2. Enable accept_default_resolvers=true + accept_search_domain=true!
        engine.set_options(dt::Options{.accept_default_resolvers = true, .accept_search_domain = true, .via_exit_node = false});

        auto ext = resolve("example.com", dt::qtype_a);
        require(ext.action == dt::Action::forward && ext.forwards.size() == 1 && ext.forwards[0].is_default_resolver &&
                ext.forwards[0].upstreams.size() == 2 && ext.forwards[0].upstreams[0].addr == "1.1.1.1",
                "external domain forwards to default resolvers when accept_default_resolvers=true");

        engine.set_options(dt::Options{.accept_default_resolvers = true, .accept_search_domain = true, .via_exit_node = true});
        auto ext_exit = resolve("example.com", dt::qtype_a);
        require(ext_exit.action == dt::Action::forward && ext_exit.forwards[0].upstreams.size() == 1 &&
                ext_exit.forwards[0].upstreams[0].addr == "1.1.1.1", "via_exit_node filters UseWithExitNode resolvers");

        // Search domain expansion: local peer "db-srv" resolves via tailnet.ts.net; unknown "api" expands to api.corp.internal!
        auto sd_local = resolve("db-srv", dt::qtype_a);
        require(sd_local.action == dt::Action::answer_local && sd_local.canonical_qname == "db-srv" &&
                sd_local.matched_fqdn == "db-srv.tailnet.ts.net" && sd_local.ipv4.size() == 1 &&
                sd_local.ipv4[0] == std::array<std::uint8_t, 4>{100, 64, 0, 3}, "search domain hits local MagicDNS");
        auto sd_fwd = resolve("api", dt::qtype_a);
        require(sd_fwd.action == dt::Action::forward && sd_fwd.forwards.size() == 1 &&
                sd_fwd.forwards[0].query_name == "api.corp.internal" && !sd_fwd.forwards[0].is_default_resolver &&
                sd_fwd.forwards[0].upstreams[0].addr == "10.99.0.53", "search domain expands to split-DNS route");
        require(engine.preferred_domain("db-srv") && engine.preferred_domain("api"),
                "preferred_domain matches search-expanded host & split route");

        // Sequential exchange() when search_domains has forwarded domain BEFORE tailnet suffix!
        md::DnsConfig flipped = *state->dns_config();
        flipped.search_domains = {"corp.internal", "tailnet.ts.net"};
        flipped.resolvers.clear();
        flipped.fallback_resolvers.clear();
        engine.update(flipped, state->peers(), state->self());
        int forward_calls = 0;
        auto ex = engine.exchange("db-srv", dt::qtype_a, [&](dt::ForwardAttempt const& attempt) {
            ++forward_calls;
            require(attempt.query_name == "db-srv.corp.internal", "tried corp.internal first");
            return dt::QueryDecision{.action = dt::Action::nxdomain};
        });
        require(forward_calls == 1 && ex.action == dt::Action::answer_local && ex.canonical_qname == "db-srv" &&
                ex.matched_fqdn == "db-srv.tailnet.ts.net" && ex.ipv4[0] == std::array<std::uint8_t, 4>{100, 64, 0, 3},
                "sequential exchange falls through from split-DNS NXDOMAIN to local MagicDNS");
        require(resolve("example.com", dt::qtype_a).action == dt::Action::no_default_resolvers,
                "accept_default_resolvers=true with no default resolvers returns no_default_resolvers");

        // Concurrent reader/writer safety stress test (ASan/UBSan).
        std::atomic<bool> stop{false};
        std::vector<std::thread> readers;
        for (int i = 0; i < 4; ++i) {
            readers.emplace_back([&] {
                tailscale::ParseScope scope(mesh_fixture::keys());
                while (!stop.load(std::memory_order_relaxed)) {
                    auto r = resolve("exit-us.tailnet.ts.net", dt::qtype_a);
                    require(!engine.ready() || (r.action == dt::Action::answer_local && r.ipv4.size() == 1),
                            "concurrent DNS read");
                }
            });
        }
        for (int i = 0; i < 32; ++i) engine.sync_from_state(*state);
        stop.store(true, std::memory_order_relaxed);
        for (auto& th : readers) th.join();
    }

    auto test_cert_domains_and_set_dns_client() -> void {
        auto self_priv = *crypto::X25519Private::generate();
        auto self_pub = *noise::NodePublic::from_bytes(*self_priv.public_key());

        // 1. Parse CertDomains from BOTH DNSConfig.CertDomains and Node.CertDomains (deduplicated!).
        auto map_json = std::format(R"({{
            "Node": {{"ID": 1, "Name": "gw.tailnet.ts.net.", "Key": "nodekey:{}",
                      "Addresses": ["100.64.0.1/32"], "MachineAuthorized": true,
                      "CertDomains": ["gw.tailnet.ts.net.", "alt.tailnet.ts.net"]}},
            "Domain": "tailnet.ts.net",
            "DNSConfig": {{
                "Proxied": true,
                "CertDomains": ["GW.TAILNET.TS.NET", "svc.tailnet.ts.net."]
            }},
            "PacketFilter": []
        }})", hex_of(self_pub.view()));

        std::vector<std::uint8_t> storage(65536);
        auto candidate = std::make_unique<cm::MapCandidate>();
        auto state = std::make_unique<ms::State>();
        auto scratch = std::make_unique<tailscale::snapshot::Scratch>();
        ms::Session session({self_pub, 1, 1}, storage, *candidate, *state, *scratch);
        require(!session.feed(frame_map(map_json)).error && state->ready(), "parse MapResponse with CertDomains");

        auto cds = state->cert_domains();
        require(cds.size() == 3 && cds[0] == "gw.tailnet.ts.net" && cds[1] == "svc.tailnet.ts.net" &&
                cds[2] == "alt.tailnet.ts.net", "merged deduplicated cert_domains() from DNSConfig + Self");
        require(state->self()->cert_domains.size() == 2 && state->dns_config()->cert_domains.size() == 2,
                "cert_domains preserved on both Self and DnsConfig");

        // Duplicate/invalid Node.CertDomains rejected by strict parser.
        auto dup_cd = std::format(R"({{"Node":{{"ID":1,"Key":"nodekey:{}","CertDomains":["a.ts.net","a.ts.net"]}}}})",
                                  hex_of(self_pub.view()));
        cm::MapCandidate bad_cand;
        require(!cm::parse_map(to_bytes(dup_cd), {self_pub, 1, 2}, bad_cand).has_value(),
                "reject duplicate Node.CertDomains");

        // 2. CertCoordinator domain policy + ACME DNS-01 /machine/set-dns encoding.
        cc::CertCoordinator coord;
        require(coord.sync_from_state(*state) == 1, "coordinator synced cert domains");
        require(coord.is_domain_allowed("gw.tailnet.ts.net") && coord.is_domain_allowed("*.gw.tailnet.ts.net") &&
                coord.is_domain_allowed("SVC.TAILNET.TS.NET.") && !coord.is_domain_allowed("evil.tailnet.ts.net") &&
                !coord.is_domain_allowed("sub.gw.tailnet.ts.net"), "exact + wildcard CertDomains authorization");

        auto ch_name = cc::acme_challenge_name("*.GW.TAILNET.TS.NET.");
        require(ch_name && *ch_name == "_acme-challenge.gw.tailnet.ts.net", "wildcard ACME challenge name");
        for (auto bad_dom : {"", "localhost", "*.localhost", "*.*.gw.ts.net", "-bad.ts.net", "bad-.ts.net"}) {
            require(!cc::normalize_cert_domain(bad_dom).has_value(), std::string("reject bad cert domain: ") + bad_dom);
        }

        auto dns_req = coord.prepare_dns01_request("*.gw.tailnet.ts.net", "acme-txt-digest-value-123", self_pub);
        require(dns_req && dns_req->name == "_acme-challenge.gw.tailnet.ts.net" && dns_req->type == "TXT" &&
                dns_req->value == "acme-txt-digest-value-123" && dns_req->version == 148,
                "prepare_dns01_request built SetDnsRequest");
        auto denied = coord.prepare_dns01_request("unauthorized.ts.net", "val", self_pub);
        require(!denied && denied.error().error == cc::Error::domain_not_allowed, "reject unauthorized cert domain");

        auto encoded = cc::encode_set_dns_request(*dns_req);
        require(encoded && encoded->contains(R"("Version":148)") &&
                encoded->contains(std::format(R"("NodeKey":"nodekey:{}")", hex_of(self_pub.view()))) &&
                encoded->contains(R"("Name":"_acme-challenge.gw.tailnet.ts.net")") &&
                encoded->contains(R"("Type":"TXT")") &&
                encoded->contains(R"("Value":"acme-txt-digest-value-123")"), "encode_set_dns_request wire JSON");

        // Reject zero key, missing _acme-challenge prefix, control chars in Value.
        cc::SetDnsRequest bad_req = *dns_req;
        bad_req.node_key = noise::NodePublic{};
        require(!cc::encode_set_dns_request(bad_req).has_value(), "reject zero NodeKey in SetDNSRequest");
        bad_req = *dns_req;
        bad_req.name = "gw.tailnet.ts.net";
        require(!cc::encode_set_dns_request(bad_req).has_value(), "reject TXT without _acme-challenge. prefix");
        bad_req = *dns_req;
        bad_req.value = "bad\nvalue";
        require(!cc::encode_set_dns_request(bad_req).has_value(), "reject control char in SetDNSRequest value");

        // Response parsing + /machine/id-token codec.
        require(cc::parse_set_dns_response(200, to_bytes("{}")).has_value(), "parse SetDNSResponse 200 {}");
        auto r403 = cc::parse_set_dns_response(403, to_bytes("forbidden"));
        require(!r403 && r403.error() == cc::Failure{cc::Error::http_status, 403}, "parse SetDNSResponse 403");
        require(!cc::parse_set_dns_response(200, to_bytes("not-json")).has_value(), "reject malformed SetDNSResponse");

        auto tok_req = cc::encode_id_token_request({self_pub, "https://vault.example", 148});
        require(tok_req && tok_req->contains(R"("CapVersion":148)") &&
                tok_req->contains(R"("Audience":"https://vault.example")"), "encode TokenRequest");
        auto escaped = cc::encode_id_token_request({self_pub, "a\"b\\c", 148});
        require(escaped && escaped->contains(R"("Audience":"a\"b\\c")"), "escape quotes and backslashes in token request");
        auto utf = cc::parse_id_token_response(200, to_bytes(R"({"IDToken":"A\u0042\uD83D\uDE00"})"));
        require(utf && utf->id_token=="AB\xf0\x9f\x98\x80", "decode JSON escapes in token response");
        auto tok_resp = cc::parse_id_token_response(200, to_bytes(R"({"IDToken":"eyJ.abc.def"})"));
        require(tok_resp && tok_resp->id_token == "eyJ.abc.def", "parse TokenResponse");
        require(!cc::parse_id_token_response(200, to_bytes(R"({"IDToken":""})")).has_value(), "reject empty IDToken");

        // 3. Certificate cache lookup (exact + wildcard + renewal + revocation purge).
        cc::CachedCertificate wc;
        wc.cert_pem = "-----BEGIN CERTIFICATE-----\nFAKE\n-----END CERTIFICATE-----\n";
        wc.key_pem = "-----BEGIN PRIVATE KEY-----\nSECRET\n-----END PRIVATE KEY-----\n";
        wc.not_before_epoch = 1000;
        wc.not_after_epoch = 1000 + 90 * 86400;
        require(coord.store_certificate("*.gw.tailnet.ts.net", wc).has_value(), "store wildcard cert");
        auto got = coord.get_certificate("app.gw.tailnet.ts.net", 2000, 3600);
        require(got && got->cert_pem == wc.cert_pem, "wildcard SNI lookup matched");
        require(!coord.get_certificate("a.b.gw.tailnet.ts.net", 2000).has_value(), "wildcard does not match multi-label");
        require(!coord.needs_renewal("*.gw.tailnet.ts.net", 2000, 14 * 86400), "fresh cert does not need renewal");
        require(coord.needs_renewal("*.gw.tailnet.ts.net", wc.not_after_epoch - 10 * 86400, 14 * 86400),
                "near-expiry cert needs renewal");
        require(!wc.valid_at(2000, std::numeric_limits<std::int64_t>::max()), "overflow-safe valid_at");

        // Revoking gw.tailnet.ts.net in CertDomains purges its cached cert!
        std::array<std::string, 1> narrowed{"svc.tailnet.ts.net"};
        coord.update_cert_domains(narrowed);
        require(!coord.get_certificate("app.gw.tailnet.ts.net", 2000).has_value(),
                "revoked cert domain purged from cache");

        MockChannel channel;
        tailscale::Request request;
        auto post=[&](std::string_view path,std::string_view body) {
            return request.submit(channel.api,channel.handle(),"controlplane.tailscale.com",path,to_bytes(body),123);
        };
        auto collect=[&] {
            return request.collect(channel.api,channel.handle(),cc::max_control_reply_bytes);
        };
        require(post(cc::set_dns_path,*encoded) && request.pending && request.deadline==123 &&
                channel.method=="POST" && channel.path=="/machine/set-dns" &&
                channel.authority=="controlplane.tailscale.com" && channel.body==*encoded,"submit set-dns over H2");
        auto status=collect();
        require(status && !*status && request.pending && !channel.released,"wait for provider release");
        channel.can_release=true;
        status=collect();
        require(status && *status==200 && !request.pending && channel.released &&
                cc::parse_set_dns_response(*status,request.response).has_value(),"finish set-dns H2 exchange");

        channel.reply=R"({"IDToken":"jwt.test.token"})";
        require(post(cc::id_token_path,*tok_req) && channel.path=="/machine/id-token" && channel.body==*tok_req,
                "submit id-token over H2");
        status=collect();
        require(status && *status==200 && channel.released && channel.consumed==channel.reply.size(),
                "collect segmented id-token response");
        auto result=cc::parse_id_token_response(*status,request.response);
        require(result && result->id_token=="jwt.test.token","parse H2 id-token response");
        channel.reply.assign(cc::max_control_reply_bytes+1,'x');
        require(post(cc::id_token_path,*tok_req) && !collect() && !channel.released,
                "oversized control reply requires session retirement");
    }
}

auto main() -> int {
    tailscale::ParseScope scope(mesh_fixture::keys());
    test_batch_dns_delta();
    test_dns_transport_engine();
    test_cert_domains_and_set_dns_client();
    std::cout << "tailscale_dns_cert_unit: ALL PASSED\n";
    return 0;
}
