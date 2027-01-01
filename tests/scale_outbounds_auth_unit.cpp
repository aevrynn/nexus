// Scale regressions for selectors, per-user authentication, provider limits,
// WebSocket batches, route advertisement and packet-filter rules.
#include <csignal>

#include "../include/nexus/protocol_plugin.h"
#include "../include/nexus/protocol_http.h"
#include "../include/nexus/protocol_listener.h"
#include "../include/nexus/protocol_keyed.h"
#include "../include/nexus/protocol_multiplex.h"
#include "../include/nexus/protocol_admission.h"
import std;
import config;
import provider;
import relay;
import rules;
import cli.proxy_selector_state;
import plugin.vless.wire;
import plugin.vless.options;
import plugin.vless.session;
import plugin.anytls.config;
import plugin.shadowsocks.crypto;
import plugin.shadowsocks.directory;
import plugin.hysteria2.profile;
import plugin.tuic.profile;
import plugin.tailscale.packet_filter;
import plugin.tailscale.services;
import control_api.http_ws;
import relay.plugin_keys;
import relay.plugin;
import relay.plugin_options;
import encoding.base64;
import relay.module_loader;
import net.datagram_frame;
import crypto;
import crypto.secret_key_table;
import rulefile;
#include "support/trojan_credentials.hpp"
#include "support/naive_http.hpp"

namespace {
    auto require(bool cond, std::string_view msg) -> void {
        if (!cond) {
            std::cerr << "FAIL: " << msg << '\n';
            std::exit(1);
        }
    }

    auto test_listener_groups() -> void {
        std::string input = "inbounds {\n";
        for (int i = 0; i < 4096; ++i) {
            input += std::format(
                R"(socks5 "s{}" {{ listen host="127.0.{}.{}" port=1090; authentication "none"; }})",
                i, i / 256, i % 256);
            input += '\n';
        }
        auto parse = [&](std::string_view extra) {
            return config::parse_kdl(input + std::string(extra) +
                "\n}\noutbounds { direct \"direct\"; }\nrouting { final \"direct\"; }\n");
        };
        auto valid = parse(R"(
            fixed-udp "udp" { listen host="0.0.0.0" port=1090; target host="127.0.0.1" port=9090; }
            socks5 "v6" { listen host="::" port=1090; authentication "none"; }
            socks5 "ns" { listen host="0.0.0.0" port=1090; authentication "none"; netns "/var/run/netns/test"; }
        )");
        require(valid && valid->inbounds.size() == 4099, valid ? "independent listener groups" : valid.error());
        for (auto host : {"127.0.1.1", "0.0.0.0"}) {
            auto bad = parse(std::format(R"(socks5 "x" {{ listen host="{}" port=1090; authentication "none"; }})", host));
            require(!bad && bad.error().contains("overlap"), "duplicate or wildcard TCP listener");
        }
        auto duplicate = parse(R"(socks5 "s256" { listen host="127.0.0.1" port=1091; authentication "none"; })");
        require(!duplicate && duplicate.error().contains("duplicate inbound name"), "duplicate inbound name");
    }

    auto test_outbounds_and_selectors_scale() -> void {
        constexpr int kPhys = 520;
        constexpr int kGroups = 26;
        std::string kdl =
            "inbounds { inbound \"in0\" type=\"socks5\" { listen host=\"127.0.0.1\" port=1080; authentication \"none\"; }; }\n"
            "outbounds {\n  outbound \"direct\" type=\"direct\"\n";
        for (int i = 0; i < kPhys; ++i) {
            kdl += std::format(
                "  outbound \"p{:03d}\" type=\"socks5\" {{ server host=\"127.0.0.1\" port={}; }}\n",
                i, 10000 + i);
        }
        for (int g = 0; g < kGroups; ++g) {
            kdl += std::format("  outbound \"sel-{:02d}\" type=\"selector\" {{\n", g);
            for (int m = 0; m < 20; ++m) {
                int const idx = g * 20 + m;
                kdl += std::format("    member \"p{:03d}\"\n", idx);
            }
            if (g > 0) kdl += std::format("    member \"sel-{:02d}\"\n", g - 1);
            kdl += "  }\n";
        }
        kdl += "}\nrouting {\n  final \"sel-25\"\n}\n";

        auto parsed = config::parse_kdl(kdl);
        require(parsed.has_value(), parsed ? "" : "520 outbounds + 26 selectors parse: " + parsed.error());
        require(parsed->tcp_proxy_outbounds.size() == kPhys, "520 physical tcp_proxy outbounds parsed");
        require(parsed->selectors.size() == kGroups, "26 selector groups parsed");
        require(parsed->physical_index.size() >= kPhys, "O(1) physical_index populated");
        require(parsed->selector_index.size() == kGroups, "O(1) selector_index populated");

        // O(1) lookup for first, middle, last physical outbound and selector group
        auto i0 = config::configured_outbound_index(*parsed, "p000");
        auto i_mid = config::configured_outbound_index(*parsed, "p260");
        auto i_last = config::configured_outbound_index(*parsed, "p519");
        auto i_sel = config::configured_outbound_index(*parsed, "sel-25");
        require(i0 && i_mid && i_last && i_sel, "O(1) configured_outbound_index lookups succeed");
        require(*i0 != *i_mid && *i_mid != *i_last && *i_last >= 520, "distinct outbound indices > 256");

        // Hot reselect on top selector group
        auto requested = *parsed;
        requested.selectors.back().selected = "p519";
        auto reselected = config::reselect_outbounds(*parsed, requested);
        require(reselected.has_value(), reselected ? "" : "reselect_outbounds: " + reselected.error());
        auto i_after = config::configured_outbound_index(*reselected, "sel-25");
        auto i_519 = config::configured_outbound_index(*reselected, "p519");
        require(i_after && i_519 && *i_after == *i_519, "reselect_outbounds updated O(1) target");

        // Register all 520 TCP proxy outbounds in relay::Server (exceeds old 256 cap)
        // and verify P1-1 (activate_context + compile_route_snapshot TunnelRefBits >256) + P1-2 (queue >16 probes).
        relay::Server server;
        for (int i = 0; i < kPhys; ++i) {
            auto added = server.add_tcp_proxy(parsed->tcp_proxy_outbounds[static_cast<std::size_t>(i)].config);
            require(added.has_value(), added ? "" : "relay::Server::add_tcp_proxy failed: " + added.error());
            require(*added == static_cast<std::size_t>(i) + 2u, "relay::Server outbound index monotonic");
        }
        auto activated = server.activate_context();
        require(activated.has_value(), "P1-1: Server::activate_context() succeeds with 520 outbounds (>256)");
        auto snap = server.compile_route_snapshot({}, 521, {}, {}, config::outbound_distribution(*parsed));
        require(snap.has_value() && snap->tunnel_references.has_value() &&
                snap->tunnel_references->size() == kPhys && snap->tunnel_references->test(kPhys - 1) &&
                !snap->tunnel_references->test(0),
                "P1-1: compile_route_snapshot TunnelRefBits tracks outbound #519 (>256)");
        for (int p = 0; p < 32; ++p) {
            auto probe = std::make_shared<relay::OutboundProbe>();
            require(server.queue_outbound_probe(std::move(probe)), "P1-2: queue_outbound_probe accepts >16 probes");
        }
        server.stop();

        // P2-2: policy::dependency_order supports >4096 nodes
        std::vector<policy::DependencyEdge> dep_edges;
        dep_edges.reserve(4999);
        for (std::size_t i = 1; i < 5000; ++i) dep_edges.push_back({i, i - 1});
        auto dep_ord = policy::dependency_order(5000, dep_edges);
        require(dep_ord.has_value() && dep_ord->size() == 5000, "P2-2: policy::dependency_order handles 5000 nodes (>4096)");

        // P2-3: build_group_tag_map saturates count so 257+ selectors sharing one outbound do not wrap uint8_t
        config::Config shared_cfg = *parsed;
        shared_cfg.selectors.clear();
        for (int s = 0; s < 258; ++s) {
            config::OutboundSelector sel{};
            sel.name = std::format("dup-{:03d}", s);
            sel.members = {"p000"};
            sel.selected = "p000";
            sel.selected_leaf = "p000";
            shared_cfg.selectors.push_back(std::move(sel));
        }
        auto gmap = cli::run_detail::build_group_tag_map(shared_cfg);
        require(gmap && *i0 < gmap->unique_outbound_group.size() && !gmap->unique_outbound_group[*i0].has_value(),
                "P2-3: build_group_tag_map saturates shared-outbound counts at 258 selectors");
        std::cout << "  [PASS] Outbounds & selectors scale (520 physical + activate_context + TunnelRefBits + 32 probes + 5000-node dep + 258-sel saturation)\n";
    }
}

#include "support/scale_auth.hpp"

namespace {
    auto test_config_caps_ws_and_tailscale() -> void {
        std::string kdl =
            "tcp-splice-pipes 512\n"
            "control http-listen=\"127.0.0.1:19090\" {\n";
        for (int i = 0; i < 48; ++i)
            kdl += std::format("  cors-allow-origin \"https://app{:02d}.example.com\"\n", i);
        kdl += "}\n"
               "dns { servers { local \"sys\"; }; final \"sys\"; }\n"
               "http-clients {\n";
        for (int i = 0; i < 24; ++i) {
            kdl += std::format("  hc{:02d} {{\n    outbound \"direct\"\n    domain-resolver \"sys\"\n    ca-file \"/etc/ssl/ca.pem\"\n", i);
            if (i == 0) {
                for (int h = 0; h < 24; ++h)
                    kdl += std::format("    header \"X-Custom-{:02d}\" \"val-{:02d}\"\n", h, h);
            }
            kdl += "  }\n";
        }
        kdl += "}\nproxy-providers {\n";
        std::string long_regex = "^(";
        for (int i = 0; i < 45; ++i) {
            if (i) long_regex.push_back('|');
            long_regex += std::format("region{:02d}", i);
        }
        long_regex += ")$";
        require(long_regex.size() > 256, "test regex exceeds old 256B cap");
        std::string long_prefix = "provider_region_cluster_asia_pacific_node_prefix_01_";
        require(long_prefix.size() > 32, "test tag-prefix exceeds old 32B cap");
        for (int i = 0; i < 72; ++i) {
            kdl += std::format(
                "  provider \"pr{:02d}\" type=\"file\" {{\n    path \"/etc/nexus/p{:02d}.kdl\"\n", i, i);
            if (i == 0) {
                kdl += std::format("    include \"{}\"\n    include \"^extra-[0-9]+$\"\n    exclude \"^blocked-[0-9]+$\"\n    tag-prefix \"{}\"\n",
                                   long_regex, long_prefix);
            }
            kdl += "  }\n";
        }
        kdl += "}\ninbounds { inbound \"in0\" type=\"socks5\" { listen host=\"127.0.0.1\" port=1080; authentication \"none\"; }; }\n"
               "outbounds {\n"
               "  outbound \"direct\" type=\"direct\"\n"
               "  outbound \"ss-mux\" type=\"shadowsocks\" {\n"
               "    server host=\"127.0.0.1\" port=8388; method \"2022-blake3-aes-256-gcm\"; key-file \"/etc/nexus/k\";\n"
               "    multiplex { protocol \"smux-v2\"; max-connections 256; min-streams 4; max-streams 2048; }\n"
               "  }\n"
               "  outbound \"grp\" type=\"url-test\" {\n"
               "    member \"direct\"\n    member \"ss-mux\"\n"
               "    probe-url \"http://127.0.0.1/generate_204\"\n"
               "    probe-concurrency 64\n"
               "    probe-expected-status";
        for (int s = 200; s < 224; ++s) kdl += std::format(" {}", s);
        kdl += "\n";
        for (int i = 0; i < 72; ++i) kdl += std::format("    use \"pr{:02d}\"\n", i);
        kdl += "  }\n}\nrouting { final \"grp\"; }\n";

        auto manifest = config::parse_provider_manifest(kdl);
        require(manifest && manifest->providers.size() == 72, "72 proxy-providers");
        std::map<std::string, std::vector<std::pair<std::string, std::string>>> feeds;
        for (auto const& spec : manifest->providers) {
            auto tag = "node-" + spec.name;
            feeds[spec.name].emplace_back(tag, std::format("outbound \"{}\" type=\"socks5\" {{ server \"127.0.0.1:1089\"; }}\n", tag));
        }
        auto expanded = provider::expand_providers_in_kdl(kdl, feeds);
        require(bool(expanded), expanded ? "" : expanded.error());
        auto cfg = config::parse_kdl(*expanded);
        require(cfg.has_value(), cfg ? "" : "track1 config caps parse: " + cfg.error());
        require(cfg->tcp_splice_pipes == 512, "tcp-splice-pipes 512");
        require(cfg->control_http && cfg->control_http->cors_allow_origins.size() == 48, "48 cors-allow-origin entries");
        require(cfg->http_clients.size() == 24, "24 http-clients");
        require(cfg->http_clients[0].headers.size() == 24, "24 custom headers on http-client");
        auto const& filter = manifest->providers.front().filter;
        require(filter.include_regexes.size() == 2, "dynamic multi-include regex list");
        require(filter.include_regexes.front() == long_regex, "include regex > 256B");
        require(filter.tag_prefix == long_prefix, "tag-prefix > 32B");
        {
            std::vector<provider::ParsedProxy> sample;
            sample.push_back({.tag = "region00"});
            sample.push_back({.tag = "region44"});
            sample.push_back({.tag = "extra-7"});
            sample.push_back({.tag = "blocked-1"});
            sample.push_back({.tag = "region99"});
            auto applied = provider::apply_filter(sample, filter);
            require(applied.has_value() && sample.size() == 3, "provider::apply_filter handles >256B regex & multi-include");
        }
        auto ss = std::ranges::find(cfg->tcp_proxy_outbounds, "ss-mux", &config::NamedTcpProxyOutbound::name);
        require(ss != cfg->tcp_proxy_outbounds.end() && ss->config.multiplex && ss->config.multiplex->max_connections == 256, "mux max-connections 256");
        require(cfg->selectors.size() == 1 && cfg->selectors[0].members.size() == 74, "72 expanded provider members plus two static members");
        require(cfg->selectors[0].probe.probe_concurrency == 64, "probe-concurrency 64");
        require(cfg->selectors[0].probe.expected_status.size() == 24, "24 probe-expected-status ranges");

        // relay::Server::set_tcp_splice_pipes(512)
        std::signal(SIGPIPE, SIG_IGN);
        relay::Server srv;
        require(srv.set_tcp_splice_pipes(512), "relay::Server::set_tcp_splice_pipes(512)");

        // 2. WebSocket batch array (>16 items)
        std::string ws_json = "{\"items\":[";
        for (int i = 0; i < 64; ++i) {
            if (i) ws_json.push_back(',');
            ws_json += std::format("\"ch-{:02d}\"", i);
        }
        ws_json += "]}";
        auto items = control_api::http_detail::extract_json_string_array(ws_json, "items");
        require(items.has_value() && items->size() == 64 && items->front() == "ch-00" && items->back() == "ch-63",
                "WS extract_json_string_array supports 64 items (>16)");

        // 3. Tailscale advertise-routes (>64 CIDRs)
        std::string ts_ep =
            "outbounds { outbound \"direct\" type=\"direct\"; }\n"
            "endpoints { endpoint \"ts0\" type=\"tailscale\" { control-url \"https://control.example.com\"; control-address \"198.51.100.10\"; "
            "control-key \"mkey:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\"; ca-file \"/etc/ssl/ca.pem\"; "
            "auth-key-file \"/etc/nexus/ts.key\"; interface-name \"ts0\"; ephemeral #true; listen host=\"127.0.0.1\" port=41641; advertise-routes";
        for (int i = 0; i < 100; ++i) ts_ep += std::format(" \"10.{}.0.0/16\"", i + 1);
        ts_ep += "; }; }\nrouting { final \"ts0\"; }\n";
        auto parsed_ts = config::parse_kdl(ts_ep);
        require(parsed_ts && parsed_ts->endpoints.size() == 1, "Tailscale endpoint");
        auto const& spec = std::get<config::TailscaleEndpoint>(parsed_ts->endpoints.front().config).spec;
        relay::plugin::Options options;
        require(bool(options.assign(spec)), "Tailscale options");
        auto nodes = std::span(options.get()->nodes, options.get()->count);
        auto routes = std::ranges::find_if(nodes, [](auto const& n) { return std::string_view(n.name.data, n.name.size) == "advertise-routes"; });
        require(routes != nodes.end() && routes->argument_count == 100, "Tailscale advertises 100 CIDRs");

        // 4. Tailscale packet_filter (>512 rules -> 1024 rules + merged-range binary search)
        std::string acl = "[";
        for (int i = 0; i < 1024; ++i) {
            if (i) acl.push_back(',');
            int const a = (i / 256) + 1;
            int const b = i % 256;
            acl += std::format(
                "{{\"SrcIPs\":[\"10.{}.{}.0/24\"],\"DstPorts\":[{{\"IP\":\"100.64.0.1\",\"Ports\":{{\"First\":{},\"Last\":{}}}}}],\"IPProto\":[6]}}",
                a, b, 1000 + i, 1000 + i);
        }
        acl += "]";
        tailscale::ParseScope scope(*relay::plugin::key_services());
        tailscale::packet_filter::Filter pf;
        auto up = pf.update(acl, std::nullopt);
        require(up.has_value(), "Tailscale packet_filter accepts 1024 ACL rules (>512)");
        auto mk_ip4 = [](std::uint8_t x, std::uint8_t y, std::uint8_t z, std::uint8_t w) {
            tailscale::packet_filter::Address addr{};
            addr.family = 4;
            addr.bytes[0] = x; addr.bytes[1] = y; addr.bytes[2] = z; addr.bytes[3] = w;
            return addr;
        };
        auto dst = mk_ip4(100, 64, 0, 1);
        require(pf.matches(mk_ip4(10, 1, 0, 42), dst, 6, 1000), "packet_filter matches rule #0");
        require(pf.matches(mk_ip4(10, 3, 0, 9), dst, 6, 1512), "packet_filter matches rule #512");
        require(pf.matches(mk_ip4(10, 4, 255, 7), dst, 6, 2023), "packet_filter matches rule #1023");
        require(!pf.matches(mk_ip4(10, 4, 255, 7), dst, 6, 1000), "packet_filter rejects mismatched port");
        require(!pf.matches(mk_ip4(10, 99, 1, 1), dst, 6, 1512), "packet_filter rejects unmatched source");
        require(tailscale::packet_filter::max_chunks == 64, "packet_filter anti-DoS max_chunks preserved");

        std::cout << "  [PASS] Config caps (http-clients/headers/providers/probes/regex/cors/mux/splice), WS (>16), Tailscale (>64 routes, 1024 ACL rules)\n";
    }
}

auto main() -> int {
    std::cout << "Running Wave 37 Track 1 hard-limits removal scale & correctness tests...\n";
    test_listener_groups();
    test_outbounds_and_selectors_scale();
    test_multi_user_inbound_configs();
    test_o1_auth_tables();
    test_config_caps_ws_and_tailscale();
    std::cout << "ALL WAVE 37 TRACK 1 TESTS PASSED\n";
    return 0;
}
