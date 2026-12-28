#pragma once
#include "provider_watch.hpp"

    auto test_provider_manifest_fast_path(TempDir const& tmp) -> void {
        auto cfg = (tmp.path / "escaped.kdl").string();
        using Providers = cli::ProxyProviderManager;
        constexpr std::string_view native = "// original text\noutbounds { direct; }\n";
        auto plain = Providers::prepare_readonly(native, cfg);
        check(plain && plain->expanded_kdl == native && !plain->has_providers() && plain->summaries().empty(),
              "native input is preserved verbatim");
        auto empty = Providers::prepare_readonly(R"kdl("\u{70}roxy-providers" {}
outbounds { direct; }
)kdl", cfg);
        check(empty && !empty->has_providers() && !empty->expanded_kdl.contains("roxy-providers") &&
              empty->expanded_kdl.contains("direct"), "unescape and remove an empty provider block");
        auto missing = Providers::prepare_readonly(R"kdl(outbounds { selector "g" { "\u{75}se" "missing"; } })kdl", cfg);
        check(!missing && missing.error().contains("missing"), "unescape and reject unbound provider use");
    }

    auto test_r3_p1_3_multi_provider_collision(TempDir const& tmp) -> void {
        auto sub_a = tmp.path / "sub_a.yaml";
        auto sub_b = tmp.path / "sub_b.yaml";
        auto cfg_path = tmp.path / "multi.kdl";
        write_text(sub_a, "proxies:\n  - {name: \"edge\", type: socks5, server: 127.0.0.1, port: 18801}\n");
        write_text(sub_b, "proxies:\n  - {name: \"edge\", type: socks5, server: 127.0.0.1, port: 18802}\n");

        auto raw_cfg = std::format(R"kdl(
proxy-providers {{
  provider "a" {{ type "file"; path "{}"; cache-dir "{}"; update-interval-ms 60000; }}
  provider "b" {{ type "file"; path "{}"; cache-dir "{}"; update-interval-ms 1000; }}
}}
inbounds {{ inbound "in" type="socks5" {{ listen "127.0.0.1:1080"; authentication "none"; }} }}
outbounds {{
  direct
  selector "only-b" {{ use "b"; }}
  selector "only-a" {{ use "a"; }}
  selector "both" {{ use "a"; use "b"; }}
}}
routing {{ final "only-b"; }}
)kdl", sub_a.string(), (tmp.path / "ca").string(), sub_b.string(), (tmp.path / "cb").string());
        write_text(cfg_path, raw_cfg);

        auto expanded = cli::ProxyProviderManager::prepare_readonly(raw_cfg, cfg_path.string());
        check(bool(expanded), expanded ? "multi-provider expand succeeds" : expanded.error());
        if (expanded) {
            auto parsed = config::parse_kdl(expanded->expanded_kdl);
            check(bool(parsed), parsed ? "multi-provider expanded KDL parses" : parsed.error());
            if (parsed) {
                auto const* gb = find_selector(*parsed, "only-b");
                auto const* ga = find_selector(*parsed, "only-a");
                auto const* gboth = find_selector(*parsed, "both");
                check(gb && gb->members.size() == 1 && find_socks5_port(*parsed, gb->members[0]) == 18802,
                      "R3 P1-3: use \"b\" must route to provider b's port 18802, never provider a's 18801");
                check(ga && ga->members.size() == 1 && find_socks5_port(*parsed, ga->members[0]) == 18801,
                      "R3 P1-3: use \"a\" must route to provider a's port 18801");
                check(gboth && gboth->members.size() == 2 &&
                      find_socks5_port(*parsed, gboth->members[0]) == 18801 &&
                      find_socks5_port(*parsed, gboth->members[1]) == 18802,
                      "R3 P1-3: combined use \"a\" + use \"b\" retains both distinct servers");
            }
            test_multi_provider_watch(*expanded, raw_cfg, sub_a, sub_b);
        }

        // Ambiguous bare `member "edge"` referencing a cross-provider colliding tag must fail explicitly.
        std::map<std::string, std::vector<std::pair<std::string, std::string>>> provs{
            {"a", {{"edge", "  outbound \"edge\" type=\"socks5\" {\n    server host=\"127.0.0.1\" port=18801\n  }\n"}}},
            {"b", {{"edge", "  outbound \"edge\" type=\"socks5\" {\n    server host=\"127.0.0.1\" port=18802\n  }\n"}}},
        };
        constexpr std::string_view ambig_kdl = R"kdl(
inbounds { inbound "in" type="socks5" { listen "127.0.0.1:1080"; authentication "none"; } }
outbounds { direct; selector "g" { member "edge"; }; }
routing { final "g"; }
)kdl";
        auto ambig = provider::expand_providers_in_kdl(ambig_kdl, provs);
        check(!ambig && ambig.error().contains("ambiguous"),
              "R3 P1-3: bare member referencing colliding multi-provider tag rejected explicitly");

        // Adding outbounds can reallocate a document containing only endpoints.
        auto grown = provider::expand_providers_in_kdl(R"(endpoints { endpoint "existing" type="wireguard"; })",
            {{"p", {{"added-ep", R"(endpoint "added-ep" type="wireguard")"},
                    {"added-ob", R"(outbound "added-ob" type="socks5")"}}}});
        check(grown && grown->contains("existing") && grown->contains("added-ep") &&
              grown->contains("added-ob") && grown->find("added-ep") < grown->find("outbounds") &&
              grown->find("outbounds") < grown->find("added-ob"), "provider appends to both blocks after growth");

        // Static outbound "edge" coexisting with provider "b" node "edge": static keeps bare name, `use "b"` gets 18802.
        constexpr std::string_view static_collision_kdl = R"kdl(
inbounds { inbound "in" type="socks5" { listen "127.0.0.1:1080"; authentication "none"; } }
outbounds {
  direct
  outbound "edge" type="socks5" { server host="127.0.0.1" port=18800; }
  selector "gb" { use "b"; }
  selector "gs" { member "edge"; }
}
routing { final "gb"; }
)kdl";
        std::map<std::string, std::vector<std::pair<std::string, std::string>>> only_b{
            {"b", {{"edge", "  outbound \"edge\" type=\"socks5\" {\n    server host=\"127.0.0.1\" port=18802\n  }\n"}}},
        };
        auto sc = provider::expand_providers_in_kdl(static_collision_kdl, only_b);
        check(bool(sc), sc ? "static+provider collision expands" : sc.error());
        if (sc) {
            auto parsed = config::parse_kdl(*sc);
            check(bool(parsed), parsed ? "static+provider expanded KDL parses" : parsed.error());
            if (parsed) {
                auto const* gb = find_selector(*parsed, "gb");
                auto const* gs = find_selector(*parsed, "gs");
                check(gb && gb->members.size() == 1 && find_socks5_port(*parsed, gb->members[0]) == 18802,
                      "R3 P1-3: use \"b\" routes to provider b (18802) even when static \"edge\" (18800) exists");
                check(gs && gs->members.size() == 1 && find_socks5_port(*parsed, gs->members[0]) == 18800,
                      "R3 P1-3: static \"edge\" preserves port 18800");
            }
        }
    }

    auto test_r3_p2_3_use_and_member_order_independence(TempDir const& tmp) -> void {
        auto sub = tmp.path / "order_sub.yaml";
        auto cfg_path = tmp.path / "order.kdl";
        write_text(sub, R"yaml(
proxies:
  - {name: "edge", type: socks5, server: 127.0.0.1, port: 18811}
  - {name: "backup", type: socks5, server: 127.0.0.1, port: 18812}
)yaml");

        auto check_order = [&](std::string_view group_body, std::vector<std::string> const& expected, std::string_view label) {
            auto raw_cfg = std::format(R"kdl(
proxy-providers {{
  provider "a" {{ type "file"; path "{}"; cache-dir "{}"; }}
}}
inbounds {{ inbound "in" type="socks5" {{ listen "127.0.0.1:1080"; authentication "none"; }} }}
outbounds {{
  direct
  selector "g" {{
    {}
  }}
}}
routing {{ final "g"; }}
)kdl", sub.string(), (tmp.path / "ord_cache").string(), group_body);
            write_text(cfg_path, raw_cfg);
            auto exp = cli::ProxyProviderManager::prepare_readonly(raw_cfg, cfg_path.string());
            check(bool(exp), exp ? std::string(label) + " expands" : std::string(label) + " expand failed: " + exp.error());
            if (!exp) return;
            auto parsed = config::parse_kdl(exp->expanded_kdl);
            check(bool(parsed), parsed ? std::string(label) + " parses" : std::string(label) + " parse failed: " + parsed.error());
            if (!parsed) return;
            auto const* g = find_selector(*parsed, "g");
            check(g && g->members == expected, std::string(label) + " deduplicated members match");
        };

        check_order("member \"edge\"\n    use \"a\"", {"edge", "backup"}, "R3 P2-3: member before use");
        check_order("use \"a\"\n    member \"edge\"", {"edge", "backup"}, "R3 P2-3: use before member");
        check_order("use \"a\"\n    members \"edge\" \"direct\"", {"edge", "backup", "direct"},
                    "R3 P2-3: use before plural members");
        check_order("members \"direct\" \"edge\"\n    use \"a\"", {"direct", "edge", "backup"},
                    "R3 P2-3: plural members before use");
    }
