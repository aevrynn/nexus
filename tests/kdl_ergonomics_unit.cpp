import std;
import config;
import config.kdl_common;
import glaze;
import relay;
import relay.plugin;
import rules;

namespace {
    auto require(bool ok, std::string_view msg) -> void {
        if (!ok) {
            std::cerr << "FAIL: " << msg << '\n';
            std::exit(1);
        }
    }
}

int main() {
    // 1. Canonical vs ergonomic full equivalence (inbounds/outbounds/host:port/members/dns/routing).
    {
        constexpr std::string_view canonical_kdl = R"kdl(
workers 2
inbounds {
    inbound "socks-in" type="socks5" {
        listen host="127.0.0.1" port=1080
        authentication "none"
    }
    inbound "mixed-v6" type="mixed" {
        listen host="::1" port=1080
        authentication "none"
    }
}
outbounds {
    outbound "direct" type="direct"
    outbound "block" type="block"
    outbound "v6-peer" type="vless" {
        server host="edge.example.test" port=443
        authentication { uuid-file "/tmp/edge.uuid"; }
        tls { server-name "edge.example.test"; ca-file "/tmp/ca.pem"; verify #true; }
    }
    outbound "grp" type="selector" {
        member "v6-peer"
        member "direct"
        selected "v6-peer"
    }
}
dns {
    servers {
        local "sys"
        udp "cf" host="1.1.1.1" port=53
    }
    rules {
        - domain-suffix="internal.example" to="sys"
        - domain="one.one.one.one" to="sys"
    }
    final "cf"
}
routing {
    rulesets {
        geo-ads path="/tmp/ads.srs" format="srs"
    }
    rules sniff-timeout-ms=300 unknown="skip" udp=#true {
        - action="sniff"
        - action="resolve" route-only=#true
        - action="route" to="direct" {
            or {
                domain-suffix "lan"
                domain-suffix "local"
            }
        }
        - action="route" rule-set="geo-ads" to="block"
        - action="reject" method="drop" {
            domain "blocked.test"
        }
        - action="hijack-dns" {
            port 53
        }
        - action="bypass" to="direct" {
            dscp 46 48
        }
        - action="route" to="direct" {
            source-port 5000
        }
    }
    final "grp"
}
)kdl";

        constexpr std::string_view ergonomic_kdl = R"kdl(
workers 2
inbounds {
    socks5 "socks-in" {
        listen "127.0.0.1:1080"
        authentication "none"
    }
    mixed "mixed-v6" {
        listen "[::1]:1080"
        authentication "none"
    }
}
outbounds {
    direct
    block
    vless "v6-peer" {
        server "edge.example.test:443"
        authentication { uuid-file "/tmp/edge.uuid"; }
        tls { server-name "edge.example.test"; ca-file "/tmp/ca.pem"; verify #true; }
    }
    selector "grp" {
        members "v6-peer" "direct"
        selected "v6-peer"
    }
}
dns {
    servers {
        local "sys"
        udp "cf" host="1.1.1.1" port=53
    }
    rules {
        - domain-suffix "internal.example" to="sys"
        - domain "one.one.one.one" to="sys"
    }
    final "cf"
}
routing {
    rulesets {
        geo-ads path="/tmp/ads.srs" format="srs"
    }
    rules sniff-timeout-ms=300 unknown="skip" udp=#true {
        - sniff
        - resolve route-only=#true
        - domain-suffix "lan" "local" to="direct"
        - rule-set "geo-ads" to="block"
        - domain "blocked.test" action="reject" method="drop"
        - port 53 action="hijack-dns"
        - dscp 46 48 action="bypass" to="direct"
        - to="direct" {
            source-port 5000
        }
        - final "grp"
    }
}
)kdl";

        auto c1 = config::parse_kdl(canonical_kdl);
        auto c2 = config::parse_kdl(ergonomic_kdl);
        require(c1.has_value(), c1 ? "" : "canonical: " + c1.error());
        require(c2.has_value(), c2 ? "" : "ergonomic: " + c2.error());

        require(c1->inbounds.size() == 2 && c2->inbounds.size() == 2, "2 inbounds");
        require(c2->inbounds[1].listen_ipv6 && c2->inbounds[1].port == 1080, "ipv6 bracket listen");
        require(c2->direct_outbound_name == "direct" && c2->block_outbound_name == std::optional<std::string>("block"),
            "auto direct/block names");
        require(c2->selectors.size() == 1 && c2->selectors[0].members.size() == 2 &&
            c2->selectors[0].members[0] == "v6-peer" && c2->selectors[0].members[1] == "direct", "members expansion");
        require(c2->default_outbound_name == "grp" && c2->default_outbound == 2, "lifted default outbound");
        require(c2->dns && c2->dns->rules.size() == 2 && c2->dns->rules[0].suffix &&
            c2->dns->rules[0].domain == "internal.example" && c2->dns->rules[0].server == 0, "dns shorthand");
        require(c2->ordered_tcp && c1->ordered_tcp &&
            c2->ordered_tcp->rules.size() == c1->ordered_tcp->rules.size() && c2->ordered_tcp->udp, "ordered rules count");
        require(c2->ordered_tcp->rules[2].predicates == c1->ordered_tcp->rules[2].predicates, "multi-value or predicates");
        require(c2->ordered_tcp->rules[3].set_index && *c2->ordered_tcp->rules[3].set_index < c2->route_sets.size() &&
            c2->route_sets[*c2->ordered_tcp->rules[3].set_index].name == "geo-ads" &&
            c2->ordered_tcp->rules[3].outbound == 1, "rule-set target");
        require(c2->ordered_tcp->rules[4].reject_method == rules::RejectMethod::drop, "reject method");
        require(c2->ordered_tcp->rules[6].predicates == c1->ordered_tcp->rules[6].predicates, "dscp multi-arg");

        auto id1 = config::reload_identities(canonical_kdl);
        auto id2 = config::reload_identities(ergonomic_kdl);
        require(id1.has_value() && id2.has_value() && id1->full == id2->full,
            "reload_identity canonical == ergonomic mismatch:\n1:\n" + (id1 ? id1->full : id1.error()) +
            "\n2:\n" + (id2 ? id2->full : id2.error()));
    }

    // 2. Expanded typed group names (naive, shadowtls, tuic, masque, wireguard, ssh, reality fallback host:port).
    {
        constexpr std::string_view expanded_kdl = R"kdl(
inbounds {
    fixed-tcp "redir" {
        listen "127.0.0.1:1082"
        target "203.0.113.10:8080"
    }
    shadowtls "st-in" {
        listen "127.0.0.1:8443"
        handshake host="cover.test" port=443
        target "127.0.0.1:1080"
        authentication { user "u1" password-file="/tmp/pw"; }
    }
    tuic "tuic-in" {
        listen "127.0.0.1:9443"
        authentication { user "u1" uuid-file="/tmp/uuid" password-file="/tmp/pw"; }
        tls { certificate-file "/tmp/cert.pem"; private-key-file "/tmp/key.pem"; }
    }
}
outbounds {
    direct
    naive "n-out" {
        server "naive.example.test:443"
        authentication username="alice" password-file="/tmp/pw"
        tls { server-name "naive.example.test"; ca-file "/tmp/ca.pem"; verify #true; }
    }
    ssh "ssh-out" {
        server "ssh.example.test:2222"
        user "ops"
        private-key-file "/tmp/id"
        host-key-sha256 "0000000000000000000000000000000000000000000000000000000000000000"
    }
    selector "mix" {
        members "n-out" "ssh-out"
    }
}
routing {
    final "mix"
}
)kdl";
        auto cfg = config::parse_kdl(expanded_kdl);
        require(cfg.has_value(), cfg ? "" : "expanded typed: " + cfg.error());
        require(cfg->inbounds.size() == 3 &&
            cfg->inbounds[0].fixed_tcp && cfg->inbounds[0].fixed_tcp->port == 8080 &&
            cfg->inbounds[1].plugin && cfg->inbounds[1].plugin->library == "module:shadowtls" &&
            cfg->inbounds[2].quic_app && cfg->inbounds[2].quic_app->plugin.library == "module:tuic", "expanded inbound types + fixed-tcp target");
        require(cfg->tcp_proxy_outbounds.size() == 2 &&
            cfg->tcp_proxy_outbounds[0].config.plugin->library == "module:naive" &&
            cfg->tcp_proxy_outbounds[1].config.plugin->library == "module:ssh" &&
            cfg->tcp_proxy_outbounds[1].config.port == 2222, "expanded outbound types");
        require(cfg->default_outbound_name == "mix", "routing final outbound");
    }

    // 3. Property order, defaults, and malformed input.
    {
        auto base = [](std::string_view extra, std::string_view outbound = {}) {
            return std::format(R"kdl(
libraries {{ - "onion" module="tor"; - "mesh-relay" module="derp"; }}
inbounds {{ socks5 "s" {{ listen "127.0.0.1:1080"; authentication "none"; }}; }}
outbounds {{ direct; {} }}
{}
)kdl", outbound, extra);
        };
        constexpr std::string_view privacy = R"kdl(onion "privacy" {
    server port=9100 host="127.0.0.1"
    options { isolate-streams #false; }
};)kdl";
        auto indexed = config::parse_kdl(base(R"kdl(
dns {
    servers {
        udp "boot" host="127.0.0.1"
        tls "secure" server-name="ns.test" host="2001:db8::1" ca-file="/tmp/ca.pem"
        https "web" path="/query" domain-resolver="boot" host="ns.test" ca-file="/tmp/ca.pem" server-name="ns.test"
    }
    final "boot"
}
routing {
    rules {
        - client-subnet="198.51.100.191/26" disable-cache=#false server="boot" action="resolve"
        - action="route" override-port=1234 to="direct" udp-timeout-ms=2000 override-port=443
    }
    final "privacy"
}
services {
    acme state-dir="/tmp/acme" dns01-poll-interval-ms=101 check-interval-ms=86400001 directory-url="https://acme.test" {
        domain "edge.test"
    }
    reverse-tunnel target-port=1234 expose-port=4321 control-port=4000 token="test" heartbeat-timeout-ms=2000
    mesh-relay "edge" {
        options { derp-server stun-enabled=#true keepalive-timeout-ms=4000 listen-port=8443 stun-port=3479; }
    }
    onion "local-control" { options { control-port 9101; }; }
}
)kdl", privacy));
        require(indexed.has_value(), indexed ? "" : indexed.error());
        require(indexed->dns && indexed->dns->servers.size()==3, "DNS servers parsed");
        auto const& servers=indexed->dns->servers;
        require(servers[0].upstream && servers[0].upstream->port==53 &&
                servers[1].upstream && servers[1].upstream->ipv6 && servers[1].upstream->port==853 &&
                servers[2].upstream && servers[2].upstream->port==443 && servers[2].upstream->resolver==0 &&
                servers[2].upstream->tls && servers[2].upstream->tls->path=="/query", "DNS defaults and resolver");
        require(indexed->ordered_tcp && indexed->ordered_tcp->rules.size()==2, "routing fields parsed");
        auto const& rules=indexed->ordered_tcp->rules;
        auto const& resolve=rules[0].extra;
        require(resolve.resolve_client_subnet && resolve.resolve_client_subnet->address[3]==128 &&
                resolve.resolve_client_subnet->bits==26 && resolve.resolve_disable_cache==false &&
                resolve.resolve_server==0 && rules[1].override_port==443 && rules[1].udp_timeout_ms==2000,
                "routing values survive property reordering and last-value replacement");
        auto const& services=indexed->services;
        require(services.acme && services.acme->dns01_poll_interval_ms==101 && services.acme->check_interval_ms==86400000 &&
                services.reverse_tunnel && services.reverse_tunnel->control_port==4000 &&
                services.reverse_tunnel->target_port==1234 && services.reverse_tunnel->expose_port==4321 &&
                services.plugins.size() == 2 && services.plugins.front().spec.library == "module:derp" &&
                services.plugins.back().spec.library == "module:tor",
                "service property types and ranges");
        auto control = services.plugins.back().spec.structured_options.nodes();
        require(control.size() == 1 && control.front().name == "control-port" &&
                config::kdl::integer(control.front()) == 9101, "Tor control port preserved");
        require(indexed->tcp_proxy_outbounds.size() == 1, "Tor outbound declared separately");
        auto const& socks = indexed->tcp_proxy_outbounds.front().config;
        require(socks.port == 9100 && socks.plugin && socks.plugin->library == "module:tor", "Tor SOCKS port");
        auto isolation = socks.plugin->structured_options.nodes();
        require(isolation.size() == 1 && isolation.front().name == "isolate-streams" &&
                config::kdl::boolean(isolation.front()) == false, "Tor isolation flag preserved");
        auto const& spec = services.plugins.front().spec;
        auto settings = spec.structured_options.nodes();
        require(spec.options.empty() && settings.size() == 1 && settings.front().name == "derp-server",
                "DERP service retains a structured node");
        auto const& derp = settings.front();
        auto enabled = config::kdl::property(derp, "stun-enabled");
        auto stun_port = config::kdl::property(derp, "stun-port");
        auto listen_port = config::kdl::property(derp, "listen-port");
        auto flag = enabled ? std::get_if<bool>(&enabled->data) : nullptr;
        require(flag && *flag && stun_port && config::kdl::integer(*stun_port) == 3479 &&
                listen_port && config::kdl::integer(*listen_port) == 8443, "typed DERP service properties preserved");
        {
            constexpr auto route = R"(routing { final "privacy"; })";
            require(!config::parse_kdl(base(route, R"(onion "privacy" { server host="127.0.0.1" port=65536; };)")),
                    "invalid Tor SOCKS port accepted");
            auto parsed = config::parse_kdl(base(route,
                R"(onion "privacy" { server host="127.0.0.1" port=9100; options { isolate-streams "false"; }; };)"));
            require(parsed && parsed->tcp_proxy_outbounds.size() == 1, "Tor options reach the outbound factory");
            relay::plugin::ConfigurationBatch batch;
            auto invalid = relay::validate_tcp_proxy(parsed->tcp_proxy_outbounds.front().config, false, batch);
            require(!invalid && invalid.error().contains("isolate-streams"), "invalid Tor isolation flag accepted");
        }
        for (auto service : {R"(onion "control" { options { extra #false; }; })",
                             R"(mesh-relay "edge" { options { derp-server stun-enabled=1; }; })",
                             R"(mesh-relay "edge" { options { derp-server unknown=1; }; })",
                             R"(reverse-tunnel token="test" mode="client" target-port=65536)",
                             R"(reverse-tunnel token="" mode="client")",
                             R"(acme state-dir="/tmp/acme" directory-url="https://acme.test" dns01-poll-interval-ms=99 { domain "edge.test"; })"}) {
            auto invalid = config::parse_kdl(base(std::format("services {{ {}; }}\nrouting {{ final \"direct\"; }}\n",service)));
            require(!invalid || (invalid->services.plugins.size() == 1 &&
                   !relay::plugin::load_service(invalid->services.plugins.front().spec)), "invalid service property accepted");
        }
        for (auto server : {R"(udp "u" host="127.0.0.1" server-name="ns.test")",
                            R"(udp "u" host="127.0.0.1" bind-interface=#false)",
                            R"(udp "u" host="127.0.0.1" domain-resolver="u")",
                            R"(udp "u" host="127.0.0.1" extra="bad")",
                            R"(udp "u" host="127.0.0.1" port=65536)"}) {
            require(!config::parse_kdl(base(std::format("dns {{ servers {{ {}; }}; }}\nrouting {{ final \"direct\"; }}\n",server))),
                    "invalid DNS upstream property accepted");
        }
        std::string const invalid_cases[] = {
            base(R"(routing { rules { - resolve client-subnet="192.0.2.1/33"; }; final "direct"; })"),
            base(R"(routing { rules { - route "direct" to="direct"; }; final "direct"; })"),
            base(R"(routing { rules { - action="route" to="direct" override-address=#false; }; final "direct"; })"),
            base(R"(routing { rules { - action="reject" method=#false; }; final "direct"; })"),
            base(R"kdl(routing { rules { - action="route" to="direct" tcp-prefix=(tag)"ff"; }; final "direct"; })kdl"),
            base(R"(routing { rules { - action="route" to="direct" extra=1; }; final "direct"; })"),
            base("routing { rules { - sniff; }; tcp-program sniff-timeout-ms=100 unknown=\"skip\" {}; final \"direct\"; }\n"),
            base("routing { rules bad=1 { - sniff; }; final \"direct\"; }\n"),
            base("routing { rules { - domain \"a.test\" to=\"direct\" outbound=\"direct\"; }; final \"direct\"; }\n"),
            base("routing { rules { - unknownpred \"a.test\" to=\"direct\"; }; final \"direct\"; }\n"),
            base("routing { rules { - domain \"a.test\"; }; final \"direct\"; }\n"),
            base("routing { final \"direct\"; final \"direct\"; }\n"),
            base("routing { rulesets { s path=\"/tmp/s.kdl\" format=\"kdl\"; }; rule kind=\"rule-set\" value=\"s\" outbound=\"direct\"; final \"direct\"; }\n"),
            "inbounds { socks5 \"s\" { listen \"::1:1080\"; authentication \"none\"; }; }\noutbounds { direct; }\nrouting { final \"direct\"; }\n",
            "inbounds { socks5 \"s\" { listen \"127.0.0.1:0\"; authentication \"none\"; }; }\noutbounds { direct; }\nrouting { final \"direct\"; }\n",
            "inbounds { socks5 \"s\" { listen \"[127.0.0.1]:1080\"; authentication \"none\"; }; }\noutbounds { direct; }\nrouting { final \"direct\"; }\n",
            "dns { servers { local \"a\"; }; rules { - domain \"x.test\" to=\"a\" server=\"a\"; }; }\ninbounds { socks5 \"s\" { listen \"127.0.0.1:1080\"; authentication \"none\"; }; }\noutbounds { direct; }\nrouting { final \"direct\"; }\n",
        };
        for (std::size_t i = 0; i < std::size(invalid_cases); ++i) {
            require(!config::parse_kdl(invalid_cases[i]).has_value(),
                "invalid case " + std::to_string(i) + " unexpectedly accepted");
        }
    }

    {
        std::string input=R"kdl(
inbounds { socks5 "s" { listen "127.0.0.1:1080"; authentication "none"; }; }
outbounds { direct; }
routing {
    sub-rule "pair" {
        - port 80 to="direct"
        - port 443 to="direct"
    }
    rules {
)kdl";
        for (unsigned i=0;i<32768;++i) input+="- sub-rule \"pair\"\n";
        input+="}\nfinal \"direct\"\n}\n";
        auto cfg=config::parse_kdl(input);
        require(cfg && cfg->ordered_tcp && cfg->ordered_tcp->rules.size()==65536,
            "expanded routing lists cross the 16-bit boundary");
    }
    std::cout << "KDL ergonomics unit tests passed\n";
    return 0;
}
