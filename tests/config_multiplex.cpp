// Multiplexing configuration and validation are independent of socket fixtures.
import std;
import config;

namespace {
    auto require(bool ok, std::string_view msg) -> void {
        if (!ok) { std::cerr << "FAIL: " << msg << '\n'; std::exit(1); }
    }

    auto test_config_kdl_multiplex() -> void {
        constexpr std::string_view valid_kdl = R"kdl(
schema-version 1
role "client"
inbounds {
    vless "vless-in" { listen host="127.0.0.1" port=4443; authentication { user "u1" uuid-file="/tmp/edge.uuid"; }; tls { certificate-file "/tmp/cert.pem"; private-key-file "/tmp/key.pem"; }; multiplex { enabled #true; padding #true; max-streams 32; }; }
    trojan "trojan-in" { listen host="127.0.0.1" port=5443; authentication { user "u1" password-file="/tmp/pw"; }; tls { certificate-file "/tmp/cert.pem"; private-key-file "/tmp/key.pem"; }; multiplex { padding #false; max-streams 16; }; }
    shadowsocks "ss-in" { listen host="127.0.0.1" port=6443; method "2022-blake3-aes-128-gcm"; key-file "/tmp/ss.key"; multiplex { padding #true; max-streams 8; }; }
}
outbounds {
    direct
    vless "vless-out" { server host="edge.example.test" port=443; authentication { uuid-file "/tmp/edge.uuid"; }; tls { server-name "edge.example.test"; ca-file "/tmp/ca.pem"; verify #true; }; multiplex { protocol "smux"; max-connections 4; min-streams 2; max-streams 16; padding #true; only-tcp #true; }; }
    shadowsocks "ss-out" { server host="ss.example.test" port=8388; method "2022-blake3-aes-128-gcm"; key-file "/tmp/ss.key"; multiplex { protocol "smux-v2"; max-connections 2; min-streams 1; max-streams 8; }; }
    trojan "trojan-out" { server host="tj.example.test" port=443; authentication { password-file "/tmp/pw"; }; tls { server-name "tj.example.test"; ca-file "/tmp/ca.pem"; verify #true; }; multiplex { enabled #false; }; }
    snell "snell-out" { server host="snell.example.test" port=6160; version 4; psk-file "/tmp/snell.psk"; multiplex { protocol "smux-v2"; max-connections 1; }; }
    selector "grp" { members "vless-out" "ss-out" "trojan-out" "snell-out"; }
}
routing { final "grp"; }
)kdl";
        auto cfg = config::parse_kdl(valid_kdl);
        require(cfg.has_value(), cfg ? "" : "valid multiplex KDL: " + cfg.error());
        require(cfg->inbounds.size() == 3 && cfg->inbounds[0].vless && cfg->inbounds[0].vless->multiplex &&
                cfg->inbounds[0].vless->multiplex->enabled && cfg->inbounds[0].vless->multiplex->padding &&
                cfg->inbounds[0].vless->multiplex->max_streams == 32, "vless inbound multiplex");
        require(cfg->inbounds[1].trojan && cfg->inbounds[1].trojan->multiplex &&
                !cfg->inbounds[1].trojan->multiplex->padding && cfg->inbounds[1].trojan->multiplex->max_streams == 16, "trojan inbound mux");
        require(cfg->inbounds[2].shadowsocks && cfg->inbounds[2].shadowsocks->multiplex &&
                cfg->inbounds[2].shadowsocks->multiplex->padding && cfg->inbounds[2].shadowsocks->multiplex->max_streams == 8, "ss inbound mux");
        require(cfg->vless_outbounds.size() == 1 && cfg->vless_outbounds[0].config.multiplex &&
                cfg->vless_outbounds[0].config.multiplex->protocol == config::MultiplexProtocol::smux_v2 &&
                cfg->vless_outbounds[0].config.multiplex->max_connections == 4 && cfg->vless_outbounds[0].config.multiplex->min_streams == 2 &&
                cfg->vless_outbounds[0].config.multiplex->max_streams == 16 && cfg->vless_outbounds[0].config.multiplex->padding &&
                cfg->vless_outbounds[0].config.multiplex->only_tcp, "vless outbound multiplex");
        require(cfg->shadowsocks_outbounds.size() == 1 && cfg->shadowsocks_outbounds[0].config.multiplex &&
                cfg->shadowsocks_outbounds[0].config.multiplex->protocol == config::MultiplexProtocol::smux_v2, "ss mux v2");
        require(cfg->trojan_outbounds.size() == 1 && cfg->trojan_outbounds[0].config.multiplex &&
                !cfg->trojan_outbounds[0].config.multiplex->enabled, "trojan mux disabled");
        require(cfg->snell_outbounds.size() == 1 && cfg->snell_outbounds[0].config.multiplex &&
                cfg->snell_outbounds[0].config.multiplex->protocol == config::MultiplexProtocol::smux_v2, "snell mux");

        auto wrap_out = [](std::string_view body) {
            return std::string(R"kdl(schema-version 1
role "client"
inbounds { socks5 "s" { listen "127.0.0.1:1080"; authentication "none"; }; }
outbounds { direct; vless "v" { server "edge.test:443"; authentication { uuid-file "/tmp/u"; }; tls { server-name "edge.test"; ca-file "/tmp/c"; verify #true; }; multiplex { )kdl")
                + std::string(body) + R"kdl( }; }; }
routing { final "v"; })kdl";
        };
        auto default_out = config::parse_kdl(wrap_out(R"()"));
        require(default_out && default_out->vless_outbounds[0].config.multiplex->max_connections == 4 &&
                default_out->vless_outbounds[0].config.multiplex->min_streams == 4 &&
                default_out->vless_outbounds[0].config.multiplex->max_streams == 0, "outbound mux defaults");
        auto large_out = config::parse_kdl(wrap_out(R"(max-connections 8192; min-streams 100000; max-streams 200000;)"));
        require(large_out && large_out->vless_outbounds[0].config.multiplex->max_connections == 8192 &&
                large_out->vless_outbounds[0].config.multiplex->min_streams == 100000 &&
                large_out->vless_outbounds[0].config.multiplex->max_streams == 200000, "outbound mux unbounded");
        auto min_only = config::parse_kdl(wrap_out(R"(min-streams 32;)"));
        require(min_only && min_only->vless_outbounds[0].config.multiplex->min_streams == 32 &&
                min_only->vless_outbounds[0].config.multiplex->max_streams == 0, "min-streams leaves max unbounded");
        auto h2_cfg = config::parse_kdl(wrap_out(R"(protocol "h2mux"; padding #true; max-connections 2; max-streams 32;)"));
        require(h2_cfg && h2_cfg->vless_outbounds[0].config.multiplex->protocol == config::MultiplexProtocol::h2mux &&
                h2_cfg->vless_outbounds[0].config.multiplex->padding &&
                h2_cfg->vless_outbounds[0].config.multiplex->max_connections == 2 &&
                h2_cfg->vless_outbounds[0].config.multiplex->max_streams == 32, "h2mux outbound mux KDL");
        for (std::string_view bad : {R"(protocol "yamux";)", R"(protocol "smux-v3";)", R"(min-streams 8; max-streams 4;)", R"(min-streams 32; max-streams 16;)", R"(max-connections 0;)", R"(unknown-key #true;)"})
            require(!config::parse_kdl(wrap_out(bad)).has_value(), "invalid outbound mux rejected");
        constexpr std::string_view default_in = "schema-version 1\nrole \"server\"\ninbounds { trojan \"t\" { listen \"127.0.0.1:443\"; authentication { user \"u\" password-file=\"/tmp/p\"; }; tls { certificate-file \"/tmp/c\"; private-key-file \"/tmp/k\"; }; multiplex { max-streams 0; }; }; }\noutbounds { direct; }\nrouting { final \"direct\"; }";
        auto parsed_in = config::parse_kdl(default_in);
        require(parsed_in && parsed_in->inbounds[0].trojan->multiplex->max_streams == 0, "inbound mux 0 unbounded");
        constexpr std::string_view bad_in = "schema-version 1\nrole \"server\"\ninbounds { trojan \"t\" { listen \"127.0.0.1:443\"; authentication { user \"u\" password-file=\"/tmp/p\"; }; tls { certificate-file \"/tmp/c\"; private-key-file \"/tmp/k\"; }; multiplex { protocol \"smux\"; }; }; }\noutbounds { direct; }\nrouting { final \"direct\"; }";
        require(!config::parse_kdl(bad_in).has_value(), "invalid inbound mux protocol field rejected");
    }
}

int main() {
    test_config_kdl_multiplex();
}
