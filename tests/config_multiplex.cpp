// Multiplexing configuration and validation are independent of socket fixtures.
import std;
import config;
import config.kdl_common;

namespace {
    auto require(bool ok, std::string_view msg) -> void {
        if (!ok) { std::cerr << "FAIL: " << msg << '\n'; std::exit(1); }
    }

    auto test_config_kdl_multiplex() -> void {
        constexpr std::string_view valid_kdl = R"kdl(
inbounds {
    vless "vless-in" { listen host="127.0.0.1" port=4443; authentication { user "u1" uuid-file="/tmp/edge.uuid"; }; tls { certificate-file "/tmp/cert.pem"; private-key-file "/tmp/key.pem"; }; multiplex { enabled #true; padding #true; max-streams 32; }; }
    trojan "trojan-in" { listen host="127.0.0.1" port=5443; authentication { user "u1" password-file="/tmp/pw"; }; tls { certificate-file "/tmp/cert.pem"; private-key-file "/tmp/key.pem"; }; multiplex { padding #false; max-streams 16; }; }
    shadowsocks "ss-in" { listen host="127.0.0.1" port=6443; method "2022-blake3-aes-128-gcm"; key-file "/tmp/ss.key"; multiplex { padding #true; max-streams 8; }; }
}
outbounds {
    direct
    vless "vless-out" { server host="edge.example.test" port=443; authentication { uuid-file "/tmp/edge.uuid"; }; tls { server-name "edge.example.test"; ca-file "/tmp/ca.pem"; verify #true; }; multiplex { protocol "smux-v2"; max-connections 4; min-streams 2; max-streams 16; padding #true; only-tcp #true; }; }
    shadowsocks "ss-out" { server host="ss.example.test" port=8388; method "2022-blake3-aes-128-gcm"; key-file "/tmp/ss.key"; multiplex { protocol "smux-v2"; max-connections 2; min-streams 1; max-streams 8; }; }
    trojan "trojan-out" { server host="tj.example.test" port=443; authentication { password-file "/tmp/pw"; }; tls { server-name "tj.example.test"; ca-file "/tmp/ca.pem"; verify #true; }; multiplex { enabled #false; }; }
    snell "snell-out" { server host="snell.example.test" port=6160; version 4; psk-file "/tmp/snell.psk"; multiplex { protocol "smux-v2"; max-connections 1; }; }
    selector "grp" { members "vless-out" "ss-out" "trojan-out" "snell-out"; }
}
routing { final "grp"; }
)kdl";
        auto cfg = config::parse_kdl(valid_kdl);
        require(cfg.has_value(), cfg ? "" : "valid multiplex KDL: " + cfg.error());
        auto option = [](config::kdl::OptionBlock const& block, std::string_view name) -> config::kdl::Node const* {
            auto nodes = block.nodes();
            auto field = std::ranges::find_if(nodes, [&](auto const& node) { return node.name == name; });
            return field == nodes.end() ? nullptr : &*field;
        };
        auto padding = [&](config::kdl::OptionBlock const& block) {
            auto field = option(block, "padding");
            return field && config::kdl::boolean(*field).value_or(false);
        };
        auto max_streams = [&](config::kdl::OptionBlock const& block) {
            auto field = option(block, "max-streams");
            return field ? config::kdl::integer(*field) : std::nullopt;
        };
        require(cfg->inbounds.size() == 3 && cfg->inbounds[0].admission && cfg->inbounds[0].admission->multiplex &&
                cfg->inbounds[0].admission->multiplex->enabled && padding(cfg->inbounds[0].admission->multiplex->options) &&
                max_streams(cfg->inbounds[0].admission->multiplex->options) == 32, "vless inbound multiplex");
        require(cfg->inbounds[1].admission && cfg->inbounds[1].admission->multiplex &&
                !padding(cfg->inbounds[1].admission->multiplex->options) && max_streams(cfg->inbounds[1].admission->multiplex->options) == 16, "trojan inbound mux");
        require(cfg->inbounds[2].keyed && cfg->inbounds[2].keyed->multiplex &&
                padding(cfg->inbounds[2].keyed->multiplex->options) && max_streams(cfg->inbounds[2].keyed->multiplex->options) == 8, "ss inbound mux");
        auto const& proxies = cfg->tcp_proxy_outbounds;
        require(proxies.size() == 4, "four stream plugins");
        auto multiplex = [&](std::size_t index, std::string_view library) -> config::MultiplexConfig const& {
            auto const& proxy = proxies[index].config;
            require(proxy.plugin && proxy.plugin->library == library && proxy.multiplex, "multiplex on expected plugin");
            return *proxy.multiplex;
        };
        auto const& vless = multiplex(0, "module:vless");
        require(vless.library == "module:smux" &&
                vless.max_connections == 4 && vless.min_streams == 2 &&
                vless.max_streams == 16 && padding(vless.options) && vless.only_tcp, "vless outbound multiplex");
        require(multiplex(1, "module:shadowsocks").library == "module:smux", "ss mux v2");
        require(!multiplex(2, "module:trojan").enabled, "trojan mux disabled");
        require(multiplex(3, "module:snell").library == "module:smux", "snell mux");

        auto wrap_out = [](std::string_view body) {
            return std::string(R"kdl(
inbounds { socks5 "s" { listen "127.0.0.1:1080"; authentication "none"; }; }
outbounds { direct; vless "v" { server "edge.test:443"; authentication { uuid-file "/tmp/u"; }; tls { server-name "edge.test"; ca-file "/tmp/c"; verify #true; }; multiplex { )kdl")
                + std::string(body) + R"kdl( }; }; }
routing { final "v"; })kdl";
        };
        auto default_out = config::parse_kdl(wrap_out(R"()"));
        require(default_out && default_out->tcp_proxy_outbounds[0].config.multiplex->max_connections == 4 &&
                default_out->tcp_proxy_outbounds[0].config.multiplex->min_streams == 4 &&
                default_out->tcp_proxy_outbounds[0].config.multiplex->max_streams == 0, "outbound mux defaults");
        auto large_out = config::parse_kdl(wrap_out(R"(max-connections 8192; min-streams 100000; max-streams 200000;)"));
        require(large_out && large_out->tcp_proxy_outbounds[0].config.multiplex->max_connections == 8192 &&
                large_out->tcp_proxy_outbounds[0].config.multiplex->min_streams == 100000 &&
                large_out->tcp_proxy_outbounds[0].config.multiplex->max_streams == 200000, "outbound mux unbounded");
        auto min_only = config::parse_kdl(wrap_out(R"(min-streams 32;)"));
        require(min_only && min_only->tcp_proxy_outbounds[0].config.multiplex->min_streams == 32 &&
                min_only->tcp_proxy_outbounds[0].config.multiplex->max_streams == 0, "min-streams leaves max unbounded");
        auto h2_cfg = config::parse_kdl(wrap_out(R"(protocol "h2mux"; padding #true; max-connections 2; max-streams 32;)"));
        require(h2_cfg && h2_cfg->tcp_proxy_outbounds[0].config.multiplex->library == "module:h2mux" &&
                padding(h2_cfg->tcp_proxy_outbounds[0].config.multiplex->options) &&
                h2_cfg->tcp_proxy_outbounds[0].config.multiplex->max_connections == 2 &&
                h2_cfg->tcp_proxy_outbounds[0].config.multiplex->max_streams == 32, "h2mux outbound mux KDL");
        for (std::string_view bad : {R"(protocol "yamux";)", R"(protocol "smux-v3";)", R"(min-streams 8; max-streams 4;)", R"(min-streams 32; max-streams 16;)", R"(max-connections 0;)", R"(unknown-key #true;)"})
            require(!config::parse_kdl(wrap_out(bad)).has_value(), "invalid outbound mux rejected");
        constexpr std::string_view default_in = "inbounds { trojan \"t\" { listen \"127.0.0.1:443\"; authentication { user \"u\" password-file=\"/tmp/p\"; }; tls { certificate-file \"/tmp/c\"; private-key-file \"/tmp/k\"; }; multiplex { max-streams 0; }; }; }\noutbounds { direct; }\nrouting { final \"direct\"; }";
        auto parsed_in = config::parse_kdl(default_in);
        require(parsed_in && max_streams(parsed_in->inbounds[0].admission->multiplex->options) == 0, "inbound mux 0 unbounded");
        constexpr std::string_view bad_in = "inbounds { trojan \"t\" { listen \"127.0.0.1:443\"; authentication { user \"u\" password-file=\"/tmp/p\"; }; tls { certificate-file \"/tmp/c\"; private-key-file \"/tmp/k\"; }; multiplex { protocol \"smux\"; }; }; }\noutbounds { direct; }\nrouting { final \"direct\"; }";
        require(!config::parse_kdl(bad_in).has_value(), "invalid inbound mux protocol field rejected");
    }
}

int main() {
    test_config_kdl_multiplex();
}
