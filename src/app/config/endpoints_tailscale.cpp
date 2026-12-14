// Tailscale endpoint KDL parser.
module config;
import std;
import config.kdl_common;
import glaze;

namespace config {
    using namespace config::kdl;
    auto dns_ipv4(std::string_view) -> std::optional<std::array<std::uint8_t, 4>>;
    auto dns_ipv6(std::string_view) -> std::optional<std::array<std::uint8_t, 16>>;
    auto parse_tcp_dial_option(g::KdlNode const&, TcpSocketOptions&) -> std::expected<bool, std::string>;
    auto valid_ep_cidr(std::string_view, bool = false, bool = true) -> bool;
    auto parse_endpoint_l3_field(Node const&, EndpointL3Options&, std::uint16_t&, std::uint16_t = 68, std::uint16_t = 65535)
        -> std::expected<bool, std::string>;
    auto parse_endpoint_dial_field(Node const&, std::optional<std::string>&, std::optional<std::string>&,
        TcpSocketOptions&, std::string_view) -> std::expected<void, std::string>;

    namespace {
        auto parse_ts_url(std::string_view value, std::string& authority, std::string& server_name, std::uint16_t& port) -> bool {
            if (!value.starts_with("https://")) return false;
            value.remove_prefix(8);
            if (value.ends_with('/')) value.remove_suffix(1);
            auto colon = value.find(':');
            auto name = value.substr(0, colon);
            if (name.empty() || !endpoint_name(name)) return false;
            std::uint16_t p = 443;
            if (colon != value.npos) {
                auto text = value.substr(colon + 1);
                auto [end, ec] = std::from_chars(text.data(), text.data() + text.size(), p);
                if (ec != std::errc{} || end != text.data() + text.size() || !p) return false;
            }
            authority = std::string(value);
            server_name = std::string(name);
            port = p;
            return true;
        }

        auto parse_ts_derp(Node const& node) -> std::expected<TailscaleDerp, std::string> {
            if (node.tag || !node.arguments.empty() || !node.properties.empty())
                return error("Tailscale derp block takes children only");
            TailscaleDerp d;
            bool reg = false, srv = false, url_s = false, auth = false, sni = false, ca = false, pk = false;
            for (auto const& c : node.children) {
                if (c.name == "region" || c.name == "region-id") {
                    auto v = integer(c);
                    if (reg || !v || !*v || *v > 65535) return error("invalid Tailscale DERP region");
                    d.region = static_cast<std::uint16_t>(*v); reg = true;
                } else if (c.name == "server") {
                    auto h = text_property(c, "host");
                    auto pv = property(c, "port");
                    auto port = pv ? integer(*pv) : std::nullopt;
                    if (srv || c.tag || !c.arguments.empty() || !c.children.empty() ||
                        c.properties.size() != 2 || !h || !endpoint_name(*h) || !port || !*port || *port > 65535)
                        return error("invalid Tailscale DERP server");
                    d.host = *h; d.port = static_cast<std::uint16_t>(*port); srv = true;
                } else if (c.name == "server-url") {
                    auto v = scalar(c);
                    std::uint16_t p = 443;
                    if (url_s || !v || !parse_ts_url(*v, d.authority, d.server_name, p))
                        return error("invalid Tailscale DERP server-url");
                    if (!d.port) d.port = p;
                    url_s = true;
                } else if (c.name == "server-address") {
                    auto v = scalar(c);
                    if (srv || !v || (!dns_ipv4(*v) && !dns_ipv6(*v)))
                        return error("invalid Tailscale DERP server-address");
                    d.host = *v; srv = true;
                } else if (c.name == "authority") {
                    auto v = scalar(c);
                    if (auth || !v || !endpoint_name(*v)) return error("invalid Tailscale DERP authority");
                    d.authority = *v; auth = true;
                } else if (c.name == "server-name") {
                    auto v = scalar(c);
                    if (sni || !v || !endpoint_name(*v)) return error("invalid Tailscale DERP server-name");
                    d.server_name = *v; sni = true;
                } else if (c.name == "ca-file") {
                    auto v = scalar(c);
                    if (ca || !v || !absolute_path(*v)) return error("invalid Tailscale DERP ca-file");
                    d.ca_file = *v; ca = true;
                } else if (c.name == "public-key" || c.name == "server-key") {
                    auto v = scalar(c);
                    if (pk || !v || v->empty() || v->size() > 256) return error("invalid Tailscale DERP public-key");
                    d.public_key = *v; pk = true;
                } else {
                    return error("unsupported Tailscale DERP field: " + c.name);
                }
            }
            if (!reg || !srv || !d.port) return error("Tailscale DERP requires region and server");
            return d;
        }
    }

    auto parse_tailscale_endpoint(Node const& node) -> std::expected<TailscaleEndpoint, std::string> {
        TailscaleEndpoint out;
        std::uint16_t l3_seen = 0;
        bool url = false, caddr = false, csni = false, ckey = false, ca = false;
        bool ls = false, auth = false, sdir = false, host = false, eph = false;
        bool acc = false, exit_n = false, exit_lan = false, disco = false, stun = false;
        for (auto const& c : node.children) {
            if (auto matched = parse_endpoint_l3_field(c, out.l3, l3_seen, 1280, 1500); !matched)
                return std::unexpected(matched.error());
            else if (*matched) continue;

            if (c.name == "control-url") {
                auto v = scalar(c);
                if (url || !v || (!v->starts_with("https://") && !v->starts_with("http://")) || v->size() > 512)
                    return error("invalid Tailscale control-url");
                out.control_url = *v; url = true;
            } else if (c.name == "control-address") {
                if (caddr || c.tag || !c.children.empty()) return error("invalid Tailscale control-address");
                if (auto s = scalar(c); s && endpoint_name(*s)) {
                    out.control_address = *s;
                } else if (c.arguments.empty() && c.properties.size() == 2) {
                    auto h = text_property(c, "host");
                    auto pv = property(c, "port");
                    auto port = pv ? integer(*pv) : std::nullopt;
                    if (!h || !endpoint_name(*h) || !port || !*port || *port > 65535)
                        return error("invalid Tailscale control-address host/port");
                    out.control_address = *h;
                    out.control_port = static_cast<std::uint16_t>(*port);
                } else return error("invalid Tailscale control-address");
                caddr = true;
            } else if (c.name == "control-server-name") {
                auto v = scalar(c);
                if (csni || !v || !endpoint_name(*v)) return error("invalid Tailscale control-server-name");
                out.control_server_name = *v; csni = true;
            } else if (c.name == "control-key") {
                auto v = scalar(c);
                if (ckey || !v || v->empty() || v->size() > 256) return error("invalid Tailscale control-key");
                out.control_key = *v; ckey = true;
            } else if (c.name == "ca-file") {
                auto v = scalar(c);
                if (ca || !v || !absolute_path(*v)) return error("invalid Tailscale ca-file");
                out.ca_file = *v; ca = true;
            } else if (c.name == "derp") {
                if (out.derp || !out.derp_candidates.empty()) return error("duplicate Tailscale derp");
                auto d = parse_ts_derp(c);
                if (!d) return std::unexpected(d.error());
                out.derp = std::move(*d);
            } else if (c.name == "derp-candidate") {
                if (out.derp || out.derp_candidates.size() >= 16) return error("invalid Tailscale derp-candidate");
                auto d = parse_ts_derp(c);
                if (!d) return std::unexpected(d.error());
                out.derp_candidates.push_back(std::move(*d));
            } else if (c.name == "listen") {
                auto h = text_property(c, "host");
                auto pv = property(c, "port");
                auto port = pv ? integer(*pv) : std::nullopt;
                if (ls || c.tag || !c.arguments.empty() || !c.children.empty() || c.properties.size() != 2 ||
                    !h || (!dns_ipv4(*h) && !dns_ipv6(*h)) || !port || *port > 65535)
                    return error("invalid Tailscale listen");
                out.listen_host = *h; out.listen_port = static_cast<std::uint16_t>(*port); ls = true;
            } else if (c.name == "listen-port") {
                auto v = integer(c);
                if (ls || !v || *v > 65535) return error("invalid Tailscale listen-port");
                out.listen_port = static_cast<std::uint16_t>(*v); ls = true;
            } else if (c.name == "auth-key-file") {
                auto v = scalar(c);
                if (auth || !v || !absolute_path(*v)) return error("invalid Tailscale auth-key-file");
                out.auth_key_file = *v; auth = true;
            } else if (c.name == "state-dir") {
                auto v = scalar(c);
                if (sdir || !v || !absolute_path(*v)) return error("invalid Tailscale state-dir");
                out.state_dir = *v; sdir = true;
            } else if (c.name == "hostname") {
                auto v = scalar(c);
                if (host || !v || v->empty() || v->size() > 63 || !endpoint_name(*v))
                    return error("invalid Tailscale hostname");
                out.hostname = *v; host = true;
            } else if (c.name == "ephemeral") {
                auto v = boolean(c);
                if (eph || !v) return error("invalid Tailscale ephemeral");
                out.ephemeral = *v; eph = true;
            } else if (c.name == "accept-routes") {
                auto v = boolean(c);
                if (acc || !v) return error("invalid Tailscale accept-routes");
                out.accept_routes = *v; acc = true;
            } else if (c.name == "advertise-routes" || c.name == "advertise-route") {
                if (c.tag || !c.properties.empty() || !c.children.empty() || c.arguments.empty())
                    return error("invalid Tailscale advertise-routes");
                for (auto const& a : c.arguments) {
                    auto s = string(a);
                    if (!s || !valid_ep_cidr(*s, true)) return error("invalid Tailscale advertise-routes CIDR");
                    out.advertise_routes.push_back(*s);
                }
            } else if (c.name == "exit-node") {
                auto v = scalar(c);
                if (exit_n || !v || v->empty() || v->size() > 253) return error("invalid Tailscale exit-node");
                out.exit_node = *v; exit_n = true;
            } else if (c.name == "exit-node-allow-lan-access") {
                auto v = boolean(c);
                if (exit_lan || !v) return error("invalid Tailscale exit-node-allow-lan-access");
                out.exit_node_allow_lan_access = *v; exit_lan = true;
            } else if (c.name == "discover-paths") {
                auto v = boolean(c);
                if (disco || !v) return error("invalid Tailscale discover-paths");
                out.discover_paths = *v; disco = true;
            } else if (c.name == "stun-server") {
                if (stun || c.tag || !c.children.empty()) return error("invalid Tailscale stun-server");
                if (auto s = scalar(c); s && endpoint_name(*s)) {
                    out.stun_server = *s;
                } else if (c.arguments.empty() && c.properties.size() == 2) {
                    auto h = text_property(c, "host");
                    auto pv = property(c, "port");
                    auto port = pv ? integer(*pv) : std::nullopt;
                    if (!h || !endpoint_name(*h) || !port || !*port || *port > 65535)
                        return error("invalid Tailscale stun-server host/port");
                    out.stun_server = h->contains(':') ? ("[" + *h + "]:" + std::to_string(*port))
                                                       : (*h + ":" + std::to_string(*port));
                } else return error("invalid Tailscale stun-server");
                stun = true;
            } else if (auto ok = parse_endpoint_dial_field(c, out.detour, out.bootstrap_resolver, out.tcp_options, "Tailscale"); !ok) {
                return std::unexpected(ok.error());
            }
        }
        if (out.l3.system && out.l3.interface_name.empty()) out.l3.interface_name = "ts0";
        return out;
    }
}
