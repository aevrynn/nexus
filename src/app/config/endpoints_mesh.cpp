// Mesh transport owns listener, platform routes, identity and TLS trust.
// Protocol options retain their KDL shape for the endpoint's own factory.
module config;
import std;
import config.kdl_common;
import glaze;

namespace config {
    using namespace kdl;
    auto parse_transport_plugin(Node&, PluginSpec&) -> std::expected<void, std::string>;
    auto dns_ipv4(std::string_view) -> std::optional<std::array<std::uint8_t, 4>>;
    auto dns_ipv6(std::string_view) -> std::optional<std::array<std::uint8_t, 16>>;
    auto parse_endpoint_l3_field(Node const&, EndpointL3Options&, std::uint16_t&, std::uint16_t, std::uint16_t, bool)
        -> std::expected<bool, std::string>;
    auto parse_tcp_dial_option(Node const&, TcpSocketOptions&) -> std::expected<bool, std::string>;
    auto parse_endpoint_dial_field(Node const&, std::optional<std::string>&, std::optional<std::string>&,
        TcpSocketOptions&, std::string_view) -> std::expected<void, std::string>;

    namespace {
        struct MeshOptions {
            MeshEndpoint& out;
            glaze::KdlDocument document;
            bool url = false, exit = false, lan = false;

            auto append(this MeshOptions& self, Node& input) -> std::expected<void, std::string> {
                auto& out = self.out;
                // Only project the values also needed by the static control
                // API and outbound references. The module owns validation.
                if (input.name == "control-url") {
                    auto v = scalar(input);
                    if (std::exchange(self.url, true) || !v) return error("invalid mesh control-url");
                    out.control_url = *v;
                } else if (input.name == "exit-node") {
                    auto v = scalar(input);
                    if (std::exchange(self.exit, true) || !v || !valid_exit_node(*v))
                        return error("invalid mesh exit-node");
                    out.exit_node = *v;
                } else if (input.name == "exit-node-allow-lan-access") {
                    auto v = boolean(input);
                    if (std::exchange(self.lan, true) || !v) return error("invalid exit-node-allow-lan-access");
                    out.exit_node_allow_lan_access = *v;
                }
                auto& field = self.document.emplace_back(std::move(input));
                if (field.name == "derp" || field.name == "derp-candidate") {
                    // A configured profile may grant a separate CA file.
                    // Only the host can select a trusted path for this slot.
                    auto& path = out.profile_ca_files.emplace_back();
                    for (auto const& c : field.children) if (c.name == "ca-file") {
                        auto v = scalar(c);
                        if (!path.empty() || !v || !absolute_path(*v)) return error("invalid mesh profile ca-file");
                        path = *v;
                    }
                    if (!path.empty()) std::erase_if(field.children, [](Node const& n) { return n.name == "ca-file"; });
                }
                return {};
            }
        };
    }

    [[gnu::cold]] auto parse_mesh_endpoint(Node& node, MeshEndpoint& out)
        -> std::expected<void, std::string> {
        auto type = text_property(node, "type");
        bool external = type && *type == "plugin";
        if (external) {
            if (auto ok = parse_transport_plugin(node, out.spec); !ok) return ok;
        } else {
            out.spec.library = *type == "netbird" ? "module:netbird" : "module:tailscale";
        }
        MeshOptions options{out};
        std::uint16_t l3_seen = 0;
        bool listen = false, transport = false, ephemeral = false;
        for (auto& c : node.children) {
            auto matched = parse_endpoint_l3_field(c, out.l3, l3_seen, 1280, 1500, true);
            if (!matched) return std::unexpected(std::move(matched.error()));
            if (*matched) continue;
            if (external && c.name == "transport") {
                auto value = scalar(c);
                if (std::exchange(transport, true) || !value || *value != "mesh")
                    return error("invalid mesh endpoint transport");
            } else if (external && c.name == "options") {
                for (auto& field : c.children)
                    if (auto ok = options.append(field); !ok) return ok;
            } else if (external && PluginSpec::is_field(c.name)) {
                continue;
            } else if (c.name == "ca-file") {
                auto v = scalar(c);
                if (out.ca_file || !v || !absolute_path(*v)) return error("invalid mesh ca-file");
                out.ca_file = *v;
            } else if (c.name == "listen" || c.name == "listen-port") {
                if (std::exchange(listen, true)) return error("duplicate mesh listen address");
                if (c.name == "listen-port") {
                    auto port = integer(c);
                    if (!port || *port > 65535) return error("invalid mesh listen-port");
                    out.listen_port = static_cast<std::uint16_t>(*port);
                    continue;
                }
                auto host = text_property(c, "host");
                auto pv = property(c, "port");
                auto port = pv ? integer(*pv) : std::nullopt;
                if (c.tag || !c.arguments.empty() || !c.children.empty() || c.properties.size() != 2 ||
                    !host || (!dns_ipv4(*host) && !dns_ipv6(*host)) || !port || *port > 65535)
                    return error("invalid mesh listen address");
                out.listen_host = *host;
                out.listen_port = static_cast<std::uint16_t>(*port);
            } else if (c.name == "auth-key-file" || c.name == "state-dir") {
                auto& path = c.name == "auth-key-file" ? out.auth_key_file : out.state_dir;
                auto v = scalar(c);
                if (!path.empty() || !v || !absolute_path(*v)) return error("invalid mesh ", c.name);
                path = *v;
            } else if (c.name == "hostname") {
                auto v = scalar(c);
                if (!out.hostname.empty() || !v || v->empty() || v->size() > 63 || !endpoint_name(*v))
                    return error("invalid mesh hostname");
                out.hostname = *v;
            } else if (c.name == "ephemeral") {
                auto v = boolean(c);
                if (std::exchange(ephemeral, true) || !v) return error("invalid mesh ephemeral");
                out.ephemeral = *v;
            } else if (c.name == "detour" || c.name == "domain-resolver") {
                if (auto ok = parse_endpoint_dial_field(c, out.detour, out.bootstrap_resolver, out.tcp_options, "mesh"); !ok)
                    return ok;
            } else if (c.name == "channel-detour") {
                auto role=argument(c);
                auto outbound=text_property(c,"outbound");
                if (!role || role->empty() || role->size()>32 || !endpoint_name(*role) || !outbound || outbound->empty() ||
                    c.properties.size()!=1 || !c.children.empty() || out.channel_detours.size()>=16 ||
                    std::ranges::contains(out.channel_detours,*role,&MeshEndpoint::ChannelDetour::role))
                    return error("invalid Mesh channel-detour");
                out.channel_detours.push_back({*role,*outbound,{}});
            } else {
                auto opt = parse_tcp_dial_option(c, out.tcp_options);
                if (!opt) return std::unexpected(std::move(opt.error()));
                if (*opt) continue;
                if (external) return error("unsupported mesh transport field: ", c.name);
                if (auto ok = options.append(c); !ok) return ok;
            }
        }
        if (external && !transport) return error("missing mesh endpoint transport");
        if ((l3_seen & (1u << 4)) && !out.l3.on_demand) return error("idle-timeout-s requires on-demand");
        if (out.l3.system && out.l3.on_demand) return error("system Mesh TUN does not support on-demand");
        if (out.l3.system && out.l3.interface_name.empty())
            out.l3.interface_name = external ? "nx0" : *type == "netbird" ? "nb0" : "ts0";
        out.spec.structured_options = std::move(options.document);
        return {};
    }
}
