// Outbound group & KDL block normalization parser implementation.
module config;
import std;
import glaze;
import config.kdl_common;
import config.desugar;
import config.desugar_blocks;

namespace config {
    using namespace config::kdl;

    auto normalize_outbound_references(g::KdlDocument&) -> std::expected<void, std::string>;

    auto normalize_groups(g::KdlDocument& document, bool provider_manifest,
        FlatNameMap<std::string>* outbound_display_names) -> std::expected<void, std::string> {
        if (auto ok = normalize_outbound_references(document); !ok) return ok;
        // Resolve before reload identities are computed. Only referenced paths
        // survive normalization, so unused declarations never load code.
        static constexpr std::string_view inbound_types[] = {"socks5", "mixed", "http", "fixed-tcp", "fixed-udp", "vless", "shadowsocks", "trojan", "anytls", "hysteria2", "snell", "masque", "redirect", "tproxy", "tun", "naive", "shadowtls", "tuic"};
        static constexpr std::string_view outbound_types[] = {"direct", "block", "vless", "shadowsocks", "trojan", "anytls", "hysteria2", "snell", "socks5", "http-connect", "selector", "fallback", "url-test", "load-balance", "naive", "shadowtls", "tuic", "masque", "ssh"};
        static constexpr std::string_view endpoint_types[] = {"wireguard", "tailscale", "openvpn-client", "openvpn-server", "openconnect", "masque-client", "masque-server"};
        static constexpr std::string_view service_types[] = {"memory-watchdog", "ssmapi", "sni-demux", "acme", "reverse-tunnel", "bridge", "tor", "derp-server"};
        auto reserved = [](std::string_view name) {
            if (name.starts_with("default-") || name == "interface" || name == "mark" ||
                name == "network-type" || name == "network-strategy" || name == "auto-detect-interface") return true;
            return name == "plugin" || name == "library" || name == "libraries" || name == "reference" ||
                   name == "default" || name == "inbound" || name == "outbound" || name == "endpoint" ||
                   std::ranges::contains(inbound_types, name) || std::ranges::contains(outbound_types, name) ||
                   std::ranges::contains(endpoint_types, name) || std::ranges::contains(service_types, name);
        };
        containers::FlatHashMap<std::string_view, std::string> libraries;
        bool libraries_seen = false;
        for (auto const& block : document) {
            if (block.name != "libraries") continue;
            if (std::exchange(libraries_seen, true) || block.tag || !block.arguments.empty() || !block.properties.empty())
                return error("invalid or duplicate libraries block");
            for (auto const& entry : block.children) {
                auto name = argument(entry);
                auto path = text_property(entry, "path");
                auto builtin = text_property(entry, "builtin");
                if (path && !plugins_supported) return error("libraries require Linux with glibc, macOS or Windows");
                if (entry.name != "library" || !name || !valid_name(*name) || name->find_first_of("/\\") != name->npos ||
                    !entry.children.empty() || entry.properties.size() != 1 ||
                    (builtin ? !PluginSpec::valid_builtin(*builtin) : !path || !absolute_path(*path)))
                    return error("library requires a name and either an absolute library path or a builtin ID");
                if (reserved(*name) || name->contains('.') || !PluginSpec::valid_builtin(*name))
                    return error("reserved or invalid library name: " + *name);
                if (!libraries.emplace(*name, builtin ? "builtin:" + *builtin : *path).second) return error("duplicate library: " + *name);
            }
        }
        auto resolve_library = [&libraries](Node& child, std::string_view group) -> std::expected<void, std::string> {
            std::string_view type = child.name;
            auto dot = type.find('.');
            auto found = libraries.find(type.substr(0, dot));
            if (found == libraries.end())
                return error("unsupported type in " + std::string(group) + ": " + child.name);
            if (property(child, "type") || property(child, "library") || property(child, "protocol") ||
                std::ranges::any_of(child.children, [](auto const& field) {
                    return field.name == "library" || field.name == "protocol";
                })) return error("plugin " + child.name + " already selects its library and protocol");
            if (dot != type.npos) {
                auto protocol = type.substr(dot + 1);
                if (!PluginSpec::valid_builtin(protocol)) return error("invalid plugin protocol: " + child.name);
                child.children.push_back(Node{.name = "protocol", .arguments = {{std::string(protocol), {}}}});
            }
            child.children.push_back(Node{.name = "library", .arguments = {{found->second, {}}}});
            child.name = "plugin";
            return {};
        };
        auto typed = [&resolve_library](Node& group, std::string_view canonical, std::span<std::string_view const> allowed)
            -> std::expected<void, std::string> {
            for (auto& child : group.children) {
                if (child.name == canonical) {
                    auto type = text_property(child, "type");
                    if (type && *type == "plugin") return error("use the declared library name as the plugin node");
                    continue;
                }
                if (property(child, "type")) return error("unsupported type in " + group.name);
                if (!std::ranges::contains(allowed, child.name)) {
                    if (auto ok = resolve_library(child, group.name); !ok) return ok;
                } else if (group.name == "inbounds" && child.arguments.empty() && !child.tag && !property(child, "name")) {
                    child.arguments.push_back({child.name, {}});
                }
                auto only_display_name = child.properties.size() == 1 && child.properties[0].first == "display-name";
                if (group.name == "outbounds" && (child.name == "direct" || child.name == "block") &&
                    child.arguments.empty() && (child.properties.empty() || only_display_name) && !child.tag)
                    child.arguments.push_back({child.name, {}});
                child.properties.push_back({"type", {child.name, {}}});
                child.name = canonical;
            }
            return {};
        };
        auto hoist_display_name = [&](Node& child) -> std::expected<void, std::string> {
            std::optional<std::string> found;
            auto valid_label = [](std::string_view sv) noexcept {
                return sv.size() <= 512 && std::ranges::none_of(sv, [](unsigned char c) {
                    return c < 0x20 || c == 0x7f;
                });
            };
            for (auto it = child.properties.begin(); it != child.properties.end();) {
                if (it->first != "display-name") { ++it; continue; }
                auto s = string(it->second);
                if (found || !s || !valid_label(*s)) return error("invalid or duplicate outbound display-name");
                found = *s;
                it = child.properties.erase(it);
            }
            for (auto it = child.children.begin(); it != child.children.end();) {
                if (it->name != "display-name") { ++it; continue; }
                auto s = scalar(*it);
                if (found || !s || !valid_label(*s)) return error("invalid or duplicate outbound display-name");
                found = *s;
                it = child.children.erase(it);
            }
            if (found && !found->empty() && outbound_display_names) {
                if (auto tag = argument(child); tag && valid_name(*tag))
                    outbound_display_names->insert_or_assign(*tag, std::move(*found));
            }
            return {};
        };
        std::vector<Node> hoisted;
        std::unordered_set<std::string_view> hoisted_keys;
        Node* routing_node = nullptr;
        bool routing_seen = false;
        bool http_clients_seen = false;
        for (auto& node : document) {
            if (node.name == "inbounds" || node.name == "outbounds" || node.name == "endpoints") {
                if (node.name == "outbounds") {
                    if (auto ok = desugar_detail::extract_outbound_defaults(node, hoisted, hoisted_keys); !ok)
                        return ok;
                }
                auto result = node.name == "inbounds" ?
                    typed(node, "inbound", inbound_types) :
                    node.name == "endpoints" ?
                    typed(node, "endpoint", endpoint_types) :
                    typed(node, "outbound", outbound_types);
                if (!result) return result;
                if (auto ok = desugar_detail::desugar_endpoints(node); !ok) return ok;
                if (node.name == "outbounds" || node.name == "endpoints") {
                    for (auto& child : node.children) {
                        if (auto ok = hoist_display_name(child); !ok) return ok;
                        if (node.name == "outbounds") {
                            if (auto ok = desugar_detail::desugar_group_members(child, provider_manifest); !ok) return ok;
                            if (auto ok = desugar_detail::desugar_vless_outbound_auth(child); !ok) return ok;
                        }
                    }
                }
            } else if (!provider_manifest && node.name == "proxy-providers") {
                return error("proxy-providers requires expansion before loading. Run nxc provider sync first");
            } else if (node.name == "outbound" || node.name == "endpoint") {
                if (auto ok = hoist_display_name(node); !ok) return ok;
            } else if (node.name == "services") {
                for (auto& child : node.children) if (!std::ranges::contains(service_types, child.name)) {
                    if (auto ok = resolve_library(child, node.name); !ok) return ok;
                }
            } else if (node.name == "http-clients") {
                if (std::exchange(http_clients_seen, true)) return error("duplicate http-clients block");
                if (auto ok = desugar_detail::desugar_http_clients(node, hoisted, hoisted_keys); !ok) return ok;
            } else if (node.name == "routing") {
                if (std::exchange(routing_seen, true)) return error("only one routing node is supported");
                if (auto ok = desugar_detail::desugar_routing(node); !ok) return ok;
                routing_node = &node;
            } else if (node.name == "dns") {
                if (auto ok = desugar_detail::desugar_dns_block(node, hoisted, hoisted_keys); !ok) return ok;
            }
        }
        if (!hoisted.empty()) {
            if (routing_node) {
                for (auto& item : hoisted) routing_node->children.push_back(std::move(item));
            } else if (provider_manifest) {
                document.push_back(Node{.name = "routing", .children = std::move(hoisted)});
            }
        }
        if (libraries_seen) std::erase_if(document, [](auto const& node) { return node.name == "libraries"; });
        return {};
    }

    auto normalize_groups(g::KdlDocument& document) -> std::expected<void, std::string> {
        return normalize_groups(document, false, nullptr);
    }

    auto parse_probe_status_items(g::KdlValue const& value, std::vector<OutboundStatusRange>& out) -> std::expected<void, std::string> {
        if (value.tag) return error("invalid outbound probe-expected-status");
        auto parse_code = [](std::string_view text) -> std::optional<std::uint16_t> {
            std::uint16_t code = 0;
            auto [end, ec] = std::from_chars(text.data(), text.data() + text.size(), code);
            if (ec != std::errc{} || end != text.data() + text.size() || code < 100 || code > 599) return {};
            return code;
        };
        if (auto n = std::get_if<std::uint64_t>(&value.data)) {
            if (*n < 100 || *n > 599) return error("outbound probe-expected-status must be 100..599");
            auto c = static_cast<std::uint16_t>(*n);
            out.push_back(OutboundStatusRange{c, c});
            return {};
        }
        if (auto n = std::get_if<std::int64_t>(&value.data)) {
            if (*n < 100 || *n > 599) return error("outbound probe-expected-status must be 100..599");
            auto c = static_cast<std::uint16_t>(*n);
            out.push_back(OutboundStatusRange{c, c});
            return {};
        }
        if (auto s = std::get_if<std::string>(&value.data)) {
            auto sv = std::string_view(*s);
            if (sv.empty()) return error("invalid outbound probe-expected-status value");
            std::size_t pos = 0;
            while (pos < sv.size()) {
                auto next = sv.find_first_of("/,", pos);
                auto tok = next == sv.npos ? sv.substr(pos) : sv.substr(pos, next - pos);
                while (!tok.empty() && tok.front() == ' ') tok.remove_prefix(1);
                while (!tok.empty() && tok.back() == ' ') tok.remove_suffix(1);
                if (tok == "*") {
                    out.push_back(OutboundStatusRange{100, 599});
                } else if (auto sep = tok.find(".."); sep != tok.npos) {
                    auto lo = parse_code(tok.substr(0, sep));
                    auto hi = parse_code(tok.substr(sep + 2));
                    if (!lo || !hi || *lo > *hi) return error("invalid outbound probe-expected-status range");
                    out.push_back(OutboundStatusRange{*lo, *hi});
                } else if (auto sep = tok.find('-'); sep != tok.npos) {
                    auto lo = parse_code(tok.substr(0, sep));
                    auto hi = parse_code(tok.substr(sep + 1));
                    if (!lo || !hi || *lo > *hi) return error("invalid outbound probe-expected-status range");
                    out.push_back(OutboundStatusRange{*lo, *hi});
                } else {
                    auto single = parse_code(tok);
                    if (!single) return error("invalid outbound probe-expected-status value");
                    out.push_back(OutboundStatusRange{*single, *single});
                }
                if (next == sv.npos) break;
                pos = next + 1;
            }
            return {};
        }
        return error("invalid outbound probe-expected-status type");
    }

    auto parse_outbound_selector(g::KdlNode const& node, std::string_view name, std::string_view type)
        -> std::expected<OutboundSelector, std::string> {
        OutboundSelector result;
        result.name = name;
        if (type == "fallback") result.mode = OutboundGroupMode::fallback;
        if (type == "url-test") result.mode = OutboundGroupMode::url_test;
        if (type == "load-balance") result.mode = OutboundGroupMode::load_balance;
        auto automatic = result.mode == OutboundGroupMode::fallback || result.mode == OutboundGroupMode::url_test;
        auto can_probe = automatic || result.mode == OutboundGroupMode::load_balance;
        std::optional<std::uint64_t> interval, timeout, tolerance, idle_timeout, concurrency;
        bool mode_seen = false, status_seen = false, interrupt_seen = false;
        std::unordered_set<std::string_view> seen_members;
        for (auto const& child : node.children) {
            if (child.name == "member" || (result.mode == OutboundGroupMode::select && child.name == "selected")) {
                auto value = scalar(child);
                if (!value || !valid_name(*value)) return error("invalid outbound group member");
                if (child.name == "member" &&
                    seen_members.insert(*value).second) result.members.push_back(*value);
                else if (child.name == "selected" && result.selected.empty()) result.selected = *value;
                else return error("invalid or duplicate selector field");
            } else if (child.name == "interrupt-exist-connections" && !interrupt_seen) {
                auto enabled = boolean(child);
                if (!enabled) return error("invalid outbound group interrupt-exist-connections");
                result.interrupt_exist_connections = *enabled;
                interrupt_seen = true;
            } else if (can_probe && child.name == "probe-url" && result.probe.url.empty()) {
                auto url = scalar(child);
                if (!url || (!url->starts_with("http://") && !url->starts_with("https://")) || url->size() > 1024)
                    return error("outbound probe-url requires an HTTP or HTTPS URL");
                result.probe.url = *url;
            } else if (can_probe && child.name == "probe-mode" && !mode_seen) {
                auto mode = scalar(child);
                if (!mode) return error("invalid outbound probe-mode");
                auto parsed = outbound_probe_mode(*mode);
                if (!parsed) return error("outbound probe-mode must be http, http-reuse or h2-ping");
                result.probe.mode = *parsed;
                mode_seen = true;
            } else if (can_probe && child.name == "probe-expected-status" && !status_seen) {
                if (child.tag || !child.properties.empty() || !child.children.empty() ||
                    child.arguments.empty() || child.arguments.size() > 512)
                    return error("invalid outbound probe-expected-status");
                for (auto const& arg : child.arguments) {
                    if (auto ok = parse_probe_status_items(arg, result.probe.expected_status); !ok)
                        return std::unexpected(ok.error());
                }
                status_seen = true;
            } else if (can_probe && child.name == "probe-ca-file" && result.probe.ca_file.empty()) {
                auto ca = scalar(child);
                if (!ca || !absolute_path(*ca) || ca->size() > 1024)
                    return error("invalid outbound probe-ca-file");
                result.probe.ca_file = *ca;
            } else if (can_probe && child.name == "probe-server-name" && result.probe.server_name.empty()) {
                auto sni = scalar(child);
                if (!sni || sni->empty() || sni->size() > 253 || sni->contains('\0'))
                    return error("invalid outbound probe-server-name");
                result.probe.server_name = *sni;
            } else if (can_probe && child.name == "probe-interval-ms" && !interval) {
                interval = integer(child);
                if (!interval || *interval < 500 || *interval > 3600000)
                    return error("invalid outbound probe-interval-ms");
            } else if (can_probe && child.name == "probe-timeout-ms" && !timeout) {
                timeout = integer(child);
                if (!timeout || *timeout < 100 || *timeout > 30000)
                    return error("invalid outbound probe-timeout-ms");
            } else if (can_probe && child.name == "idle-timeout-ms" && !idle_timeout) {
                idle_timeout = integer(child);
                if (!idle_timeout || *idle_timeout > 86400000)
                    return error("invalid outbound probe idle-timeout-ms");
            } else if (can_probe && child.name == "probe-concurrency" && !concurrency) {
                concurrency = integer(child);
                if (!concurrency || *concurrency < 1 || *concurrency > 1024)
                    return error("invalid outbound probe-concurrency");
            } else if (result.mode == OutboundGroupMode::url_test && child.name == "tolerance-ms" && !tolerance) {
                tolerance = integer(child);
                if (!tolerance || *tolerance > 10000) return error("invalid url-test tolerance-ms");
            } else return error("invalid or duplicate outbound group field");
        }
        if (result.members.empty()) return error("selector requires at least one member");
        if (result.selected.empty()) result.selected = result.members.front();
        else if (!seen_members.contains(result.selected))
            return error("selector selected outbound must be a member");
        if (automatic && result.probe.url.empty()) return error("outbound group requires probe-url");
        if (result.probe.url.empty() && (mode_seen || status_seen || !result.probe.ca_file.empty() || !result.probe.server_name.empty() || interval || timeout || idle_timeout || concurrency))
            return error("outbound probe options require probe-url");
        if (!result.probe.url.empty() && result.probe.mode == OutboundProbeMode::h2_ping && !result.probe.expected_status.empty())
            return error("outbound probe-expected-status is only valid with http or http-reuse probe-mode");
        if (!result.probe.url.empty() && (!result.probe.ca_file.empty() || !result.probe.server_name.empty()) &&
            !result.probe.url.starts_with("https://"))
            return error("outbound probe TLS options require an https:// probe-url");
        if (interval) result.probe.interval_ms = static_cast<std::uint32_t>(*interval);
        if (timeout) result.probe.timeout_ms = static_cast<std::uint32_t>(*timeout);
        if (tolerance) result.probe.tolerance_ms = static_cast<std::uint32_t>(*tolerance);
        if (idle_timeout) result.probe.idle_timeout_ms = static_cast<std::uint32_t>(*idle_timeout);
        if (concurrency) result.probe.probe_concurrency = static_cast<std::uint16_t>(*concurrency);
        return result;
    }
}
