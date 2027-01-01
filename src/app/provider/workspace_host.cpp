// Memoized secret writer, prev-gen-safe secret GC, group/custom emitters & canonical HostConfig inbounds.
module provider.workspace_compose;
import std;
import provider.kdl_escape;
import glaze;
import platform.ip_address;
import provider.secret_file;
import :detail;

namespace provider::ws_detail {
    namespace {
        auto is_loopback_ip(platform::IpAddress const& ip) noexcept -> bool {
            return ip.size == 4
                ? (ip.bytes[0] == 127)
                : (std::ranges::all_of(std::span(ip.bytes).first(15), [](auto b) { return b == 0; }) && ip.bytes[15] == 1);
        }

        enum class TailscaleMode { absent, userspace, system };

        auto tailscale_mode(glaze::KdlNode const& node) noexcept -> TailscaleMode {
            if (node.name != "endpoint" || !std::ranges::any_of(node.properties, [](auto const& field) {
                auto* type = std::get_if<std::string>(&field.second.data);
                return field.first == "type" && type && *type == "tailscale";
            })) return TailscaleMode::absent;
            auto system = std::ranges::find(node.children, "system", &glaze::KdlNode::name);
            if (system != node.children.end() && system->arguments.size() == 1) {
                auto flag = std::get_if<bool>(&system->arguments.front().data);
                if (flag && *flag) return TailscaleMode::system;
            }
            return TailscaleMode::userspace;
        }
    }

    auto ComposeContext::write_hashed_secret(std::string_view kind, std::string_view content, std::string_view ext)
        -> std::expected<std::string, std::string> {
        std::string hash = sha256_hex_16(content);
        std::string filename = sanitize_tag(kind, "sec") + "-" + hash + std::string(ext);
        if (opts.secrets_dir.empty()) {
            if (auto it = secret_path_cache.find(filename); it != secret_path_cache.end())
                return it->second.path;
            auto p = "/etc/nexus/secrets/" + filename;
            secret_path_cache.emplace(filename, CachedSecretEntry{p, {}});
            return p;
        }
        if (!secrets_dir_ready) {
            auto dir_r = resolve_secrets_dir_lexical(opts.secrets_dir);
            if (!dir_r) return std::unexpected(dir_r.error());
            cached_secrets_dir = std::move(*dir_r);
            secrets_dir_ready = true;
        }
        if (auto it = secret_path_cache.find(filename); it != secret_path_cache.end()) {
            if (verify_secret_file_identity(cached_secrets_dir, filename, it->second.identity)) {
                if (secret_file_set.insert(it->second.path).second) secret_files.push_back(it->second.path);
                return it->second.path;
            }
            secret_path_cache.erase(it);
        }
        auto path_str = (cached_secrets_dir / filename).string();
        if (!is_host_absolute_path(path_str))
            return provider_error("resolved secret path is not absolute: ", path_str);
        auto written = write_secret_file_memoized(cached_secrets_dir, filename, content);
        if (!written) return std::unexpected(written.error());
        if (written->created) created_secrets.emplace_back(filename, path_str);
        secret_path_cache.emplace(filename, CachedSecretEntry{path_str, written->identity});
        if (secret_file_set.insert(path_str).second) secret_files.push_back(path_str);
        return path_str;
    }

    auto emit_direct_and_block(ComposeContext& ctx, kdl_emit::Writer& out) -> void {
        out << "  outbound \"direct\" type=\"direct\" {\n";
        if (ctx.host.platform == "android") {
            if (!ctx.host.android.protect_socket_path.empty())
                out.quoted_line("    protect-path ", ctx.host.android.protect_socket_path);
        } else if (ctx.host.platform.starts_with("desktop-")) {
            if (!ctx.host.desktop.bind_interface.empty())
                out.quoted_line("    bind-interface ", ctx.host.desktop.bind_interface);
            if (!ctx.host.desktop.inet4_bind_address.empty())
                out.quoted_line("    inet4-bind-address ", ctx.host.desktop.inet4_bind_address);
            if (!ctx.host.desktop.inet6_bind_address.empty())
                out.quoted_line("    inet6-bind-address ", ctx.host.desktop.inet6_bind_address);
        }
        out << "  }\n  outbound \"block\" type=\"block\"\n";
    }

    // Both custom endpoints and host-overridden configurations can supply
    // their own resolver. Add defaults only to unbound mesh endpoints.
    auto apply_android_mesh_options(ComposeContext& ctx, glaze::KdlNode& node) -> std::expected<void, std::string> {
        if (ctx.host.platform != "android") return {};
        auto mode = tailscale_mode(node);
        if (mode == TailscaleMode::absent) return {};
        if (mode == TailscaleMode::system) return provider_error("Android Tailscale requires a userspace endpoint");
        ctx.android_tailscale_endpoint = true;
        auto lookup = [&](std::string_view name) { return std::ranges::find(node.children, name, &glaze::KdlNode::name); };
        auto const& host = ctx.host.android;
        if (!host.dns_bridge_socket_path.empty()) {
            auto resolver = lookup("domain-resolver");
            if (resolver == node.children.end()) {
                node.children.push_back({.name = "domain-resolver", .arguments = {glaze::KdlValue{std::string(mesh_resolver), {}}}});
                ctx.android_mesh_dns = true;
            } else if (resolver->arguments.size() == 1) {
                auto name = std::get_if<std::string>(&resolver->arguments.front().data);
                if (name) ctx.mesh_resolvers.insert(*name);
            }
        }
        if (!host.protect_socket_path.empty() && lookup("detour") == node.children.end() &&
            lookup("protect-path") == node.children.end())
            node.children.push_back({.name = "protect-path", .arguments = {glaze::KdlValue{host.protect_socket_path, {}}}});
        return {};
    }

    // Append after the user's servers so an implicit default stays intact.
    auto apply_android_mesh_dns(ComposeContext const& ctx, glaze::KdlDocument& nodes)
        -> std::expected<void, std::string> {
        auto it = std::ranges::find(nodes, "servers", &glaze::KdlNode::name);
        if (it == nodes.end() && !ctx.android_mesh_dns) return {};
        auto& servers = (it != nodes.end() ? *it : nodes.emplace_back(glaze::KdlNode{.name = "servers"})).children;
        auto tag = [](glaze::KdlNode const& n) {
            return n.arguments.empty() ? nullptr : std::get_if<std::string>(&n.arguments.front().data);
        };
        for (auto& server : servers) {
            auto name = tag(server);
            if (!name || !ctx.mesh_resolvers.contains(*name)) continue;
            bool local = false, bound = false;
            for (auto const& [key, value] : server.properties) {
                if (key == "bridge-socket") bound = true;
                auto text = std::get_if<std::string>(&value.data);
                if (key == "type" && text && *text == "local") local = true;
            }
            if (local && !bound)
                server.properties.push_back({"bridge-socket", glaze::KdlValue{ctx.host.android.dns_bridge_socket_path, {}}});
        }
        if (!ctx.android_mesh_dns) return {};
        auto reserved = [&](glaze::KdlNode const& n) {
            auto name = tag(n);
            return name && *name == mesh_resolver;
        };
        if (std::ranges::any_of(nodes, [&](auto const& n) { return n.name == "view" && reserved(n); }))
            return provider_error("DNS name reserved for Android mesh bootstrap: ", mesh_resolver);
        glaze::KdlNode bridge{.name = "server", .arguments = {glaze::KdlValue{std::string(mesh_resolver), {}}},
            .properties = {{"type", glaze::KdlValue{std::string("local"), {}}},
                           {"bridge-socket", glaze::KdlValue{ctx.host.android.dns_bridge_socket_path, {}}}}};
        auto existing = std::ranges::find_if(servers, reserved);
        if (existing == servers.end()) servers.push_back(std::move(bridge));
        else if (*existing != bridge) return provider_error("DNS name reserved for Android mesh bootstrap: ", mesh_resolver);
        return {};
    }

    auto expand_custom_outbound(std::string_view raw_kdl, std::string_view tag, std::string_view detour)
        -> std::expected<glaze::KdlDocument, std::string> {
        std::string text(raw_kdl);
        auto replace_all = [](std::string& s, std::string_view from, std::string_view to) {
            for (std::size_t pos = 0; (pos = s.find(from, pos)) != std::string::npos; pos += to.size())
                s.replace(pos, from.size(), to);
        };
        replace_all(text, "{{tag}}", tag);
        replace_all(text, "{{detour}}", detour);
        auto doc = glaze::read_kdl_document(text);
        if (!doc || doc->size() != 1)
            return provider_error("custom_kdl must contain exactly one outbound node on ", tag);
        return std::move(*doc);
    }

    auto emit_custom_outbound(ComposeContext& ctx, glaze::KdlDocument& doc, std::string_view tag,
                              std::string_view display_name, std::string_view detour)
        -> std::expected<std::string, std::string> {
        auto& node = doc.front();
        if (node.name == "reference") {
            if (detour.empty()) return provider_error("reference requires endpoint target on ", tag);
            node.arguments = {glaze::KdlValue{std::string(tag), {}}};
            std::erase_if(node.properties, [](auto const& kv) { return kv.first == "endpoint"; });
            node.properties.push_back({"endpoint", glaze::KdlValue{std::string(detour), {}}});
            auto rendered = glaze::write_kdl_document(doc);
            if (!rendered) return provider_error("failed to serialize reference on ", tag);
            return *rendered;
        }
        auto is_ep_kind = [](std::string_view s) noexcept {
            return s == "wireguard" || s == "tailscale" || s == "openvpn-client" ||
                   s == "openconnect" || s == "masque-client";
        };
        if (node.name != "outbound" && node.name != "endpoint") {
            bool ep = is_ep_kind(node.name);
            if (!std::ranges::any_of(node.properties, [](auto const& kv) { return kv.first == "type"; }))
                node.properties.push_back({"type", glaze::KdlValue{node.name, {}}});
            node.name = ep ? "endpoint" : "outbound";
        }
        node.arguments = {glaze::KdlValue{std::string(tag), {}}};
        std::erase_if(node.children, [](auto const& c) {
            if (c.name == "display-name") return true;
            if (c.name != "detour" || c.arguments.size() != 1) return false;
            auto* s = std::get_if<std::string>(&c.arguments[0].data);
            return s && s->empty();
        });
        if (auto dn = sanitize_display_label(display_name); !dn.empty()) {
            node.children.insert(node.children.begin(),
                glaze::KdlNode{.name = "display-name", .arguments = {glaze::KdlValue{std::move(dn), {}}}});
        }
        for (auto const& c : node.children)
            if (c.name == "server")
                for (auto const& [k, v] : c.properties)
                    if (k == "host") if (auto* s = std::get_if<std::string>(&v.data)) ctx.note_protect_host(*s);
        if (!detour.empty() && !std::ranges::any_of(node.children, [](auto const& c) { return c.name == "detour"; }))
            node.children.push_back(glaze::KdlNode{.name = "detour", .arguments = {glaze::KdlValue{std::string(detour), {}}}});
        if (auto ok = apply_android_mesh_options(ctx, node); !ok) return std::unexpected(ok.error());
        auto rendered = glaze::write_kdl_document(doc);
        if (!rendered) return provider_error("failed to serialize custom_kdl on ", tag);
        return *rendered;
    }

    auto emit_group_outbound(WorkspaceGroup const& g, std::string_view tag,
                             std::vector<std::string> const& member_tags,
                             std::string_view selected_tag) -> std::string {
        auto mode = lower_ascii(g.mode);
        if (mode != "selector" && mode != "url-test" && mode != "fallback" && mode != "load-balance")
            mode = "selector";
        kdl_emit::Writer os;
        os << "  outbound " << kdl_emit::Quoted(tag) << " type=" << kdl_emit::Quoted(mode) << " {\n";
        if (auto dn = sanitize_display_label(g.name); !dn.empty()) os.quoted_line("    display-name ", dn);
        for (auto const& m : member_tags) os.quoted_line("    member ", m);
        if (mode == "selector" && !member_tags.empty()) {
            std::string_view sel = (!selected_tag.empty() && std::ranges::contains(member_tags, std::string(selected_tag)))
                ? selected_tag : std::string_view(member_tags.front());
            os.quoted_line("    selected ", sel);
        }
        if (mode == "url-test" || mode == "fallback" || mode == "load-balance") {
            auto url = g.probe.url.empty() ? std::string_view("https://www.gstatic.com/generate_204")
                                           : std::string_view(g.probe.url);
            if (url.starts_with("http://") || url.starts_with("https://")) {
                os.quoted_line("    probe-url ", url);
                auto iv = std::clamp<std::uint32_t>(g.probe.interval_ms ? g.probe.interval_ms : 180000, 500, 3600000);
                os << "    probe-interval-ms " << iv << '\n';
                auto to = std::clamp<std::uint32_t>(g.probe.timeout_ms ? g.probe.timeout_ms : 5000, 100, 30000);
                os << "    probe-timeout-ms " << to << '\n';
                auto conc = std::clamp<std::uint16_t>(g.probe.concurrency ? g.probe.concurrency : 8, 1, 1024);
                os << "    probe-concurrency " << conc << '\n';
                auto idle = std::clamp<std::uint32_t>(g.probe.idle_timeout_ms ? g.probe.idle_timeout_ms : 1800000, 0, 86400000);
                os << "    idle-timeout-ms " << idle << '\n';
                if (mode == "url-test")
                    os << "    tolerance-ms " << std::clamp<std::uint32_t>(g.probe.tolerance_ms, 0, 10000) << '\n';
                if (!g.probe.expected_status.empty())
                    os.quoted_line("    probe-expected-status ", g.probe.expected_status);
            }
        }
        if (g.interrupt_exist_connections) os << "    interrupt-exist-connections #true\n";
        os << "  }\n";
        return std::move(os).finish();
    }

    auto emit_host_header(ComposeContext const& ctx, kdl_emit::Writer& out) -> void {
        auto const& h = ctx.host;
        if (!h.workers_spec.empty()) {
            out << "workers " << kdl_emit::Quoted(h.workers_spec);
            if (h.workers_max >= 1) out << " max=" << h.workers_max;
            out << '\n';
        } else if (h.workers >= 1) out << "workers " << h.workers << '\n';
        if (!h.ca_file.empty()) out << "certificate {\n  ca-file " << kdl_emit::Quoted(h.ca_file) << "\n}\n";
        else if (!ctx.resolved_ca_file.empty()) out << "certificate {\n  store \"system\"\n}\n";
        bool has_state = (!h.state_dir.empty() && is_host_absolute_path(h.state_dir)) ||
                         (!h.cache_dir.empty() && is_host_absolute_path(h.cache_dir));
        if (has_state) {
            out << "state {\n";
            if (!h.state_dir.empty() && is_host_absolute_path(h.state_dir)) out.quoted_line("  directory ", h.state_dir);
            if (!h.cache_dir.empty() && is_host_absolute_path(h.cache_dir)) out.quoted_line("  cache-directory ", h.cache_dir);
            out << "}\n";
        }
        if (!h.control_socket.empty() || !h.control_http_listen.empty()) {
            out << "control";
            if (!h.control_socket.empty()) out << " socket=" << kdl_emit::Quoted(h.control_socket);
            if (!h.control_http_listen.empty()) out << " http-listen=" << kdl_emit::Quoted(h.control_http_listen) << " metrics=#true";
            if (!h.control_bearer_file.empty() && !h.control_http_listen.empty())
                out << " bearer-token-file=" << kdl_emit::Quoted(h.control_bearer_file);
            out << '\n';
        }
        auto lvl = lower_ascii(h.log_level);
        if (lvl != "trace" && lvl != "debug" && lvl != "info" && lvl != "warn" && lvl != "error" && lvl != "fatal" && lvl != "off") lvl = "info";
        out.quoted_line("log {\n  level ", lvl);
        if (!h.log_file.empty() && is_host_absolute_path(h.log_file)) out.quoted_line("  sink \"file\" path=", h.log_file);
        out << "}\n";
    }

    auto emit_host_inbounds(ComposeContext& ctx, kdl_emit::Writer& out) -> std::expected<void, std::string> {
        auto const& h = ctx.host;
        kdl_emit::Writer ins;
        std::size_t count = 0;
        auto emit_proxy_in = [&](std::string_view name, std::string_view proto_type, std::string_view spec,
                                 bool allow_lan_bind, std::string_view user, std::string_view pass,
                                 bool force_auth = false) -> std::expected<void, std::string> {
            auto hp = platform::split_host_port(spec, true);
            auto parsed_ip = hp ? platform::parse_ip_address(hp->host) : std::nullopt;
            if (!hp || !parsed_ip)
                return std::unexpected("invalid listen endpoint '" + std::string(spec) + "' for " + std::string(name));
            if (user.empty() != pass.empty())
                return provider_error("host inbound '", name, "' requires both username and password when authentication is configured");
            std::string eff_host(hp->host);
            bool non_loopback = !is_loopback_ip(*parsed_ip);
            if (allow_lan_bind && !non_loopback) {
                eff_host = (parsed_ip->size == 16) ? "::" : "0.0.0.0";
                non_loopback = true;
            }
            ins << "  inbound " << kdl_emit::Quoted(name) << " type=" << kdl_emit::Quoted(proto_type)
                << " {\n    listen host=" << kdl_emit::Quoted(eff_host) << " port=" << hp->port << '\n';
            if (!user.empty() && !pass.empty() && (non_loopback || force_auth || name == "lan-in")) {
                if (ctx.opts.secrets_dir.empty())
                    return provider_error("host inbound '", name, "' password authentication requires secrets_dir");
                auto pf = ctx.write_hashed_secret("in-pass", pass);
                if (!pf) return std::unexpected(pf.error());
                ins << "    authentication \"password\" username=" << kdl_emit::Quoted(user) << " password-file=" << kdl_emit::Quoted(*pf) << '\n';
            } else {
                ins << "    authentication \"none\"\n";
            }
            ins << "  }\n";
            ++count;
            return {};
        };

        // Canonical multi-inbound HostConfig.inbounds[] path (v2 required)
        if (h.inbounds.empty())
            return provider_error("host configuration requires canonical v2 inbounds[]");

        bool is_linux = (h.platform == "desktop-linux");
        bool linux_strict = is_linux && std::ranges::any_of(h.inbounds, [](auto const& in) {
            return in.enabled && lower_ascii(in.type) == "tun" && in.strict_route;
        });
        std::unordered_set<std::string> seen_tags;
        for (std::size_t i = 0; i < h.inbounds.size(); ++i) {
            auto const& in = h.inbounds[i];
            if (!in.enabled) continue;
            auto tp = lower_ascii(in.type);
            if (tp == "socks") tp = "socks5";
            std::string tag = in.tag.empty() ? (tp + "-in-" + std::to_string(i)) : in.tag;
            if (!seen_tags.insert(tag).second) return provider_error("duplicate host inbound tag: ", tag);
            if (tp == "mixed" || tp == "http" || tp == "socks5") {
                if (linux_strict) {
                    if (auto hp = platform::split_host_port(in.listen, true)) {
                        if (auto ip = platform::parse_ip_address(hp->host)) {
                            if (in.allow_lan || !is_loopback_ip(*ip)) {
                                ctx.warnings.push_back("desktop-linux TUN strict-route permits only loopback coexisting listeners; non-loopback " + tag + " omitted");
                                continue;
                            }
                        }
                    }
                }
                if (auto ok = emit_proxy_in(tag, tp, in.listen, in.allow_lan, in.username, in.password, !in.username.empty() && !in.password.empty()); !ok)
                    return ok;
            } else if (tp == "tun") {
                auto mtu = std::clamp<std::uint16_t>(in.mtu ? in.mtu : 1500, 68, 65535);
                ins << "  inbound " << kdl_emit::Quoted(tag) << " type=\"tun\" {\n";
                if (!in.device_mode.empty()) ins.quoted_line("    device-mode ", in.device_mode);
                if (!in.interface_name.empty()) ins.quoted_line("    interface-name ", in.interface_name);
                ins << "    mtu " << mtu << '\n';
                if (!in.inet4_address.empty()) ins.quoted_line("    inet4-address ", in.inet4_address);
                if (!in.inet6_address.empty()) ins.quoted_line("    inet6-address ", in.inet6_address);
                bool auto_r = in.auto_route || (is_linux && in.strict_route);
                if (auto_r) ins << "    auto-route #true\n";
                if (is_linux && in.strict_route) ins << "    strict-route #true\n";
                auto valid_nat = [](std::string_view v) noexcept {
                    return v == "endpoint-independent" || v == "address-dependent" || v == "address-port-dependent";
                };
                auto um = lower_ascii(trim(in.udp_mapping));
                auto uf = lower_ascii(trim(in.udp_filtering));
                if (!um.empty() && !valid_nat(um))
                    return std::unexpected("invalid TUN udp_mapping '" + in.udp_mapping + "' on " + tag);
                if (!uf.empty() && !valid_nat(uf))
                    return std::unexpected("invalid TUN udp_filtering '" + in.udp_filtering + "' on " + tag);
                if (ctx.fake_ip_active && (um.empty() || um == "endpoint-independent"))
                    um = "address-port-dependent";
                if (!um.empty()) ins.quoted_line("    udp-mapping ", um);
                if (!uf.empty()) ins.quoted_line("    udp-filtering ", uf);
                if (is_linux ? in.strict_route : auto_r) {
                    if (in.route_exclude_private) ins << "    route-exclude-private #true\n";
                    for (auto const& ex : in.route_exclude)
                        if ((ex.contains(':') && !in.inet6_address.empty()) || (!ex.contains(':') && !in.inet4_address.empty()))
                            ins.quoted_line("    route-exclude ", ex);
                }
                ins << "  }\n";
                ++count;
            } else {
                return std::unexpected("unsupported host inbound type '" + in.type + "' on " + tag);
            }
        }
        if (count == 0) return provider_error("host configuration enables no inbounds");
        out << "inbounds {\n" << ins.view() << "}\n";
        return {};
    }
}

namespace provider {
    using namespace ws_detail;

    auto has_userspace_tailscale_endpoint(std::string_view kdl) -> bool {
        auto doc = glaze::read_kdl_document(kdl);
        if (!doc) return false;
        for (auto const& block : *doc) {
            if (block.name == "endpoints" && std::ranges::any_of(block.children, [](auto const& endpoint) {
                return tailscale_mode(endpoint) == TailscaleMode::userspace;
            })) return true;
        }
        return false;
    }

    auto gc_orphan_secrets(
        std::string_view secrets_dir,
        std::vector<std::string> const& active_secrets,
        std::vector<std::string> const& previous_generation_secrets,
        std::vector<std::string> const& extra_protected_kdl) -> SecretGcResult {
        SecretGcResult res{};
        if (secrets_dir.empty()) return res;
        auto dir_r = resolve_secrets_dir_lexical(secrets_dir);
        if (!dir_r) { res.errors.push_back(dir_r.error()); return res; }
        auto const& dir = *dir_r;
        std::error_code ec;
        if (std::filesystem::is_symlink(dir, ec) || ec || !std::filesystem::is_directory(dir, ec) || ec)
            return res;

        std::unordered_set<std::string> keep;
        auto add_keep = [&](std::vector<std::string> const& list) {
            for (auto const& p : list) {
                if (p.empty()) continue;
                keep.insert(p);
                keep.insert(std::filesystem::path(p).filename().string());
            }
        };
        add_keep(active_secrets);
        add_keep(previous_generation_secrets);

        for (auto const& ent : std::filesystem::directory_iterator(dir, ec)) {
            if (ec || ent.is_symlink(ec) || !ent.is_regular_file(ec)) continue;
            auto fname = ent.path().filename().string();
            if (!fname.ends_with(".secret") && !fname.ends_with(".pem") && !fname.ends_with(".ech")) continue;
            ++res.scanned;
            auto full = ent.path().string();
            if (keep.contains(full) || keep.contains(fname)) continue;
            bool in_extra = std::ranges::any_of(extra_protected_kdl, [&](std::string const& k) { return k.contains(fname); });
            if (in_extra) continue;
            if (remove_safe_secret_file(dir, fname)) {
                ++res.removed;
                res.removed_files.push_back(std::move(full));
            } else {
                res.errors.push_back("failed to safely remove orphan secret '" + full + "'");
            }
        }
        return res;
    }
}
