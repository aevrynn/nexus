// Inbound configuration parser implementation.
module config;
import std;
import glaze;
import config.kdl_common;
import containers.flat_hash_set;
import http.connect;
import platform.ip_address;

namespace config {
    using namespace config::kdl;
    auto library_reference(Node const&) -> std::string const*;
    auto parse_plugin_spec(Node&, std::optional<PluginSpec>&) -> std::expected<void, std::string>;
    auto parse_password_tls_inbound(Node const&, std::string_view, InboundConfig&) -> std::expected<std::uint16_t, std::string>;
    auto parse_stream_inbound(Node&, std::string_view, InboundConfig&) -> std::expected<std::uint16_t, std::string>;
    auto parse_finalmask(g::KdlNode const&) -> std::expected<config::CarrierTransforms, std::string>;
    auto http3_datagram_transport(Node const&, std::string_view) -> bool;
    auto parse_http3_listener(Node&, InboundConfig&) -> std::expected<std::uint16_t, std::string>;
    auto parse_snell_inbound(Node&, InboundConfig&) -> std::expected<std::uint16_t, std::string>;
    auto quic_application(Node const&, std::string_view) -> bool;
    auto parse_quic_inbound(Node&, std::string_view, InboundConfig&) -> std::expected<std::uint16_t, std::string>;
    auto parse_shadowtls_inbound(Node&, InboundConfig&) -> std::expected<std::uint16_t, std::string>;
    auto parse_tun_inbound(Node const&, InboundConfig&) -> std::expected<std::uint16_t, std::string>;
    auto translate_naive_inbound(Node&) -> std::expected<Node, std::string>;
    auto parse_inbound_multiplex(g::KdlNode const&) -> std::expected<InboundMultiplexConfig, std::string>;
    auto extract_listen_options(Node&, ListenOptions&) -> std::expected<void, std::string>;

    auto fixed_tcp_inbound(Node const& node, InboundConfig& result) -> std::expected<std::uint16_t, std::string> {
        auto name = argument(node);
        if (!name || !valid_name(*name) || node.properties.size() != 1 || node.children.size() != 2)
            return error("fixed-tcp inbound requires listen and target");
        std::uint16_t listen_port = 0;
        for (auto const& field : node.children) {
            if (auto unix_path = text_property(field, "unix-path")) {
                if (field.tag || !field.arguments.empty() || !field.children.empty() || field.properties.size() != 1 ||
                    unix_path->size() < 2 || unix_path->size() > 107 || unix_path->find('\0') != std::string::npos ||
                    (unix_path->front() != '/' && unix_path->front() != '@'))
                    return error("unix-path requires an absolute path or Linux @name of at most 107 bytes");
                if (field.name == "listen" && !listen_port && result.unix_path.empty()) result.unix_path = *unix_path;
                else if (field.name == "target" && !result.fixed_tcp) result.fixed_tcp.emplace("", 0, *unix_path);
                else return error("duplicate or invalid fixed-tcp unix-path");
                continue;
            }
            auto host = text_property(field, "host");
            auto port = property(field, "port");
            auto number = port ? integer(*port) : std::nullopt;
            if (field.tag || !field.arguments.empty() || !field.children.empty() ||
                field.properties.size() != 2 || !host || !number || !*number || *number > 65535)
                return error("fixed-tcp endpoint requires host and port 1..65535");
            if (field.name == "listen" && !listen_port && result.unix_path.empty() && (*host == "127.0.0.1" || *host == "::1")) {
                listen_port = static_cast<std::uint16_t>(*number);
                result.listen_ipv6 = *host == "::1";
            } else if (field.name == "target" && !result.fixed_tcp && endpoint_name(*host)) {
                auto authority = host->contains(':') ? "[" + *host + "]:" + std::to_string(*number) :
                    *host + ":" + std::to_string(*number);
                if (http::parse_destination_authority(authority).status != http::ConnectStatus::accepted)
                    return error("invalid fixed-tcp target");
                result.fixed_tcp.emplace(*host, static_cast<std::uint16_t>(*number));
            } else return error("fixed-tcp requires one loopback listen and one target");
        }
        if ((!listen_port && result.unix_path.empty()) || !result.fixed_tcp)
            return error("fixed-tcp inbound requires listen and target");
        result.type = Inbound::fixed_tcp;
        return listen_port;
    }

    auto fixed_udp_inbound(Node const& node, InboundConfig& result) -> std::expected<std::uint16_t, std::string> {
        auto name = argument(node);
        if (!name || !valid_name(*name) || node.properties.size() != 1 || node.children.size() < 2 || node.children.size() > 3)
            return error("fixed-udp inbound requires listen and target");
        std::uint16_t listen_port = 0;
        FixedUdpInbound cfg;
        if (result.listen.udp_timeout_ms) cfg.idle_timeout_ms = *result.listen.udp_timeout_ms;
        bool listen_seen = false, target_seen = false, idle_seen = false;
        for (auto const& field : node.children) {
            if (field.name == "idle-timeout-ms") {
                auto v = field.arguments.size() == 1 ? integer(field.arguments.front()) : std::nullopt;
                if (idle_seen || field.tag || !field.properties.empty() || !field.children.empty() || !v || *v < 1000 || *v > 3600000)
                    return error("fixed-udp idle-timeout-ms must be 1000..3600000");
                cfg.idle_timeout_ms = static_cast<std::uint32_t>(*v);
                idle_seen = true;
                continue;
            }
            auto host = text_property(field, "host");
            auto port = property(field, "port");
            auto number = port ? integer(*port) : std::nullopt;
            if (field.tag || !field.arguments.empty() || !field.children.empty() ||
                field.properties.size() != 2 || !host || !number || !*number || *number > 65535)
                return error("fixed-udp endpoint requires host and port 1..65535");
            if (field.name == "listen" && !listen_seen) {
                auto addr = platform::parse_ip_address(*host);
                if (!addr) return error("fixed-udp listen requires numeric IP without zone");
                result.listen_ipv6 = addr->size == 16;
                cfg.listen_address = addr->bytes;
                cfg.listen_host = *host;
                listen_port = static_cast<std::uint16_t>(*number);
                listen_seen = true;
            } else if (field.name == "target" && !target_seen && endpoint_name(*host)) {
                auto authority = host->contains(':') ? "[" + *host + "]:" + std::to_string(*number) :
                    *host + ":" + std::to_string(*number);
                if (http::parse_destination_authority(authority).status != http::ConnectStatus::accepted)
                    return error("invalid fixed-udp target");
                cfg.target_host = *host;
                cfg.target_port = static_cast<std::uint16_t>(*number);
                target_seen = true;
            } else return error("fixed-udp requires one listen and one target");
        }
        if (!listen_seen || !target_seen) return error("fixed-udp inbound requires listen and target");
        result.type = Inbound::fixed_udp;
        result.fixed_udp = std::move(cfg);
        return listen_port;
    }

    auto valid_http_login(std::string_view value) noexcept -> bool {
        return !value.empty() && value.size() <= 255 && !value.contains(':') &&
               std::ranges::all_of(value, [](unsigned char c) { return c >= 32 && c <= 126; });
    }

    static auto parse_http_users(Node const& auth, std::vector<HttpUser>& users) -> std::expected<void, std::string> {
        if (!users.empty() || auth.tag || !auth.arguments.empty() || !auth.properties.empty() || auth.children.empty())
            return kdl::error("HTTP authentication requires a nonempty list of users");
        containers::FlatHashSet<std::string_view> names, logins;
        names.reserve(auth.children.size());
        logins.reserve(auth.children.size());
        users.reserve(auth.children.size());
        for (auto const& item : auth.children) {
            auto name = kdl::argument(item);
            auto login = kdl::text_property(item, "username");
            auto password = kdl::text_property(item, "password-file");
            auto effective = login ? login : name;
            if (item.name != "user" || item.tag || !name || !kdl::valid_name(*name) ||
                !valid_http_login(*effective) || !password || !kdl::absolute_path(*password) ||
                item.properties.size() != 1u + bool(login) || !item.children.empty() ||
                !names.insert(*name).second || !logins.insert(*effective).second)
                return kdl::error("invalid or duplicate HTTP user");
            users.emplace_back(*name, *effective, *password);
        }
        return {};
    }

    [[gnu::cold]] static auto parse_inbound_protocol(Node& node, InboundConfig& result, std::string const* type)
        -> std::expected<std::uint16_t, std::string> {
        auto name = argument(node);
        if (type && *type == "fixed-tcp") return fixed_tcp_inbound(node, result);
        if (type && *type == "fixed-udp") return fixed_udp_inbound(node, result);
        if (type && (*type == "redirect" || *type == "tproxy")) {
            if (!name || !valid_name(*name) || node.properties.size() != 1 || node.children.empty() || node.children.size() > 2)
                return error("transparent inbound requires one numeric listen endpoint");
            auto found = std::ranges::find(node.children, std::string_view("listen"), &Node::name);
            if (found == node.children.end()) return error("transparent inbound requires listen");
            auto const& listen = *found;
            auto host = text_property(listen, "host");
            auto port = property(listen, "port");
            auto address = host ? platform::parse_ip_address(*host) : std::nullopt;
            auto number = port ? integer(*port) : std::nullopt;
            if (listen.name != "listen" || listen.tag || !listen.arguments.empty() || !listen.children.empty() ||
                listen.properties.size() != 2 || !address || !number || !*number || *number > 65535)
                return error("transparent inbound requires a numeric listen host and port 1..65535");
            result.type = *type == "redirect" ? Inbound::redirect : Inbound::tproxy;
            result.listen_ipv6 = address->size == 16;
            result.redirect_address = address->bytes;
            result.redirect_host = *host;
            if (node.children.size() == 2) {
                auto const& udp = node.children[found == node.children.begin() ? 1 : 0];
                if (*type != "tproxy" || udp.name != "udp" || udp.tag || !udp.properties.empty() ||
                    !udp.children.empty() || udp.arguments.size() != 1 || udp.arguments[0].tag ||
                    !std::holds_alternative<bool>(udp.arguments[0].data))
                    return error("tproxy udp requires one boolean");
                result.transparent_udp = std::get<bool>(udp.arguments[0].data);
            }
            return static_cast<std::uint16_t>(*number);
        }
        if (type && http3_datagram_transport(node, *type)) return parse_http3_listener(node, result);
        if (type && *type == "shadowtls") return parse_shadowtls_inbound(node, result);
        if (type && quic_application(node, *type)) return parse_quic_inbound(node, *type, result);
        if (type && *type == "tun") return parse_tun_inbound(node, result);
        if (type && *type == "snell") return parse_snell_inbound(node, result);
        if (type && (*type == "anytls" || *type == "trojan")) return parse_password_tls_inbound(node, *type, result);
        if (!name || !valid_name(*name) || node.properties.size() != 1 || !type ||
            (*type != "socks5" && *type != "mixed" && *type != "http" && *type != "plugin" && *type != "vless" && *type != "shadowsocks"))
            return error("inbound requires a name and a supported type");
        auto& http_cfg = result.http;
        auto& keyed = result.keyed;
        auto has = [&](std::string_view field) { return std::ranges::contains(node.children, field, &Node::name); };
        if (*type == "http" || (*type == "plugin" && (has("http2") || has("http3")))) {
            result.type = Inbound::http;
            auto& settings = http_cfg.emplace();
            if (*type == "plugin") {
                if (auto ok = parse_plugin_spec(node, settings.plugin); !ok) return std::unexpected(std::move(ok.error()));
                if (settings.plugin->host || (has("options") && !settings.plugin->structured_options))
                    return error("HTTP stream plugins require structured options and HTTP transport fields");
            }
        } else if (*type == "vless") return parse_stream_inbound(node, *type, result);
        else if (*type == "shadowsocks") {
            result.type = Inbound::plugin;
            auto& spec = result.plugin.emplace();
            spec.library = "module:shadowsocks";
            spec.native_datagrams = true;
            spec.host.emplace();
            keyed.emplace();
        } else if (*type == "plugin") {
            if (auto ok = parse_plugin_spec(node, result.plugin); !ok) return std::unexpected(std::move(ok.error()));
            result.type = Inbound::plugin;
            auto const& spec = *result.plugin;
            if (spec.host && !spec.host->key_files.empty()) {
                auto const& host = *spec.host;
                if (host.key_files.size() != 1 || spec.listener_method().empty() ||
                    !host.outbound.empty() || !host.password_file.empty() || host.tls || host.quic || host.server)
                    return error("credential listener requires one host-key-file and one method");
                keyed.emplace();
            } else if (!has("authentication") && (has("tls") || has("transport") || has("multiplex") || has("finalmask")))
                return parse_stream_inbound(node, {}, result);
            else if (has("tls")) return parse_password_tls_inbound(node, *type, result);
        } else result.type = *type == "mixed" ? Inbound::mixed : Inbound::socks5;
        bool listen_seen = false, auth_seen = false, tls_seen = false;
        bool http2_seen = false, http3_seen = false, hs_seen = false, idle_seen = false, mem_seen = false;
        std::uint16_t port = 0;
        for (auto const& child : node.children) {
            if (child.name == "udp-advertise-ip" && (result.type == Inbound::socks5 || result.type == Inbound::mixed)) {
                auto text = scalar(child);
                auto ip = text ? platform::parse_ip_address(*text) : std::nullopt;
                if (result.udp_advertise_ip || !ip || !std::ranges::any_of(ip->view(), [](auto byte) { return byte != 0; }) ||
                    (ip->size == 4 && ip->bytes[0] >= 224) || (ip->size == 16 && ip->bytes[0] == 255))
                    return error("udp-advertise-ip requires one unicast IPv4 or IPv6 address");
                result.udp_advertise_ip = *ip;
            } else if (child.name == "listen") {
                if (listen_seen || child.tag || !child.arguments.empty() || !child.children.empty() || child.properties.size() != 2)
                    return error("inbound requires one listen with host and port");
                auto host = text_property(child, "host");
                auto port_value = property(child, "port");
                auto number = port_value ? integer(*port_value) : std::nullopt;
                auto parsed_ip = host ? platform::parse_ip_address(*host) : std::nullopt;
                if (!host || !number || *number == 0 || *number > 65535 || !parsed_ip)
                    return error("listen requires a supported numeric host and port 1..65535");
                result.listen_ipv6 = parsed_ip->size == 16; result.listen_host = *host; result.listen_address = parsed_ip->bytes;
                port = static_cast<std::uint16_t>(*number); listen_seen = true;
            } else if (*type == "plugin" && PluginSpec::is_field(child.name)) {
                continue;
            } else if (keyed && *type == "plugin" && child.name == "udp-mode") {
                auto mode = scalar(child);
                if (!mode || *mode != "native" || std::exchange(result.plugin->native_datagrams, true))
                    return error("invalid or duplicate plugin udp-mode");
            } else if (result.plugin && !keyed) {
                return error("unsupported plugin inbound field: ", child.name);
            } else if (http_cfg && child.name == "authentication" && !child.children.empty()) {
                if (std::exchange(auth_seen, true)) return error("duplicate HTTP authentication");
                if (auto ok = parse_http_users(child, http_cfg->users); !ok) return std::unexpected(std::move(ok.error()));
            } else if (http_cfg && child.name == "tls") {
                if (tls_seen) return error("duplicate HTTP inbound TLS");
                if (auto ok = kdl::parse_inbound_tls(child, *http_cfg, &http_cfg->alpn); !ok)
                    return std::unexpected(std::move(ok.error()));
                http_cfg->has_tls = true; tls_seen = true;
            } else if (http_cfg && (child.name == "http2" || child.name == "http3")) {
                auto v = boolean(child);
                if (!v) return error("invalid HTTP inbound protocol flag");
                if (child.name == "http2" && !std::exchange(http2_seen, true)) http_cfg->http2 = *v;
                else if (child.name == "http3" && !std::exchange(http3_seen, true)) http_cfg->http3 = *v;
                else return error("duplicate HTTP inbound flag");
            } else if (http_cfg && child.name == "datagram-library") {
                auto path = library_reference(child);
                if (!path || !http_cfg->datagram_library.empty()) return error("invalid or duplicate HTTP inbound datagram-library");
                http_cfg->datagram_library = *path;
            } else if (http_cfg && (child.name == "handshake-timeout-ms" || child.name == "idle-timeout-ms" || child.name == "native-bytes")) {
                auto v = integer(child);
                if (!v) return error("invalid HTTP inbound integer option");
                if (child.name == "handshake-timeout-ms" && !std::exchange(hs_seen, true) && *v > 0 && *v <= 3600000)
                    http_cfg->handshake_timeout_ms = static_cast<std::uint32_t>(*v);
                else if (child.name == "idle-timeout-ms" && !std::exchange(idle_seen, true) && *v > 0 && *v <= 86400000)
                    http_cfg->idle_timeout_ms = static_cast<std::uint32_t>(*v);
                else if (child.name == "native-bytes" && !std::exchange(mem_seen, true) && *v >= 65536 && *v <= 1024ull * 1024 * 1024)
                    http_cfg->native_bytes = static_cast<std::size_t>(*v);
                else return error("invalid or duplicate HTTP inbound option");
            } else if (keyed && child.name == "multiplex") {
                if (keyed->multiplex) return error("duplicate credential listener multiplex");
                auto parsed = parse_inbound_multiplex(child);
                if (!parsed) return std::unexpected(std::move(parsed.error()));
                keyed->multiplex = std::move(*parsed);
            } else if (keyed && *type == "shadowsocks" && (child.name == "method" || child.name == "key-file")) {
                auto value = scalar(child);
                auto& spec = *result.plugin;
                if (!value || value->empty() || value->contains('\0')) return error("invalid shadowsocks inbound field");
                if (child.name == "method" && spec.options.empty()) spec.options = *value;
                else if (child.name == "key-file" && spec.host->key_files.empty() && absolute_path(*value))
                    spec.host->key_files.push_back(*value);
                else return error("invalid or duplicate shadowsocks inbound field");
            } else if (keyed && child.name == "authentication") {
                if (child.tag || !child.arguments.empty() || !child.properties.empty() ||
                    child.children.empty() || !keyed->users.empty())
                    return error("invalid credential listener authentication");
                std::unordered_set<std::string_view> seen_names, seen_paths;
                seen_names.reserve(child.children.size());
                seen_paths.reserve(child.children.size());
                keyed->users.reserve(child.children.size());
                for (auto const& user : child.children) {
                    auto uname = argument(user), path = text_property(user, "key-file");
                    if (user.tag || user.name != "user" || !uname || !valid_name(*uname) || !path ||
                        !absolute_path(*path) || user.properties.size() != 1 || !user.children.empty() ||
                        !seen_names.insert(*uname).second || !seen_paths.insert(*path).second)
                        return error("invalid or duplicate credential listener user");
                    keyed->users.push_back({*uname, *path});
                }
            } else if (child.name == "authentication") {
                auto mode = argument(child);
                if (auth_seen || !mode || !child.children.empty()) return error("invalid authentication");
                if (*mode == "none" && child.properties.empty()) {
                } else if (*mode == "password" && child.properties.size() == 2) {
                    auto username = text_property(child, "username");
                    auto path = text_property(child, "password-file");
                    auto valid_user = username && !username->empty() && username->size() <= 255 &&
                        std::all_of(username->begin(), username->end(), [](unsigned char c) { return c >= 32 && c <= 126; }) &&
                        (result.type == Inbound::socks5 || !username->contains(':'));
                    if (!valid_user || !path || !absolute_path(*path))
                        return error("password authentication requires username and absolute password-file");
                    if (http_cfg && http_cfg->plugin)
                        http_cfg->users.emplace_back(*username, *username, *path);
                    else
                        result.password_auth = PasswordAuth{*username, *path};
                } else return error("unsupported authentication for inbound");
                auth_seen = true;
            } else return error("unsupported inbound node: ", child.name);
        }
        if (!listen_seen || (!result.plugin && !auth_seen) ||
            (keyed && (result.plugin->listener_method().empty() || result.plugin->host->key_files.size() != 1)))
            return error("inbound is missing required fields");
        if (http_cfg) {
            if (!http_cfg->datagram_library.empty() && (http_cfg->plugin || !http_cfg->has_tls || !http_cfg->http3))
                return error("HTTP inbound datagram-library requires TLS HTTP/3 CONNECT");
            if (!http_cfg->has_tls) {
                if (http_cfg->plugin || !http_cfg->users.empty()) return error("HTTP stream plugins and user lists require TLS");
                if (http2_seen || http3_seen || hs_seen || idle_seen || mem_seen)
                    return error("HTTP/2, HTTP/3 and TLS timeouts require HTTP inbound tls");
                http_cfg.reset();
            } else {
                if (!http_cfg->http2 && !http_cfg->http3) return error("TLS HTTP inbound requires http2 or http3");
                http_cfg->listen_host = result.listen_host; http_cfg->listen_address = *result.listen_address;
            }
        }
        return port;
    }

    auto inbound(Node& node, InboundConfig& result) -> std::expected<std::uint16_t, std::string> {
        auto type = text_property(node, "type");
        if (type && *type != "tun") {
            if (auto ok = extract_listen_options(node, result.listen); !ok)
                return std::unexpected(std::move(ok.error()));
        }
        auto port = [&]() -> std::expected<std::uint16_t, std::string> {
            if (!type || *type != "naive") return parse_inbound_protocol(node, result, type);
            auto carrier = translate_naive_inbound(node);
            if (!carrier) return std::unexpected(std::move(carrier.error()));
            return parse_inbound_protocol(*carrier, result, text_property(*carrier, "type"));
        }();
        auto const& listen = result.listen;
        if (!port || !listen.configured()) return port;
        auto apply = [&](auto& opt) { if (opt) opt->listen = listen; };
        apply(result.admission);
        apply(result.quic_app);
        apply(result.http3_datagrams);
        apply(result.http); apply(result.fixed_udp);
        return port;
    }
}
