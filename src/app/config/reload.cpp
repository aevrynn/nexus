// Startup-only process option parser & SIGHUP reload identity implementation.
module config;
import std;
import glaze;
import config.kdl_common;
import platform.core_shutdown;
import http.connect;

namespace config {
    using namespace config::kdl;
    auto normalize_groups(g::KdlDocument&) -> std::expected<void, std::string>;

    auto is_process_option(std::string_view name) noexcept -> bool {
        return name == "shutdown-grace-ms" || name == "sessions-per-listener" ||
            name == "tcp-splice-pipes" || name == "control";
    }

    [[gnu::cold, clang::minsize]] auto parse_process_option(Node const& node, Config& config) -> std::expected<void, std::string> {
        if (node.name == "shutdown-grace-ms") {
            auto value = kdl::integer(node);
            if (config.shutdown_grace_ms || !value || *value > platform::core_shutdown::max_grace_ms)
                return error("shutdown-grace-ms must be an integer from 0 to 30000");
            config.shutdown_grace_ms = static_cast<std::uint32_t>(*value);
            return {};
        }
        if (node.name == "sessions-per-listener") {
            auto value = kdl::integer(node);
            if (config.sessions_per_listener || !value || *value > std::numeric_limits<std::uint32_t>::max())
                return error("sessions-per-listener must be a non-negative integer (0 = unlimited)");
            config.sessions_per_listener = static_cast<std::uint32_t>(*value);
            return {};
        }
        if (node.name == "tcp-splice-pipes") {
            auto value = kdl::integer(node);
            if (config.tcp_splice_pipes || !value || *value > 65535)
                return error("tcp-splice-pipes must be an integer from 0 to 65535");
            config.tcp_splice_pipes = static_cast<std::uint32_t>(*value);
            return {};
        }
        auto socket = text_property(node, "socket");
        auto reader = property(node, "read-uid");
        auto state = property(node, "selector-state-directory");
        auto directory = text_property(node, "selector-state-directory");
        auto http_prop = property(node, "http-listen");
        auto http_listen = text_property(node, "http-listen");
        auto token_prop = property(node, "bearer-token-file");
        auto token_file = text_property(node, "bearer-token-file");
        auto metrics_prop = property(node, "metrics");
        auto dash_prop = property(node, "dashboard-root");
        auto dash_root = text_property(node, "dashboard-root");
        auto cors_prop = property(node, "cors-allow-origin");
        auto cors_text = text_property(node, "cors-allow-origin");
        auto page_prop = property(node, "max-connections-per-page");
        auto total_out_prop = property(node, "max-total-out-bytes");
        auto peer_out_prop = property(node, "max-peer-out-bytes");
        auto uid = reader ? kdl::integer(*reader) : std::nullopt;
        auto expected_props = std::size_t{bool(socket)} + bool(reader) + bool(state) + bool(http_prop) +
            bool(token_prop) + bool(metrics_prop) + bool(dash_prop) + bool(cors_prop) +
            bool(page_prop) + bool(total_out_prop) + bool(peer_out_prop);
        bool has_cors_children = !node.children.empty();
        if (!config.control_socket.empty() || config.control_http || node.tag || !node.arguments.empty() ||
            node.properties.size() != expected_props || (!socket && !http_prop))
            return error("control requires socket and/or http-listen");
        std::vector<std::string> cors_origins;
        std::unordered_set<std::string_view> seen_cors;
        auto add_cors_origin = [&](std::string_view raw) -> std::expected<void, std::string> {
            while (!raw.empty() && (raw.front() == ' ' || raw.front() == '\t')) raw.remove_prefix(1);
            while (!raw.empty() && (raw.back() == ' ' || raw.back() == '\t')) raw.remove_suffix(1);
            if (raw.empty() || raw.size() > 256 ||
                std::ranges::any_of(raw, [](unsigned char c) { return c <= 0x20 || c >= 0x7f; }))
                return error("control cors-allow-origin contains an invalid origin");
            if (raw != "*") {
                std::string_view rest;
                if (raw.starts_with("http://")) rest = raw.substr(7);
                else if (raw.starts_with("https://")) rest = raw.substr(8);
                else return error("control cors-allow-origin must be '*' or an http(s):// origin");
                if (rest.empty() || rest.contains('/') || rest.contains('?') || rest.contains('#'))
                    return error("control cors-allow-origin must be an exact origin without path");
            }
            if (seen_cors.insert(raw).second)
                cors_origins.emplace_back(raw);
            return {};
        };
        if (cors_prop) {
            if (!cors_text || cors_text->empty())
                return error("control cors-allow-origin must be a non-empty string");
            std::string_view rem(*cors_text);
            for (;;) {
                auto comma = rem.find(',');
                auto part = comma == std::string_view::npos ? rem : rem.substr(0, comma);
                if (auto ok = add_cors_origin(part); !ok) return ok;
                if (comma == std::string_view::npos) break;
                rem.remove_prefix(comma + 1);
            }
        }
        for (auto const& child : node.children) {
            if (child.name != "cors-allow-origin" || child.tag || !child.properties.empty() ||
                !child.children.empty() || child.arguments.empty())
                return error("control only supports cors-allow-origin child nodes");
            for (auto const& arg : child.arguments) {
                if (arg.tag) return error("control cors-allow-origin must be a string");
                auto const* s = std::get_if<std::string>(&arg.data);
                if (!s) return error("control cors-allow-origin must be a string");
                if (auto ok = add_cors_origin(*s); !ok) return ok;
            }
        }
        if (socket && (!socket->starts_with('/') || socket->ends_with('/') || socket->contains('\0')))
            return error("control socket must be an absolute path");
        if (state && (!directory || !absolute_path(*directory) || directory->ends_with('/')))
            return error("control selector-state-directory must be an absolute directory path");
        if (reader && (!socket || !uid || *uid >= std::numeric_limits<std::uint32_t>::max()))
            return error("control read-uid requires socket and a valid numeric UID");
        if (http_prop) {
            if (!http_listen) return error("control http-listen must be a host:port string");
            auto parsed = http::parse_destination_authority(*http_listen);
            if (parsed.status != http::ConnectStatus::accepted || parsed.kind == http::HostKind::domain || !parsed.port)
                return error("control http-listen must be an IPv4 or IPv6 literal with port");
            bool ipv6 = parsed.kind == http::HostKind::ipv6;
            bool loopback = ipv6 ?
                (std::ranges::all_of(std::span(parsed.address).first(15), [](auto b) { return b == 0; }) && parsed.address[15] == 1) :
                (parsed.address[0] == 127);
            std::string host_lit;
            if (http_listen->starts_with('[')) {
                auto end = http_listen->find(']');
                host_lit = http_listen->substr(1, end - 1);
            } else {
                host_lit = http_listen->substr(0, http_listen->rfind(':'));
            }
            if (token_prop && (!token_file || !absolute_path(*token_file) || token_file->ends_with('/')))
                return error("control bearer-token-file must be an absolute file path");
            if (dash_prop && (!dash_root || dash_root->empty() || *dash_root == "embedded" || dash_root->contains('\0') || dash_root->contains("..")))
                return error("control dashboard-root requires a directory (run nxd dashboard export <directory>)");
            if (!loopback && !token_file)
                return error("non-loopback control http-listen requires bearer-token-file");
            bool metrics_on = false;
            if (metrics_prop) {
                if (metrics_prop->tag) return error("control metrics must be a boolean");
                auto b = std::get_if<bool>(&metrics_prop->data);
                if (!b) return error("control metrics must be a boolean");
                metrics_on = *b;
            }
            auto parse_opt_limit = [&](kdl::Value const* p, std::size_t def, std::size_t min_nz,
                                       std::string_view label) -> std::expected<std::size_t, std::string> {
                if (!p) return def;
                auto v = kdl::integer(*p);
                if (!v || *v > std::numeric_limits<std::size_t>::max() || (*v > 0 && *v < min_nz))
                    return error(std::format("control {} must be 0 or >= {}", label, min_nz));
                return static_cast<std::size_t>(*v);
            };
            auto max_page = parse_opt_limit(page_prop, 4096, 1, "max-connections-per-page");
            if (!max_page) return std::unexpected(std::move(max_page.error()));
            auto max_total_out = parse_opt_limit(total_out_prop, 256ull * 1024u * 1024u, 65536, "max-total-out-bytes");
            if (!max_total_out) return std::unexpected(std::move(max_total_out.error()));
            auto max_peer_out = parse_opt_limit(peer_out_prop, 16ull * 1024u * 1024u, 65536, "max-peer-out-bytes");
            if (!max_peer_out) return std::unexpected(std::move(max_peer_out.error()));
            config.control_http = ControlHttpConfig{std::move(host_lit), parsed.port,
                token_file ? *token_file : std::string{}, metrics_on, ipv6,
                dash_root ? *dash_root : std::string{}, std::move(cors_origins),
                *max_page, *max_total_out, *max_peer_out};
        } else if (token_prop || metrics_prop || dash_prop || cors_prop || has_cors_children ||
                   page_prop || total_out_prop || peer_out_prop) {
            return error("control HTTP options require http-listen");
        }
        if (socket) config.control_socket = *socket;
        if (uid) config.control_read_uid = static_cast<std::uint32_t>(*uid);
        if (directory) config.selector_state_directory = *directory;
        return {};
    }

    auto parse_launch_settings(std::string_view input) -> std::expected<LaunchSettings, std::string> {
        auto document = kdl::read_document(input);
        if (!document) return std::unexpected(std::move(document.error()));
        Config config;
        bool tun = false;
        for (auto const& node : *document) {
            if (node.name == "control") {
                if (auto parsed = parse_process_option(node, config); !parsed)
                    return std::unexpected(std::move(parsed.error()));
            } else if (node.name == "inbounds" && !tun) {
                // Match both KDL forms before normalize_groups expands shorthand.
                tun = std::ranges::any_of(node.children, [](Node const& child) {
                    if (child.name != "inbound") return child.name == "tun";
                    auto type = text_property(child, "type");
                    return type && *type == "tun";
                });
            }
        }
        return LaunchSettings{std::move(config.control_http), tun};
    }

    // The KDL writer terminates every top-level node with a newline. Reuse
    // that encoding across the three views without cloning the routing tree.
    // Restore the normalized document for the parser, including selector choices.
    [[gnu::cold, clang::minsize]] auto normalized_reload_identities(g::KdlDocument& document) -> std::expected<ReloadIdentities, std::string> {
        ReloadIdentities ids;
        g::KdlDocument frame(1);
        auto& node = frame.front();
        struct HiddenField { Node* owner; std::size_t index; Node value; };
        std::vector<HiddenField> hidden;
        auto hide = [&](Node& owner, std::string_view key) {
            auto& fields = owner.children;
            for (std::size_t i = fields.size(); i-- > 0;) {
                if (fields[i].name != key) continue;
                hidden.push_back({&owner, i, std::move(fields[i])});
                fields.erase(fields.begin() + static_cast<std::ptrdiff_t>(i));
            }
        };
        auto hide_selection = [&](Node& child) {
            if (child.name != "outbound") return;
            if (auto type = text_property(child, "type"); type && *type == "selector") hide(child, "selected");
        };
        for (auto& top : document) {
            if (top.name == "log") continue;
            node = std::move(top);
            if (node.name == "outbounds") {
                for (auto& child : node.children) hide_selection(child);
            } else hide_selection(node);

            auto encoded = g::write_kdl_document(frame);
            if (!encoded) return error("cannot compare reload configuration");
            ids.full.append(*encoded);
            if (node.name == "dns") {
                Node tun{.name = node.name, .tag = node.tag, .arguments = node.arguments, .properties = node.properties};
                for (auto const& field : node.children)
                    if (field.name == "listen" || field.name == "fake-ip") tun.children.push_back(field);
                if (!tun.children.empty()) {
                    std::swap(tun, node);
                    auto live = g::write_kdl_document(frame);
                    if (!live) return error("cannot compare reload configuration");
                    ids.tun_live.append(*live);
                    std::swap(tun, node);
                }
                hide(node, "listen");
                if (!hidden.empty()) {
                    auto policy = g::write_kdl_document(frame);
                    if (!policy) return error("cannot compare reload configuration");
                    ids.dns_policy.append(*policy);
                } else ids.dns_policy.append(*encoded);
            } else {
                if (node.name != "inbounds") ids.dns_policy.append(*encoded);
                if (node.name != "routing") ids.tun_live.append(*encoded);
            }
            while (!hidden.empty()) {
                auto& item = hidden.back();
                auto& fields = item.owner->children;
                fields.insert(fields.begin() + static_cast<std::ptrdiff_t>(item.index), std::move(item.value));
                hidden.pop_back();
            }
            top = std::move(node);
        }
        return ids;
    }

    auto reload_identities(std::string_view input) -> std::expected<ReloadIdentities, std::string> {
        auto document = kdl::read_document(input);
        if (!document) return std::unexpected(std::move(document.error()));
        if (auto normalized = normalize_groups(*document); !normalized)
            return std::unexpected(std::move(normalized.error()));
        return normalized_reload_identities(*document);
    }
}
