module desktop.workspace_composer;

import std;
import provider;
import provider.workspace_compose;
import desktop.os;
import desktop.workspace_models;
import desktop.workspace_store;

namespace desktop {
    auto resolve_live_switch_tag(WorkspaceDocument const& doc, std::string_view target_id_or_tag) -> std::string {
        if (target_id_or_tag.empty() || is_raw_config_mode(doc)) return {};
        if (auto const* ob = find_outbound(doc, target_id_or_tag)) {
            return ob->tag.empty() ? make_outbound_tag(ob->id) : ob->tag;
        }
        if (auto const* g = find_group(doc, target_id_or_tag)) {
            return g->tag.empty() ? make_group_tag(g->id) : g->tag;
        }
        if (target_id_or_tag == "direct" || target_id_or_tag == "block" || target_id_or_tag == "--auto") {
            return std::string(target_id_or_tag);
        }
        return {};
    }

    auto decide_live_group_switch(
        bool core_running,
        std::string_view running_selector_tag,
        std::span<std::string const> running_selector_members,
        std::string_view target_tag) -> LiveSwitchDecision {
        LiveSwitchDecision d{};
        if (!core_running || target_tag.empty() || running_selector_tag.empty()) return d;
        if (target_tag == "--auto") {
            d.can_live_switch = true;
            d.selector_tag = std::string(running_selector_tag);
            d.target_tag = "--auto";
            return d;
        }
        for (auto const& m : running_selector_members) {
            if (m == target_tag) {
                d.can_live_switch = true;
                d.selector_tag = std::string(running_selector_tag);
                d.target_tag = std::string(target_tag);
                return d;
            }
        }
        return d;
    }

    auto read_ovpn_file(std::filesystem::path const& path) -> std::expected<std::string, std::string> {
        std::error_code ec;
        if (!std::filesystem::is_regular_file(path, ec)) return std::unexpected(".ovpn file not found");
        auto size = std::filesystem::file_size(path, ec);
        if (ec || !size || size > 4 * 1024 * 1024) return std::unexpected("Invalid .ovpn file size");
        std::ifstream in(path, std::ios::binary);
        if (!in) return std::unexpected("Cannot open .ovpn file");
        std::string text(static_cast<std::size_t>(size), '\0');
        if (!in.read(text.data(), static_cast<std::streamsize>(size)) || in.peek() != std::char_traits<char>::eof() || in.bad())
            return std::unexpected("Cannot read .ovpn file or file changed during import");
        return text;
    }

    static auto openvpn_node(provider::WorkspaceNode src) -> NodeConfig {
        NodeConfig node{};
        node.protocol = std::move(src.protocol);
        node.server = std::move(src.server);
        node.port = src.port;
        node.username = std::move(src.username);
        node.password = std::move(src.password);
        node.tls.enabled = src.tls.enabled;
        node.tls.sni = std::move(src.tls.sni);
        node.tls.ca_pem = std::move(src.tls.ca_pem);
        node.tls.client_cert_pem = std::move(src.tls.client_cert_pem);
        node.tls.client_key_pem = std::move(src.tls.client_key_pem);
        node.tls.cert_sha256 = std::move(src.tls.cert_sha256);
        auto& e = node.extra;
        e.ovpn_transport = std::move(src.extra.ovpn_transport);
        e.ovpn_cipher = std::move(src.extra.ovpn_cipher);
        e.ovpn_data_ciphers = std::move(src.extra.ovpn_data_ciphers);
        e.ovpn_tls_auth_mode = std::move(src.extra.ovpn_tls_auth_mode);
        e.ovpn_static_key_pem = std::move(src.extra.ovpn_static_key_pem);
        e.ovpn_key_direction = src.extra.ovpn_key_direction;
        e.ovpn_tls_auth_sha1 = src.extra.ovpn_tls_auth_sha1;
        e.ovpn_remote_random = src.extra.ovpn_remote_random;
        e.ovpn_reneg_bytes = src.extra.ovpn_reneg_bytes;
        e.ovpn_reneg_pkts = src.extra.ovpn_reneg_pkts;
        for (auto& filter : src.extra.ovpn_pull_filters)
            e.ovpn_pull_filters.push_back({std::move(filter.action), std::move(filter.prefix)});
        e.ovpn_mtu = src.extra.ovpn_mtu;
        e.ovpn_mss_fix = src.extra.ovpn_mss_fix;
        e.ovpn_route_no_pull = src.extra.ovpn_route_no_pull;
        e.ovpn_reneg_sec = src.extra.ovpn_reneg_sec;
        e.ovpn_keepalive_s = src.extra.ovpn_keepalive_s;
        e.ovpn_keepalive_timeout_s = src.extra.ovpn_keepalive_timeout_s;
        e.ovpn_explicit_exit_notify = src.extra.ovpn_explicit_exit_notify;
        e.ovpn_remotes = std::move(src.extra.ovpn_remotes);
        return node;
    }

    auto convert_ovpn(std::string_view input, std::filesystem::path const& secrets_dir)
        -> std::expected<OvpnImport, std::string> {
        OvpnImport result{};
        auto append = [&](provider::ParsedProxy const& proxy, bool structured, std::string&& kdl,
                          std::span<std::string const>) {
            auto& item = result.outbounds.emplace_back();
            item.subscription_id = "manual";
            item.name = proxy.tag;
            if (structured) {
                item.node = openvpn_node(provider::parsed_proxy_to_workspace_node(proxy));
            } else {
                item.kind = "custom_kdl";
                item.custom_kdl = std::move(kdl);
                item.node.protocol = "openvpn-client";
                item.node.server = proxy.host;
                item.node.port = proxy.port;
            }
        };
        auto warnings = provider::visit_converted_nodes(input, {
            .format = provider::ProviderFormat::ovpn,
            .secrets_dir = os::path_to_utf8(secrets_dir),
        }, append);
        if (!warnings) return std::unexpected(std::move(warnings.error()));
        result.warnings = std::move(*warnings);
        return result;
    }
}
