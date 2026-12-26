module desktop.workspace_json;

import std;
import desktop.mini_json;
import desktop.workspace_models;

namespace desktop::ws_codec {
    auto pairs_to_obj(std::vector<std::pair<std::string, std::string>> const& items) -> JsonValue {
        JsonObject obj;
        for (auto const& [k, v] : items) {
            if (!k.empty()) obj.emplace_back(k, v);
        }
        return JsonValue(std::move(obj));
    }

    auto pairs_from_obj(JsonObject const& parent, std::string_view key)
        -> std::vector<std::pair<std::string, std::string>> {
        std::vector<std::pair<std::string, std::string>> out;
        auto const* v = json_find(parent, key);
        if (!v || !v->is_object()) return out;
        for (auto const& [k, val] : std::get<JsonObject>(v->data)) {
            if (std::holds_alternative<std::string>(val.data)) {
                out.emplace_back(k, std::get<std::string>(val.data));
            } else if (val.is_array()) {
                std::string joined;
                for (auto const& elem : std::get<JsonArray>(val.data)) {
                    if (auto const* s = std::get_if<std::string>(&elem.data); s && !s->empty()) {
                        if (!joined.empty()) joined += ", ";
                        joined += *s;
                    }
                }
                if (!joined.empty()) out.emplace_back(k, std::move(joined));
            }
        }
        return out;
    }

    static auto node_to_json(NodeConfig const& n, bool include_extra) -> JsonValue {
        JsonObject tls{
            {"enabled", n.tls.enabled}, {"sni", n.tls.sni}, {"fingerprint", n.tls.fingerprint},
            {"key_exchange", n.tls.key_exchange}, {"ca_pem", n.tls.ca_pem},
            {"alpn", json_from_string_vec(n.tls.alpn)},
            {"client_cert_pem", n.tls.client_cert_pem},
            {"client_key_pem", n.tls.client_key_pem},
            {"cert_sha256", json_from_string_vec(n.tls.cert_sha256)},
            {"reality_public_key", n.tls.reality_public_key}, {"reality_short_id", n.tls.reality_short_id},
            {"reality_mldsa65_verify", n.tls.reality_mldsa65_verify},
            {"ech_mode", n.tls.ech_mode}, {"ech_config", n.tls.ech_config},
            {"ech_query_server_name", n.tls.ech_query_server_name},
            {"fragment", n.tls.fragment}, {"record_fragment", n.tls.record_fragment},
        };
        JsonObject tr{
            {"type", n.transport.type}, {"host", n.transport.host}, {"path", n.transport.path},
            {"service_name", n.transport.service_name}, {"authority", n.transport.authority},
            {"xhttp_mode", n.transport.xhttp_mode}, {"xhttp_protocol", n.transport.xhttp_protocol},
            {"headers", pairs_to_obj(n.transport.headers)}, {"max_early_data", n.transport.max_early_data},
            {"early_data_header_name", n.transport.early_data_header_name},
            {"grpc_idle_timeout_ms", n.transport.grpc_idle_timeout_ms},
            {"grpc_ping_timeout_ms", n.transport.grpc_ping_timeout_ms},
            {"grpc_permit_without_stream", n.transport.grpc_permit_without_stream},
        };
        JsonObject mux{
            {"enabled", n.multiplex.enabled}, {"protocol", n.multiplex.protocol},
            {"max_connections", n.multiplex.max_connections}, {"padding", n.multiplex.padding},
        };
        JsonObject node;
        node.reserve(13);
        node.emplace_back("protocol", n.protocol);
        node.emplace_back("server", n.server);
        node.emplace_back("port", n.port);
        node.emplace_back("username", n.username);
        node.emplace_back("password", n.password);
        node.emplace_back("method", n.method);
        node.emplace_back("flow", n.flow);
        node.emplace_back("encryption", n.encryption);
        node.emplace_back("packet_encoding", n.packet_encoding);
        node.emplace_back("tls", std::move(tls));
        node.emplace_back("transport", std::move(tr));
        node.emplace_back("multiplex", std::move(mux));
        if (include_extra) node.emplace_back("extra", node_extra_to_json(n.extra));
        return JsonValue(std::move(node));
    }

    auto node_from_json(JsonObject const& obj) -> NodeConfig {
        NodeConfig n{};
        n.protocol = json_get_string(obj, "protocol");
        n.server = json_get_string(obj, "server");
        n.port = json_get_i64(obj, "port", 443);
        n.username = json_get_string(obj, "username");
        n.password = json_get_string(obj, "password");
        n.method = json_get_string(obj, "method");
        n.flow = json_get_string(obj, "flow");
        n.encryption = json_get_string(obj, "encryption");
        n.packet_encoding = json_get_string(obj, "packet_encoding");
        if (auto const* t = json_find(obj, "tls"); t && t->is_object()) {
            auto const& o = std::get<JsonObject>(t->data);
            n.tls.enabled = json_get_bool(o, "enabled", true);
            n.tls.sni = json_get_string(o, "sni");
            n.tls.fingerprint = json_get_string(o, "fingerprint");
            n.tls.key_exchange = json_get_string(o, "key_exchange");
            n.tls.ca_pem = json_get_string(o, "ca_pem");
            n.tls.alpn = json_get_string_vec(o, "alpn");
            n.tls.client_cert_pem = json_get_string(o, "client_cert_pem");
            n.tls.client_key_pem = json_get_string(o, "client_key_pem");
            n.tls.cert_sha256 = json_get_string_vec(o, "cert_sha256");
            n.tls.reality_public_key = json_get_string(o, "reality_public_key");
            n.tls.reality_short_id = json_get_string(o, "reality_short_id");
            n.tls.reality_mldsa65_verify = json_get_string(o, "reality_mldsa65_verify");
            n.tls.ech_mode = json_get_string(o, "ech_mode");
            n.tls.ech_config = json_get_string(o, "ech_config");
            n.tls.ech_query_server_name = json_get_string(o, "ech_query_server_name");
            n.tls.fragment = json_get_bool(o, "fragment", false);
            n.tls.record_fragment = json_get_bool(o, "record_fragment", false);
        }
        if (auto const* tr = json_find(obj, "transport"); tr && tr->is_object()) {
            auto const& o = std::get<JsonObject>(tr->data);
            n.transport.type = json_get_string(o, "type");
            if (n.transport.type.size() == 3 &&
                (n.transport.type[0] == 't' || n.transport.type[0] == 'T') &&
                (n.transport.type[1] == 'c' || n.transport.type[1] == 'C') &&
                (n.transport.type[2] == 'p' || n.transport.type[2] == 'P')) n.transport.type.clear();
            n.transport.host = json_get_string(o, "host");
            n.transport.path = json_get_string(o, "path");
            n.transport.service_name = json_get_string(o, "service_name");
            n.transport.authority = json_get_string(o, "authority");
            n.transport.xhttp_mode = json_get_string(o, "xhttp_mode");
            n.transport.xhttp_protocol = json_get_string(o, "xhttp_protocol");
            n.transport.headers = pairs_from_obj(o, "headers");
            n.transport.max_early_data = json_get_i64(o, "max_early_data", 0);
            n.transport.early_data_header_name = json_get_string(o, "early_data_header_name");
            n.transport.grpc_idle_timeout_ms = json_get_i64(o, "grpc_idle_timeout_ms", 0);
            n.transport.grpc_ping_timeout_ms = json_get_i64(o, "grpc_ping_timeout_ms", 0);
            n.transport.grpc_permit_without_stream = json_get_bool(o, "grpc_permit_without_stream", false);
        }
        if (auto const* mx = json_find(obj, "multiplex"); mx && mx->is_object()) {
            auto const& o = std::get<JsonObject>(mx->data);
            n.multiplex.enabled = json_get_bool(o, "enabled", false);
            n.multiplex.protocol = json_get_string(o, "protocol", "smux-v2");
            n.multiplex.max_connections = json_get_i64(o, "max_connections", 0);
            n.multiplex.padding = json_get_bool(o, "padding", false);
        }
        if (auto const* ex = json_find(obj, "extra"); ex && ex->is_object()) {
            n.extra = node_extra_from_json(std::get<JsonObject>(ex->data));
        }
        return n;
    }

    static auto encode_outbound(OutboundItem const& ob, std::string_view tag, bool pinned, bool include_extra)
        -> JsonValue {
        JsonObject item;
        item.reserve(11);
        item.emplace_back("id", ob.id);
        item.emplace_back("tag", tag);
        item.emplace_back("name", ob.name);
        item.emplace_back("subscription_id", ob.subscription_id);
        item.emplace_back("kind", ob.kind);
        item.emplace_back("node", node_to_json(ob.node, include_extra));
        item.emplace_back("custom_kdl", ob.custom_kdl);
        item.emplace_back("detour_target", ob.detour_target);
        item.emplace_back("detour_broken", ob.detour_broken);
        item.emplace_back("pinned", pinned);
        item.emplace_back("sort_order", ob.sort_order);
        return JsonValue(std::move(item));
    }

    auto outbound_to_json(OutboundItem const& ob) -> JsonValue {
        return encode_outbound(ob, ob.tag, ob.pinned, true);
    }

    auto outbound_payload_json(OutboundItem const& ob, std::string_view tag, bool pinned) -> std::string {
        // SQLite can omit a wholly default extension block. Exports always include
        // the full object, and node_from_json accepts both representations.
        static NodeExtraConfig const defaults{};
        return json_stringify(encode_outbound(ob, tag, pinned, ob.node.extra != defaults), false);
    }

    auto outbound_from_json(JsonObject const& o) -> OutboundItem {
        OutboundItem ob{};
        ob.id = json_get_string(o, "id");
        ob.tag = json_get_string(o, "tag");
        ob.name = json_get_string(o, "name");
        if (ob.name.empty()) ob.name = ob.id;
        ob.subscription_id = json_get_string(o, "subscription_id");
        ob.kind = json_get_string(o, "kind", "protocol");
        if (auto const* nv = json_find(o, "node"); nv && nv->is_object())
            ob.node = node_from_json(std::get<JsonObject>(nv->data));
        ob.custom_kdl = json_get_string(o, "custom_kdl");
        ob.detour_target = json_get_string(o, "detour_target");
        ob.detour_broken = json_get_bool(o, "detour_broken", false);
        ob.pinned = json_get_bool(o, "pinned", false);
        ob.sort_order = json_get_i64(o, "sort_order", 0);
        return ob;
    }

    auto group_to_json(GroupItem const& g) -> JsonValue {
        JsonArray filters;
        for (auto const& f : g.filters) {
            filters.emplace_back(JsonObject{
                {"subscription_id", f.subscription_id},
                {"include_regex", f.include_regex},
                {"exclude_regex", f.exclude_regex},
            });
        }
        JsonObject probe{
            {"url", g.probe.url}, {"interval_ms", g.probe.interval_ms},
            {"timeout_ms", g.probe.timeout_ms}, {"tolerance_ms", g.probe.tolerance_ms},
            {"concurrency", g.probe.concurrency}, {"idle_timeout_ms", g.probe.idle_timeout_ms},
            {"expected_status", g.probe.expected_status},
        };
        return JsonValue(JsonObject{
            {"id", g.id}, {"tag", g.tag}, {"name", g.name}, {"source_name", g.source_name},
            {"mode", g.mode}, {"subscription_id", g.subscription_id},
            {"static_members", json_from_string_vec(g.static_members)},
            {"filters", JsonValue(std::move(filters))},
            {"probe", JsonValue(std::move(probe))},
            {"interrupt_exist_connections", g.interrupt_exist_connections},
            {"selected_target", g.selected_target}, {"sort_order", g.sort_order},
        });
    }

    auto group_from_json(JsonObject const& o) -> GroupItem {
        GroupItem g{};
        g.id = json_get_string(o, "id");
        g.tag = json_get_string(o, "tag");
        g.name = json_get_string(o, "name");
        if (g.name.empty()) g.name = g.id;
        g.source_name = json_get_string(o, "source_name");
        g.mode = json_get_string(o, "mode", "selector");
        g.subscription_id = json_get_string(o, "subscription_id");
        g.static_members = json_get_string_vec(o, "static_members");
        if (auto const* fa = json_find(o, "filters"); fa && fa->is_array()) {
            for (auto const& fe : std::get<JsonArray>(fa->data)) {
                if (!fe.is_object()) continue;
                auto const& fo = std::get<JsonObject>(fe.data);
                g.filters.push_back({
                    .subscription_id = json_get_string(fo, "subscription_id"),
                    .include_regex = json_get_string(fo, "include_regex"),
                    .exclude_regex = json_get_string(fo, "exclude_regex"),
                });
            }
        }
        if (auto const* pv = json_find(o, "probe"); pv && pv->is_object()) {
            auto const& po = std::get<JsonObject>(pv->data);
            g.probe.url = json_get_string(po, "url", "https://www.gstatic.com/generate_204");
            g.probe.interval_ms = json_get_i64(po, "interval_ms", 180000);
            g.probe.timeout_ms = json_get_i64(po, "timeout_ms", 5000);
            g.probe.tolerance_ms = json_get_i64(po, "tolerance_ms", 50);
            g.probe.concurrency = json_get_i64(po, "concurrency", 8);
            g.probe.idle_timeout_ms = json_get_i64(po, "idle_timeout_ms", 1800000);
            g.probe.expected_status = json_get_string(po, "expected_status");
        }
        g.interrupt_exist_connections = json_get_bool(o, "interrupt_exist_connections", false);
        g.selected_target = json_get_string(o, "selected_target");
        g.sort_order = json_get_i64(o, "sort_order", 0);
        return g;
    }

    auto sub_to_json(SubscriptionItem const& s) -> JsonValue {
        JsonObject usage{
            {"upload_bytes", s.usage.upload_bytes}, {"download_bytes", s.usage.download_bytes},
            {"total_bytes", s.usage.total_bytes}, {"expire_unix_sec", s.usage.expire_unix_sec},
            {"profile_title", s.usage.profile_title}, {"web_page_url", s.usage.web_page_url},
            {"support_url", s.usage.support_url},
        };
        return JsonValue(JsonObject{
            {"id", s.id}, {"name", s.name}, {"kind", s.kind},
            {"full_config_mode", s.full_config_mode},
            {"default_detour_target", s.default_detour_target},
            {"default_detour_broken", s.default_detour_broken},
            {"include_regex", s.include_regex}, {"exclude_regex", s.exclude_regex},
            {"url", s.url}, {"more_urls", json_from_string_vec(s.more_urls)},
            {"enabled", s.enabled}, {"auto_update_minutes", s.auto_update_minutes},
            {"user_agent", s.user_agent}, {"request_headers", pairs_to_obj(s.request_headers)},
            {"usage", JsonValue(std::move(usage))}, {"updated_at_ms", s.updated_at_ms},
        });
    }

    static auto is_safe_sub_url_json(std::string_view url) noexcept -> bool {
        auto starts_ci = [](std::string_view s, std::string_view p) noexcept {
            if (s.size() < p.size()) return false;
            for (std::size_t i = 0; i < p.size(); ++i) {
                char a = s[i];
                if (a >= 'A' && a <= 'Z') a = static_cast<char>(a + 32);
                if (a != p[i]) return false;
            }
            return true;
        };
        return starts_ci(url, "https://") || starts_ci(url, "http://") ||
               starts_ci(url, "tg://") || starts_ci(url, "mailto:");
    }

    auto sub_from_json(JsonObject const& o) -> SubscriptionItem {
        SubscriptionItem s{};
        s.id = json_get_string(o, "id");
        s.name = json_get_string(o, "name");
        if (s.name.empty()) s.name = json_get_string(o, "remarks");
        if (s.name.empty()) s.name = s.id;
        s.kind = json_get_string(o, "kind", "node_list");
        s.full_config_mode = json_get_string(o, "full_config_mode", "imported_graph");
        s.default_detour_target = json_get_string(o, "default_detour_target");
        s.default_detour_broken = json_get_bool(o, "default_detour_broken", false);
        s.include_regex = json_get_string(o, "include_regex");
        s.exclude_regex = json_get_string(o, "exclude_regex");
        s.url = json_get_string(o, "url");
        if (!s.url.empty() && !is_safe_sub_url_json(s.url)) s.url.clear();
        for (auto& u : json_get_string_vec(o, "more_urls")) {
            if (is_safe_sub_url_json(u)) s.more_urls.push_back(std::move(u));
        }
        s.enabled = json_get_bool(o, "enabled", true);
        s.auto_update_minutes = json_get_i64(o, "auto_update_minutes", 0);
        s.user_agent = json_get_string(o, "user_agent");
        s.request_headers = pairs_from_obj(o, "request_headers");
        s.updated_at_ms = json_get_i64(o, "updated_at_ms", 0);
        if (auto const* uv = json_find(o, "usage"); uv && uv->is_object()) {
            auto const& uo = std::get<JsonObject>(uv->data);
            s.usage.upload_bytes = json_get_i64(uo, "upload_bytes", 0);
            s.usage.download_bytes = json_get_i64(uo, "download_bytes", 0);
            s.usage.total_bytes = json_get_i64(uo, "total_bytes", 0);
            s.usage.expire_unix_sec = json_get_i64(uo, "expire_unix_sec", 0);
            s.usage.profile_title = json_get_string(uo, "profile_title");
            s.usage.web_page_url = json_get_string(uo, "web_page_url");
            if (!s.usage.web_page_url.empty() && !is_safe_sub_url_json(s.usage.web_page_url)) s.usage.web_page_url.clear();
            s.usage.support_url = json_get_string(uo, "support_url");
            if (!s.usage.support_url.empty() && !is_safe_sub_url_json(s.usage.support_url)) s.usage.support_url.clear();
        }
        return s;
    }

    auto raw_config_to_json(RawConfigItem const& r) -> JsonValue {
        return JsonValue(JsonObject{
            {"id", r.id}, {"name", r.name}, {"subscription_id", r.subscription_id},
            {"untrusted", r.untrusted}, {"override_dns", r.override_dns}, {"kdl", r.kdl},
        });
    }

    auto raw_config_from_json(JsonObject const& o) -> RawConfigItem {
        RawConfigItem r{};
        r.id = json_get_string(o, "id");
        r.name = json_get_string(o, "name");
        if (r.name.empty()) r.name = r.id;
        r.subscription_id = json_get_string(o, "subscription_id");
        r.untrusted = json_get_bool(o, "untrusted", false);
        r.override_dns = json_get_bool(o, "override_dns", false);
        r.kdl = json_get_string(o, "kdl");
        return r;
    }
}
