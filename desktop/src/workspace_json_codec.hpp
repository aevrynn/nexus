// Workspace v2 JSON codec helpers for RoutingScheme, DnsConfig, RuleSetAsset, and WorkspaceDocument.
#pragma once

#include "workspace_json_node.hpp"

namespace desktop::ws_codec {
    inline auto routing_rule_to_json(RoutingRule const& rl) -> JsonValue {
        JsonObject obj{
            {"id", rl.id}, {"enabled", rl.enabled}, {"locked", rl.locked},
            {"scope", rl.scope}, {"target", rl.target}, {"target_missing", rl.target_missing},
            {"invert", rl.invert},
            {"domains", json_from_string_vec(rl.domains)},
            {"ips", json_from_string_vec(rl.ips)},
            {"rule_sets", json_from_string_vec(rl.rule_sets)},
            {"ports", json_from_string_vec(rl.ports)},
            {"source_ips", json_from_string_vec(rl.source_ips)},
            {"source_ports", json_from_string_vec(rl.source_ports)},
            {"networks", json_from_string_vec(rl.networks)},
            {"protocols", json_from_string_vec(rl.protocols)},
            {"desktop_process", json_from_string_vec(rl.desktop_process)},
            {"android_packages", json_from_string_vec(rl.android_packages)},
            {"tls_fragment", rl.tls_fragment},
        };
        if (!rl.predicate_groups_json.empty()) {
            if (auto pg = json_parse(rl.predicate_groups_json); pg && pg->is_array())
                obj.emplace_back("predicate_groups", std::move(*pg));
        }
        if (!rl.or_branches_json.empty()) {
            if (auto ob = json_parse(rl.or_branches_json); ob && ob->is_array())
                obj.emplace_back("or_branches", std::move(*ob));
        }
        return JsonValue(std::move(obj));
    }

    inline auto routing_rule_from_json(JsonObject const& ro) -> RoutingRule {
        RoutingRule rl{};
        rl.id = json_get_string(ro, "id");
        rl.enabled = json_get_bool(ro, "enabled", true);
        rl.locked = json_get_bool(ro, "locked", false);
        rl.scope = json_get_string(ro, "scope", "both");
        rl.target = json_get_string(ro, "target", std::string(kCanonicalProxyGroupId));
        rl.target_missing = json_get_bool(ro, "target_missing", false);
        rl.invert = json_get_bool(ro, "invert", false);
        rl.domains = json_get_string_vec(ro, "domains");
        rl.ips = json_get_string_vec(ro, "ips");
        rl.rule_sets = json_get_string_vec(ro, "rule_sets");
        rl.ports = json_get_string_vec(ro, "ports");
        rl.source_ips = json_get_string_vec(ro, "source_ips");
        rl.source_ports = json_get_string_vec(ro, "source_ports");
        rl.networks = json_get_string_vec(ro, "networks");
        rl.protocols = json_get_string_vec(ro, "protocols");
        rl.desktop_process = json_get_string_vec(ro, "desktop_process");
        rl.android_packages = json_get_string_vec(ro, "android_packages");
        rl.tls_fragment = json_get_bool(ro, "tls_fragment", false);
        if (auto const* pg = json_find(ro, "predicate_groups"); pg && pg->is_array())
            rl.predicate_groups_json = json_stringify(*pg, false);
        if (auto const* ob = json_find(ro, "or_branches"); ob && ob->is_array())
            rl.or_branches_json = json_stringify(*ob, false);
        return rl;
    }

    inline auto routing_scheme_to_json(RoutingScheme const& rs) -> JsonValue {
        JsonArray rules;
        rules.reserve(rs.rules.size());
        for (auto const& rl : rs.rules) rules.push_back(routing_rule_to_json(rl));
        return JsonValue(JsonObject{
            {"id", rs.id}, {"name", rs.name},
            {"source_subscription_id", rs.source_subscription_id},
            {"domain_strategy", rs.domain_strategy},
            {"default_target", rs.default_target},
            {"rules", JsonValue(std::move(rules))},
        });
    }

    inline auto routing_scheme_from_json(JsonObject const& o) -> RoutingScheme {
        RoutingScheme rs{};
        rs.id = json_get_string(o, "id");
        rs.name = json_get_string(o, "name");
        if (rs.name.empty()) rs.name = rs.id;
        rs.source_subscription_id = json_get_string(o, "source_subscription_id");
        rs.domain_strategy = json_get_string(o, "domain_strategy", "as-is");
        rs.default_target = json_get_string(o, "default_target", std::string(kCanonicalProxyGroupId));
        if (auto const* ra = json_find(o, "rules"); ra && ra->is_array()) {
            for (auto const& re : std::get<JsonArray>(ra->data)) {
                if (!re.is_object()) continue;
                rs.rules.push_back(routing_rule_from_json(std::get<JsonObject>(re.data)));
            }
        }
        return rs;
    }

    inline auto dns_to_json(DnsConfig const& d) -> JsonValue {
        JsonArray custom;
        for (auto const& s : d.simple.custom_servers) {
            custom.emplace_back(JsonObject{
                {"tag", s.tag}, {"address", s.address}, {"detour_target", s.detour_target},
                {"domains", json_from_string_vec(s.domains)},
                {"rule_sets", json_from_string_vec(s.rule_sets)},
            });
        }
        JsonObject simple{
            {"bootstrap_dns", d.simple.bootstrap_dns},
            {"direct_dns", json_from_string_vec(d.simple.direct_dns)},
            {"remote_dns", json_from_string_vec(d.simple.remote_dns)},
            {"remote_detour_target", d.simple.remote_detour_target},
            {"custom_servers", JsonValue(std::move(custom))},
            {"fake_ip_enabled", d.simple.fake_ip_enabled},
            {"fake_ip_v4_pool", d.simple.fake_ip_v4_pool},
            {"fake_ip_v6_pool", d.simple.fake_ip_v6_pool},
            {"block_aaaa", d.simple.block_aaaa},
            {"block_svcb_https", d.simple.block_svcb_https},
            {"serve_stale_seconds", d.simple.serve_stale_seconds},
            {"use_system_hosts", d.simple.use_system_hosts},
            {"hosts", pairs_to_obj(d.simple.hosts)},
            {"strategy", d.simple.strategy},
        };
        return JsonValue(JsonObject{
            {"mode", d.mode}, {"simple", JsonValue(std::move(simple))}, {"raw_kdl", d.raw_kdl},
        });
    }

    inline auto dns_from_json(JsonObject const& o) -> DnsConfig {
        DnsConfig d{};
        d.mode = json_get_string(o, "mode", "simple");
        d.raw_kdl = json_get_string(o, "raw_kdl");
        if (auto const* sv = json_find(o, "simple"); sv && sv->is_object()) {
            auto const& so = std::get<JsonObject>(sv->data);
            d.simple.bootstrap_dns = json_get_string(so, "bootstrap_dns", "223.5.5.5");
            if (json_find(so, "direct_dns")) d.simple.direct_dns = json_get_string_vec(so, "direct_dns");
            if (json_find(so, "remote_dns")) d.simple.remote_dns = json_get_string_vec(so, "remote_dns");
            d.simple.remote_detour_target = json_get_string(so, "remote_detour_target", std::string(kCanonicalProxyGroupId));
            if (auto const* ca = json_find(so, "custom_servers"); ca && ca->is_array()) {
                for (auto const& ce : std::get<JsonArray>(ca->data)) {
                    if (!ce.is_object()) continue;
                    auto const& co = std::get<JsonObject>(ce.data);
                    d.simple.custom_servers.push_back({
                        .tag = json_get_string(co, "tag"),
                        .address = json_get_string(co, "address"),
                        .detour_target = json_get_string(co, "detour_target"),
                        .domains = json_get_string_vec(co, "domains"),
                        .rule_sets = json_get_string_vec(co, "rule_sets"),
                    });
                }
            }
            d.simple.fake_ip_enabled = json_get_bool(so, "fake_ip_enabled", false);
            d.simple.fake_ip_v4_pool = json_get_string(so, "fake_ip_v4_pool", "198.18.0.0/16");
            d.simple.fake_ip_v6_pool = json_get_string(so, "fake_ip_v6_pool", "2001:2::/48");
            d.simple.block_aaaa = json_get_bool(so, "block_aaaa", false);
            d.simple.block_svcb_https = json_get_bool(so, "block_svcb_https", false);
            d.simple.serve_stale_seconds = json_get_i64(so, "serve_stale_seconds", 0);
            d.simple.use_system_hosts = json_get_bool(so, "use_system_hosts", true);
            d.simple.hosts = pairs_from_obj(so, "hosts");
            d.simple.strategy = json_get_string(so, "strategy", "prefer_ipv4");
        }
        return d;
    }

    inline auto rule_set_to_json(RuleSetAsset const& a) -> JsonValue {
        return JsonValue(JsonObject{
            {"tag", a.tag}, {"source_type", a.source_type}, {"format", a.format},
            {"path", a.path}, {"url", a.url}, {"sha256", a.sha256},
            {"http_client", a.http_client},
            {"source_subscription_id", a.source_subscription_id},
            {"update_interval_ms", a.update_interval_ms},
        });
    }

    inline auto rule_set_from_json(JsonObject const& o) -> RuleSetAsset {
        return {
            .tag = json_get_string(o, "tag"),
            .source_type = json_get_string(o, "source_type", "local"),
            .format = json_get_string(o, "format", "nxmm"),
            .path = json_get_string(o, "path"),
            .url = json_get_string(o, "url"),
            .sha256 = json_get_string(o, "sha256"),
            .http_client = json_get_string(o, "http_client"),
            .source_subscription_id = json_get_string(o, "source_subscription_id"),
            .update_interval_ms = json_get_i64(o, "update_interval_ms", 3600000),
        };
    }

    inline auto http_client_to_json(HttpClientConfig const& c) -> JsonValue {
        return JsonValue(JsonObject{
            {"tag", c.tag},
            {"detour_target", c.detour_target.empty() ? std::string("direct") : c.detour_target},
            {"domain_resolver", c.domain_resolver},
            {"ca_file", c.ca_file},
            {"source_subscription_id", c.source_subscription_id},
        });
    }

    inline auto http_client_from_json(JsonObject const& o) -> HttpClientConfig {
        auto detour = json_get_string(o, "detour_target", "direct");
        if (detour.empty()) detour = "direct";
        return {
            .tag = json_get_string(o, "tag"),
            .detour_target = std::move(detour),
            .domain_resolver = json_get_string(o, "domain_resolver"),
            .ca_file = json_get_string(o, "ca_file"),
            .source_subscription_id = json_get_string(o, "source_subscription_id"),
        };
    }

    inline auto workspace_v2_to_json_value(WorkspaceDocument const& doc) -> JsonValue {
        JsonArray outbounds, groups, subs, schemes, rule_sets, http_clients, raw_configs;
        for (auto const& ob : doc.outbounds) outbounds.push_back(outbound_to_json(ob));
        for (auto const& g : doc.groups) groups.push_back(group_to_json(g));
        for (auto const& s : doc.subscriptions) subs.push_back(sub_to_json(s));
        for (auto const& rs : doc.routing_schemes) schemes.push_back(routing_scheme_to_json(rs));
        for (auto const& a : doc.rule_sets) rule_sets.push_back(rule_set_to_json(a));
        for (auto const& hc : doc.http_clients) http_clients.push_back(http_client_to_json(hc));
        for (auto const& rc : doc.raw_configs) raw_configs.push_back(raw_config_to_json(rc));
        return JsonValue(JsonObject{
            {"schema_version", static_cast<std::int64_t>(2)},
            {"revision", doc.revision},
            {"updated_at_ms", doc.updated_at_ms},
            {"active_config_mode", doc.active_config_mode.empty() ? std::string("workspace") : doc.active_config_mode},
            {"active_routing_scheme_id", doc.active_routing_scheme_id},
            {"outbounds", JsonValue(std::move(outbounds))},
            {"groups", JsonValue(std::move(groups))},
            {"subscriptions", JsonValue(std::move(subs))},
            {"routing_schemes", JsonValue(std::move(schemes))},
            {"dns", dns_to_json(doc.dns)},
            {"rule_sets", JsonValue(std::move(rule_sets))},
            {"http_clients", JsonValue(std::move(http_clients))},
            {"default_http_client", doc.default_http_client},
            {"raw_configs", JsonValue(std::move(raw_configs))},
        });
    }

    inline auto workspace_v2_from_json_object(JsonObject const& root) -> WorkspaceDocument {
        WorkspaceDocument doc{};
        doc.schema_version = 2;
        doc.revision = json_get_i64(root, "revision", 0);
        doc.updated_at_ms = json_get_i64(root, "updated_at_ms", 0);
        doc.active_config_mode = json_get_string(root, "active_config_mode", "workspace");
        doc.active_routing_scheme_id = json_get_string(root, "active_routing_scheme_id");
        if (auto const* arr = json_find(root, "outbounds"); arr && arr->is_array()) {
            for (auto const& e : std::get<JsonArray>(arr->data))
                if (e.is_object()) doc.outbounds.push_back(outbound_from_json(std::get<JsonObject>(e.data)));
        }
        if (auto const* arr = json_find(root, "groups"); arr && arr->is_array()) {
            for (auto const& e : std::get<JsonArray>(arr->data))
                if (e.is_object()) doc.groups.push_back(group_from_json(std::get<JsonObject>(e.data)));
        }
        if (auto const* arr = json_find(root, "subscriptions"); arr && arr->is_array()) {
            for (auto const& e : std::get<JsonArray>(arr->data))
                if (e.is_object()) doc.subscriptions.push_back(sub_from_json(std::get<JsonObject>(e.data)));
        }
        if (auto const* arr = json_find(root, "routing_schemes"); arr && arr->is_array()) {
            for (auto const& e : std::get<JsonArray>(arr->data))
                if (e.is_object()) doc.routing_schemes.push_back(routing_scheme_from_json(std::get<JsonObject>(e.data)));
        }
        if (auto const* dv = json_find(root, "dns"); dv && dv->is_object()) {
            doc.dns = dns_from_json(std::get<JsonObject>(dv->data));
        }
        if (auto const* arr = json_find(root, "rule_sets"); arr && arr->is_array()) {
            for (auto const& e : std::get<JsonArray>(arr->data))
                if (e.is_object()) doc.rule_sets.push_back(rule_set_from_json(std::get<JsonObject>(e.data)));
        }
        if (auto const* arr = json_find(root, "http_clients"); arr && arr->is_array()) {
            for (auto const& e : std::get<JsonArray>(arr->data))
                if (e.is_object()) doc.http_clients.push_back(http_client_from_json(std::get<JsonObject>(e.data)));
        }
        doc.default_http_client = json_get_string(root, "default_http_client");
        if (auto const* arr = json_find(root, "raw_configs"); arr && arr->is_array()) {
            for (auto const& e : std::get<JsonArray>(arr->data))
                if (e.is_object()) doc.raw_configs.push_back(raw_config_from_json(std::get<JsonObject>(e.data)));
        }
        return doc;
    }
}
