// Resolve DNS and HTTP references against original tags before emitting KDL.
module provider;
import std;
import :detail;

namespace provider::detail {
    namespace {
        // Reserve exact names before assigning colliding sanitized names. Map
        // entries stay at the same address across rehashes during registration.
        struct ServerNames {
            using Map = std::unordered_map<std::string, std::string>;
            Map& names;
            std::set<std::string> used;
            std::vector<Map::value_type*> ordered;

            auto add(std::string raw, std::string_view fallback) -> std::expected<void, std::string> {
                auto name = sanitize_tag(raw, fallback);
                if (name.empty()) return provider_error("invalid server tag '", raw, "'");
                auto [it, inserted] = names.try_emplace(std::move(raw), std::move(name));
                if (!inserted) return provider_error("duplicate server tag '", it->first, "'");
                if (it->first == it->second) used.insert(it->second);
                ordered.push_back(&*it);
                return {};
            }

            auto assign() -> void {
                for (auto* entry : ordered)
                    if (entry->first != entry->second)
                        entry->second = assign_unique_tag(std::move(entry->second), used);
            }
        };
    }

    auto SingboxTargetRegistry::domain_resolver(JsonVal const* value, std::string_view field) const
        -> std::expected<std::string, std::string> {
        if (value && value->kind == JsonVal::Kind::obj_v) {
            value = value->get("server");
            if (!value) return provider_error(field, " requires a DNS server tag");
        }
        return dns_reference(value, field);
    }

    auto SingboxTargetRegistry::dns_reference(JsonVal const* value, std::string_view field) const
        -> std::expected<std::string, std::string> {
        if (!value) return std::string{};
        if (!value || value->kind != JsonVal::Kind::str_v || trim(value->sval).empty())
            return provider_error(field, " requires a non-empty DNS server tag");
        auto it = dns_tags.find(value->sval);
        if (it == dns_tags.end()) return provider_error(field, " references undefined DNS server ", value->sval);
        return it->second;
    }

    auto parse_singbox_dns_and_http(JsonVal const& root, ParsedDocument& doc,
                                    SingboxTargetRegistry& targets, bool allow_external_files)
        -> std::expected<void, std::string> {
        auto const* dns = root.get("dns");
        auto const* servers = dns ? dns->get("servers") : nullptr;
        if (auto* rules = dns ? dns->get("rules") : nullptr; rules && !rules->arr.empty())
            doc.warnings.push_back("sing-box DNS rules require manual conversion to Nexus DNS predicates");
        if (servers) {
            if (servers->kind != JsonVal::Kind::arr_v) return provider_error("dns.servers must be an array");
            ServerNames names{targets.dns_tags};
            std::vector<JsonVal const*> entries;
            entries.reserve(servers->arr.size());
            names.ordered.reserve(servers->arr.size());
            doc.dns_servers.reserve(servers->arr.size());
            for (std::size_t i = 0; i < servers->arr.size(); ++i) {
                auto const& s = servers->arr[i];
                if (s.kind != JsonVal::Kind::obj_v) return provider_error("dns.servers[] must be an object");
                auto type = lower_ascii(get_str(s, "type"));
                if (type == "h3") type = "https3";
                if (type == "netbird") {
                    auto endpoint=get_str(s,"endpoint");
                    if (endpoint.empty() || !targets.raw_to_kdl_tag.contains(endpoint))
                        return provider_error("NetBird DNS requires a known endpoint");
                    type="mesh";
                }
                if (type != "local" && type != "udp" && type != "tcp" && type != "tls" && type != "https" &&
                    type != "quic" && type != "https3" && type != "dhcp" && type != "mdns" &&
                    type != "mesh" && type != "tailscale" && type != "openvpn" && type != "openconnect") {
                    doc.warnings.push_back("skipped unsupported sing-box DNS server type '" + type + "'");
                    continue;
                }
                auto* tag = s.get("tag");
                if (tag && tag->kind != JsonVal::Kind::str_v) return provider_error("dns.servers[].tag must be a string");
                auto ok = names.add(!tag || tag->sval.empty() ? std::to_string(i) : tag->sval, "dns");
                if (!ok) return std::unexpected("dns.servers[]: " + ok.error());
                entries.push_back(&s);
                doc.dns_servers.emplace_back().type = std::move(type);
            }
            names.assign();
            for (std::size_t i = 0; i < entries.size(); ++i) {
                auto const& s = *entries[i];
                auto& ds = doc.dns_servers[i];
                ds.tag = names.ordered[i]->second;
                ds.host = get_str(s, "server");
                ds.port = valid_port(s.get("server_port")).value_or(0);
                ds.path = get_str(s, "path");
                if (auto* tls = s.get("tls"); tls && tls->kind == JsonVal::Kind::obj_v)
                    ds.server_name = get_str(*tls, "server_name");
                if (ds.server_name.empty()) ds.server_name = ds.host;
                if (auto const* dt = s.get("detour"); dt && dt->kind == JsonVal::Kind::str_v && !dt->sval.empty()) {
                    auto res = resolve_sb_target(dt->sval, targets);
                    ds.detour_is_direct = res.is_direct;
                    ds.detour_raw = std::move(res.raw_name);
                    ds.detour = std::move(res.kdl_tag);
                }
                auto dr = targets.domain_resolver(s.get("domain_resolver"), "dns.servers[].domain_resolver");
                if (!dr) return std::unexpected(dr.error());
                if (*dr == ds.tag) return provider_error("DNS server '", ds.tag, "' cannot resolve itself");
                ds.domain_resolver = std::move(*dr);
                if (auto raw_ep = get_str(s, "endpoint"); !raw_ep.empty()) {
                    auto eit = targets.raw_to_kdl_tag.find(raw_ep);
                    ds.endpoint_tag = (eit != targets.raw_to_kdl_tag.end()) ? eit->second : sanitize_tag(raw_ep, {});
                }
                ds.accept_default_resolvers = get_bool(s, "accept_default_resolvers");
                ds.accept_search_domain = get_bool(s, "accept_search_domain");
            }
        }
        if (auto* final = dns ? dns->get("final") : nullptr; final && (final->kind != JsonVal::Kind::str_v || !final->sval.empty())) {
            auto name = targets.dns_reference(final, "dns.final");
            if (!name) return std::unexpected(name.error());
            doc.dns_final = std::move(*name);
        }
        if (auto* route = root.get("route")) {
            auto dr = targets.domain_resolver(route->get("default_domain_resolver"), "route.default_domain_resolver");
            if (!dr) return std::unexpected(dr.error());
            doc.default_domain_resolver = std::move(*dr);
        }
        if (auto const* hcs = root.get("http_clients")) {
            if (hcs->kind != JsonVal::Kind::arr_v)
                return provider_error("http_clients must be a JSON array");
            ServerNames names{targets.http_clients};
            names.ordered.reserve(hcs->arr.size());
            doc.http_clients.reserve(hcs->arr.size());
            for (auto const& hc : hcs->arr) {
                if (hc.kind != JsonVal::Kind::obj_v)
                    return provider_error("http_clients[]: entry must be a JSON object");
                auto const* tv = hc.get("tag");
                if (!tv || tv->kind != JsonVal::Kind::str_v || trim(tv->sval).empty())
                    return provider_error("http_clients[]: missing or non-string client tag");
                if (auto ok = names.add(tv->sval, {}); !ok) return std::unexpected("http_clients[]: " + ok.error());
            }
            names.assign();
            for (std::size_t i = 0; i < hcs->arr.size(); ++i) {
                auto const& hc = hcs->arr[i];
                auto const& [raw_tag, tag] = *names.ordered[i];
                ParsedHttpClient c{.tag = tag, .raw_tag = raw_tag};
                if (auto const* dt = hc.get("detour")) {
                    if (dt->kind != JsonVal::Kind::str_v || trim(dt->sval).empty())
                        return provider_error("http_clients[", raw_tag, "]: 'detour' must be a non-empty string");
                    auto res = resolve_sb_target(dt->sval, targets);
                    c.detour_is_direct = res.is_direct;
                    c.detour_raw = std::move(res.raw_name);
                    c.detour = std::move(res.kdl_tag);
                } else {
                    c.detour_is_direct = true;
                    c.detour = "direct";
                }
                auto dr = targets.domain_resolver(hc.get("domain_resolver"), "http_clients[].domain_resolver");
                if (!dr) return std::unexpected(dr.error());
                c.domain_resolver = std::move(*dr);
                if (auto const* tls = hc.get("tls")) {
                    if (tls->kind != JsonVal::Kind::obj_v)
                        return provider_error("http_clients[", raw_tag, "]: 'tls' must be a JSON object");
                    if (auto const* cp = tls->get("certificate_path")) {
                        if (cp->kind != JsonVal::Kind::str_v || trim(cp->sval).empty())
                            return provider_error("http_clients[", raw_tag, "]: 'tls.certificate_path' must be a non-empty string");
                        if (allow_external_files) c.ca_file = cp->sval;
                        else doc.warnings.push_back("ignored external http_clients[" + raw_tag + "].tls.certificate_path in untrusted subscription");
                    }
                }
                doc.http_clients.push_back(std::move(c));
            }
        }
        return {};
    }
}
