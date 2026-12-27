// Strict rejection & migration diagnostics for deprecated sing-box v1.6-v1.15 fields.
module provider;
import std;
import provider.kdl_escape;
import :detail;

namespace provider::detail {
    namespace {
        auto check_tls_deprecated(JsonVal const* tls, std::string_view ctx) -> std::expected<void, std::string> {
            if (!tls || tls->kind != JsonVal::Kind::obj_v) return {};
            if (tls->get("acme"))
                return std::unexpected(std::string(ctx) + ": deprecated inline 'tls.acme' is removed; use top-level 'certificate_providers'");
            if (auto* ech = tls->get("ech"); ech && ech->kind == JsonVal::Kind::obj_v) {
                if (ech->get("pq_signature_schemes_enabled"))
                    return std::unexpected(std::string(ctx) + ": deprecated 'tls.ech.pq_signature_schemes_enabled' was removed in sing-box v1.13");
                if (ech->get("dynamic_record_sizing_disabled"))
                    return std::unexpected(std::string(ctx) + ": deprecated 'tls.ech.dynamic_record_sizing_disabled' was removed in sing-box v1.13");
            }
            return {};
        }

        auto check_numeric_fallback_delay(JsonVal const& obj, std::string_view ctx) -> std::expected<void, std::string> {
            if (auto* fd = obj.get("fallback_delay");
                fd && (fd->kind == JsonVal::Kind::int_v || fd->kind == JsonVal::Kind::dbl_v)) {
                return std::unexpected(std::string(ctx) +
                    ": deprecated numeric 'fallback_delay' is removed in sing-box v1.17; use a duration string (e.g. \"300ms\")");
            }
            return {};
        }

        auto check_route_rule_deprecated(JsonVal const& r, unsigned depth = 0) -> std::expected<void, std::string> {
            if (depth > 16 || r.kind != JsonVal::Kind::obj_v) return {};
            if (r.get("geoip"))
                return std::unexpected("route.rules[]: deprecated 'geoip' was removed in sing-box v1.12; migrate to 'rule_set'");
            if (r.get("geosite"))
                return std::unexpected("route.rules[]: deprecated 'geosite' was removed in sing-box v1.12; migrate to 'rule_set'");
            if (r.get("source_geoip"))
                return std::unexpected("route.rules[]: deprecated 'source_geoip' was removed in sing-box v1.12; migrate to 'rule_set'");
            if (r.get("rule_set_ipcidr_match_source"))
                return std::unexpected("route.rules[]: deprecated 'rule_set_ipcidr_match_source' was removed in sing-box v1.10; use 'rule_set_ip_cidr_match_source'");
            if (r.get("rule_set_ip_cidr_accept_empty"))
                return std::unexpected("route.rules[]: deprecated 'rule_set_ip_cidr_accept_empty' is scheduled for removal in sing-box v1.16");
            if (auto ok = check_numeric_fallback_delay(r, "route.rules[]"); !ok) return ok;
            if (auto* subs = r.get("rules"); subs && subs->kind == JsonVal::Kind::arr_v) {
                for (auto const& sub : subs->arr)
                    if (auto ok = check_route_rule_deprecated(sub, depth + 1); !ok) return ok;
            }
            return {};
        }

        auto check_dns_rule_deprecated(JsonVal const& r, unsigned depth = 0) -> std::expected<void, std::string> {
            if (depth > 16 || r.kind != JsonVal::Kind::obj_v) return {};
            if (r.get("outbound"))
                return std::unexpected("dns.rules[]: deprecated 'outbound' was removed in sing-box v1.14; use 'route.default_domain_resolver' or outbound 'domain_resolver'");
            if (r.get("geoip") || r.get("geosite") || r.get("source_geoip"))
                return std::unexpected("dns.rules[]: deprecated 'geoip'/'geosite'/'source_geoip' was removed in sing-box v1.12; migrate to 'rule_set'");
            if (r.get("rule_set_ipcidr_match_source"))
                return std::unexpected("dns.rules[]: deprecated 'rule_set_ipcidr_match_source' was removed in sing-box v1.10; use 'rule_set_ip_cidr_match_source'");
            if (r.get("rule_set_ip_cidr_accept_empty"))
                return std::unexpected("dns.rules[]: deprecated 'rule_set_ip_cidr_accept_empty' is scheduled for removal in sing-box v1.16");
            if (r.get("strategy"))
                return std::unexpected("dns.rules[]: deprecated DNS rule 'strategy' is scheduled for removal in sing-box v1.16");
            bool has_resp_match = r.get("match_response") && r.get("match_response")->as_bool(false);
            if ((r.get("ip_cidr") || r.get("ip_is_private")) && !has_resp_match)
                return std::unexpected("dns.rules[]: deprecated DNS 'ip_cidr'/'ip_is_private' without 'match_response: true' is scheduled for removal in sing-box v1.16");
            if (auto ok = check_numeric_fallback_delay(r, "dns.rules[]"); !ok) return ok;
            if (auto* subs = r.get("rules"); subs && subs->kind == JsonVal::Kind::arr_v) {
                for (auto const& sub : subs->arr)
                    if (auto ok = check_dns_rule_deprecated(sub, depth + 1); !ok) return ok;
            }
            return {};
        }

        auto check_inbounds_deprecated(JsonVal const& ins) -> std::expected<void, std::string> {
            for (auto const& in : ins.arr) {
                if (in.kind != JsonVal::Kind::obj_v) continue;
                auto type = lower_ascii(in.get("type") ? in.get("type")->as_str() : std::string{});
                std::string ctx = "inbounds[" + (type.empty() ? std::string("unknown") : type) + "]";
                for (std::string_view k : {"sniff", "sniff_override_destination", "sniff_timeout",
                                           "domain_strategy", "udp_disable_domain_unmapping"}) {
                    if (in.get(k))
                        return std::unexpected(ctx + ": deprecated inbound field '" + std::string(k) +
                            "' was removed in sing-box v1.13; use route.rules[].action (sniff/resolve/route-options)");
                }
                if (in.get("proxy_protocol") || in.get("proxy_protocol_accept_no_header"))
                    return std::unexpected(ctx + ": deprecated 'proxy_protocol'/'proxy_protocol_accept_no_header' was removed in sing-box v1.6");
                if (auto ok = check_tls_deprecated(in.get("tls"), ctx); !ok) return ok;
                if (type == "tun") {
                    if (in.get("stack"))
                        return std::unexpected("inbounds[tun]: deprecated 'stack' is scheduled for removal in sing-box v1.17; Nexus uses its built-in TCP/IP stack");
                    if (in.get("gso"))
                        return std::unexpected("inbounds[tun]: deprecated 'gso' was removed in sing-box v1.13");
                    if (in.get("endpoint_independent_nat"))
                        return std::unexpected("inbounds[tun]: deprecated 'endpoint_independent_nat' was removed in sing-box v1.13; use 'udp-mapping' and 'udp-filtering'");
                    for (auto const& [k, _] : in.obj) {
                        if (k.starts_with("inet4_") || k.starts_with("inet6_"))
                            return std::unexpected("inbounds[tun]: deprecated split-stack field '" + k +
                                "' was removed in sing-box v1.10; use unified 'address'/'route_address'/'route_exclude_address'");
                    }
                }
            }
            return {};
        }

        auto check_outbounds_deprecated(JsonVal const& obs) -> std::expected<void, std::string> {
            for (auto const& ob : obs.arr) {
                if (ob.kind != JsonVal::Kind::obj_v) continue;
                auto type = lower_ascii(ob.get("type") ? ob.get("type")->as_str() : std::string{});
                std::string ctx = "outbounds[" + (type.empty() ? std::string("unknown") : type) + "]";
                if (type == "wireguard")
                    return std::unexpected("outbounds[wireguard]: deprecated WireGuard outbound was removed in sing-box v1.13; move to top-level endpoints[]");
                if (type == "block")
                    return std::unexpected("outbounds[block]: deprecated 'block' outbound was removed in sing-box v1.13; use route.rules[].action=\"reject\"");
                if (type == "dns")
                    return std::unexpected("outbounds[dns]: deprecated 'dns' outbound was removed in sing-box v1.13; use route.rules[].action=\"hijack-dns\"");
                if (type == "shadowsocksr" || type == "ssr")
                    return std::unexpected("outbounds[shadowsocksr]: excluded legacy protocol 'shadowsocksr' was removed in sing-box v1.6");
                if (type == "vmess")
                    return std::unexpected("outbounds[vmess]: excluded legacy protocol 'vmess' is not supported by Nexus");
                if (type == "hysteria")
                    return std::unexpected("outbounds[hysteria]: excluded legacy Hysteria v1 is not supported; use 'hysteria2'");
                if (type == "direct") {
                    if (ob.get("override_address") || ob.get("override_port"))
                        return std::unexpected("outbounds[direct]: deprecated 'override_address'/'override_port' was removed in sing-box v1.13; use route.rules[].action=\"route-options\"");
                    if (ob.get("proxy_protocol"))
                        return std::unexpected("outbounds[direct]: deprecated 'proxy_protocol' was removed in sing-box v1.6");
                }
                if (ob.get("proxy_protocol") || ob.get("proxy_protocol_accept_no_header"))
                    return std::unexpected(ctx + ": deprecated 'proxy_protocol' was removed in sing-box v1.6");
                if (ob.get("domain_strategy"))
                    return std::unexpected(ctx + ": deprecated dial field 'domain_strategy' was removed in sing-box v1.14; use 'domain_resolver'");
                if (auto ok = check_numeric_fallback_delay(ob, ctx); !ok) return ok;
                for (std::string_view hk : {"recv_window_conn", "recv_window", "max_conn_client", "disable_mtu_discovery"}) {
                    if (ob.get(hk))
                        return std::unexpected(ctx + ": deprecated legacy Hysteria field '" + std::string(hk) + "' was removed in sing-box v1.14");
                }
                if (auto* dt = ob.get("detour"); dt && dt->kind != JsonVal::Kind::null_v && dt->kind != JsonVal::Kind::str_v)
                    return std::unexpected(ctx + ": 'detour' must be a string");
                if (auto ok = check_tls_deprecated(ob.get("tls"), ctx); !ok) return ok;
            }
            return {};
        }

        auto check_dns_deprecated(JsonVal const& dns) -> std::expected<void, std::string> {
            if (dns.kind != JsonVal::Kind::obj_v) return {};
            if (dns.get("independent_cache"))
                return std::unexpected("dns.independent_cache: deprecated field is scheduled for removal in sing-box v1.16");
            if (dns.get("fakeip"))
                return std::unexpected("dns.fakeip: deprecated top-level fakeip block was removed in sing-box v1.14; use dns.servers[] with type=\"fakeip\"");
            if (auto* srvs = dns.get("servers"); srvs && srvs->kind == JsonVal::Kind::arr_v) {
                for (auto const& s : srvs->arr) {
                    if (s.kind != JsonVal::Kind::obj_v) continue;
                    for (std::string_view lk : {"address", "address_resolver", "address_strategy", "address_fallback_delay"}) {
                        if (s.get(lk))
                            return std::unexpected("dns.servers[]: deprecated legacy field '" + std::string(lk) +
                                "' was removed in sing-box v1.14; use explicit 'type' and 'server'");
                    }
                    if (!s.get("type") || s.get("type")->as_str().empty())
                        return std::unexpected("dns.servers[]: missing required modern 'type' field (legacy implicit server format removed in sing-box v1.14)");
                    if (s.get("domain_strategy"))
                        return std::unexpected("dns.servers[]: deprecated 'domain_strategy' was removed in sing-box v1.14; use 'domain_resolver'");
                    if (s.get("proxy_protocol") || s.get("proxy_protocol_accept_no_header"))
                        return std::unexpected("dns.servers[]: deprecated 'proxy_protocol'/'proxy_protocol_accept_no_header' was removed in sing-box v1.6");
                    if (auto ok = check_numeric_fallback_delay(s, "dns.servers[]"); !ok) return ok;
                    if (auto* dt = s.get("detour"); dt && dt->kind != JsonVal::Kind::null_v && dt->kind != JsonVal::Kind::str_v)
                        return std::unexpected("dns.servers[]: 'detour' must be a string");
                    if (auto ok = check_tls_deprecated(s.get("tls"), "dns.servers[]"); !ok) return ok;
                }
            }
            if (auto* rules = dns.get("rules"); rules && rules->kind == JsonVal::Kind::arr_v) {
                for (auto const& r : rules->arr)
                    if (auto ok = check_dns_rule_deprecated(r); !ok) return ok;
            }
            return {};
        }

        auto check_http_clients_deprecated(JsonVal const& hcs) -> std::expected<void, std::string> {
            for (auto const& hc : hcs.arr) {
                if (hc.kind != JsonVal::Kind::obj_v) continue;
                auto tag = hc.get("tag") ? hc.get("tag")->as_str() : std::string{};
                std::string ctx = tag.empty() ? std::string("http_clients[]") : ("http_clients[" + tag + "]");
                if (hc.get("domain_strategy"))
                    return std::unexpected(ctx + ": deprecated dial field 'domain_strategy' was removed in sing-box v1.14; use 'domain_resolver'");
                if (hc.get("proxy_protocol") || hc.get("proxy_protocol_accept_no_header"))
                    return std::unexpected(ctx + ": deprecated 'proxy_protocol' was removed in sing-box v1.6");
                if (auto ok = check_numeric_fallback_delay(hc, ctx); !ok) return ok;
                if (auto ok = check_tls_deprecated(hc.get("tls"), ctx); !ok) return ok;
            }
            return {};
        }

        auto check_experimental_deprecated(JsonVal const& exp) -> std::expected<void, std::string> {
            if (exp.kind != JsonVal::Kind::obj_v) return {};
            if (auto* cf = exp.get("cache_file"); cf && cf->kind == JsonVal::Kind::obj_v) {
                if (cf->get("store_rdrc") || cf->get("rdrc_timeout"))
                    return std::unexpected("experimental.cache_file: deprecated 'store_rdrc'/'rdrc_timeout' is scheduled for removal in sing-box v1.16; use 'store_dns'");
            }
            if (auto* ca = exp.get("clash_api"); ca && ca->kind == JsonVal::Kind::obj_v) {
                for (std::string_view ck : {"cache_file", "cache_id", "store_mode", "store_selected", "store_fakeip"}) {
                    if (ca->get(ck))
                        return std::unexpected("experimental.clash_api: deprecated '" + std::string(ck) +
                            "' was removed in sing-box v1.10; use 'experimental.cache_file'");
                }
            }
            return {};
        }
    }

    auto validate_singbox_deprecated(JsonVal const& root) -> std::expected<void, std::string> {
        if (auto* ins = root.get("inbounds"); ins && ins->kind == JsonVal::Kind::arr_v)
            if (auto ok = check_inbounds_deprecated(*ins); !ok) return ok;
        if (auto* obs = root.get("outbounds"); obs && obs->kind == JsonVal::Kind::arr_v)
            if (auto ok = check_outbounds_deprecated(*obs); !ok) return ok;
        if (auto* eps = root.get("endpoints"); eps && eps->kind == JsonVal::Kind::arr_v) {
            for (auto const& ep : eps->arr) {
                if (ep.kind != JsonVal::Kind::obj_v) continue;
                if (ep.get("domain_strategy"))
                    return std::unexpected("endpoints[]: deprecated 'domain_strategy' was removed in sing-box v1.14; use 'domain_resolver'");
                if (ep.get("proxy_protocol") || ep.get("proxy_protocol_accept_no_header"))
                    return std::unexpected("endpoints[]: deprecated 'proxy_protocol' was removed in sing-box v1.6");
                if (auto ok = check_numeric_fallback_delay(ep, "endpoints[]"); !ok) return ok;
                if (auto* dt = ep.get("detour"); dt && dt->kind != JsonVal::Kind::null_v && dt->kind != JsonVal::Kind::str_v)
                    return std::unexpected("endpoints[]: 'detour' must be a string");
                if (auto ok = check_tls_deprecated(ep.get("tls"), "endpoints[]"); !ok) return ok;
            }
        }
        if (auto* hcs = root.get("http_clients"); hcs && hcs->kind == JsonVal::Kind::arr_v)
            if (auto ok = check_http_clients_deprecated(*hcs); !ok) return ok;
        if (auto* route = root.get("route"); route && route->kind == JsonVal::Kind::obj_v) {
            if (route->get("geoip") || route->get("geosite"))
                return std::unexpected("route: deprecated 'route.geoip'/'route.geosite' was removed in sing-box v1.12; use 'route.rule_set'");
            if (auto* rsets = route->get("rule_set"); rsets && rsets->kind == JsonVal::Kind::arr_v) {
                for (auto const& rs : rsets->arr) {
                    if (rs.kind == JsonVal::Kind::obj_v && rs.get("download_detour"))
                        return std::unexpected("route.rule_set[]: deprecated 'download_detour' is scheduled for removal in sing-box v1.16; use 'http_client' with top-level 'http_clients'");
                }
            }
            if (auto* rules = route->get("rules"); rules && rules->kind == JsonVal::Kind::arr_v) {
                for (auto const& r : rules->arr)
                    if (auto ok = check_route_rule_deprecated(r); !ok) return ok;
            }
        }
        if (auto* dns = root.get("dns"))
            if (auto ok = check_dns_deprecated(*dns); !ok) return ok;
        if (auto* exp = root.get("experimental"))
            if (auto ok = check_experimental_deprecated(*exp); !ok) return ok;
        return {};
    }

    auto emit_converted_routing_kdl(kdl_emit::Writer& out, ParsedDocument& doc,
        std::set<std::string> const& valid_tags,
        std::unordered_map<std::string, std::string> const& name_to_tag,
        std::set<std::string> const& dns_server_tags,
        std::set<std::string> const& http_client_tags,
        std::string const& default_http_client,
        std::string const& def_out, bool def_block, bool allow_external_files) -> void {
        auto resolve_rule_tgt = [&](ParsedRule const& r) -> std::string {
            if (r.target_is_direct) return "direct";
            if (r.target_is_block) return "block";
            if (!r.target_raw.empty()) {
                if (auto it = name_to_tag.find(r.target_raw); it != name_to_tag.end() && valid_tags.contains(it->second))
                    return it->second;
            }
            if (auto it = name_to_tag.find(r.target); it != name_to_tag.end() && valid_tags.contains(it->second))
                return it->second;
            if (valid_tags.contains(r.target)) return r.target;
            return {};
        };
        auto is_supported_rs_fmt = [](std::string_view fmt) noexcept {
            return fmt == "kdl" || fmt == "beve" || fmt == "srs" || fmt == "nxmm" || fmt == "json" ||
                   fmt == "domain-list" || fmt == "ipcidr-list" || fmt == "classical" || fmt == "adguard";
        };
        std::set<std::string> valid_rsets;
        std::map<std::string, ParsedRuleSet const*> rset_by_tag;
        for (auto const& rs : doc.rule_sets) {
            if (!is_supported_rs_fmt(rs.format)) continue;
            bool ok_local = (allow_external_files && rs.source_type == "local" && !rs.path.empty());
            if (!allow_external_files && rs.source_type == "local")
                doc.warnings.push_back("skipped local rule-set '" + rs.tag + "' in untrusted subscription");
            std::string hc = !rs.http_client.empty() ? rs.http_client : default_http_client;
            bool ok_remote = (rs.source_type == "remote" && rs.url.starts_with("https://") &&
                              !hc.empty() && http_client_tags.contains(hc));
            if (ok_local || ok_remote) { valid_rsets.insert(rs.tag); rset_by_tag.emplace(rs.tag, &rs); }
        }
        std::set<std::string> used_rsets;
        auto format_atom = [&](std::string_view kind, std::string_view value,
                               std::set<std::string>& rule_rsets) -> std::optional<std::string> {
            if (kind == "rule-set") {
                if (!valid_rsets.contains(std::string(value))) return std::nullopt;
                rule_rsets.insert(std::string(value));
                return "rule-set " + kdl_quote_v2(value);
            }
            if (doc.detected_format == ProviderFormat::clash_yaml && kind == "geoip") {
                if (lower_ascii(value) == "private") return std::string("ip-is-private #true");
                return std::nullopt;
            }
            if (kind == "geoip" || kind == "geosite") return std::nullopt;
            if (kind == "ip-is-private" || kind == "source-ip-is-private" ||
                kind == "ip-is-cgnat" || kind == "source-ip-is-cgnat" ||
                kind == "ip-accept-any" || kind == "source-ip-accept-any" ||
                kind == "network-is-expensive" || kind == "network-is-constrained")
                return std::string(kind) + (value == "false" ? " #false" : " #true");
            if ((kind == "port" || kind == "source-port" || kind == "ip-version" ||
                 kind == "source-uid" || kind == "dscp") && !value.empty() &&
                std::ranges::all_of(value, [](unsigned char c) { return std::isdigit(c); }))
                return std::string(kind) + " " + std::string(value);
            auto v = (kind == "network" || kind == "protocol") ? lower_ascii(value) : std::string(value);
            return std::string(kind) + " " + kdl_quote_v2(v);
        };
        auto build_pred_groups = [&](std::vector<ParsedRulePredicate> const& preds,
                                     std::vector<std::vector<std::string>>& out_groups,
                                     std::set<std::string>& rule_rsets) -> bool {
            for (auto const& p : preds) {
                std::vector<std::string> alts;
                if (!p.atoms.empty()) {
                    for (auto const& a : p.atoms) {
                        auto atom = format_atom(a.kind, a.value, rule_rsets);
                        if (!atom) {
                            doc.warnings.push_back("skipped routing rule: cannot emit " + a.kind + " predicate '" + a.value + "'");
                            return false;
                        }
                        alts.push_back(std::move(*atom));
                    }
                } else {
                    if (p.values.empty()) {
                        doc.warnings.push_back("skipped routing rule with empty predicate '" + p.kind + "'");
                        return false;
                    }
                    for (auto const& v : p.values) {
                        auto atom = format_atom(p.kind, v, rule_rsets);
                        if (!atom) {
                            doc.warnings.push_back("skipped routing rule: cannot emit " + p.kind + " predicate '" + v + "'");
                            return false;
                        }
                        alts.push_back(std::move(*atom));
                    }
                }
                out_groups.push_back(std::move(alts));
            }
            return true;
        };
        struct BuiltBranch {
            bool invert = false;
            std::vector<std::vector<std::string>> groups;
        };
        kdl_emit::Writer rules_os;
        bool any_rule = false;
        for (auto const& r : doc.rules) {
            std::string act = r.action.empty() ? std::string("route") : r.action;
            std::string target;
            if (act == "route" || (act == "bypass" && (!r.target.empty() || r.target_is_direct || r.target_is_block))) {
                target = resolve_rule_tgt(r);
                if (target.empty()) continue;
                if (act == "route" && target == "block") act = "reject";
            }
            std::vector<std::vector<std::string>> groups;
            std::vector<BuiltBranch> branches;
            std::set<std::string> rule_rsets;
            bool skip_rule = false;
            if (!r.or_branches.empty()) {
                branches.reserve(r.or_branches.size());
                for (auto const& br : r.or_branches) {
                    BuiltBranch bb{.invert = br.invert};
                    if (!build_pred_groups(br.predicates, bb.groups, rule_rsets) || bb.groups.empty()) {
                        skip_rule = true;
                        break;
                    }
                    branches.push_back(std::move(bb));
                }
            } else if (r.predicates.empty() && !r.kind.empty()) {
                if (auto atom = format_atom(r.kind, r.value, rule_rsets)) groups.push_back({std::move(*atom)});
                else { doc.warnings.push_back("skipped " + r.kind + " routing rule '" + r.value + "'"); continue; }
            } else {
                skip_rule = !build_pred_groups(r.predicates, groups, rule_rsets);
            }
            if (skip_rule) continue;
            if (act == "route-options" && r.override_address.empty() && !r.override_port && !r.udp_timeout_ms &&
                !r.udp_disable_domain_unmapping && !r.tls_record_fragment && r.fallback_delay.empty() && !r.connect_timeout_ms)
                continue;
            if (groups.empty() && branches.empty() && act == "route") continue;
            used_rsets.insert(rule_rsets.begin(), rule_rsets.end());

            any_rule = true;
            rules_os << "    - action=" << kdl_emit::Quoted(act);
            if ((act == "route" || act == "bypass") && !target.empty() && target != "block")
                rules_os << " outbound=" << kdl_emit::Quoted(target);
            if (act == "reject") {
                if (r.reject_method == "drop" || r.reject_method == "default")
                    rules_os << " method=" << kdl_emit::Quoted(r.reject_method);
                if (r.reject_no_drop) rules_os << " no-drop=#true";
            }
            if (act == "route" || act == "route-options" || act == "bypass") {
                if (!r.override_address.empty()) rules_os << " override-address=" << kdl_emit::Quoted(r.override_address);
                if (r.override_port) rules_os << " override-port=" << r.override_port;
                if (r.udp_timeout_ms >= 1000) rules_os << " udp-timeout-ms=" << r.udp_timeout_ms;
                if (r.udp_disable_domain_unmapping) rules_os << " udp-disable-domain-unmapping=#true";
                if (r.tls_record_fragment) rules_os << " tls-record-fragment=#true";
                if (!r.fallback_delay.empty()) rules_os << " fallback-delay=" << kdl_emit::Quoted(r.fallback_delay);
                if (r.connect_timeout_ms > 0) rules_os << " connect-timeout-ms=" << r.connect_timeout_ms;
            }
            if (act == "sniff") {
                if (!r.sniffer.empty()) rules_os << " sniffer=" << kdl_emit::Quoted(r.sniffer);
                if (r.sniff_timeout_ms > 0) rules_os << " sniff-timeout-ms=" << r.sniff_timeout_ms;
                if (r.sniff_override_destination) rules_os << " override-destination=#true";
            }
            if (act == "resolve") {
                if (!r.resolve_strategy.empty()) rules_os << " strategy=" << kdl_emit::Quoted(r.resolve_strategy);
                if (!r.resolve_server.empty() && dns_server_tags.contains(r.resolve_server))
                    rules_os << " server=" << kdl_emit::Quoted(r.resolve_server);
                if (r.resolve_disable_cache) rules_os << " disable-cache=#true";
                if (r.resolve_rewrite_ttl > 0) rules_os << " rewrite-ttl=" << r.resolve_rewrite_ttl;
                if (!r.resolve_client_subnet.empty()) rules_os << " client-subnet=" << kdl_emit::Quoted(r.resolve_client_subnet);
            }
            if (groups.empty() && branches.empty()) { rules_os << '\n'; continue; }
            rules_os << " {\n";
            auto emit_groups = [&](std::vector<std::vector<std::string>> const& gs, std::string const& ind) {
                for (auto const& alts : gs) {
                    if (alts.size() == 1) rules_os << ind << alts.front() << '\n';
                    else {
                        rules_os << ind << "or {\n";
                        for (auto const& a : alts) rules_os << ind << "  " << a << '\n';
                        rules_os << ind << "}\n";
                    }
                }
            };
            auto emit_conj = [&](std::vector<std::vector<std::string>> const& gs, bool inv_c, std::string const& ind) {
                if (inv_c) {
                    rules_os << ind << "not {\n";
                    if (gs.size() > 1) { rules_os << ind << "  and {\n"; emit_groups(gs, ind + "    "); rules_os << ind << "  }\n"; }
                    else emit_groups(gs, ind + "  ");
                    rules_os << ind << "}\n";
                } else if (gs.size() > 1) {
                    rules_os << ind << "and {\n"; emit_groups(gs, ind + "  "); rules_os << ind << "}\n";
                } else {
                    emit_groups(gs, ind);
                }
            };
            if (!branches.empty()) {
                std::string ind = "      ";
                if (r.invert) { rules_os << ind << "not {\n"; ind += "  "; }
                if (branches.size() > 1) {
                    rules_os << ind << "or {\n";
                    for (auto const& br : branches) emit_conj(br.groups, br.invert, ind + "  ");
                    rules_os << ind << "}\n";
                } else {
                    emit_conj(branches.front().groups, branches.front().invert, ind);
                }
                if (r.invert) rules_os << "      }\n";
            } else {
                emit_conj(groups, r.invert, "      ");
            }
            rules_os << "    }\n";
        }
        if (def_block) {
            any_rule = true;
            rules_os << "    - action=\"reject\" {\n      or {\n        network \"tcp\"\n        network \"udp\"\n      }\n    }\n";
        }
        out << "routing {\n";
        if (!used_rsets.empty()) {
            out << "  rulesets {\n";
            for (auto const& tag : used_rsets) {
                auto const& rs = *rset_by_tag.at(tag);
                if (rs.source_type == "local") {
                    out << "    " << kdl_emit::Quoted(rs.tag) << " type=\"local\" path=" << kdl_emit::Quoted(rs.path)
                        << " format=" << kdl_emit::Quoted(rs.format) << '\n';
                } else {
                    out << "    " << kdl_emit::Quoted(rs.tag) << " type=\"remote\" url=" << kdl_emit::Quoted(rs.url)
                        << " format=" << kdl_emit::Quoted(rs.format);
                    std::string hc = (!rs.http_client.empty() && http_client_tags.contains(rs.http_client))
                        ? rs.http_client : default_http_client;
                    if (!hc.empty()) out << " http-client=" << kdl_emit::Quoted(hc);
                    if (rs.update_interval_ms >= 1000 && rs.update_interval_ms <= 86400000)
                        out << " update-interval-ms=" << rs.update_interval_ms;
                    out << '\n';
                }
            }
            out << "  }\n";
        }
        out << "  final " << kdl_emit::Quoted(def_out) << '\n';
        if (any_rule) out << "  rules {\n" << rules_os.view() << "  }\n";
        out << "}\n";
    }
}
