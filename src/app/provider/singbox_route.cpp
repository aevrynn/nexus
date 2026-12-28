// Modern sing-box v1.15 route.rule_set + action-based route.rules parser and KDL routing emitter.
module provider;
import std;
import :detail;

namespace provider::detail {
    namespace {
        auto parse_interval_clamped(std::string_view s, std::int64_t lo_ms, std::int64_t hi_ms,
                                    std::uint32_t fallback_ms) -> std::uint32_t {
            s = trim(s);
            if (s.empty()) return fallback_ms;
            std::int64_t num = 0;
            auto [ptr, ec] = std::from_chars(s.data(), s.data() + s.size(), num);
            if (ec != std::errc{} || num <= 0) return fallback_ms;
            auto unit = lower_ascii(trim(s.substr(static_cast<std::size_t>(ptr - s.data()))));
            std::int64_t mult = 1000;
            if (unit == "ms") mult = 1;
            else if (unit == "s" || unit == "sec" || unit.empty()) mult = 1000;
            else if (unit == "m" || unit == "min") mult = 60000;
            else if (unit == "h" || unit == "hr") mult = 3600000;
            else if (unit == "d") mult = 86400000;
            if (num >= hi_ms / mult) return static_cast<std::uint32_t>(hi_ms);
            return static_cast<std::uint32_t>(std::clamp<std::int64_t>(num * mult, lo_ms, hi_ms));
        }

        auto default_or_bucket(std::string_view kdl_key) noexcept -> int {
            if (kdl_key == "domain" || kdl_key == "domain-suffix" ||
                kdl_key == "domain-keyword" || kdl_key == "domain-regex") return 1;
            if (kdl_key == "ip-cidr" || kdl_key == "ip-is-private" ||
                kdl_key == "ip-is-cgnat" || kdl_key == "ip-accept-any") return 2;
            if (kdl_key == "source-ip-cidr" || kdl_key == "source-ip-is-private" ||
                kdl_key == "source-ip-is-cgnat" || kdl_key == "source-ip-accept-any") return 3;
            if (kdl_key == "port" || kdl_key == "port-range") return 4;
            if (kdl_key == "source-port" || kdl_key == "source-port-range") return 5;
            return 0;
        }

        auto append_bucketed_predicate(std::vector<ParsedRulePredicate>& preds,
                                       std::array<std::optional<std::size_t>, 6>& bucket_idx,
                                       std::string_view kdl_key, std::vector<std::string> vals) -> void {
            int b = default_or_bucket(kdl_key);
            if (b == 0 || !bucket_idx[static_cast<std::size_t>(b)]) {
                if (b > 0) bucket_idx[static_cast<std::size_t>(b)] = preds.size();
                preds.push_back(ParsedRulePredicate{.kind = std::string(kdl_key), .values = std::move(vals)});
                return;
            }
            auto& dst = preds[*bucket_idx[static_cast<std::size_t>(b)]];
            if (dst.atoms.empty() && dst.kind == kdl_key) {
                for (auto& v : vals)
                    if (!std::ranges::contains(dst.values, v)) dst.values.push_back(std::move(v));
                return;
            }
            if (dst.atoms.empty()) {
                dst.atoms.reserve(dst.values.size() + vals.size());
                for (auto& v : dst.values) dst.atoms.push_back({dst.kind, std::move(v)});
                dst.values.clear();
                dst.kind = "or";
            }
            for (auto& v : vals) {
                ParsedRuleAtom atom{std::string(kdl_key), std::move(v)};
                if (!std::ranges::contains(dst.atoms, atom)) dst.atoms.push_back(std::move(atom));
            }
        }

        auto parse_invert_bool(JsonVal const& obj) -> std::expected<bool, std::string> {
            auto const* v = obj.get("invert");
            if (!v) return false;
            if (v->kind != JsonVal::Kind::bool_v)
                return provider_error("route.rules[]: 'invert' must be a boolean");
            return v->bval;
        }

        auto scalar_list_item(JsonVal const& el, std::string_view key) -> std::expected<std::string, std::string> {
            if (el.kind != JsonVal::Kind::str_v && el.kind != JsonVal::Kind::int_v)
                return provider_error("route.rules[]: invalid value type for predicate '", key, "'");
            auto s = std::string(trim(el.as_str()));
            if (s.empty())
                return provider_error("route.rules[]: empty value for predicate '", key, "'");
            return s;
        }

        auto collect_kv_ctx_predicate(JsonVal const& v, std::string_view kdl_key, char sep, bool lower_key,
                                      std::vector<ParsedRulePredicate>& preds) -> std::expected<void, std::string> {
            if (v.kind == JsonVal::Kind::null_v || v.kind == JsonVal::Kind::bool_v)
                return provider_error("route.rules[]: invalid value for predicate '", kdl_key, "'");
            std::vector<std::string> vals;
            auto push_v = [&](std::string s) {
                s = std::string(trim(s));
                if (!s.empty() && !std::ranges::contains(vals, s)) vals.push_back(std::move(s));
            };
            if (v.kind == JsonVal::Kind::obj_v) {
                for (auto const& [srv, entry] : v.obj) {
                    auto tag = lower_key ? lower_ascii(trim(srv)) : sanitize_tag(srv, {});
                    auto add = [&](JsonVal const& el) -> std::expected<void, std::string> {
                        auto sv = scalar_list_item(el, kdl_key);
                        if (!sv) return std::unexpected(sv.error());
                        push_v(tag.empty() ? std::move(*sv) : (tag + sep + *sv));
                        return {};
                    };
                    if (entry.kind == JsonVal::Kind::arr_v) {
                        if (entry.arr.empty())
                            return provider_error("route.rules[]: empty array for predicate '", kdl_key, "'");
                        for (auto const& el : entry.arr) if (auto ok = add(el); !ok) return ok;
                    } else if (auto ok = add(entry); !ok) return ok;
                }
            } else if (v.kind == JsonVal::Kind::arr_v) {
                for (auto const& el : v.arr) {
                    auto sv = scalar_list_item(el, kdl_key);
                    if (!sv) return std::unexpected(sv.error());
                    push_v(std::move(*sv));
                }
            } else {
                auto sv = scalar_list_item(v, kdl_key);
                if (!sv) return std::unexpected(sv.error());
                push_v(std::move(*sv));
            }
            if (vals.empty())
                return provider_error("route.rules[]: empty or invalid value for predicate '", kdl_key, "'");
            preds.push_back({std::string(kdl_key), std::move(vals)});
            return {};
        }

        auto is_rule_meta_key(std::string_view k, bool is_logical, bool is_sub) noexcept -> bool {
            if (k == "invert" || k == "type") return true;
            if (is_sub) return false;
            if (is_logical && (k == "mode" || k == "rules")) return true;
            constexpr std::array<std::string_view, 20> kMeta{
                "action", "outbound", "method", "no_drop",
                "override_address", "override_port", "udp_timeout", "udp_disable_domain_unmapping",
                "tls_fragment", "fallback_delay", "connect_timeout",
                "sniffer", "timeout", "override_destination", "strategy", "server",
                "disable_cache", "rewrite_ttl", "client_subnet", "rule_set_ip_cidr_match_source"
            };
            return std::ranges::contains(kMeta, k);
        }

        auto map_list_predicate_key(std::string_view k) noexcept -> std::string_view {
            constexpr std::array<std::pair<std::string_view, std::string_view>, 32> kMap{{
                {"inbound", "inbound"}, {"auth_user", "auth-user"}, {"client", "client"}, {"domain", "domain"},
                {"domain_suffix", "domain-suffix"}, {"domain_keyword", "domain-keyword"}, {"domain_regex", "domain-regex"},
                {"ip_cidr", "ip-cidr"}, {"source_ip_cidr", "source-ip-cidr"}, {"ip_version", "ip-version"},
                {"port", "port"}, {"port_range", "port-range"}, {"source_port", "source-port"},
                {"source_port_range", "source-port-range"}, {"protocol", "protocol"}, {"process_name", "process-name"},
                {"process_path", "process-path"}, {"process_path_regex", "process-path-regex"},
                {"package_name", "package-name"}, {"package_name_regex", "package-name-regex"},
                {"network", "network"}, {"network_type", "network-type"}, {"wifi_ssid", "wifi-ssid"},
                {"wifi_bssid", "wifi-bssid"}, {"gateway_mac_address", "gateway-mac"}, {"default_interface_address", "default-interface-address"},
                {"user", "source-user"}, {"user_id", "source-uid"}, {"source_mac_address", "source-mac"},
                {"dscp", "dscp"}, {"clash_mode", "route-mode"}, {"rule_set", "rule-set"}
            }};
            for (auto const& [sb, kdl] : kMap) if (sb == k) return kdl;
            return {};
        }

        auto map_bool_predicate_key(std::string_view k) noexcept -> std::string_view {
            constexpr std::array<std::pair<std::string_view, std::string_view>, 8> kMap{{
                {"ip_is_private", "ip-is-private"}, {"source_ip_is_private", "source-ip-is-private"},
                {"ip_is_cgnat", "ip-is-cgnat"}, {"source_ip_is_cgnat", "source-ip-is-cgnat"},
                {"ip_accept_any", "ip-accept-any"}, {"source_ip_accept_any", "source-ip-accept-any"},
                {"network_is_expensive", "network-is-expensive"}, {"network_is_constrained", "network-is-constrained"}
            }};
            for (auto const& [sb, kdl] : kMap) if (sb == k) return kdl;
            return {};
        }

        auto collect_rule_predicates(JsonVal const& r, std::vector<ParsedRulePredicate>& preds, bool is_sub)
            -> std::expected<void, std::string> {
            // Merge sing-box default OR buckets strictly within this single rule/sub-rule
            // (never across distinct sub-rules of a logical AND rule).
            std::array<std::optional<std::size_t>, 6> bucket_idx{};
            for (auto const& [k, v] : r.obj) {
                if (is_rule_meta_key(k, false, is_sub)) {
                    if (is_sub && k == "type") {
                        if (v.kind != JsonVal::Kind::str_v || lower_ascii(v.sval) != "default")
                            return provider_error("route.rules[]: unsupported nested logical sub-rule type");
                    }
                    continue;
                }
                if (auto kk = map_list_predicate_key(k); !kk.empty()) {
                    if (v.kind == JsonVal::Kind::null_v || v.kind == JsonVal::Kind::bool_v || v.kind == JsonVal::Kind::obj_v)
                        return provider_error("route.rules[]: invalid value for predicate '", k, "'");
                    std::vector<std::string> vals;
                    auto push_val = [&](JsonVal const& el) -> std::expected<void, std::string> {
                        auto sv = scalar_list_item(el, k);
                        if (!sv) return std::unexpected(sv.error());
                        auto s = std::move(*sv);
                        if (kk == "network" || kk == "protocol" || kk == "network-type" || kk == "route-mode") s = lower_ascii(s);
                        else if (kk == "domain-suffix") {
                            if (s.size() > 1 && s.front() == '.') s.erase(0, 1);
                        }
                        else if (kk == "inbound" || kk == "rule-set") s = sanitize_tag(s, {});
                        else if (kk == "port-range" || kk == "source-port-range") {
                            std::ranges::replace(s, ':', '-');
                            if (s.starts_with('-')) s.insert(0, "1");
                            if (s.ends_with('-')) s += "65535";
                        }
                        if (s.empty())
                            return provider_error("route.rules[]: invalid value for predicate '", k, "'");
                        if (!std::ranges::contains(vals, s)) vals.push_back(std::move(s));
                        return {};
                    };
                    if (v.kind == JsonVal::Kind::arr_v) {
                        for (auto const& el : v.arr) if (auto ok = push_val(el); !ok) return ok;
                    } else if (auto ok = push_val(v); !ok) return ok;
                    if (vals.empty()) return provider_error("route.rules[]: empty or invalid value for predicate '", k, "'");
                    append_bucketed_predicate(preds, bucket_idx, kk, std::move(vals));
                } else if (auto bk = map_bool_predicate_key(k); !bk.empty()) {
                    if (v.kind != JsonVal::Kind::bool_v) return provider_error("route.rules[]: predicate '", k, "' must be a boolean");
                    if (v.bval) append_bucketed_predicate(preds, bucket_idx, bk, {"true"});
                } else if (k == "dns_server_address" || k == "dns_search_domain" || k == "network_interface_address") {
                    auto kdl_k = (k == "dns_server_address") ? "dns-server-address"
                               : (k == "dns_search_domain" ? "dns-search-domain" : "network-interface-address");
                    bool net_if = (k == "network_interface_address");
                    if (auto ok = collect_kv_ctx_predicate(v, kdl_k, net_if ? ':' : '=', net_if, preds); !ok) return ok;
                } else {
                    return provider_error("route.rules[]: unsupported sing-box rule predicate '", k, "'");
                }
            }
            return {};
        }

        auto parse_rule_action_options(JsonVal const& r, ParsedRule& pr,
                                       std::unordered_map<std::string, std::string> const& dns_raw_to_tag) -> void {
            if (auto* m = r.get("method"); m && !m->as_str().empty()) pr.reject_method = lower_ascii(m->as_str());
            if (auto* nd = r.get("no_drop")) pr.reject_no_drop = nd->as_bool(false);
            if (auto* oa = r.get("override_address"); oa && !oa->as_str().empty()) pr.override_address = oa->as_str();
            if (auto* op = r.get("override_port"); op && op->as_int() && *op->as_int() > 0 && *op->as_int() <= 65535)
                pr.override_port = static_cast<std::uint16_t>(*op->as_int());
            if (auto* ut = r.get("udp_timeout"); ut && !ut->as_str().empty())
                pr.udp_timeout_ms = parse_interval_clamped(ut->as_str(), 1000, 3600000, 0);
            if (auto* ud = r.get("udp_disable_domain_unmapping")) pr.udp_disable_domain_unmapping = ud->as_bool(false);
            if (auto* method = r.get("tls_fragment")) pr.tls_record_fragment = method->sval == "record";
            if (auto* fd = r.get("fallback_delay"); fd && fd->kind == JsonVal::Kind::str_v && !fd->sval.empty())
                pr.fallback_delay = fd->sval;
            if (auto* ct = r.get("connect_timeout"); ct && !ct->as_str().empty())
                pr.connect_timeout_ms = parse_interval_clamped(ct->as_str(), 1, 3600000, 0);
            if (auto* sn = r.get("sniffer")) {
                if (sn->kind == JsonVal::Kind::arr_v) {
                    for (auto const& el : sn->arr) {
                        auto s = lower_ascii(trim(el.as_str()));
                        if (!s.empty()) { if (!pr.sniffer.empty()) pr.sniffer.push_back(','); pr.sniffer += s; }
                    }
                } else pr.sniffer = lower_ascii(trim(sn->as_str()));
            }
            if (auto* to = r.get("timeout"); to && !to->as_str().empty())
                pr.sniff_timeout_ms = parse_interval_clamped(to->as_str(), 1, 10000, 0);
            if (auto* od = r.get("override_destination")) pr.sniff_override_destination = od->as_bool(false);
            if (auto* st = r.get("strategy"); st && !st->as_str().empty()) pr.resolve_strategy = lower_ascii(st->as_str());
            if (auto* sv = r.get("server"); sv && !sv->as_str().empty()) {
                auto raw_sv = sv->as_str();
                auto it = dns_raw_to_tag.find(raw_sv);
                pr.resolve_server = (it != dns_raw_to_tag.end()) ? it->second : sanitize_tag(raw_sv, {});
            }
            if (auto* dc = r.get("disable_cache")) pr.resolve_disable_cache = dc->as_bool(false);
            if (auto* rt = r.get("rewrite_ttl"); rt && rt->as_int() && *rt->as_int() >= 0)
                pr.resolve_rewrite_ttl = static_cast<std::uint32_t>(*rt->as_int());
            if (auto* cs = r.get("client_subnet"); cs && !cs->as_str().empty()) pr.resolve_client_subnet = cs->as_str();
            if (auto* ms = r.get("rule_set_ip_cidr_match_source")) pr.ip_cidr_match_source = ms->as_bool(false);
        }
    }

    auto parse_duration_ms(std::string_view s) -> std::uint32_t {
        return parse_interval_clamped(s, 500, 3600000, 180000);
    }

    auto parse_singbox_route(JsonVal const& route, ParsedDocument& doc,
                             SingboxTargetRegistry const& targets) -> std::expected<void, std::string> {
        if (auto* fn = route.get("final"); fn && !fn->as_str().empty()) {
            auto res = resolve_sb_target(fn->as_str(), targets);
            doc.default_outbound = std::move(res.kdl_tag);
            doc.default_outbound_raw = std::move(res.raw_name);
            doc.default_outbound_is_direct = res.is_direct;
            doc.default_outbound_is_block = res.is_block;
        }
        if (auto* dhc = route.get("default_http_client")) {
            if (dhc->kind != JsonVal::Kind::str_v || trim(dhc->sval).empty())
                return provider_error("route.default_http_client must be a non-empty string");
            auto it = doc.http_client_raw_to_tag.find(dhc->sval);
            if (it == doc.http_client_raw_to_tag.end())
                return std::unexpected("route.default_http_client references undefined http_client '" + dhc->sval + "'");
            doc.default_http_client = it->second;
            doc.has_default_http_client = true;
        }
        if (auto* ddr = route.get("default_domain_resolver")) {
            std::string raw_dr;
            if (ddr->kind == JsonVal::Kind::str_v) raw_dr = ddr->sval;
            else if (ddr->kind == JsonVal::Kind::obj_v && ddr->get("server")) raw_dr = ddr->get("server")->as_str();
            if (!raw_dr.empty()) {
                auto it = doc.dns_server_raw_to_tag.find(raw_dr);
                doc.default_domain_resolver = (it != doc.dns_server_raw_to_tag.end()) ? it->second : sanitize_tag(raw_dr, {});
            }
        }
        if (auto* rsets = route.get("rule_set"); rsets && rsets->kind == JsonVal::Kind::arr_v) {
            for (auto const& item : rsets->arr) {
                if (item.kind != JsonVal::Kind::obj_v) continue;
                auto tag = sanitize_tag(get_str(item, "tag"), {});
                if (tag.empty()) continue;
                ParsedRuleSet rs{.tag = std::move(tag)};
                auto t = lower_ascii(item.get("type") ? item.get("type")->as_str() : std::string("remote"));
                rs.source_type = (t == "local" || t == "inline") ? t : "remote";
                auto fmt = lower_ascii(item.get("format") ? item.get("format")->as_str() : std::string("binary"));
                rs.format = (fmt == "binary") ? "srs" : (fmt == "source" ? "json" : fmt);
                if (auto* u = item.get("url")) rs.url = std::string(trim(u->as_str()));
                if (auto* p = item.get("path")) rs.path = std::string(trim(p->as_str()));
                if (auto* hc = item.get("http_client")) {
                    if (hc->kind != JsonVal::Kind::str_v || trim(hc->sval).empty())
                        return provider_error("route.rule_set '", rs.tag, "' http_client must be a non-empty string");
                    auto it = doc.http_client_raw_to_tag.find(hc->sval);
                    if (it == doc.http_client_raw_to_tag.end())
                        return std::unexpected("route.rule_set '" + rs.tag + "' references undefined http_client '" + hc->sval + "'");
                    rs.http_client = it->second;
                    rs.has_http_client = true;
                } else if (rs.source_type == "remote" && !doc.has_default_http_client) {
                    return provider_error("remote rule_set '", rs.tag, "' requires http_client or route.default_http_client");
                }
                if (auto* ui = item.get("update_interval")) {
                    if (ui->kind == JsonVal::Kind::int_v) {
                        auto sec = ui->ival;
                        auto ms = sec <= 0 ? std::int64_t{60000} : (sec >= 86400 ? std::int64_t{86400000} : sec * 1000);
                        rs.update_interval_ms = static_cast<std::uint32_t>(std::clamp<std::int64_t>(ms, 1000, 86400000));
                    } else {
                        rs.update_interval_ms = parse_interval_clamped(ui->as_str(), 1000, 86400000, 3600000);
                    }
                }
                doc.rule_sets.push_back(std::move(rs));
            }
        }
        if (auto* rules = route.get("rules"); rules && rules->kind == JsonVal::Kind::arr_v) {
            for (auto const& r : rules->arr) {
                if (r.kind != JsonVal::Kind::obj_v)
                    return provider_error("route.rules[]: rule entry must be a JSON object");
                auto inv_r = parse_invert_bool(r);
                if (!inv_r) return std::unexpected(inv_r.error());
                bool inv = *inv_r;
                std::string rtype;
                if (auto const* tv = r.get("type")) {
                    if (tv->kind != JsonVal::Kind::str_v)
                        return provider_error("route.rules[]: 'type' must be a string");
                    rtype = lower_ascii(tv->sval);
                }
                if (rtype == "logical") {
                    for (auto const& [k, _] : r.obj) {
                        if (!is_rule_meta_key(k, true, false))
                            return provider_error("route.rules[]: unsupported key '", k, "' on logical rule");
                    }
                } else if (!rtype.empty() && rtype != "default") {
                    return provider_error("route.rules[]: unsupported sing-box rule type '", rtype, "'");
                }
                std::string out, act;
                if (auto const* ov = r.get("outbound")) {
                    if (ov->kind != JsonVal::Kind::str_v)
                        return provider_error("route.rules[]: 'outbound' must be a string");
                    out = ov->sval;
                }
                if (auto const* av = r.get("action")) {
                    if (av->kind != JsonVal::Kind::str_v)
                        return provider_error("route.rules[]: 'action' must be a string");
                    act = lower_ascii(av->sval);
                }
                if (act.empty()) act = out.empty() ? std::string{} : std::string("route");
                if (act != "route" && act != "route-options" && act != "bypass" && r.get("tls_fragment"))
                    return provider_error("route.rules[]: 'tls_fragment' requires route, route-options or bypass");
                if (act != "route" && act != "route-options" && act != "bypass" && act != "reject" &&
                    act != "hijack-dns" && act != "sniff" && act != "resolve") {
                    if (!act.empty()) doc.warnings.push_back("skipped unsupported sing-box route action '" + act + "'");
                    continue;
                }
                if (act == "route" && out.empty()) continue;
                std::string target, target_raw;
                bool target_is_direct = false, target_is_block = false;
                if (act == "reject") {
                    target = "block"; target_raw = "block"; target_is_block = true;
                } else if (!out.empty()) {
                    auto res = resolve_sb_target(out, targets);
                    target = std::move(res.kdl_tag);
                    target_raw = std::move(res.raw_name);
                    target_is_direct = res.is_direct;
                    target_is_block = res.is_block;
                }

                auto make_rule = [&](std::vector<ParsedRulePredicate> preds,
                                     std::vector<ParsedRuleBranch> branches, bool rule_inv) -> ParsedRule {
                    ParsedRule pr{};
                    pr.action = act;
                    pr.target = target;
                    pr.target_raw = target_raw;
                    pr.target_is_direct = target_is_direct;
                    pr.target_is_block = target_is_block;
                    pr.invert = rule_inv;
                    parse_rule_action_options(r, pr, doc.dns_server_raw_to_tag);
                    if (!branches.empty()) {
                        pr.kind = "or";
                        pr.or_branches = std::move(branches);
                    } else if (preds.size() == 1 && preds[0].atoms.empty() && preds[0].values.size() == 1) {
                        pr.kind = preds[0].kind;
                        pr.value = preds[0].values[0];
                    } else if (!preds.empty()) {
                        pr.kind = (preds.size() == 1 && !preds[0].atoms.empty()) ? "or" : "and";
                    }
                    pr.predicates = std::move(preds);
                    return pr;
                };

                std::vector<ParsedRulePredicate> preds;
                std::vector<ParsedRuleBranch> branches;
                if (rtype == "logical") {
                    std::string mode = "and";
                    if (auto const* mv = r.get("mode")) {
                        if (mv->kind != JsonVal::Kind::str_v)
                            return provider_error("route.rules[]: logical 'mode' must be a string");
                        mode = lower_ascii(mv->sval);
                    }
                    auto const* subs = r.get("rules");
                    if (mode == "and" && subs && subs->kind == JsonVal::Kind::arr_v && !subs->arr.empty()) {
                        for (auto const& sub : subs->arr) {
                            if (sub.kind != JsonVal::Kind::obj_v)
                                return provider_error("route.rules[]: logical 'and' sub-rule must be an object");
                            auto sub_inv = parse_invert_bool(sub);
                            if (!sub_inv) return std::unexpected(sub_inv.error());
                            if (*sub_inv)
                                return provider_error("route.rules[]: unsupported inverted logical 'and' sub-rule");
                            if (auto ok = collect_rule_predicates(sub, preds, true); !ok) return std::unexpected(ok.error());
                        }
                        if (preds.empty()) return provider_error("route.rules[]: logical 'and' rule has no predicates");
                    } else if (mode == "or" && subs && subs->kind == JsonVal::Kind::arr_v && !subs->arr.empty()) {
                        branches.reserve(subs->arr.size());
                        for (auto const& sub : subs->arr) {
                            if (sub.kind != JsonVal::Kind::obj_v)
                                return provider_error("route.rules[]: logical 'or' sub-rule must be an object");
                            auto sub_inv = parse_invert_bool(sub);
                            if (!sub_inv) return std::unexpected(sub_inv.error());
                            std::vector<ParsedRulePredicate> sp;
                            if (auto ok = collect_rule_predicates(sub, sp, true); !ok) return std::unexpected(ok.error());
                            if (sp.empty()) return provider_error("route.rules[]: logical 'or' sub-rule has no predicates");
                            branches.push_back(ParsedRuleBranch{.invert = *sub_inv, .predicates = std::move(sp)});
                        }
                    } else {
                        return provider_error("route.rules[]: unsupported logical sing-box route rule (mode='", mode, "')");
                    }
                } else {
                    if (auto ok = collect_rule_predicates(r, preds, false); !ok) return std::unexpected(ok.error());
                }
                if (inv && preds.empty() && branches.empty())
                    return provider_error("route.rules[]: inverted rule requires at least one predicate");
                if (preds.empty() && branches.empty() && act == "route") continue;
                doc.rules.push_back(make_rule(std::move(preds), std::move(branches), inv));
            }
        }
        return {};
    }
}
