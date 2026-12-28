// Route and rule-set emission for converted provider documents.
module provider;
import std;
import provider.kdl_escape;
import :detail;

namespace provider::detail {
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
        out.quoted_line("  final ", def_out);
        if (any_rule) out << "  rules {\n" << rules_os.view() << "  }\n";
        out << "}\n";
    }
}
