module config;
import std;
import glaze;
import config.kdl_common;
import config.dns_predefined;
import rules;
import rules.kdl_predicate;

namespace config {
    namespace g = ::glaze;
    using namespace config::kdl;
    using namespace config::dns_detail;

    namespace {
        auto decode_dns_predicate_node(g::KdlNode const& node, unsigned depth, std::size_t& count)
            -> std::expected<rules::Rule, std::string> {
            if (depth > rules::max_rule_depth || ++count > rules::max_rules)
                return error("DNS logical rule nesting or count exceeds limit");
            if (node.tag) return error("tagged predicate node in DNS rule");
            if (node.name == "and" || node.name == "or" || node.name == "not" ||
                node.name == "all" || node.name == "any") {
                if (!node.arguments.empty() || !node.properties.empty() || node.children.empty())
                    return error("invalid DNS logical group");
                std::string kind = node.name == "all" ? "and" : node.name == "any" ? "or" : node.name;
                if (kind == "not" && node.children.size() != 1)
                    return error("DNS logical not requires one child");
                rules::Rule out{std::move(kind), {}, {}};
                out.children.reserve(node.children.size());
                for (auto const& sub : node.children) {
                    auto decoded = decode_dns_predicate_node(sub, depth + 1, count);
                    if (!decoded) return std::unexpected(std::move(decoded.error()));
                    out.children.push_back(std::move(*decoded));
                }
                return out;
            }
            if (node.name == "query-type") {
                if (!node.properties.empty() || !node.children.empty() || node.arguments.size() != 1)
                    return error("invalid DNS query-type predicate");
                auto rr = parse_dns_rrtype(node.arguments.front());
                if (!rr) return error("invalid DNS query-type predicate value");
                return rules::Rule{"query-type", std::to_string(*rr), {}};
            }
            if (node.name == "-" || node.name == "rule") {
                if (property(node,"mode") || property(node,"logic"))
                    return error("DNS rule mode and logic were removed. Use explicit and/or predicate groups");
                if (node.name == "-" && node.arguments.size() == 2 && node.properties.empty() && node.children.empty()) {
                    auto k = string(node.arguments[0]);
                    if (!k) return error("invalid DNS logical shorthand predicate");
                    if (*k == "query-type") {
                        auto rr = parse_dns_rrtype(node.arguments[1]);
                        if (!rr) return error("invalid DNS query-type predicate value");
                        return rules::Rule{"query-type", std::to_string(*rr), {}};
                    }
                    g::KdlNode synthetic{.name = *k, .arguments = {node.arguments[1]}};
                    auto decoded = rules::decode_kdl_predicate(synthetic, depth, count);
                    if (!decoded) return error(std::move(decoded.error().message));
                    return std::move(*decoded);
                }
                if (node.name == "rule" && property(node, "type")) {
                    if (auto t = text_property(node, "type"); t && *t == "query-type") {
                        auto v = property(node, "value");
                        auto rr = (v && node.arguments.empty() && node.children.empty() && node.properties.size() == 2)
                            ? parse_dns_rrtype(*v) : std::nullopt;
                        if (!rr) return error("invalid DNS query-type predicate value");
                        return rules::Rule{"query-type", std::to_string(*rr), {}};
                    }
                    auto decoded = rules::decode_kdl_predicate(node, depth, count);
                    if (!decoded) return error(std::move(decoded.error().message));
                    return std::move(*decoded);
                }
                if (!node.properties.empty() && node.arguments.empty() && node.children.empty()) {
                    std::vector<rules::Rule> terms;
                    terms.reserve(node.properties.size());
                    for (auto const& [k, v] : node.properties) {
                        if (k == "query-type") {
                            auto rr = parse_dns_rrtype(v);
                            if (!rr) return error("invalid DNS query-type predicate value");
                            terms.push_back({"query-type", std::to_string(*rr), {}});
                        } else {
                            g::KdlNode synthetic{.name = k, .arguments = {v}};
                            auto decoded = rules::decode_kdl_predicate(synthetic, depth + 1, count);
                            if (!decoded) return error(std::move(decoded.error().message));
                            terms.push_back(std::move(*decoded));
                        }
                    }
                    if (terms.size() == 1) return std::move(terms.front());
                    return rules::Rule{"and", {}, std::move(terms)};
                }
                return error("invalid nested DNS rule predicate");
            }
            auto decoded = rules::decode_kdl_predicate(node, depth, count);
            if (!decoded) return error(std::move(decoded.error().message));
            return std::move(*decoded);
        }
    }
    [[gnu::cold, clang::minsize]] auto parse_dns_rule(g::KdlNode const& child,DnsRule& rule) -> std::expected<DnsRuleNames,std::string> {
        static constexpr std::string_view names[] = {
            "rule-set", "ip-cidr-match-source", "ip-match-ptr",
            "domain", "domain-suffix", "domain-keyword", "domain-wildcard", "domain-regex",
            "to", "query-type", "query-class", "action", "match-response", "race", "speculative", "tag",
            "query-dnssec", "query-checking-disabled", "query-authenticated-data", "query-client-subnet",
            "client-subnet", "remove-client-subnet", "timeout-ms", "rewrite-ttl", "reject-method", "rcode",
            "strategy", "mode", "logic", "invert", "disable-cache",
            "response-rcode", "response-authenticated-data", "response-record-type", "response-section",
            "response-ip-cidr", "response-ip-is-private", "response-ip-accept-any", "response-record-name",
            "response-record-class", "response-record-data-hex", "response-record-ttl-min", "response-record-ttl-max",
            "response-cname-domain", "response-cname-domain-suffix", "response-cname-domain-keyword", "response-cname-domain-regex",
            // Keep the context fields together, in canonical evaluation order.
            "network", "source-ip-cidr", "source-ip-is-private", "source-ip-is-cgnat", "source-ip-accept-any",
            "source-port", "source-port-range", "source-interface", "inbound", "auth-user",
            "network-type", "network-is-expensive", "network-is-constrained", "wifi-ssid", "wifi-bssid", "gateway-mac",
            "default-interface-address", "source-uid", "source-gid", "source-user",
            "process-name", "process-path", "process-path-regex", "package-name", "route-mode", "client",
            "dns-server-address", "dns-search-domain"};
        static constexpr PropertyIndex index{names};
        Value const* fields[std::size(names)];
        bool valid = index.collect(child, fields);
        auto set_field=fields[index["rule-set"]];
        auto set=set_field ? string(*set_field) : nullptr;
        auto ip_source_field=fields[index["ip-cidr-match-source"]];
        auto ip_source=ip_source_field && !ip_source_field->tag ? std::get_if<bool>(&ip_source_field->data) : nullptr;
        if((set_field && (!set || !valid_name(*set))) || (ip_source_field && (!ip_source || !set)))return error("invalid DNS rule-set reference");
        rule.has_rule_set=bool(set);
        auto ptr_field=fields[index["ip-match-ptr"]];
        if (ptr_field) {
            auto* enabled=ptr_field->tag ? nullptr : std::get_if<bool>(&ptr_field->data);
            if (!enabled) return error("DNS ip-match-ptr requires a boolean");
            rule.ip_match_ptr=*enabled;
            if (*enabled && ip_source && *ip_source)
                return error("DNS ip-match-ptr conflicts with ip-cidr-match-source");
        }
        unsigned domains=0;
        for (auto i=index["domain"]; i<=index["domain-regex"]; ++i) {
            if (!fields[i]) continue;
            auto value=string(*fields[i]);
            if (!value || value->empty() || ++domains>1) return error("invalid DNS domain condition");
            rule.domain=*value;
            rule.suffix=i==index["domain-suffix"];
            rule.pattern=i==index["domain-keyword"] ? policy::DnsPattern::keyword :
                i==index["domain-wildcard"] ? policy::DnsPattern::wildcard :
                i==index["domain-regex"] ? policy::DnsPattern::regex : policy::DnsPattern::name;
        }
        auto server_field=fields[index["to"]];
        auto server=server_field ? string(*server_field) : nullptr;
        auto type=fields[index["query-type"]];
        auto query_class=fields[index["query-class"]];
        auto action=fields[index["action"]];
        auto response_match=fields[index["match-response"]];
        auto race=fields[index["race"]], speculative=fields[index["speculative"]];
        auto evaluate_tag=fields[index["tag"]];
        auto query_dnssec=fields[index["query-dnssec"]];
        auto query_cd=fields[index["query-checking-disabled"]];
        auto query_ad=fields[index["query-authenticated-data"]];
        auto query_subnet=fields[index["query-client-subnet"]];
        auto client_subnet=fields[index["client-subnet"]];
        auto remove_client_subnet=fields[index["remove-client-subnet"]];
        auto timeout=fields[index["timeout-ms"]];
        auto rewrite_ttl=fields[index["rewrite-ttl"]];
        auto reject_method=fields[index["reject-method"]];
        auto reply_rcode=fields[index["rcode"]];
        if(fields[index["strategy"]])
            return error("DNS rule strategy was removed. Use dns.strategy, routing resolve strategy, or query-type");
        if (fields[index["mode"]] || fields[index["logic"]])
            return error("DNS rule mode and logic were removed. Use explicit and/or predicate groups");
        if(reject_method) {
            auto method=string(*reject_method);
            if(!method || (*method!="reply" && *method!="drop"))return error("invalid DNS reject-method");
            rule.reject_drop=*method=="drop";
        }
#ifdef NEXUS_DNS_RESPONSE
        if(race) {
            if(race->tag || !std::holds_alternative<bool>(race->data))return error("DNS race requires a boolean");
            rule.race=std::get<bool>(race->data);
        }
        if(speculative) {
            if(speculative->tag || !std::holds_alternative<bool>(speculative->data))return error("DNS speculative requires a boolean");
            rule.speculative=std::get<bool>(speculative->data);
        }
        if(client_subnet) {
            auto text=string(*client_subnet);if(!text)return error("invalid DNS client-subnet");
            auto prefix=parse_subnet(*text,SubnetMode::network);
            if(!prefix)return error("invalid DNS client-subnet");
            rule.client_subnet=policy::ResponsePrefix{prefix->address,prefix->size,prefix->bits};
        }
        if(remove_client_subnet) {
            if(remove_client_subnet->tag || !std::holds_alternative<bool>(remove_client_subnet->data))return error("DNS remove-client-subnet requires a boolean");
            rule.remove_client_subnet=std::get<bool>(remove_client_subnet->data);
            if(rule.remove_client_subnet && rule.client_subnet)return error("DNS client-subnet conflicts with remove-client-subnet");
        }
        if (rewrite_ttl) {
            auto value=integer(*rewrite_ttl);
            if (!value || *value>0xffffffffu) return error("invalid DNS rewrite-ttl");
            rule.rewrite_ttl=static_cast<std::uint32_t>(*value);
        }
        if(query_subnet) {
            auto text=string(*query_subnet);if(!text)return error("invalid DNS query client subnet");
            auto prefix=parse_subnet(*text,SubnetMode::match);
            if(!prefix)return error("invalid DNS query client subnet");
            rule.query_subnet=policy::ResponsePrefix{prefix->address,prefix->size,prefix->bits};
        }
        for (auto [value,field] : {std::pair{query_dnssec,&rule.query_dnssec},
                 std::pair{query_cd,&rule.query_checking_disabled},
                 std::pair{query_ad,&rule.query_authenticated_data}}) {
            if (!value) continue;
            if (value->tag || !std::holds_alternative<bool>(value->data))
                return error("DNS query-dnssec, query-checking-disabled and query-authenticated-data require booleans");
            *field=std::get<bool>(value->data);
        }
        if (timeout) {
            auto value=integer(*timeout);
            if (!value || !*value || *value>0xffffffffu) return error("invalid DNS timeout-ms");
            rule.timeout_ms=static_cast<std::uint32_t>(*value);
        }
#else
        if (timeout || query_dnssec || query_cd || query_ad || query_subnet || rewrite_ttl || client_subnet || remove_client_subnet || race || speculative) return error("DNS query context rules are unavailable in this build");
#endif
#ifdef NEXUS_DNS_RESPONSE
        if (response_match) {
            if(response_match->tag)return error("invalid DNS match-response");
            if(auto value=std::get_if<bool>(&response_match->data))rule.match_response=*value;
            else if(auto value=string(*response_match);value && valid_name(*value)) {rule.match_response=true;rule.match_response_tag=*value;}
            else return error("DNS match-response requires a boolean or nonempty tag");
        }
        if(evaluate_tag) {auto value=string(*evaluate_tag);if(!value || !valid_name(*value))return error("invalid DNS evaluate tag");rule.evaluate_tag=*value;}
#endif
        auto rcode=fields[index["response-rcode"]];
        auto response_ad=fields[index["response-authenticated-data"]];
        auto rrtype=fields[index["response-record-type"]];
        auto section=fields[index["response-section"]];
        auto response_ip=fields[index["response-ip-cidr"]];
        auto response_private=fields[index["response-ip-is-private"]];
        auto response_any=fields[index["response-ip-accept-any"]];
        auto rrname=fields[index["response-record-name"]];
        auto rrclass=fields[index["response-record-class"]];
        auto rrdata=fields[index["response-record-data-hex"]];
        auto ttl_min=fields[index["response-record-ttl-min"]], ttl_max=fields[index["response-record-ttl-max"]];
        auto cname_d=fields[index["response-cname-domain"]], cname_s=fields[index["response-cname-domain-suffix"]],
             cname_k=fields[index["response-cname-domain-keyword"]], cname_r=fields[index["response-cname-domain-regex"]];
#ifdef NEXUS_DNS_RESPONSE
        if (rcode || response_ad || rrtype || section || response_ip || response_private || response_any || rrname || rrclass || rrdata || ttl_min || ttl_max || cname_d || cname_s || cname_k || cname_r) {
            if (!rule.match_response) return error("DNS response fields require match-response");
            rule.response.emplace();
            if (response_ad) {
                if (response_ad->tag || !std::holds_alternative<bool>(response_ad->data))
                    return error("DNS response-authenticated-data requires a boolean");
                rule.response->authenticated_data=std::get<bool>(response_ad->data);
            }
            for (auto [value,field]:{std::pair{response_private,&rule.response->address_private},std::pair{response_any,&rule.response->address_any}}) {
                if (!value) continue;
                if (value->tag || !std::holds_alternative<bool>(value->data)) return error("DNS response IP condition requires a boolean");
                *field=std::get<bool>(value->data);
            }
            if (response_ip) {
                auto text=string(*response_ip);if (!text) return error("invalid DNS response IP CIDR");
                auto prefix=parse_subnet(*text,SubnetMode::match);
                if (!prefix) return error("invalid DNS response IP CIDR");
                rule.response->address=policy::ResponsePrefix{prefix->address,prefix->size,prefix->bits};
            }
            if (rcode) { auto value=integer(*rcode);if (!value || *value>4095) return error("invalid DNS response rcode");rule.response->rcode=static_cast<std::uint16_t>(*value); }
            if (rrname) { auto value=string(*rrname);if (!value || value->empty()) return error("invalid DNS response record name");rule.response->record_name=*value; }
            if (rrclass) { auto value=integer(*rrclass);if (!value || !*value || *value>65535) return error("invalid DNS response record class");rule.response->record_class=static_cast<std::uint16_t>(*value); }
            for (auto [input,field]:{std::pair{ttl_min,&rule.response->record_ttl_min},std::pair{ttl_max,&rule.response->record_ttl_max}}) {
                if (!input) continue;auto value=integer(*input);
                if (!value || *value>0xffffffffu) return error("invalid DNS response record TTL");
                *field=static_cast<std::uint32_t>(*value);
            }
            if (rrdata) {
                auto text=string(*rrdata);auto bytes=text ? hex_bytes(*text) : std::nullopt;
                if (!bytes) return error("invalid DNS response record data");
                rule.response->record_data=std::move(*bytes);
            }
            if (rrtype) {
                auto value=parse_dns_rrtype(*rrtype);
                if (!value) return error("invalid DNS response record condition");
                rule.response->record_type=*value;
            }
            if (section) {
                auto where=string(*section);
                if (!where) return error("invalid DNS response section");
                if (*where=="answer") rule.response->section=policy::ResponseSection::answer;
                else if (*where=="authority") rule.response->section=policy::ResponseSection::authority;
                else if (*where=="additional") rule.response->section=policy::ResponseSection::additional;
                else return error("invalid DNS response section");
            }
            for (auto [prop,kind,sfx] : {
                std::tuple{cname_d,policy::DnsPattern::name,false},
                std::tuple{cname_s,policy::DnsPattern::name,true},
                std::tuple{cname_k,policy::DnsPattern::keyword,false},
                std::tuple{cname_r,policy::DnsPattern::regex,false}}) {
                if (!prop) continue;
                auto val=string(*prop);
                if (!val || val->empty()) return error("invalid DNS response CNAME condition");
                rule.response->cname.push_back({*val,kind,sfx,false,{}});
            }
        }
#endif
#ifndef NEXUS_DNS_RESPONSE
        if (response_match || evaluate_tag || rcode || response_ad || rrtype || section || response_ip || response_private || response_any || rrname || rrclass || rrdata || ttl_min || ttl_max || cname_d || cname_s || cname_k || cname_r) return error("DNS response rules are unavailable in this build");
#endif
        auto inverted=fields[index["invert"]];
        if (inverted) {
            if (inverted->tag || !std::holds_alternative<bool>(inverted->data)) return error("DNS invert requires a boolean");
            rule.invert=std::get<bool>(inverted->data);
        }
        for (auto i=index["network"]; i<=index["dns-search-domain"]; ++i) {
            auto value=fields[i];
            if (!value) continue;
            std::string text;
            if (i==index["source-port"]) {
                auto port=integer(*value);
                if (!port || !*port || *port>65535) return error("invalid DNS source-port");
                text=std::to_string(*port);
            } else if (i==index["source-uid"] || i==index["source-gid"]) {
                auto id=integer(*value);
                if (!id || *id>0xffffffffu) return error("invalid DNS source UID/GID");
                text=std::to_string(*id);
            } else if (i==index["source-ip-is-private"] || i==index["source-ip-is-cgnat"] || i==index["source-ip-accept-any"]) {
                if (value->tag || !std::holds_alternative<bool>(value->data) || !std::get<bool>(value->data))
                    return error("DNS source IP flag requires true");
                text="true";
            } else if (i==index["network-is-expensive"] || i==index["network-is-constrained"]) {
                if (value->tag || !std::holds_alternative<bool>(value->data))
                    return error("DNS network flag requires a boolean");
                text=std::get<bool>(value->data) ? "true" : "false";
            } else {
                auto name=string(*value);
                if (!name) return error("invalid DNS context condition");
                text=*name;
            }
            rule.context.push_back({std::string(names[i]),std::move(text)});
        }
        std::vector<rules::Rule> inline_children;
        std::size_t predicate_nodes = 0;
        for (auto const& sub : child.children) {
            if (sub.name == "record") continue;
            auto decoded = decode_dns_predicate_node(sub, 1u, predicate_nodes);
            if (!decoded) return std::unexpected(std::move(decoded.error()));
            inline_children.push_back(std::move(*decoded));
        }
        if (!inline_children.empty()) {
            if (inline_children.size() == 1) rule.inline_predicate = std::move(inline_children.front());
            else rule.inline_predicate = rules::Rule{"and", {}, std::move(inline_children)};
        }
        if (rule.ip_match_ptr && (rule.match_response || (!rule.has_rule_set && !rule.inline_predicate)))
            return error("DNS ip-match-ptr needs a rule-set or an inline predicate and excludes match-response");
        if (action) {
            auto name=string(*action);
            if (!name || (*name!="route" && *name!="reject" && *name!="route-options" && *name!="evaluate" && *name!="respond" && *name!="predefined")) return error("unsupported DNS action");
#ifndef NEXUS_DNS_RESPONSE
            if (*name=="evaluate" || *name=="respond" || *name=="predefined") return error("DNS response rules are unavailable in this build");
#endif
            rule.action=*name=="reject" ? policy::DnsAction::reject :
                *name=="route-options" ? policy::DnsAction::route_options :
                *name=="evaluate" ? policy::DnsAction::evaluate : *name=="respond" ? policy::DnsAction::respond :
                *name=="predefined" ? policy::DnsAction::predefined : policy::DnsAction::route;
            rule.match_all=!domains && !type && !query_class && !query_dnssec && !query_cd && !query_ad && !query_subnet && rule.context.empty() && !rule.has_rule_set && !rule.inline_predicate;
        }
        if (auto parsed=parse_dns_reply(child,reply_rcode,rule); !parsed)
            return std::unexpected(std::move(parsed.error()));
        auto cache=fields[index["disable-cache"]];
        if (cache) {
            if (cache->tag || !std::holds_alternative<bool>(cache->data)) return error("DNS disable-cache requires a boolean");
            rule.disable_cache=std::get<bool>(cache->data);
        }
        if (child.tag || !child.arguments.empty() || !valid ||
            (!domains && !type && !query_class && !action && !query_dnssec && !query_cd && !query_ad && !query_subnet && rule.context.empty() && !set && !rule.inline_predicate) ||
            (reject_method && rule.action!=policy::DnsAction::reject) ||
            ((client_subnet || remove_client_subnet) && rule.action!=policy::DnsAction::route && rule.action!=policy::DnsAction::route_options && rule.action!=policy::DnsAction::evaluate) ||
            ((rule.action==policy::DnsAction::route || rule.action==policy::DnsAction::evaluate) ? !server || !valid_name(*server) : bool(server_field)))
            return error("invalid DNS question rule");
        if (type) {
            auto number=parse_dns_rrtype(*type);
            if (!number) return error("invalid DNS query-type");
            rule.query_type=*number;
        }
        if(query_class) {
            auto number=integer(*query_class);
            if(auto text=string(*query_class)) {
                if(*text=="IN")number=1;else if(*text=="CH")number=3;else if(*text=="HS")number=4;else if(*text=="ANY")number=255;
            }
            if(!number || !*number || *number>65535)return error("invalid DNS query-class");
            rule.query_class=static_cast<std::uint16_t>(*number);
        }
        if (!policy::normalize_dns_rule(rule,1,true)) return error("invalid DNS question rule");
        return DnsRuleNames{server,set,ip_source && *ip_source};
    }
}
