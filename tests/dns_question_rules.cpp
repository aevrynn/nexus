import std;
import config;
import dns.policy;
import dns.address_sequence;
import dns.address_route;
import rules;

namespace {
    auto parse(std::string_view fields,std::string_view dns_extra={}) {
        std::string rules_block;
        if (!fields.empty()) {
            std::string body(fields);
            std::string rewritten;
            for (std::size_t pos=0;pos<body.size();) {
                auto end=body.find('\n',pos);
                auto line=body.substr(pos,end==std::string::npos ? body.size()-pos : end-pos);
                if (line.starts_with("rule ")) rewritten+="- "+line.substr(5)+'\n';
                else rewritten+=line+'\n';
                if (end==std::string::npos) break;
                pos=end+1;
            }
            rules_block="rules {\n"+rewritten+"}\n";
        }
        return config::parse_kdl(std::format(R"(
dns {{ servers {{ server "a" type="udp" host="127.0.0.1"; server "b" type="local"; }}; {} {} }}
inbounds {{ inbound "in" type="socks5" {{ listen host="127.0.0.1" port=1080; authentication "none"; }} }}
outbounds {{ outbound "direct" type="direct"; }}
routing {{ final "direct"; }}
)",dns_extra,rules_block));
    }
    namespace dns=dns;
    using Error=dns::detail::ResolveError;
    auto answer(std::string name,std::size_t count=1,std::uint32_t ttl=60) -> dns::AddressAnswer {
        dns::Address address{}; address.size=4; address.bytes[0]=127; address.bytes[3]=1;
        return {name,{name},std::vector<dns::Address>(count,address),ttl};
    }

    auto address_routes() -> int {
        using F=dns::detail::AddressStrategy;
        using S=rules::DnsRuleStrategy;
        using Action=policy::DnsAction;
        using Rule=policy::DnsRule;
        using dns::detail::select_address_route;
        using Servers=std::array<std::size_t,2>;
        using Cache=dns::detail::FamilyCachePolicy;
        std::array entries{
            Rule{.domain="test",.suffix=true,.action=Action::route_options,.disable_cache=true},
            Rule{.query_type=1,.action=Action::route_options,.disable_cache=false},
            Rule{.server=1,.query_type=28},
            Rule{.server=0,.match_all=true},
        };
        auto select=[&](F initial,std::optional<S> resolve={},std::optional<bool> cache={}) {
            auto family=dns::detail::to_address_strategy(resolve,initial);
            return select_address_route(entries,"a.test",family,2,false,{},cache);
        };
        struct Case { F family; S resolve; Servers servers; Cache cache; };
        for (auto const& item : {
                Case{F::prefer_ipv4,S::prefer_ipv4,{0,1},{false,true}},
                Case{F::prefer_ipv6,S::prefer_ipv6,{1,0},{false,true}},
                Case{F::ipv4_only,S::ipv4_only,{0,0},{false,false}},
                Case{F::ipv6_only,S::ipv6_only,{1,1},{false,true}}}) {
            auto result=select(item.family);
            if (!result || result->servers!=item.servers || result->disable_cache!=item.cache) return 90;
            for (auto initial : {F::prefer_ipv4,F::prefer_ipv6,F::ipv4_only,F::ipv6_only}) {
                auto forced=select(initial,item.resolve);
                if (!forced || forced->servers!=item.servers || forced->disable_cache!=item.cache) return 91;
                auto cached=select(initial,item.resolve,false);
                if (!cached || cached->servers!=item.servers || cached->disable_cache!=Cache{false,false}) return 92;
            }
        }
        entries[2]=Rule{.query_type=28,.action=Action::reject};
        auto only_v4=select(F::prefer_ipv6,S::ipv4_only,true);
        if (!only_v4 || only_v4->servers!=Servers{0,0} || only_v4->disable_cache!=Cache{true,false} ||
            !select(F::ipv4_only) || select(F::prefer_ipv4)!=std::unexpected(Error::policy_rejected) ||
            select(F::prefer_ipv6)!=std::unexpected(Error::policy_rejected) ||
            select(F::ipv6_only)!=std::unexpected(Error::policy_rejected)) return 96;
        entries[2].action=Action::evaluate;
        if (select(F::prefer_ipv4)!=std::unexpected(Error::state)) return 97;
        entries[3].action=Action::reject;
        if (select(F::prefer_ipv6)!=std::unexpected(Error::policy_rejected)) return 98;

        Rule logical{.server=1,.invert=true};
        logical.inline_predicate=rules::Rule{"not","",{{"query-type","28",{}}}};
        if (!policy::normalize_dns_rule(logical,2) || !logical.uses_query_type()) return 99;
        auto inline_result=select_address_route(std::span(&logical,1),"a.test",F::prefer_ipv4,0,false,{});
        if (!inline_result || inline_result->servers!=Servers{0,1}) return 100;
        Rule external{.server=1,.has_rule_set=true};
        auto bytes=rules::compile_nxmm(rules::RuleSet{{{"domain","other.test",{}},{"query-type","28",{}}}});
        if (!bytes) return 101;
        auto mapped=rules::MmapMatcher::open_bytes(std::move(*bytes));
        if (!mapped || !policy::bind_mapped_dns_rule_set(external,std::make_shared<rules::MmapMatcher const>(std::move(*mapped))) ||
            !external.uses_query_type()) return 102;
        auto mapped_result=select_address_route(std::span(&external,1),"a.test",F::prefer_ipv6,0,false,{});
        if (!mapped_result || mapped_result->servers!=Servers{1,0}) return 103;
        if (!policy::bind_dns_rule_set(external,{{{"domain-suffix","test",{}}}}) || external.uses_query_type()) return 104;
        auto shared=select_address_route(std::span(&external,1),"a.test",F::prefer_ipv6,0,false,{});
        if (!shared || shared->servers!=Servers{1,1}) return 105;
        // Bind a matcher directly without any of the loader's metadata.
        external.rule_set={.matcher=logical.inline_binding.matcher};
        auto custom=select_address_route(std::span(&external,1),"a.test",F::prefer_ipv4,0,false,{});
        if (!custom || custom->servers!=Servers{1,0}) return 106;
        Rule common{.domain="^a[.]test$",.server=1,.pattern=policy::DnsPattern::regex,.invert=true};
        common.context.push_back({"auth-user","alice",{}});
        if (!policy::normalize_dns_rule(common,2) || common.uses_query_type()) return 107;
        std::array options{Rule{.query_type=1,.action=Action::route_options,.disable_cache=true},common};
        for (auto initial : {F::prefer_ipv4,F::prefer_ipv6}) {
            auto unknown=select_address_route(options,"a.test",initial,0,false,{});
            auto matched=select_address_route(options,"a.test",initial,0,false,{.auth_user="bob"});
            if (!unknown || unknown->servers!=Servers{0,0} || unknown->disable_cache!=Cache{true,false} ||
                !matched || matched->servers!=Servers{1,1} || matched->disable_cache!=Cache{true,false}) return 108;
        }
        return 0;
    }

    auto ptr_routes() -> int {
        auto ptr=parse(R"(rule ip-match-ptr=#true to="b" { ip-cidr "192.0.2.0/24"; };
rule ip-match-ptr=#true to="b" { ip-cidr "2001:db8::/32"; };)");
        if (!ptr || !ptr->dns || ptr->dns->rules.size()!=2) return 109;
        auto reverse=[&](std::string_view name, std::uint16_t type=12) {
            return std::ranges::any_of(ptr->dns->rules,[&](auto const& rule) {
                return policy::dns_rule_matches(rule,name,type,{});
            });
        };
        if (!reverse("11.2.0.192.in-addr.arpa") || !reverse("11.2.0.192.IN-ADDR.ARPA.") ||
            reverse("11.2.0.192.in-addr.arpa",1) || reverse("11.2.0.192.in-addr.arpa",28) ||
            reverse("11.2.0.193.in-addr.arpa") || reverse("256.2.0.192.in-addr.arpa") ||
            reverse("01.2.0.192.in-addr.arpa") || reverse("11.2.0.192.in-addr.arpa.test")) return 110;
        if (!reverse("1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.B.D.0.1.0.0.2.ip6.arpa") ||
            reverse("8.b.d.0.1.0.0.2.ip6.arpa")) return 111;
        auto inverted=ptr->dns->rules[0];
        inverted.invert=true;
        if (policy::dns_rule_matches(inverted,"other.test",1,{}) ||
            policy::dns_rule_matches(inverted,"bad.in-addr.arpa",12,{}) ||
            !policy::dns_rule_matches(inverted,"11.2.0.193.in-addr.arpa",12,{})) return 112;
        for (auto invalid : {R"(rule ip-match-ptr="true" to="a" { ip-accept-any; };)",
                             R"(rule ip-match-ptr=#true match-response=#true to="a" { ip-accept-any; };)",
                             R"(rule ip-match-ptr=#true to="a";)",
                             R"(rule ip-match-ptr=#true rule-set="q" ip-cidr-match-source=#true to="a";)"})
            if (parse(invalid,R"(rulesets { q path="q.srs" format="srs"; };)")) return 113;
        return 0;
    }
}

auto main() -> int {
    if (auto error=ptr_routes()) return error;
    if (auto error=address_routes()) return error;
    for (auto legacy : {R"(rule domain="a.test" server="a";)",
                        R"(rule action="reject" reject-rcode="REFUSED";)",
                        R"(rule action="predefined" predefined-rcode="NOERROR";)",
                        R"(rule to="a" { - mode="logical" logic="and" { query-type "A"; }; };)"}) {
        auto result=parse(legacy);
        if (result || !result.error().contains("removed")) return 114;
    }
    auto refused=parse(R"(rule action="reject" rcode="refused";)");
    if (!refused || !refused->dns || refused->dns->rules[0].reject_rcode!=5) return 115;
    for (auto invalid : {R"(rule action="reject" rcode=16;)",
                         R"(rule action="reject" rcode=0 reject-method="drop";)",
                         R"(rule action="route" to="a" rcode="REFUSED";)",
                         R"(rule action="route-options" disable-cache=#false rcode=0;)"})
        if (parse(invalid)) return 116;
    auto typed_set=parse(R"(rule rule-set="q" to="a";)",R"(rulesets { q type="local" path="q.srs" format="srs"; };)");
    if (typed_set || !typed_set.error().contains("rule-set type was removed")) return 117;
    for (auto legacy : {R"(rule to="a" strategy="ipv4-only";)",
                        R"(rule action="route-options" strategy="prefer_ipv6" disable-cache=#true;)",
                        R"(rule action="evaluate" to="b" strategy="ipv6-only";)",
                        R"(rule to="a" strategy="prefer-ipv4" { query-type "A"; };)"}) {
        auto result=parse(legacy);
        if (result || !result.error().contains("DNS rule strategy was removed")) return 93;
    }
    auto global=parse(R"(rule query-type="AAAA" to="b";)",R"(strategy "ipv4_only";)");
    if (!global || !global->dns || global->dns->strategy!=config::DnsStrategy::ipv4_only ||
        global->dns->rules[0].query_type!=28) return 94;
#ifdef NEXUS_DNS_RESPONSE
    {
        auto ecs=parse(R"(rule action="route-options" client-subnet="192.0.2.255/25";
rule action="route" to="a" client-subnet="2001:db8::1234/64";)");
        if(!ecs || !ecs->dns || !ecs->dns->rules[0].client_subnet || !ecs->dns->rules[1].client_subnet) return 60;
        auto a=*ecs->dns->rules[0].client_subnet, b=*ecs->dns->rules[1].client_subnet;
        if(a.size!=4 || a.bits!=25 || a.address[3]!=128 || b.size!=16 || b.bits!=64 || b.address[15]!=0) return 61;
        auto match=parse(R"(rule query-client-subnet="192.0.2.255/25" client-subnet="2001:db8::1" to="a";)");
        if (!match || !match->dns || match->dns->rules.size()!=1) return 118;
        auto const& subnet_rule=match->dns->rules.front();
        if (!subnet_rule.query_subnet || subnet_rule.query_subnet->address[3]!=255 ||
            subnet_rule.query_subnet->bits!=25 || !subnet_rule.client_subnet ||
            subnet_rule.client_subnet->bits!=128 || subnet_rule.client_subnet->address[15]!=1) return 119;
        for(auto invalid:{R"(rule action="route" to="a" client-subnet="192.0.2.1/33";)",
                          R"(rule action="route" to="a" query-client-subnet="192.0.2.1";)",
                          R"(rule action="route" to="a" query-client-subnet="192.0.2.1/24/25";)",
                          R"(rule action="route" to="a" client-subnet="2001:db8::1/129";)",
                          R"(rule action="route" to="a" client-subnet="192.0.2.1/";)",
                          R"(rule action="route" to="a" client-subnet="bad/24";)",
                          R"(rule action="route" to="a" client-subnet="192.0.2.1" remove-client-subnet=#true;)",
                          R"(rule action="reject" client-subnet="192.0.2.1";)",
                          R"(rule action="respond" remove-client-subnet=#true;)",
                          R"(rule action="route-options" remove-client-subnet=#false;)"})
            if(parse(invalid)) {std::cerr << "accepted invalid ECS rule: " << invalid << '\n';return 62;}
    }
#else
    if(parse(R"(rule action="route" to="a" client-subnet="192.0.2.1/24";)")) return 63;
#endif
    auto config=parse(R"(rule domain-suffix="Example.TEST" query-type="AAAA" to="b";
rule query-type=1 to="a";
rule domain="example.test" to="b";)",R"(final "a";)");
    if (!config || !config->dns || config->dns->rules.size()!=3) return 1;
    auto const& rules=config->dns->rules;
    if (rules[0].query_type!=28 || rules[0].domain!="example.test" || !rules[0].suffix ||
        rules[1].query_type!=1 || !rules[1].domain.empty() || rules[2].query_type) return 2;
    auto select=[&](std::string_view name,std::uint16_t type) {
        return ::policy::select_dns_action(rules,name,type,9).server;
    };
    if (select("EXAMPLE.test",28)!=1 || select("_service.Example.Test",28)!=1 ||
        select("other.test",1)!=0 || select("other.test",28)!=9 ||
        select("notexample.test",28)!=9 || select("example.test.attacker",28)!=9 ||
        select("example.test",1)!=0) return 3;
    for (auto field:{"query-type=1", "query-type=28", "query-type=65535", "query-type=\"A\"", "query-type=\"AAAA\"", "query-type=\"HTTPS\""})
        if (!parse(std::format("rule {} to=\"b\";",field))) return 4;
    for (auto invalid:{R"(rule to="a";)", R"(rule query-type=0 to="a";)",
        R"(rule query-type=-1 to="a";)", R"(rule query-type=65536 to="a";)",
        R"(rule query-type=#true to="a";)", R"(rule query-type=#null to="a";)",
        R"(rule query-type="BOGUS" to="a";)", R"(rule query-type="1" to="a";)",
        R"(rule query-type=(tag)1 to="a";)", R"(rule query-type=1 to="missing";)",
        R"(rule domain="" query-type=1 to="a";)", R"(rule domain-suffix="" query-type=1 to="a";)",
        R"(rule domain=#true query-type=1 to="a";)", R"(rule domain-suffix=#null query-type=1 to="a";)",
        R"(rule domain="a.test" domain-suffix="a.test" query-type=1 to="a";)",
        R"(rule domain="a.test" query-type=1 to="a" extra=1;)",
        R"(rule "arg" query-type=1 to="a";)", R"(rule query-type=1 to="a" { x; };)"})
        if (parse(invalid)) { std::cerr << "accepted invalid DNS rule: " << invalid << '\n'; return 5; }
    auto last_property=parse(R"(rule query-type=1 query-type=28 to="a";)");
    if (!last_property || last_property->dns->rules[0].query_type!=28) return 11;
    auto patterns=parse(R"(rule domain-keyword="KEYWORD-_Svc" query-type="AAAA" to="b";
rule domain-wildcard="*.Single.TEST" to="a";)");
    if (!patterns || patterns->dns->rules[0].pattern!=::policy::DnsPattern::keyword ||
        patterns->dns->rules[0].domain!="keyword-_svc" ||
        patterns->dns->rules[1].pattern!=::policy::DnsPattern::wildcard ||
        patterns->dns->rules[1].domain!="*.single.test") return 12;
    auto pattern_select=[&](std::string_view name,std::uint16_t type) {
        return ::policy::select_dns_action(patterns->dns->rules,name,type,9).server;
    };
    if (pattern_select("pre-KEYWORD-_SVC.other",28)!=1 || pattern_select("pre-keyword-_svc.other",1)!=9 ||
        pattern_select("_svc.single.test",1)!=0 || pattern_select("single.test",1)!=9 ||
        pattern_select("deep.one.single.test",1)!=9 || pattern_select(".single.test",1)!=9) return 13;
    for (auto invalid:{R"(rule domain-keyword="" to="a";)", R"(rule domain-keyword=#true to="a";)",
        R"(rule domain-keyword="bad space" to="a";)", R"(rule domain-keyword="bad\\escape" to="a";)",
        R"(rule domain="a.test" domain-keyword="a" to="a";)",
        R"(rule domain-suffix="a.test" domain-wildcard="*.a.test" to="a";)",
        R"(rule domain-keyword="a" domain-wildcard="*.a.test" to="a";)",
        R"(rule domain-wildcard="" to="a";)", R"(rule domain-wildcard="a.test" to="a";)",
        R"(rule domain-wildcard="*" to="a";)", R"(rule domain-wildcard="*.*.test" to="a";)",
        R"(rule domain-wildcard=#false to="a";)"})
        if (parse(invalid)) return 14;
    if (parse("rule domain-keyword=\""+std::string(254,'a')+"\" to=\"a\";") ||
        !parse("rule domain-keyword=\""+std::string(253,'a')+"\" to=\"a\";")) return 15;
    auto actions=parse(R"(rule domain="allow.blocked.test" action="route" to="b";
rule domain-suffix="blocked.test" action="reject";
rule query-type=28 action="reject";
rule action="route" to="a";)");
    if (!actions || actions->dns->rules.size()!=4 || !actions->dns->rules[3].match_all ||
        actions->dns->rules[1].action!=::policy::DnsAction::reject) return 16;
    auto action_select=[&](std::string_view name,std::uint16_t type) {
        return ::policy::select_dns_action(actions->dns->rules,name,type,9);
    };
    if (action_select("allow.blocked.test",28)!=::policy::DnsDecision{::policy::DnsAction::route,1} ||
        action_select("deny.blocked.test",1).action!=::policy::DnsAction::reject ||
        action_select("other.test",28).action!=::policy::DnsAction::reject ||
        action_select("other.test",1)!=::policy::DnsDecision{::policy::DnsAction::route,0}) return 17;
    auto reject_all=parse(R"(rule action="reject";)");
    if (!reject_all || !reject_all->dns->rules[0].match_all ||
        ::policy::select_dns_action(reject_all->dns->rules,"other.test",1,9).action!=::policy::DnsAction::reject) return 18;
    for (auto invalid:{R"(rule action="reject" to="a";)", R"(rule action="route";)", R"(rule action="unknown";)",
        R"(rule action=#true;)", R"kdl(rule action=(tag)"reject";)kdl", R"(rule action="reject" extra=#true;)",
        R"(rule domain="" action="reject";)", R"(rule query-type=0 action="reject";)"})
        if (parse(invalid)) return 19;
    auto bad=actions->dns->rules[0];
    bad.match_all=true;
    if (::policy::normalize_dns_rule(bad,2)) return 20;
    bad=actions->dns->rules[0]; bad.action=static_cast<::policy::DnsAction>(255);
    if (::policy::normalize_dns_rule(bad,2)) return 21;
    bad=actions->dns->rules[1]; bad.server=1;
    if (::policy::normalize_dns_rule(bad,2)) return 22;
    auto options=parse(R"(rule domain="a.test" action="route-options" disable-cache=#true;
rule domain="a.test" query-type=1 action="route-options" disable-cache=#false;
rule domain="a.test" action="route" to="b";
rule domain="early.test" to="b";
rule action="route-options" disable-cache=#true;
rule action="route" to="a" disable-cache=#false;)");
    if (!options || options->dns->rules[0].action!=::policy::DnsAction::route_options ||
        options->dns->rules[0].disable_cache!=true || options->dns->rules[1].disable_cache!=false) return 23;
    auto option_select=[&](std::string_view name,std::uint16_t type,bool disabled=false) {
        return ::policy::select_dns_action(options->dns->rules,name,type,9,disabled);
    };
    if (option_select("a.test",1)!=::policy::DnsDecision{::policy::DnsAction::route,1,false} ||
        option_select("a.test",28)!=::policy::DnsDecision{::policy::DnsAction::route,1,true} ||
        option_select("early.test",1).disable_cache || !option_select("early.test",1,true).disable_cache ||
        option_select("other.test",1,true)!=::policy::DnsDecision{::policy::DnsAction::route,0,false}) return 24;
    auto fallback_options=parse(R"(rule action="route-options" disable-cache=#true;)");
    if (!fallback_options || ::policy::select_dns_action(fallback_options->dns->rules,"other.test",1,1)!=
        ::policy::DnsDecision{::policy::DnsAction::route,1,true}) return 25;
    for (auto invalid:{R"(rule action="route-options";)", R"(rule action="route-options" to="a" disable-cache=#true;)",
        R"(rule action="route-options" disable-cache=1;)", R"(rule action="route-options" disable-cache="true";)",
        R"(rule action="reject" disable-cache=#false;)", R"(rule action="reject" disable-cache=#true;)",
        R"(rule domain="a.test" disable-cache=#true;)", R"(rule action="route" to="a" disable-cache=#null;)"})
        if (parse(invalid)) return 26;
    bad=fallback_options->dns->rules[0]; bad.disable_cache.reset();
    if (::policy::normalize_dns_rule(bad,2)) return 27;

    auto contexts=parse(R"(rule domain-suffix="test" query-type=28 network="udp" source-ip-cidr="192.0.2.0/24" source-port-range="1000-2000" inbound="edge" auth-user="alice" to="b";
rule source-ip-is-private=#true network="tcp" action="route-options" disable-cache=#true;
rule auth-user="bob" source-port=443 action="reject";)");
    if (!contexts || contexts->dns->rules[0].context.size()!=5 || contexts->dns->rules[0].match_all) return 28;
    auto reordered=parse(R"(rule auth-user="alice" source-port=1000 network="udp" source-port=443 to="b";)");
    if (!reordered || reordered->dns->rules.size()!=1) return 120;
    auto const& terms=reordered->dns->rules.front().context;
    if (terms.size()!=3 || terms[0].type!="network" || terms[1].type!="source-port" ||
        terms[1].value!="443" || terms[2].type!="auth-user") return 121;
    for (auto invalid:{R"(rule source-port=443 source-ports=443 to="b";)",
                       R"(rule network="udp" source-port=443 source-port="bad" to="b";)",
                       R"(rule domain "a.test" domain="b.test" to="b";)"})
        if (parse(invalid)) return 122;
    auto copied=contexts->dns->rules;
    contexts->dns->rules.clear();
    std::array<std::uint8_t,4> source{192,0,2,9},private_source{127,0,0,1};
    ::policy::DnsContext input{.network=::rules::Network::udp,.source_port=1234,
        .source_ip_bytes=source,.inbound="edge",.auth_user="alice"};
    auto selected=[&](auto const& value,std::uint16_t type=28) {
        return ::policy::select_dns_action(copied,"_svc.example.test",type,9,false,value);
    };
    if (selected(input).server!=1 || selected(input,1).server!=9 || selected(::policy::DnsContext{}).server!=9) return 29;
    auto requirements=::policy::dns_context_requirements(copied);
    if (!requirements.source || !requirements.auth_user) return 30;
    auto changed_context=input; changed_context.auth_user.reset();
    if (selected(changed_context).server!=9) return 31;
    changed_context=input; changed_context.inbound="other";
    if (selected(changed_context).server!=9) return 32;
    changed_context=input; changed_context.source_port=2001;
    if (selected(changed_context).server!=9) return 33;
    changed_context=input; changed_context.network=::rules::Network::tcp; changed_context.source_ip_bytes=private_source;
    if (selected(changed_context).server!=9 || !selected(changed_context).disable_cache) return 34;
    changed_context=input; changed_context.auth_user="bob"; changed_context.source_port=443;
    if (selected(changed_context).action!=::policy::DnsAction::reject) return 35;
    std::array<std::uint8_t,16> mapped{};
    mapped[10]=255; mapped[11]=255; std::ranges::copy(source,mapped.begin()+12);
    changed_context=input; changed_context.source_ip_bytes=mapped;
    if (selected(changed_context).server!=1) return 38;
    for (auto invalid:{R"(rule network="sctp" to="a";)", R"(rule network=1 to="a";)",
        R"(rule source-ip-cidr="bad" to="a";)", R"(rule source-ip-is-private=#false to="a";)",
        R"(rule source-ip-is-private="true" to="a";)", R"(rule source-port=0 to="a";)",
        R"(rule source-port="443" to="a";)", R"(rule source-port=65536 to="a";)",
        R"(rule source-port-range="2000-1000" to="a";)", R"(rule inbound="" to="a";)",
        R"(rule auth-user=#null to="a";)", R"kdl(rule auth-user=(tag)"alice" to="a";)kdl"})
        if (parse(invalid)) return 36;
    bad=copied[0]; bad.context[0].type="domain";
    if (::policy::normalize_dns_rule(bad,2)) return 37;

    // Inversion applies to the whole conjunction; unknown metadata remains
    // unknown, while a known false conjunct makes the conjunction false.
    auto inverted=parse(R"(rule domain-suffix="allowed.test" query-type=1 auth-user="alice" invert=#true action="reject";
rule action="route-options" disable-cache=#true;
rule action="route" to="b";)");
    if (!inverted || !inverted->dns->rules[0].invert) return 41;
    auto inv=[&](std::string_view name,std::uint16_t type,std::optional<std::string_view> user) {
        return ::policy::select_dns_action(inverted->dns->rules,name,type,0,false,{.auth_user=user});
    };
    if (inv("a.allowed.test",1,"alice")!=::policy::DnsDecision{::policy::DnsAction::route,1,true} ||
        inv("a.allowed.test",1,"bob").action!=::policy::DnsAction::reject ||
        inv("a.allowed.test",1,std::nullopt)!=::policy::DnsDecision{::policy::DnsAction::route,1,true} ||
        inv("outside.test",1,std::nullopt).action!=::policy::DnsAction::reject ||
        inv("a.allowed.test",28,std::nullopt).action!=::policy::DnsAction::reject) return 42;
    auto copy=inverted->dns->rules;
    if (::policy::select_dns_action(copy,"a.allowed.test",1,0,false,{.auth_user="bob"}).action!=::policy::DnsAction::reject) return 43;
    for (auto invalid:{R"(rule action="reject" invert=1;)",R"(rule action="reject" invert="true";)",R"(rule action="reject" invert=#null;)"})
        if (parse(invalid)) return 44;
    auto all_inverted=parse(R"(rule action="reject" invert=#true;
rule action="route" to="a";)");
    if (!all_inverted || ::policy::select_dns_action(all_inverted->dns->rules,"a.test",1,1).server!=0) return 45;

    auto sets=parse(R"(rule rule-set="q" invert=#true action="reject";)",
        R"(rulesets { q path="q.srs" format="srs"; };)");
    if (!sets || sets->dns->rule_files.size()!=1 || !sets->dns->rules[0].has_rule_set || sets->dns->rules[0].match_all) return 70;
    auto set_rule=sets->dns->rules[0];
    if (::policy::normalize_dns_rule(set_rule,2)) return 71;
    ::rules::RuleSet set{{{"and","",{{"domain-suffix","test",{}},{"query-type","1",{}},{"source-ip-cidr","192.0.2.0/24",{}}}}}};
    if (!::policy::bind_dns_rule_set(set_rule,std::move(set)) || !::policy::normalize_dns_rule(set_rule,2)) return 72;
    auto set_requirements=::policy::dns_context_requirements(std::span(&set_rule,1));
    if (!set_requirements.source || set_requirements.auth_user || !set_rule.uses_query_type()) return 73;
    using Truth=::rules::Matcher::Truth;
    auto matched=::policy::dns_question_truth(set_rule,"a.test",1,{.source_ip_bytes=source});
    auto unknown=::policy::dns_question_truth(set_rule,"a.test",1,{});
    auto other=::policy::dns_question_truth(set_rule,"a.test",28,{});
    if (!matched || *matched!=Truth::yes || !unknown || *unknown!=Truth::unknown || !other || *other!=Truth::no ||
        ::policy::dns_rule_matches(set_rule,"a.test",1,{}) || !::policy::dns_rule_matches(set_rule,"a.test",28,{})) return 74;
    auto invalid_set=set_rule;
    if (::policy::bind_dns_rule_set(invalid_set,{{{"ip-cidr","192.0.2.0/24",{}}}})) return 75;
    if (::policy::bind_dns_rule_set(invalid_set,{}) ||
        ::policy::bind_dns_rule_set(invalid_set,{{{"unsupported","invalid",{}}}})) return 77;
    if (parse(R"(rule rule-set="q" ip-cidr-match-source=#true to="a";)",R"(rulesets { q path="q.kdl" format="kdl"; };)") ||
        parse(R"(rule rule-set="missing" to="a";)",R"(rulesets { q path="q.srs" format="srs"; };)") ||
        parse(R"(rule action="reject";)",R"(rulesets { q path="q.srs" format="srs"; };)") ) return 76;
    auto directions=parse(R"(rule rule-set="q" ip-cidr-match-source=#true to="a";
rule rule-set="q" to="b";
rule rule-set="q" ip-cidr-match-source=#true to="b";)",R"(rulesets { q path="q.srs" format="srs"; };)");
    if (!directions || !directions->dns || directions->dns->rule_files.size()!=2) return 78;
    auto const& files=directions->dns->rule_files;
    if (!files[0].file.ip_cidr_match_source || files[1].file.ip_cidr_match_source ||
        files[0].rules!=std::vector<std::size_t>{0,2} || files[1].rules!=std::vector<std::size_t>{1}) return 79;

    dns::detail::AddressAnswers<true> combined;
    if (!combined.add(answer("canonical.test",65,60)) || !combined.add(answer("canonical.test",64,12))) return 6;
    auto full=combined.finish();
    if (!full || full->addresses.size()!=129 || full->canonical_name!="canonical.test" ||
        full->chain!=std::vector<std::string>{"canonical.test"} || full->ttl!=12) return 7;
    auto conflict=[](auto first,auto second,Error error) {
        dns::detail::AddressAnswers<false> sequence;
        if (!sequence.add(std::move(first))) return false;
        auto result=sequence.add(std::move(second));
        return !result && result.error()==error;
    };
    using Result=std::expected<dns::AddressAnswer,Error>;
    if (!conflict(Result(answer("a.test")),Result(answer("b.test")),Error::protocol) ||
        !conflict(Result(answer("a.test")),Result(std::unexpected(Error::name_not_found)),Error::protocol) ||
        !conflict(Result(std::unexpected(Error::no_data)),Result(std::unexpected(Error::name_not_found)),Error::protocol) ||
        !conflict(Result(answer("a.test")),Result(std::unexpected(Error::policy_rejected)),Error::policy_rejected) ||
        !conflict(Result(answer("a.test")),Result(std::unexpected(Error::canceled)),Error::canceled)) return 8;
    for (auto error:{Error::timeout,Error::transport,Error::server_failure,Error::refused}) {
        dns::detail::AddressAnswers<false> first,last,both;
        if (!first.add(std::unexpected(error)) || !first.add(answer("a.test")) || !first.finish() ||
            !last.add(answer("a.test")) || !last.add(std::unexpected(error)) || !last.finish()) return 80;
        if (!both.add(std::unexpected(error)) || !both.add(std::unexpected(Error::timeout))) return 81;
        auto result=both.finish();
        if (result || result.error()!=error) return 82;
    }
    dns::detail::AddressAnswers<false> partial,empty,missing;
    if (!partial.add(std::unexpected(Error::no_data)) || !partial.add(answer("a.test")) || !partial.finish() ||
        !empty.add(std::unexpected(Error::no_data)) || empty.finish() || empty.finish().error()!=Error::no_data) return 9;
    auto nxdomain=missing.add(std::unexpected(Error::name_not_found));
    if (nxdomain || nxdomain.error()!=Error::name_not_found) return 10;
    std::println("DNS question conditions, continued options, route/reject actions and answer consistency passed");
}
