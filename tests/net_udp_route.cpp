import std;
import net.udp_route;
import net.udp_authorization;
import rules;

namespace n=net;
namespace r = ::rules;
int main() {
    r::RuleSet blocked{{{"ip-cidr","192.0.2.0/24"}}};
    r::RuleSet named{{{"domain-suffix","ok.test"}}};
    auto policy=r::RouteProgram::compile_policy(std::array{r::ProgramRule{blocked,{r::ProgramActionKind::route,1}},r::ProgramRule{named,{r::ProgramActionKind::route,0}}},2,3);
    auto direct=r::RouteProgram::compile_policy(std::span<r::ProgramRule const>{},0,3);
    if (!policy || !direct) return 1;
    std::array<std::uint8_t,7> host{'o','k','.','t','e','s','t'};
    n::UdpTarget domain{n::UdpTargetKind::domain,host,53};
    n::UdpEndpoint allowed{4,{127,0,0,1},53},denied{4,{192,0,2,1},53};
    auto chosen=n::udp_select(*policy,domain,allowed);
    if (!chosen || chosen->target!=allowed || chosen->outbound!=0 ||
        n::udp_select(*policy,domain,denied).error()!=n::UdpRouteError::blocked) return 2;
    auto wrong=allowed; wrong.port=54;
    if (n::udp_route(*direct,domain,wrong).error()!=n::UdpRouteError::invalid_target) return 3;
    n::UdpEndpoint mapped{6,{0,0,0,0,0,0,0,0,0,0,255,255,192,0,2,1},53};
    n::UdpTarget literal{n::UdpTargetKind::ipv6,mapped.address,53};
    auto normalized=n::udp_route(*direct,literal,mapped);
    if (!normalized || *normalized!=denied || n::udp_route(*policy,literal,mapped).error()!=n::UdpRouteError::blocked) return 4;
    literal.address=std::span{mapped.address}.first(3);
    if (n::udp_preflight(*direct,literal).error()!=n::UdpRouteError::invalid_target) return 5;
    auto selected=n::udp_validate_candidate(domain,allowed);
    if(!selected || *selected!=allowed || n::udp_validate_candidate(domain,wrong) ||
        n::udp_validate_candidate(literal,mapped)) return 13;
    literal.address=mapped.address;
    auto mapped_selected=n::udp_validate_candidate(literal,mapped);
    if(!mapped_selected || *mapped_selected!=denied) return 14;
    auto mapped_zero=mapped;
    std::ranges::fill(std::span(mapped_zero.address).last<4>(),0);
    auto dirty_v4=allowed; dirty_v4.address.back()=1;
    if (n::udp_validate_candidate(domain,mapped_zero) || n::udp_validate_candidate(domain,dirty_v4) ||
        n::udp_validate_candidate(literal,denied)!=denied) return 22;
    auto different_literal=allowed;different_literal.address[3]=2;
    n::UdpTarget fixed{n::UdpTargetKind::ipv4,std::span(allowed.address).first(4),allowed.port};
    if(n::udp_validate_candidate(fixed,different_literal) || !n::udp_validate_candidate(fixed,allowed))return 15;
    r::RuleSet source{{{"and","",{{"source-ip-cidr","192.0.2.0/24",{}},{"source-port","5000",{}}}}},2};
    auto source_policy=r::RouteProgram::compile_policy(std::array{r::ProgramRule{source,{r::ProgramActionKind::route,1}}},0,2,r::SourceMetadata::provided);
    n::UdpEndpoint sender{4,{192,0,2,4},5000};
    if (!source_policy || n::udp_select_preflight(*source_policy,domain,&sender).error()!=n::UdpRouteError::blocked ||
        n::udp_select(*source_policy,domain,allowed,&sender).error()!=n::UdpRouteError::blocked) return 9;
    sender.port=5001;
    auto different=n::udp_select_preflight(*source_policy,domain,&sender);
    if (!different || !*different || **different!=0 || !n::udp_select(*source_policy,domain,allowed,&sender)) return 10;
    auto unknown=n::udp_select_preflight(*source_policy,domain);
    if (!unknown || *unknown) return 11;
    sender.family=3;
    if (n::udp_select(*source_policy,domain,allowed,&sender).error()!=n::UdpRouteError::invalid_target) return 12;
    n::UdpAuthorization auth;
    auto token=auth.begin(allowed);
    if (!token || auth.classify(allowed)!=n::UdpReplyAuthorization::pending || auth.accepts(allowed) ||
        auth.begin(denied).error()!=n::UdpAuthorizationError::busy || !auth.finish(*token,false) || auth.accepts(allowed)) return 6;
    token=auth.begin(allowed);
    if (!token || !auth.finish(*token,true) || !auth.accepts(allowed)) return 7;
    auth.close();
    if (auth.accepts(allowed) || auth.begin(allowed).error()!=n::UdpAuthorizationError::closed) return 8;
    // Regression (HIGH #2): negated-domain block rule MUST block numeric IPv4/IPv6 UDP targets
    // while still allowing matching domains.
    r::RuleSet not_ok{{{"not","",{{"domain-suffix","ok.test",{}}}}},2};
    auto neg_policy=r::RouteProgram::compile_policy(std::array{r::ProgramRule{not_ok,{r::ProgramActionKind::route,1}}},0,2);
    if (!neg_policy) return 16;
    n::UdpTarget num_v4{n::UdpTargetKind::ipv4,std::span(allowed.address).first(4),53};
    n::UdpEndpoint v6_ep{6,{0x20,0x01,0x0d,0xb8,0,0,0,0,0,0,0,0,0,0,0,2},53};
    n::UdpTarget num_v6{n::UdpTargetKind::ipv6,v6_ep.address,53};
    if (n::udp_select(*neg_policy,num_v4,allowed).error()!=n::UdpRouteError::blocked ||
        n::udp_select(*neg_policy,num_v6,v6_ep).error()!=n::UdpRouteError::blocked ||
        !n::udp_select(*neg_policy,domain,allowed)) return 17;
    // Regression (P2-M1): IPv6 load-balance distribution hashes canonical RFC 5952 compressed form
    // (matching udp_ordered / corosio::ipv6_address::to_string).
    auto lb_policy=r::RouteProgram::compile_policy(std::span<r::ProgramRule const>{},8,9);
    if (!lb_policy) return 18;
    auto dist=std::make_shared<r::OutboundDistribution>();
    dist->physical_count=8;
    dist->groups={{2,3,4,5,6,7}};
    lb_policy->set_distribution(dist);
    auto v6_sel=n::udp_select(*lb_policy,num_v6,v6_ep);
    if (!v6_sel || v6_sel->outbound!=dist->choose(8,"2001:db8::2")) return 19;
    n::UdpEndpoint v6_alt{6,{0x20,0x01,0x0d,0xb8,0,0,0,1,0,0,0,0,0,0,0,1},443};
    n::UdpTarget num_v6_alt{n::UdpTargetKind::ipv6,v6_alt.address,443};
    auto v6_alt_sel=n::udp_select(*lb_policy,num_v6_alt,v6_alt);
    if (!v6_alt_sel || v6_alt_sel->outbound!=dist->choose(8,"2001:db8:0:1::1")) return 20;
    n::UdpTarget mapped_t{n::UdpTargetKind::ipv6,mapped.address,53};
    auto mixed_sel=n::udp_select(*lb_policy,mapped_t,denied);
    if (!mixed_sel || mixed_sel->target!=denied || mixed_sel->outbound!=dist->choose(8,"::ffff:192.0.2.1")) return 23;
    auto mapped_sel=n::udp_select(*lb_policy,mapped_t,mapped);
    if (!mapped_sel || mapped_sel->outbound!=dist->choose(8,"::ffff:192.0.2.1")) return 21;
}
