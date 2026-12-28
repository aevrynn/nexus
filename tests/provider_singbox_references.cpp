// Public sing-box import API, including endpoint selection and rejection paths.
import std;
import provider;

namespace {
    constexpr auto fmt = provider::ProviderFormat::singbox_json;
    constexpr auto document = R"({
        "endpoints":[{"type":"wireguard","tag":"wg","private_key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            "address":["10.0.0.2/32"],"peers":[
                {"tag":"main","address":"198.51.100.10","port":51820,"public_key":"BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB="},
                {"tag":"east","address":"198.51.100.11","port":51821,"public_key":"CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC=",
                 "reserved":[1,2,3],"persistent_keepalive_interval":15}]}],
        "outbounds":[{"type":"block","tag":"deny"},{"type":"selector","tag":"pick","outbounds":[
            "wg",{"tag":"wg","peer":"main"},{"tag":"wg","peer":"east"}],"default":{"tag":"wg","peer":"east"}}],
        "route":{"rules":[{"domain":"blocked.test","outbound":"deny"},
            {"domain":"east.test","outbound":{"tag":"wg","peer":"east"}}],"final":{"tag":"pick"}}})";
}

int main() {
    auto doc = provider::parse_subscription(document, fmt);
    if (!doc) { std::println(std::cerr, "{}", doc.error()); return 1; }
    if (!doc->warnings.empty() || doc->proxies.size()!=2 || doc->groups.size()!=1 || doc->rules.size()!=2) return 2;
    auto const& primary = doc->proxies.front();
    auto const& east = doc->proxies.back();
    if (primary.host!="198.51.100.10" || east.host!="198.51.100.11" || east.port!=51821 ||
        east.wg_keepalive_s!=15 || east.wg_reserved[2]!=3 || east.wg_peer_public_key==primary.wg_peer_public_key) return 3;
    auto const& group = doc->groups.front();
    if (group.members.size()!=2 || group.members.back()!=group.selected || group.selected!=east.display_name) return 4;
    if (!doc->rules.front().target_is_block || doc->rules.back().target!=east.tag || doc->default_outbound!="pick") return 5;
    auto blocked = provider::parse_subscription(R"({"outbounds":[{"type":"block","tag":"stop"}],"route":{"final":"stop"}})", fmt);
    if (!blocked || !blocked->default_outbound_is_block) return 6;

    for (auto [before, after] : std::initializer_list<std::pair<std::string_view, std::string_view>>{
        {R"("tag":"east")", R"("tag":"main")"}, {R"("peer":"east")", R"("peer":"missing")"},
        {R"("peer":"east")", R"("unknown":"east")"}, {R"("tag":"east")", R"("tag":"east","allowed_ips":[])"},
        {R"("tag":"east")", R"("tag":"east","allowed_ips":["0.0.0.0/0"])"},
        {R"("tag":"wg","private_key")", R"("tag":"wg","listen_port":51820,"private_key")"},
        {R"("type":"selector","tag":"pick")", R"("type":"selector","tag":"wg")"}}) {
        std::string input(document);
        input.replace(input.find(before), before.size(), after);
        if (provider::parse_subscription(input, fmt)) return 7;
    }
    if (provider::parse_subscription(R"({"dns":{"rules":[{"ip_accept_any":true}]}})",fmt)) return 8;
    if (!provider::parse_subscription(R"({"dns":{"rules":[{"ip_accept_any":true,"match_response":"answer"}]}})",fmt)) return 9;
    if (provider::parse_subscription(R"({"route":{"rule_set":[{"tag":"s","type":"remote","url":"https://rules.test/a.srs"}]}})", fmt)) return 10;
    return 0;
}
