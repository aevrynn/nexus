// Public sing-box import API, including endpoint selection and rejection paths.
import std;
import provider;
import provider.workspace_compose;
import config;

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
    provider::ConvertOptions opts{.format = fmt};
    auto builtins = provider::convert_config_to_kdl(
        R"({"outbounds":[{"type":"direct","tag":"d"},{"type":"block","tag":"deny"}],"route":{"final":"deny"}})", opts);
    if (!builtins || !builtins->first.contains("- action=\"reject\"") || !config::parse_kdl(builtins->first)) return 11;
    auto first = provider::convert_config_to_kdl(
        R"({"outbounds":[{"type":"block","tag":"stop"},{"type":"direct","tag":"d"}]})", opts);
    if (!first || !first->first.contains("- action=\"reject\"") || !config::parse_kdl(first->first)) return 12;
    constexpr auto selection = R"({"outbounds":[{"type":"socks","tag":"a","server":"198.51.100.1","server_port":1080},
        {"type":"socks","tag":"b","server":"198.51.100.2","server_port":1080}]})";
    auto implicit = provider::convert_config_to_kdl(selection, opts);
    if (!implicit || !implicit->first.contains("final \"a\"") || !config::parse_kdl(implicit->first)) return 13;
    opts.filter.exclude_regexes = {"^a$"};
    if (provider::convert_config_to_kdl(selection, opts)) return 14;
    if (provider::convert_config_to_kdl(
        R"({"outbounds":[{"type":"unsupported","tag":"bad"},{"type":"direct","tag":"d"},{"type":"socks","tag":"b","server":"198.51.100.2","server_port":1080}]})", opts)) return 15;
    if (!provider::parse_subscription(R"({"dns":{"rules":[{"ip_match_ptr":true,"ip_cidr":"192.0.2.0/24"}]}})",fmt)) return 16;
    if (provider::parse_subscription(R"({"dns":{"rules":[{"ip_match_ptr":true,"match_response":true}]}})",fmt) ||
        provider::parse_subscription(R"({"dns":{"rules":[{"ip_match_ptr":true,"rule_set_ip_cidr_match_source":true}]}})",fmt)) return 17;
    constexpr auto dns = R"({
        "dns":{"servers":[{"type":"local","tag":"cloud dns"},{"type":"udp","server":"192.0.2.1","tag":"cloud-dns"}],
               "final":"cloud-dns"},
        "route":{"default_domain_resolver":{"server":"cloud dns"}},
        "outbounds":[{"type":"socks","tag":"x","server":"proxy.test","server_port":1080},
                     {"type":"socks","tag":"y","server":"another.test","server_port":1080,"domain_resolver":"cloud-dns"}]
    })";
    auto parsed = provider::parse_subscription(dns, fmt);
    if (!parsed || parsed->dns_final != "cloud-dns" || parsed->default_domain_resolver != "cloud-dns-2" ||
        parsed->proxies.size() != 2 || parsed->proxies.back().domain_resolver != "cloud-dns") return 18;
    auto converted = provider::convert_config_to_kdl(dns, provider::ConvertOptions{.format = fmt});
    if (!converted || !converted->first.contains("default \"cloud-dns-2\"") ||
        !converted->first.contains("final \"cloud-dns\"") || !config::parse_kdl(converted->first)) return 19;
    for (auto [before, after] : std::initializer_list<std::pair<std::string_view, std::string_view>>{
        {R"("final":"cloud-dns")", R"("final":"cloud.dns")"},
        {R"("server":"cloud dns")", R"("server":"cloud/dns")"},
        {R"("tag":"cloud dns")", R"("tag":"cloud-dns")"},
        {R"("default_domain_resolver":{"server":"cloud dns"})", ""},
        {R"("domain_resolver":"cloud-dns")", R"("domain_resolver":"cloud.dns")"}}) {
        std::string input(dns);
        input.replace(input.find(before), before.size(), after);
        if (provider::parse_subscription(input, fmt)) return 20;
    }
    constexpr auto numbered = R"({"dns":{"servers":[{"type":"local"},{"type":"udp","server":"192.0.2.1"}],"final":"1"},
        "outbounds":[{"type":"socks","tag":"x","server":"proxy.test","server_port":1080,"domain_resolver":"0"}]})";
    auto indexed = provider::parse_subscription(numbered, fmt);
    if (!indexed || indexed->dns_final != "1" || indexed->proxies.empty() || indexed->proxies.front().domain_resolver != "0") return 21;
    constexpr auto missing_bootstrap = R"({"dns":{"servers":[{"type":"https","tag":"a","server":"dns.test"}]},
        "outbounds":[{"type":"direct"}]})";
    if (provider::convert_config_to_kdl(missing_bootstrap, provider::ConvertOptions{.format = fmt})) return 22;
    constexpr auto exits = R"({
        "endpoints":[{"type":"tailscale","tag":"ts","hostname":"shared"}],
        "outbounds":[{"type":"selector","tag":"pick","outbounds":[
            {"tag":"ts","exit_node":"paris"},{"tag":"ts","exit_node":"tokyo"},{"tag":"ts","exit_node":"paris"}],
            "default":{"tag":"ts","exit_node":"tokyo"}}],
        "route":{"rules":[{"domain":"east.test","outbound":{"tag":"ts","exit_node":"tokyo"}}],
                 "final":{"tag":"ts","exit_node":"paris"}}})";
    auto ts = provider::parse_subscription(exits, fmt);
    if (!ts || ts->proxies.size()!=1 || ts->tailscale_exits.size()!=2 || ts->groups.size()!=1 ||
        ts->groups.front().members.size()!=2 || ts->groups.front().selected!=ts->groups.front().members.back() ||
        ts->rules.size()!=1 || ts->rules.front().target!=ts->tailscale_exits.back().tag ||
        ts->default_outbound!=ts->tailscale_exits.front().tag) return 23;
    opts.filter.exclude_regexes.clear();
    auto kdl = provider::convert_config_to_kdl(exits, opts);
    if (!kdl || !kdl->first.contains("reference \"" + ts->tailscale_exits.front().tag + "\" endpoint=\"ts\" exit-node=\"paris\"") ||
        !kdl->first.contains("selected \"" + ts->tailscale_exits.back().tag + "\"") || !config::parse_kdl(kdl->first)) return 24;
    if (provider::convert_config_to_nodes_json(exits, opts)) return 25;
    opts.filter.exclude_regexes = {"^ts$"};
    if (provider::convert_config_to_kdl(exits, opts)) return 26;
    for (auto replacement : {R"("exit_node":"")", R"("exit_node":23)", R"("exit_node":"bad name")",
                             R"("exit_node":"paris","peer":"x")", R"("exit_node":"paris","unknown":true)"}) {
        std::string input(exits);
        constexpr std::string_view field = R"("exit_node":"paris")";
        input.replace(input.find(field), field.size(), replacement);
        if (provider::parse_subscription(input, fmt)) return 27;
    }
    if (provider::parse_subscription(R"({"outbounds":[{"type":"direct","tag":"ts"}],
        "route":{"final":{"tag":"ts","exit_node":"paris"}}})", fmt) ||
        provider::parse_subscription(R"({"endpoints":[{"type":"tailscale","tag":"ts"}],
        "outbounds":[{"type":"direct","tag":"ts[exit_node=paris]"}],
        "route":{"final":{"tag":"ts","exit_node":"paris"}}})", fmt)) return 28;
    auto refresh = [&](std::string_view ws, std::string_view payload) {
        return provider::refresh_workspace_subscription(ws, payload, {.subscription_id="sb", .format=fmt});
    };
    auto ws = refresh(R"({"schema_version":2,"subscriptions":[{"id":"sb","name":"SB","kind":"full_config"}]})", exits);
    if (!ws.ok || ws.added_nodes!=3) return 29;
    auto again = refresh(ws.workspace_json, exits);
    if (!again.ok || again.matched_nodes!=3 || again.added_nodes || again.removed_nodes) return 30;
    auto composed = provider::compose_workspace(again.workspace_json,
        R"({"schema_version":2,"platform":"desktop-linux","inbounds":[{"tag":"local","type":"mixed","listen":"127.0.0.1:7890"}]})");
    if (!composed.ok || !composed.kdl.contains("reference ") || !composed.kdl.contains("paris") ||
        !composed.kdl.contains("tokyo") || !config::parse_kdl(composed.kdl)) return 31;
    auto removed = refresh(again.workspace_json, R"({"endpoints":[{"type":"tailscale","tag":"ts","hostname":"shared"}],
        "route":{"final":{"tag":"ts","exit_node":"paris"}}})");
    if (!removed.ok || removed.matched_nodes!=2 || removed.removed_nodes!=1) return 32;
    opts.filter.exclude_regexes.clear();
    opts.filter.tag_prefix = "nx-";
    auto prefixed = provider::convert_config_to_kdl(exits, opts);
    if (!prefixed || !prefixed->first.contains(R"(endpoint="nx-ts" exit-node="paris")") ||
        !config::parse_kdl(prefixed->first)) return 33;
    if (provider::parse_subscription(R"({"endpoints":[{"type":"tailscale","tag":"ts","system_interface":true}],
        "route":{"final":{"tag":"ts","exit_node":"paris"}}})", fmt, true)) return 34;
    constexpr auto detours = R"({"endpoints":[{"type":"tailscale","tag":"ts"}],
        "outbounds":[{"type":"socks","tag":"a","server":"192.0.2.2","server_port":1080,
            "detour":{"tag":"ts","exit_node":"paris"}}],
        "dns":{"servers":[{"type":"udp","tag":"local","server":"192.0.2.1","detour":{"tag":"ts","exit_node":"paris"}}]},
        "http_clients":[{"tag":"web","detour":{"tag":"ts","exit_node":"paris"}}]})";
    auto nested = provider::parse_subscription(detours, fmt);
    if (!nested || nested->tailscale_exits.size()!=1 || nested->dns_servers.size()!=1 ||
        nested->http_clients.size()!=1 || nested->proxies.size()!=2 ||
        nested->dns_servers.front().detour!=nested->tailscale_exits.front().tag ||
        nested->http_clients.front().detour!=nested->tailscale_exits.front().tag ||
        nested->proxies.front().detour!=nested->tailscale_exits.front().tag) return 35;
    if (refresh(again.workspace_json, detours).ok) return 36;
    constexpr auto netbird = R"({
        "endpoints":[{"type":"netbird","tag":"office","hostname":"desktop","on_demand":true}],
        "dns":{"servers":[{"type":"netbird","tag":"office-dns","endpoint":"office"}],"final":"office-dns"},
        "route":{"final":"office"}})";
    auto imported = provider::convert_config_to_kdl(netbird, provider::ConvertOptions{.format = fmt});
    if (!imported || !imported->first.contains(R"(type="mesh" endpoint="office")") ||
        !imported->first.contains("on-demand #true") || !config::parse_kdl(imported->first)) return 37;
    auto unsupported = provider::parse_subscription(
        R"({"endpoints":[{"type":"netbird","tag":"office","wireguard_dialer":{"detour":"direct"}}]})", fmt);
    if (unsupported || !unsupported.error().contains("wireguard_dialer")) return 38;
    return 0;
}
