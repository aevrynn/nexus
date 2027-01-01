#include "../include/nexus/protocol_quic_profile.h"
import std;
import http.header;
import plugin.hysteria2.wire;
import plugin.hysteria2.auth;
namespace h = hy2_plugin;
using Field = http::HeaderField;

auto parse(std::span<Field const> source, bool inbound) -> std::optional<h::Claim> {
    std::vector<nx_h3_field> fields;
    for (auto const& field : source) fields.push_back(h::field(field.name, field.value));
    return h::read_headers(fields, inbound);
}
auto client(std::span<Field const> source) { return parse(source, true); }
auto request() -> std::vector<Field> {
    return {{":method","POST"},{":scheme","https"},{":authority","hysteria"},{":path","/auth"},
        {"hysteria-auth","secret"},{"hysteria-cc-rx","0"},{"hysteria-padding","x"},{"unknown","opaque"}};
}

auto main() -> int {
    auto fields = request();
    auto claim = client(fields);
    if (!claim || claim->secret != "secret" || claim->receive) return 1;
    std::string password(4096, 'p');
    for (auto rate : std::array<std::uint64_t,3>{0,1,UINT64_MAX}) {
        auto decimal = std::to_string(rate);
        fields[4].value = password;
        fields[5].value = decimal;
        auto parsed = client(fields);
        if (!parsed || parsed->secret.data() != password.data() || parsed->receive != rate) return 3;
        for (bool automatic : {false, true}) for (bool udp : {false, true}) {
            Field response[]{{":status","233"},{"hysteria-udp",udp ? "true" : "false"},
                             {"hysteria-cc-rx",automatic ? std::string_view{"auto"} : std::string_view(decimal)}};
            auto result = parse(response,false);
            if (!result || result->datagrams != udp || result->automatic != automatic ||
                result->receive != (automatic ? 0 : rate)) return 5;
        }
    }
    fields[5].value = "0";
    password.push_back('x');
    fields[4].value = password;
    if (client(fields)) return 2;
    for (auto field:std::vector<Field>{{"hysteria-auth","other"},{":path","/auth"},{"hysteria-cc-rx","1"},{"hysteria-padding","x"}}) {
        auto bad=request(); bad.push_back(field); if (client(bad)) return 6;
    }
    for (auto name:{":host",":status","Hysteria-Auth","bad name","",":protocol"}) {
        auto bad=request(); bad[2].name=name; if (client(bad)) return 7;
    }
    for (auto rate:{"","auto","-1","+1","1 "," 1","1\t","18446744073709551616","1.5"}) {
        auto bad=request(); bad[5].value=rate; if (client(bad)) return 8;
    }
    for (auto value:{std::string_view{"a\r\nx"},std::string_view{"a\0x",3},std::string_view{"a\x7f",2}}) {
        auto bad=request(); bad[4].value=value;
        if (client(bad)) return 9;
    }
    for (auto forbidden:{"connection","transfer-encoding","upgrade","keep-alive","proxy-connection","te"}) {
        auto bad=request(); bad.push_back({forbidden,"x"}); if (client(bad)) return 10;
    }
    auto host=request(); host.erase(host.begin()+2); host.push_back({"host","hysteria"});
    if (!client(host)) return 11;
    host.push_back({":authority","hysteria"}); if (client(host)) return 12;
    auto ordinary=request(); ordinary[1].value="http";
    auto cover=client(ordinary); if (cover) return 13;
    auto duplicate=request(); duplicate.push_back({"host","other"});
    if (client(duplicate)) return 14;
    auto bytes=request(); std::string large(16384,'x'); bytes.push_back({"ignored",large});
    if (client(bytes)) return 15;
    auto count=request(); while (count.size()<=64) count.push_back({"ignored",""});
    if (client(count)) return 16;
    Field raw[]{{":status","233"},{"hysteria-udp","true"},{"hysteria-cc-rx","1"}};
    for (auto status : {"200","401","503"}) {
        raw[0].value = status;
        if (parse(raw,false)) return 17;
    }
    raw[0].value = "233";
    for (auto value : {"1","TRUE","false ",""}) { raw[1].value = value; if (parse(raw,false)) return 18; }
    raw[1].value = "true";
    for (auto value : {"-1","+1","AUTO","18446744073709551616",""}) {
        raw[2].value = value;
        if (parse(raw,false)) return 19;
    }
    if (h::server_rate(2000000,3000000,false,0) != 0 ||
        h::server_rate(2000000,3000000,false,1000000) != 1000000 ||
        h::server_rate(2000000,3000000,false,4000000) != 2000000) return 20;
    if (h::client_rate(2000000,{.automatic=true}) != 0 || h::client_rate(2000000,{}) != 2000000 ||
        h::client_rate(2000000,{.receive=1000000}) != 1000000) return 21;
    if (h::server_rate(0,3000000,false,1000000) != 1000000 || h::client_rate(0,{.receive=1000000})) return 22;
    if (h::server_rate(0,3000000,true,0) || h::server_rate(0,3000000,true,1000000) != 1000000) return 23;
    if (h::server_rate(500000,3000000,true,1000000) != 500000) return 24;
    if (h::server_rate(500000,0,true,0) != 0 || h::server_rate(500000,0,true,1000000) != 0) return 25;
    std::println("Hy2 bounded HTTP3 auth fields, lowercase/pseudo rules, credential views, 233 and rate semantics passed");
}
