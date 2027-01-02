import std;
import config;
import config.kdl_common;
import glaze;
#include "endpoint_options.hpp"

namespace {
    auto document(std::string_view incoming,std::string_view outgoing,std::string_view inbound_extra={},std::string_view outbound_extra={}) {
        return config::parse_kdl(std::format(R"(
inbounds {{ vless "edge-in" {{
 listen host="127.0.0.1" port=8443;
 authentication {{ user "alice" uuid-file="/tmp/uuid"; }}
 tls {{ certificate-file "/tmp/cert"; private-key-file "/tmp/key"; }}
 {} {}
}} }}
outbounds {{
outbound "direct" type="direct"
outbound "edge" type="vless" {{
 server host="remote.test" port=443;
 authentication {{ uuid-file "/tmp/uuid"; }}
 tls {{ server-name "remote.test"; ca-file "/tmp/ca"; verify #true; }}
 {} {}
}}
}}
routing {{ final "edge"; }}
)",incoming,inbound_extra,outgoing,outbound_extra));
    }
}
auto main() -> int {
    auto parsed=document(R"(transport "httpupgrade" { path "/nexus upgrade"; header "X-Response" "ready"; })",
        R"(transport "httpupgrade" { host "cover.example:443"; path "/nexus%20upgrade?x=1"; header "X-Request" "ready"; })");
    if (!parsed) { std::cerr<<parsed.error()<<'\n'; return 1; }
    if (parsed->inbounds.size()!=1 || !parsed->inbounds[0].admission || parsed->tcp_proxy_outbounds.size()!=1) return 1;
    auto const& input=parsed->inbounds[0].admission->transport;
    auto const& output=parsed->tcp_proxy_outbounds[0].config.transport;
    if (!input || !output || input->library != "module:httpupgrade" || output->library != input->library) return 2;
    endpoint_options::Fields in{input->options, input->options.nodes()}, out{output->options, output->options.nodes()};
    if (in.find("host") || in.text("path") != "/nexus upgrade" || in.count("header") != 1 ||
        in.text("header") != "X-Response" || out.text("host") != "cover.example:443" ||
        out.text("path") != "/nexus%20upgrade?x=1" || out.count("header") != 1 || out.text("header", 1) != "ready") return 2;
    auto defaults=document("transport \"httpupgrade\";","transport \"httpupgrade\";");
    if (!defaults || !defaults->tcp_proxy_outbounds[0].config.transport->options.nodes().empty() ||
        !defaults->inbounds[0].admission->transport->options.nodes().empty()) return 3;
    for (auto bad:{R"(transport "http-upgrade")",R"(transport "httpupgrade" unknown=1)",
        R"(transport "http-upgrade" library="relative.so";)",
        R"(transport "httpupgrade"; transport "httpupgrade";)"}) {
        if (document(bad,{}) || document({},bad)) { std::cerr<<"accepted invalid Upgrade field: "<<bad<<'\n'; return 4; }
    }
    auto with_flow=document(R"(transport "httpupgrade";)",R"(transport "httpupgrade";)",
                            R"(flow "xtls-rprx-vision";)",R"(flow "xtls-rprx-vision";)");
    if (!with_flow || with_flow->inbounds.size()!=1 || with_flow->tcp_proxy_outbounds.size()!=1) return 5;
    auto const& server=with_flow->inbounds.front();
    auto const& client=with_flow->tcp_proxy_outbounds.front().config;
    if (!server.admission || !server.admission->transport || !client.transport) return 5;
    for (auto const* spec : {&client.plugin, &server.plugin}) {
        if (!*spec || (*spec)->library!="module:vless") return 5;
        endpoint_options::Profile fields(**spec);
        auto files = fields.block.files();
        if (fields.nodes.size()!=2 || !fields.find("authentication") || fields.text("flow")!="xtls-rprx-vision" ||
            files.size()!=1 || files.front()!="/tmp/uuid") return 5;
    }
    auto ws_ed=document(
        R"(transport "websocket" { path "/ws"; max-early-data 2048; early-data-header-name "Sec-WebSocket-Protocol"; })",
        R"(transport "http-upgrade" library="module:websocket" { host "ws.example"; path "/ws?ed=4096"; })");
    if (!ws_ed) { std::cerr<<ws_ed.error()<<'\n'; return 7; }
    auto const& ws_in=ws_ed->inbounds[0].admission->transport;
    auto const& ws_out=ws_ed->tcp_proxy_outbounds[0].config.transport;
    if (!ws_in || !ws_out || ws_in->library != "module:websocket" || ws_out->library != ws_in->library) return 8;
    in = {ws_in->options, ws_in->options.nodes()};
    out = {ws_out->options, ws_out->options.nodes()};
    if (in.number("max-early-data") != 2048 || in.text("early-data-header-name") != "Sec-WebSocket-Protocol" ||
        out.text("path") != "/ws?ed=4096" || out.find("max-early-data")) return 8;
    std::println("HTTP upgrade module selection and structured option forwarding passed");
}
