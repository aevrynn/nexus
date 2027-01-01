import std;
import config;
import config.kdl_common;
import glaze;
#include "endpoint_options.hpp"

auto parse(std::string_view fields,bool inbound=false) {
    auto config=std::format(R"(
inbounds {{ socks5 "s" {{listen host="127.0.0.1" port=1080;authentication "none";}} }}
outbounds {{
outbound "direct" type="direct"
outbound "v" type="vless" {{server host="127.0.0.1" port=443; authentication {{uuid-file "/tmp/u";}}; tls {{server-name "localhost";ca-file "/tmp/c";verify #true;}}; {} }}
}}
routing {{final "v";}}
)",fields);
    if (inbound) config=std::format(R"(
inbounds {{ inbound "v" type="vless" {{listen host="127.0.0.1" port=1080;authentication {{user "u" uuid-file="/tmp/u";}};tls {{certificate-file "/tmp/c";private-key-file "/tmp/k";}};{} }} }}
outbounds {{ outbound "direct" type="direct"; }}
routing {{final "direct";}}
)",fields);
    return config::parse_kdl(config);
}
auto main() -> int {
    auto out=parse(R"(bind-interface "lo"; inet4-bind-address "127.0.0.2"; tcp-keepalive #false; transport "grpc" {service-name "nexus.Service"; authority "localhost"; response-policy "sing-box-lite"; input-window 4096; message-bytes 2052; hunk-bytes 2048; output-bytes 8192; output-messages 4; library-bytes 1048576; max-sessions 2; max-concurrent-streams 512;};)");
    if (!out || out->tcp_proxy_outbounds.size()!=1 || !out->tcp_proxy_outbounds.front().config.grpc) {
        if (!out) std::println("{}",out.error());
        return 1;
    }
    auto const& options=out->tcp_proxy_outbounds.front().config.tcp_options;
    if (options.binding.interface_name()!="lo" || !options.binding.inet4_bind_address || (*options.binding.inet4_bind_address)[3]!=2 || options.keepalive!=false) return 4;
    auto const& g=*out->tcp_proxy_outbounds.front().config.grpc;
    if (g.service_name!="nexus.Service" || g.authority!="localhost" || g.max_sessions!=2 || g.max_concurrent_streams!=512 ||
        g.effective_max_concurrent_streams(true)!=512 || g.hunk_bytes!=2048 ||
        g.response_policy!=config::GrpcTransport::ResponsePolicy::sing_box_lite) return 2;
    auto unbounded_out=parse(R"(transport "grpc" {max-sessions 0; max-concurrent-streams 0;};)");
    if (!unbounded_out || !unbounded_out->tcp_proxy_outbounds.front().config.grpc) return 12;
    auto const& ug=*unbounded_out->tcp_proxy_outbounds.front().config.grpc;
    if (ug.max_sessions!=0 || ug.max_concurrent_streams!=0 || ug.effective_max_concurrent_streams(true)!=0) return 13;
    auto high_out=parse(R"(transport "grpc" {max-sessions 1024;};)");
    if (!high_out || high_out->tcp_proxy_outbounds.front().config.grpc->max_sessions!=1024 ||
        high_out->tcp_proxy_outbounds.front().config.grpc->max_concurrent_streams.has_value() ||
        high_out->tcp_proxy_outbounds.front().config.grpc->effective_max_concurrent_streams(true)!=0) return 14;
    for (auto flag:{"#true","#false"}) {
        auto fast=parse(std::string("tcp-fast-open ")+flag+"; transport \"grpc\";");
        if (!fast || !fast->tcp_proxy_outbounds.front().config.grpc ||
            fast->tcp_proxy_outbounds.front().config.tcp_options.tcp_fast_open!=(std::string_view(flag)=="#true")) return 7;
        auto plain=parse(std::string("tcp-fast-open ")+flag+";");
        if (!plain || plain->tcp_proxy_outbounds.front().config.tcp_options.tcp_fast_open!=(std::string_view(flag)=="#true")) return 7;
    }
    for (auto bad:{"tcp-fast-open 1; transport \"grpc\";",
                   "tcp-fast-open #true; tcp-fast-open #false; transport \"grpc\";",
                   "tcp-fast-open #true; detour \"direct\"; transport \"grpc\";"}) if (parse(bad)) return 8;
    for (auto bad:{R"(transport "grpc" {authority "x"; authority "x";};)",R"(transport "grpc" {service-name "a/b";};)",
        R"(transport "grpc" {response-policy "auto";};)",R"(transport "grpc" {hunk-bytes 0;};)",R"(transport "grpc" {hunk-bytes -1;};)",
        R"(transport "grpc" {max-sessions -1;};)",R"(transport "grpc" {max-concurrent-streams -1;};)",
        R"(transport "grpc" {max-concurrent-streams #true;};)",R"(transport "grpc" {library-bytes #true;};)",
        R"(transport "grpc" {input-window 1024;};)",R"(transport "grpc" {authority "a/b";};)",
        R"(transport "grpc"; transport "httpupgrade" {path "/";};)",
        R"(transport "grpc" {unknown 1;};)",R"cfg(transport "grpc" {authority (x)"x";};)cfg"}) {
        if (parse(bad)) {std::println("accepted {}",bad);return 3;}
    }
    auto incoming=parse(R"(transport "grpc" {service-name "nexus.Service";authority "localhost";idle-timeout-ms 15000;ping-timeout-ms 5000;permit-without-stream #true;max-concurrent-streams 0;};)",true);
    if (!incoming || incoming->inbounds.empty() || !incoming->inbounds.front().admission || !incoming->inbounds.front().admission->grpc) return 5;
    auto const& ig=*incoming->inbounds.front().admission->grpc;
    if (ig.idle_timeout_ms!=15000 || ig.ping_timeout_ms!=5000 || !ig.permit_without_stream || ig.max_concurrent_streams!=0 ||
        ig.effective_max_concurrent_streams(false)!=0) return 9;
    auto incoming_default=parse(R"(transport "grpc" {authority "localhost";};)",true);
    if (!incoming_default || incoming_default->inbounds.front().admission->grpc->max_concurrent_streams.has_value() ||
        incoming_default->inbounds.front().admission->grpc->effective_max_concurrent_streams(false)!=0) return 15;
    auto out_ka=parse(R"(transport "grpc" {service-name "nexus.Service";authority "localhost";idle-timeout-ms 30000;ping-timeout-ms 10000;permit-without-stream #false;input-window 4096;message-bytes 2052;hunk-bytes 2048;output-bytes 8192;output-messages 4;library-bytes 1048576;max-sessions 2;};)");
    if (!out_ka || !out_ka->tcp_proxy_outbounds.front().config.grpc) return 10;
    auto const& og=*out_ka->tcp_proxy_outbounds.front().config.grpc;
    if (og.idle_timeout_ms!=30000 || og.ping_timeout_ms!=10000 || og.permit_without_stream) return 11;
    for (auto bad:{R"(transport "grpc";)",R"(transport "grpc" {authority "localhost";response-policy "standard";};)",
        R"(transport "grpc" {authority "localhost";max-sessions 1;};)",R"(transport "grpc" {authority "localhost";};transport "httpupgrade";)",
        R"(transport "grpc" {authority "localhost";idle-timeout-ms -1;};)",
        R"(transport "grpc" {authority "localhost";ping-timeout-ms 3600001;};)",
        R"(transport "grpc" {authority "localhost";permit-without-stream 1;};)",
        R"(transport "grpc" {authority "localhost";max-concurrent-streams -1;};)"}) if (parse(bad,true)) return 6;
    // The carrier belongs to the host. The flow must survive projection so
    // the VLESS binding can enforce its TLS requirements.
    auto dial=parse(R"(flow "xtls-rprx-vision"; transport "grpc";)");
    auto listen=parse(R"(flow "xtls-rprx-vision"; transport "grpc" {authority "localhost";};)",true);
    if (!dial || dial->tcp_proxy_outbounds.size()!=1 || !listen || listen->inbounds.size()!=1) return 16;
    auto const& client=dial->tcp_proxy_outbounds.front().config;
    auto const& server=listen->inbounds.front();
    if (!client.grpc || !server.admission || !server.admission->grpc ||
        server.admission->grpc->authority!="localhost") return 17;
    for (auto const* spec : {&client.plugin, &server.plugin}) {
        if (!*spec || (*spec)->library!="builtin:vless") return 18;
        endpoint_options::Profile fields(**spec);
        auto files = fields.block.files();
        if (fields.nodes.size()!=2 || !fields.find("authentication") || fields.text("flow")!="xtls-rprx-vision" ||
            files.size()!=1 || files.front()!="/tmp/u") return 18;
    }
    std::println("gRPC configuration, dial options, limits, transport conflicts and plugin option projection passed");
}
