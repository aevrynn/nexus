import std;
import config;
import config.kdl_common;
import relay.module_loader;
import relay.plugin_options;
import glaze;
#include "../include/nexus/protocol_http_record.h"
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
auto bind(config::HttpTunnelTransport const& transport, bool inbound = false)
    -> std::optional<nx_http_tunnel_plan> {
    auto module = relay::plugin_descriptor(transport.library, {}, NX_TRANSPORT);
    if (!module) return {};
    auto* api = nx_protocol_http_tunnel(*module);
    auto* codec = nx_protocol_http_record(*module);
    if (!nx_http_tunnel_valid(api) || !nx_http_record_valid(codec)) return {};
    relay::plugin::Options options;
    if (!options.assign(transport.options)) return {};
    nx_http_tunnel_bind input{.default_authority = {"localhost", 9}, .client = std::uint8_t(!inbound), .secure = 1};
    nx_http_tunnel_plan plan{};
    auto* profile = api->configure(options.get(), &input, &plan);
    if (!profile) return {};
    api->release(profile);
    return plan;
}

auto accepted(std::string_view input, bool inbound = false) -> bool {
    auto cfg = parse(input, inbound);
    if (!cfg) return false;
    if (inbound) {
        auto const& listener = cfg->inbounds.front().admission;
        return listener && listener->http_tunnel && bind(*listener->http_tunnel, true).has_value();
    }
    auto const& out = cfg->tcp_proxy_outbounds.front().config.http_tunnel;
    return out && bind(*out).has_value();
}

auto main() -> int {
    auto out=parse(R"(bind-interface "lo"; inet4-bind-address "127.0.0.2"; tcp-keepalive #false; transport "grpc" {service-name "nexus.Service"; authority "localhost"; response-policy "sing-box-lite"; input-window 4096; message-bytes 2052; hunk-bytes 2048; output-bytes 8192; library-bytes 1048576; max-sessions 2; max-concurrent-streams 512;};)");
    if (!out || out->tcp_proxy_outbounds.size()!=1 || !out->tcp_proxy_outbounds.front().config.http_tunnel) {
        if (!out) std::println("{}",out.error());
        return 1;
    }
    auto const& options=out->tcp_proxy_outbounds.front().config.tcp_options;
    if (options.binding.interface_name()!="lo" || !options.binding.inet4_bind_address || (*options.binding.inet4_bind_address)[3]!=2 || options.keepalive!=false) return 4;
    auto const& g = *out->tcp_proxy_outbounds.front().config.http_tunnel;
    auto plan = bind(g);
    if (g.library != "module:grpc" || !plan || plan->max_sessions != 2 || plan->max_concurrent_streams != 512 ||
        plan->payload_bytes != 2048 || !plan->response_flags) return 2;
    auto unbounded = parse(R"(transport "grpc" {max-sessions 0; max-concurrent-streams 0;};)");
    if (!unbounded || !unbounded->tcp_proxy_outbounds.front().config.http_tunnel) return 12;
    auto ug = bind(*unbounded->tcp_proxy_outbounds.front().config.http_tunnel);
    if (!ug || ug->max_sessions || ug->max_concurrent_streams) return 13;
    auto high = parse(R"(transport "grpc" {max-sessions 1024;};)");
    if (!high || !high->tcp_proxy_outbounds.front().config.http_tunnel) return 14;
    auto hg = bind(*high->tcp_proxy_outbounds.front().config.http_tunnel);
    if (!hg || hg->max_sessions != 1024 || hg->max_concurrent_streams) return 14;
    for (auto flag:{"#true","#false"}) {
        auto fast=parse(std::string("tcp-fast-open ")+flag+"; transport \"grpc\";");
        if (!fast || !fast->tcp_proxy_outbounds.front().config.http_tunnel ||
            fast->tcp_proxy_outbounds.front().config.tcp_options.tcp_fast_open!=(std::string_view(flag)=="#true")) return 7;
        auto plain=parse(std::string("tcp-fast-open ")+flag+";");
        if (!plain || plain->tcp_proxy_outbounds.front().config.tcp_options.tcp_fast_open!=(std::string_view(flag)=="#true")) return 7;
    }
    for (auto bad:{"tcp-fast-open 1; transport \"grpc\";",
                   "tcp-fast-open #true; tcp-fast-open #false; transport \"grpc\";",
                   "tcp-fast-open #true; detour \"direct\"; transport \"grpc\";"}) if (accepted(bad)) return 8;
    for (auto bad:{R"(transport "grpc" {authority "x"; authority "x";};)",R"(transport "grpc" {service-name "a/b";};)",
        R"(transport "grpc" {response-policy "auto";};)",R"(transport "grpc" {hunk-bytes 0;};)",R"(transport "grpc" {hunk-bytes -1;};)",
        R"(transport "grpc" {max-sessions -1;};)",R"(transport "grpc" {max-concurrent-streams -1;};)",
        R"(transport "grpc" {max-concurrent-streams #true;};)",R"(transport "grpc" {library-bytes #true;};)",
        R"(transport "grpc" {input-window 1024;};)",R"(transport "grpc" {authority "a/b";};)",
        R"(transport "grpc"; transport "httpupgrade" {path "/";};)",
        R"(transport "grpc" {unknown 1;};)",R"cfg(transport "grpc" {authority (x)"x";};)cfg"}) {
        if (accepted(bad)) {std::println("accepted {}",bad);return 3;}
    }
    auto incoming=parse(R"(transport "grpc" {service-name "nexus.Service";authority "localhost";idle-timeout-ms 15000;ping-timeout-ms 5000;permit-without-stream #true;max-concurrent-streams 0;};)",true);
    if (!incoming || incoming->inbounds.empty() || !incoming->inbounds.front().admission || !incoming->inbounds.front().admission->http_tunnel) return 5;
    auto ig = bind(*incoming->inbounds.front().admission->http_tunnel, true);
    if (!ig || ig->idle_timeout_ms != 15000 || ig->ping_timeout_ms != 5000 || !ig->permit_without_stream ||
        ig->max_concurrent_streams) return 9;
    auto incoming_default = parse(R"(transport "grpc" {authority "localhost";};)", true);
    if (!incoming_default || !incoming_default->inbounds.front().admission->http_tunnel) return 15;
    auto defaults = bind(*incoming_default->inbounds.front().admission->http_tunnel, true);
    if (!defaults || defaults->max_concurrent_streams) return 15;
    auto out_ka=parse(R"(transport "grpc" {service-name "nexus.Service";authority "localhost";idle-timeout-ms 30000;ping-timeout-ms 10000;permit-without-stream #false;input-window 4096;message-bytes 2052;hunk-bytes 2048;output-bytes 8192;library-bytes 1048576;max-sessions 2;};)");
    if (!out_ka || !out_ka->tcp_proxy_outbounds.front().config.http_tunnel) return 10;
    auto og = bind(*out_ka->tcp_proxy_outbounds.front().config.http_tunnel);
    if (!og || og->idle_timeout_ms != 30000 || og->ping_timeout_ms != 10000 || og->permit_without_stream) return 11;
    for (auto bad:{R"(transport "grpc";)",R"(transport "grpc" {authority "localhost";response-policy "standard";};)",
        R"(transport "grpc" {authority "localhost";max-sessions 1;};)",R"(transport "grpc" {authority "localhost";};transport "httpupgrade";)",
        R"(transport "grpc" {authority "localhost";idle-timeout-ms -1;};)",
        R"(transport "grpc" {authority "localhost";ping-timeout-ms 3600001;};)",
        R"(transport "grpc" {authority "localhost";permit-without-stream 1;};)",
        R"(transport "grpc" {authority "localhost";max-concurrent-streams -1;};)"}) if (accepted(bad,true)) return 6;
    // The carrier belongs to the host. The flow must survive projection so
    // the VLESS binding can enforce its TLS requirements.
    auto dial=parse(R"(flow "xtls-rprx-vision"; transport "grpc";)");
    auto listen=parse(R"(flow "xtls-rprx-vision"; transport "grpc" {authority "localhost";};)",true);
    if (!dial || dial->tcp_proxy_outbounds.size()!=1 || !listen || listen->inbounds.size()!=1) return 16;
    auto const& client=dial->tcp_proxy_outbounds.front().config;
    auto const& server=listen->inbounds.front();
    if (!client.http_tunnel || !server.admission || !server.admission->http_tunnel ||
        !bind(*server.admission->http_tunnel, true)) return 17;
    for (auto const* spec : {&client.plugin, &server.plugin}) {
        if (!*spec || (*spec)->library!="module:vless") return 18;
        endpoint_options::Profile fields(**spec);
        auto files = fields.block.files();
        if (fields.nodes.size()!=2 || !fields.find("authentication") || fields.text("flow")!="xtls-rprx-vision" ||
            files.size()!=1 || files.front()!="/tmp/u") return 18;
    }
    std::println("gRPC configuration, dial options, limits, transport conflicts and plugin option projection passed");
}
