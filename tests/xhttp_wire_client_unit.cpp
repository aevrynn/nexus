import std;
import config;
import xhttp.config;
import xhttp.wire;
import xhttp.client;
import xhttp.server;
import xhttp.xmux;
import relay.plugin_options;
import memory.budget;
import http2.client;
import http2.server_streams;
#include "../include/nexus/protocol_http_channel.h"
extern "C" auto nx_builtin_xhttp() -> nx_protocol_v4 const*;

namespace {
    auto require(bool condition,std::string_view label) -> void {
        if (!condition) throw std::runtime_error(std::string(label));
    }

    auto api_table() -> xhttp::Wire const& {
        auto* table = xhttp::wire(nx_builtin_xhttp());
        require(table != nullptr, "HTTP channel extension");
        return *table;
    }
    auto block(std::string_view text) {
        auto result = config::PluginSpec::parse_options(text);
        require(result.has_value(), result ? "" : result.error());
        return std::move(*result);
    }
    auto settings(config::HttpChannelProfile const& cfg) -> std::expected<xhttp::Channel,std::string> {
        relay::plugin::Options options;
        if (auto result = options.assign(cfg.options); !result) return std::unexpected(result.error());
        return xhttp::bind(api_table(), cfg, options.get(), false, true);
    }
    auto prepare(config::HttpChannelProfile const& cfg) -> xhttp::Channel {
        auto result = settings(cfg);
        require(result.has_value(), result ? "" : result.error());
        return std::move(*result);
    }
    auto wire() -> void {
        auto const& api = api_table();
        std::array<std::uint8_t,16> random{};
        random[4]=0xAF;
        auto id=xhttp::session_id(api, random);
        require(id=="00000000-af00-4000-8000-000000000000","canonical UUID");
        config::HttpChannelProfile cfg;
        for (auto invalid:{"/./web","/edge/../next","/%2e%2e/","/api%2fedge/","/api//","/api\\edge","/path?query"}) {
            cfg.endpoint.path = invalid;
            require(!settings(cfg), invalid);
        }
        std::string prefix = "/api/edge/";
        cfg.endpoint={.authority="example.test",.path="/api/edge"};
        for (auto place : {"referer","query","header"}) {
            cfg.options = block(std::format(R"(mode "packet-up"; x-padding-bytes "100-1000";
                x-padding-placement "{}"; x-padding-header "padding-unit";)",place));
            auto profile = prepare(cfg);
            for (auto sample:{0u,123u,900u,901u}) {
                xhttp::Request request;
                require(request.build(api,profile,profile.endpoint,xhttp::RequestKind::packet,id,7,sample,true,321),"request encoding");
                xhttp::Head received{api};
                require(received.start(profile),"begin request");
                std::size_t padding=0;
                for (auto const& [name,value]:request.fields()) {
                    require(received.add(xhttp::view(name),xhttp::view(value)),"request field");
                    padding += std::ranges::count(xhttp::view(value),'X');
                }
                auto checked=received.finish(profile,true);
                require(checked && checked->has_length && checked->length==321 && checked->sequence==7 &&
                        xhttp::id(*checked)==id,"request round trip");
                require(!received.add("content-length","321"),"duplicate length rejected");
                require(padding==100+sample%901,"padding range");
            }
        }
        cfg.options = block(R"(mode "packet-up"; x-padding-bytes 0;)");
        auto profile = prepare(cfg);
        auto valid_target = [&](std::string const& target) {
            xhttp::Head h(api);
            return h.start(profile) && h.add(":method","POST") && h.add(":authority",cfg.endpoint.authority) &&
                   h.add(":path",target) && h.finish(profile,true).has_value();
        };
        require(valid_target(prefix+id+"/0"),"valid sequence");
        for (auto [pos, value] : {std::pair{8u,'0'}, {9u,'A'}, {10u,'g'}, {14u,'1'}, {19u,'7'}, {35u,':'}}) {
            auto changed = id;
            changed[pos]=value;
            require(!valid_target(prefix+changed+"/0"),"invalid UUID");
        }
        for (auto suffix:{"/00","/-1","/1/", "/18446744073709551615"})
            require(!valid_target(prefix+id+suffix),"invalid sequence");
        require(!valid_target("/api/edge2/"+id+"/0"),"strict prefix boundary");
    }

    auto padding_storage() -> void {
        auto const& api = api_table();
        config::HttpChannelProfile cfg;
        cfg.endpoint = {"edge.test", "/edge/", xhttp::HttpVersion::http2};
        cfg.options = block(R"(mode "stream-one"; x-padding-placement "header";
                              x-padding-header "padding-unit"; x-padding-bytes "0-8192";)");
        auto profile = prepare(cfg);
        auto format = xhttp::format(profile,profile.endpoint,true);
        // A non-null pointer distinguishes rendering from measurement,
        // including messages that require no writable bytes.
        char guard = '!';
        for (auto entropy : {0u, 8192u, 8193u}) {
            std::string expected(entropy % 8193, 'X');
            nx_channel_message out{};
            nx_channel_request stream{.entropy = entropy, .kind = NX_CHANNEL_BIDI};
            require(api.request(&format,&stream,&out)==NX_READY && !out.used,"stream request needs no scratch");
            out.storage = &guard;
            require(api.request(&format,&stream,&out)==NX_READY && !out.used && guard=='!' &&
                    xhttp::view(out.message.target)=="/edge/" && out.message.count==2 &&
                    xhttp::view(out.fields[0].name)=="padding-unit" && xhttp::view(out.fields[0].value)==expected &&
                    xhttp::view(out.fields[1].value)=="application/grpc","inline target and standalone padding header");
            for (unsigned status : {200u,400u,409u,503u}) {
                bool body = status==200;
                nx_channel_message reply{};
                require(api.reply(&format,status,body,!body,entropy,&reply)==NX_READY && !reply.used,
                        "reply needs no scratch");
                reply.storage = &guard;
                require(api.reply(&format,status,body,!body,entropy,&reply)==NX_READY && guard=='!' &&
                        !reply.used && reply.message.status==status && reply.message.close==!body &&
                        reply.message.count==(body ? 4u : 1u) && xhttp::view(reply.fields[0].name)=="x-padding" &&
                        xhttp::view(reply.fields[0].value)==expected,"zero-capacity reply preserves fields");
            }
        }
        auto id = xhttp::session_id(api,{});
        cfg.options = block(R"(mode "packet-up"; x-padding-bytes 7;)");
        auto packet = prepare(cfg);
        for (auto secure : {false,true}) {
            auto f = xhttp::format(packet,packet.endpoint,secure);
            auto sequence = std::numeric_limits<std::uint64_t>::max()-1;
            nx_channel_request request{.key=xhttp::text(id),.sequence=sequence,.bytes=321,.kind=NX_CHANNEL_PACKET};
            auto target = "/edge/" + id + "/" + std::to_string(sequence);
            auto referer = std::string(secure ? "https://" : "http://") + "edge.test" + target + "?x_padding=XXXXXXX";
            nx_channel_message out{};
            auto needed = referer.size() + 3; // Decimal Content-Length follows the URL.
            require(api.request(&f,&request,&out)==NX_READY && out.used==needed,"measure one copy of request target");
            std::string scratch(needed+1, '!');
            out.storage = scratch.data();
            out.capacity = needed-1;
            require(api.request(&f,&request,&out)<0 && out.used==needed && scratch[needed-1]=='!',
                    "reject insufficient URL storage");
            out.capacity = needed;
            require(api.request(&f,&request,&out)==NX_READY && out.used==needed && scratch.back()=='!' &&
                    xhttp::view(out.message.target)==target && out.message.count==2 &&
                    xhttp::view(out.fields[0].name)=="referer" && xhttp::view(out.fields[0].value)==referer &&
                    xhttp::view(out.fields[1].name)=="content-length" && xhttp::view(out.fields[1].value)=="321",
                    "target excludes Referer query and Content-Length");
        }
        cfg.options = block("x-padding-bytes 8192");
        require(settings(cfg).has_value(),"accept maximum fixed padding");
        for (auto invalid : {"x-padding-bytes 8193", R"(x-padding-bytes "0-8193")"}) {
            cfg.options = block(invalid);
            require(!settings(cfg),"reject padding above the shared limit");
        }
    }

    auto driver() -> void {
        using namespace std::chrono_literals;
        using Kind=xhttp::RequestKind;
        auto const& api=api_table();
        auto now=std::chrono::steady_clock::time_point{};
        for (std::string_view mode:{"stream-one","packet-up","stream-up"}) {
            config::HttpChannelProfile settings;
            settings.options = block(std::format(R"(mode "{}";)",mode));
            auto plan = prepare(settings);
            xhttp::Client state(api,plan.mode);
            auto next=state.next(false);
            require(next && *next==(mode=="stream-one" ? Kind::stream : Kind::download),"first open");
            next=state.next(true);
            if (mode=="stream-up") {
                require(next && *next==Kind::upload,"separate upload");
                next=state.next(true);
            }
            require(next && !*next && !state.next(true),"open exactly once");
            xhttp::Limits limits{.post_bytes=5,.post_interval=30ms};
            auto first=state.post(limits,8,now,now+1s);
            if (mode!="packet-up") {require(!first,"no packet post for stream");continue;}
            require(first && first->size==5 && first->start==now,"no first POST delay");
            require(!state.post(limits,8,now,now+1s),"one outstanding POST");
            require(state.reply(now,8192) && state.sequence()==0,"no sequence advance before EOF");
            require(state.reply(now,0) && state.sequence()==1,"acknowledged sequence");
            require(!state.post(limits,3,now,now+30ms),"deadline excludes post");
            auto second=state.post(limits,3,now,now+31ms);
            require(second && second->size==3 && second->start==now+30ms,"delayed final fragment");
            require(!state.reply(now,8193) && state.sequence()==1,"bounded POST reply");
            state.close();
            require(!state.reply(now,0) && !state.next(false),"closed session cannot advance");
        }
        config::HttpChannelProfile cfg;
        cfg.endpoint={"example.test","/edge/",xhttp::HttpVersion::http1};
        cfg.options = block(R"(mode "packet-up"; x-padding-placement "query"; x-padding-bytes 0;)");
        cfg.headers.emplace_back("x-test","one");
        auto profile = prepare(cfg);
        auto id=xhttp::session_id(api,{});
        xhttp::Request request;
        require(request.build(api,profile,profile.endpoint,Kind::packet,id,8,0,false,19),"packet POST");
        auto wire=request.http1();
        require(wire && *wire=="POST /edge/"+id+"/8?x_padding= HTTP/1.1\r\nHost: example.test\r\nX-Test: one\r\nContent-Length: 19\r\n\r\n","HTTP/1 wire");
        auto first="POST /edge/"+id+"/8 HTTP/1.1";
        xhttp::Head parsed{api};
        require(parsed.start(profile,first) && parsed.add("HOST","example.test") &&
            parsed.add("Connection","keep-alive, CLOSE"),"case insensitive fields");
        require(!parsed.finish(profile,false),"packet requires length");
        require(parsed.add("Content-Length","19"),"set length");
        auto decoded=parsed.finish(profile,false);
        require(decoded && decoded->close && decoded->length==19 && decoded->sequence==8,"HTTP/1 metadata");
        require(!parsed.add("Transfer-Encoding","chunked") && !parsed.add("Host","example.test"),"ambiguous HTTP/1 rejected");
        auto head=xhttp::http1_response(api,profile,200,true,true,0);
        require(head && head->contains("Transfer-Encoding: chunked") && head->ends_with("Connection: close\r\n\r\n"),"response wire");
        xhttp::Reply reply;
        require(reply.fields(api,profile,200,true,false,0).size()==5 &&
                reply.fields(api,profile,409,false,false,0).size()==2,"HTTP/2 and HTTP/3 response fields");
        require(!xhttp::valid_header("x-test","a\rb"),"invalid metadata rejected");
    }

    auto state() -> void {
        auto budget=std::make_shared<memory::Budget>(1024);
        xhttp::Limits limits{.post_bytes=5,.buffer_bytes=10,.buffered_posts=3};
        xhttp::Reassembly queue(limits,budget,api_table());
        std::array<std::uint8_t,4> first{1,2,3,4},second{5,6,7,8},third{9,10,11,12};
        require(queue.submit(1,second).has_value() && !queue.readable(),"admit out-of-order POST");
        require(queue.submit(1,second).error()==xhttp::PacketError::duplicate,"exclude duplicate");
        require(queue.submit(3,third).error()==xhttp::PacketError::window,"exclude outside window");
        require(queue.submit(0,first).has_value(),"admit first POST");
        require(queue.submit(2,third).error()==xhttp::PacketError::bytes,"aggregate budget");
        std::array<std::uint8_t,8> result{};
        require(queue.read(std::span(result).first(3))==3 && queue.expected_sequence()==0,"partial read");
        require(queue.read(std::span(result).subspan(3))==5 && result==std::array<std::uint8_t,8>{1,2,3,4,5,6,7,8},
            "ordered consumption");
        require(queue.submit(0,first).error()==xhttp::PacketError::stale && budget->used()==0,"reject stale and release memory");
        require(queue.submit(2,third).has_value(),"advance receive window");
        queue.close();
        require(budget->used()==0 && queue.submit(3,third).error()==xhttp::PacketError::closed,"release buffered bytes on close");

        using Kind=xhttp::RequestKind;
        using namespace std::chrono_literals;
        auto now=xhttp::Pairing::Clock::time_point{};
        xhttp::Pairing pairing{now+1s,&api_table()};
        require(pairing.attach(Kind::packet,now) && !pairing.attach(Kind::upload,now),"one upload mode");
        require(pairing.attach(Kind::download,now) && !pairing.attach(Kind::download,now),"one download");
        require(pairing.paired() && !pairing.expired(now+2s),"paired sessions retain ownership");
        xhttp::Pairing orphan{now+1s,&api_table()};
        require(orphan.expired(now+1s) && !orphan.attach(Kind::download,now+1s),"orphan deadline");

        xhttp::Reassembly upload(limits,budget,api_table());
        xhttp::Pairing pair{now+1s,&api_table()};
        using Step=xhttp::Progress;
        require(pair.attach(Kind::download,now) && upload.progress(pair.state,false,false)==Step::pair,"GET waits for POST");
        require(pair.attach(Kind::upload,now) && upload.progress(pair.state,true,false)==Step::data,"paired wait");
        require(upload.progress(pair.state,false,false,4)==Step::submit && upload.submit(0,first) && upload.submit(1,second),"stream queue");
        require(upload.progress(pair.state,false,false,4)==Step::space && upload.progress(pair.state,false,true)==Step::read,"drain before FIN");
        require(upload.read(result)==8 && upload.progress(pair.state,false,false,0)==Step::fin &&
                upload.progress(pair.state,false,true)==Step::fin,"upload close after drain");
        upload.close();
        require(upload.progress(pair.state,false,false,1)==Step::closed,"closed queue");
        config::HttpChannelProfile cfg;
        cfg.options = block(R"(xmux { max-concurrency 1; max-connections 2; c-max-reuse-times 1;
                               c-max-lifetime-ms 1000; h-max-request-times 2; h-max-reusable-secs 2; })");
        auto profile=prepare(cfg);
        xhttp::Mux mux(profile.mux, api_table());
        auto a=mux.acquire(now);
        auto b=mux.acquire(now);
        require(a && b && a->create && b->create && !mux.acquire(now),"connection and concurrency limits");
        require(mux.request(a->ticket,now) && mux.release(a->ticket),"initial request");
        auto reused=mux.acquire(now);
        require(reused && !reused->create && reused->ticket==a->ticket,"reuse available carrier");
        require(mux.request(a->ticket,now) && !mux.request(a->ticket,now),"HTTP request budget");
        require(mux.release(a->ticket) && mux.inspect(a->ticket,now).reclaimable && mux.remove(a->ticket),"retire idle carrier");
        auto fresh=mux.acquire(now);
        require(fresh && fresh->create && fresh->ticket!=a->ticket && !mux.release(a->ticket),"generation isolation");
        require(!mux.request(b->ticket,now+1s) && mux.release(b->ticket) && mux.inspect(b->ticket,now+1s).reclaimable,"lifetime cap");
    }

    auto h2_streaming() -> void {
        auto client_result=http2::Client::create();
        auto server_result=http2::ServerStreams::create();
        require(client_result.has_value() && server_result.has_value(),"initialize H2 client and server");
        auto& client=**client_result;
        auto& server=**server_result;
        std::array<std::uint8_t,4096> wire;
        auto pump=[&]() {
            for (unsigned round=0;round<64;++round) {
                auto a=client.output(wire);
                require(a.has_value(),"serialize H2 request");
                if (*a) require(server.receive(std::span(wire).first(*a))==*a,"receive H2 request");
                auto b=server.output(wire);
                require(b.has_value(),"serialize H2 response");
                if (*b) require(client.receive(std::span(wire).first(*b))==*b,"receive H2 response");
                if (!*a && !*b) return;
            }
            require(false,"H2 frame exchange did not settle");
        };
        constexpr std::array headers{http2::FieldView{":method","POST"},http2::FieldView{":scheme","https"},
            http2::FieldView{":path","/edge/"},http2::FieldView{":authority","edge.test"}};
        auto first=client.submit(headers,{{},false});
        auto second=client.submit(headers,{{},false});
        require(first.has_value() && second.has_value(),"open two H2 streams");
        pump();
        auto incoming=server.accept();
        auto concurrent=server.accept();
        require(incoming && concurrent && *incoming!=*concurrent,"accept two independent streams");
        constexpr std::array response{http2::FieldView{":status","200"}};
        require(server.respond(*incoming,response).has_value(),"send streaming response headers");
        constexpr std::array<std::uint8_t,3> up{0,1,2};
        require(client.provide(*first,{up,false})==true,"queue raw H2 upload");
        pump();
        std::array<std::uint8_t,32> buffer{};
        auto received=server.pull(*incoming,buffer);
        require(received && *received==up.size() && std::ranges::equal(up,std::span(buffer).first(up.size())),"read raw H2 data");
        auto pending=server.pull(*concurrent,buffer);
        require(pending && !*pending,"isolated concurrent stream");
        require(client.provide(*first,{{},true})==true,"send independent upload FIN");
        pump();
        auto fin=server.pull(*incoming,buffer);
        require(fin && *fin==std::optional<std::size_t>{0},"receive independent upload FIN");
        constexpr std::array<std::uint8_t,4> down{0,3,255,4};
        require(server.provide(*incoming,{down,true})==true,"queue response after upload FIN");
        pump();
        auto reply=client.peek(*first);
        require(reply && std::ranges::equal(*reply,down) && client.response(*first)->remote_end,"preserve raw response and FIN");
        server.release(*incoming,false);
        server.release(*concurrent);
        pump();
        require(!server.failure() && !client.failure(),"stream reset stays local");
    }

    auto parse(std::string_view mode,std::string_view protocol,std::string_view extra) {
        return config::parse_kdl(std::format(R"kdl(
inbounds {{ inbound "entry" type="socks5" {{ listen host="127.0.0.1" port=1080; authentication "none"; }} }}
outbounds {{
    outbound "direct" type="direct"
    outbound "edge" type="vless" {{
        server host="127.0.0.1" port=9000
        authentication {{ uuid-file "/private/uuid"; }}
        transport "xhttp" {{ mode "{}"; protocol "{}"; {}; }}
    }}
}}
routing {{ final "edge"; }}
)kdl",mode,protocol,extra));
    }

    auto configuration() -> void {
        auto parsed=parse("packet-up","h1",R"kdl(path "/edge"; x-padding-bytes "30-40"; no-grpc-header #true;
            header "user-agent" "test"; xmux { max-connections 3; }; download-settings {
                server host="127.0.0.1" port=9001; protocol "h2"; path "/read"; })kdl");
        require(parsed.has_value(),parsed ? "" : parsed.error());
        require(parsed->tcp_proxy_outbounds.size()==1 && bool(parsed->tcp_proxy_outbounds.front().config.http_channel),
                "HTTP channel projection");
        auto const& options=*parsed->tcp_proxy_outbounds.front().config.http_channel;
        auto channel=prepare(options);
        require(options.module=="xhttp" && options.download && options.download->port==9001 &&
            channel.mux.connections==3,"independent HTTP channel configuration");
        xhttp::Request sample;
        auto const& api = api_table();
        auto id = xhttp::session_id(api,{});
        require(sample.build(api,channel,channel.endpoint,xhttp::RequestKind::packet,id,0,10,false,19),
                "projected padding");
        auto head = sample.http1();
        require(head && head->contains(std::string(40,'X')) && !head->contains("application/grpc"),"padding and gRPC policy");
        require(head->starts_with("POST /edge/" + id + "/0 "), "normalized upload path");
        require(sample.build(api, channel, options.download->endpoint, xhttp::RequestKind::download, id, 0, 0,
                             false, 19) && xhttp::view(sample.fields()[2].value) == "/read/" + id,
                "normalized separate download path");
        auto accepts=[](std::string_view mode,std::string_view extra) {
            auto value = parse(mode,"h1",extra);
            if (!value || value->tcp_proxy_outbounds.empty()) return false;
            auto const& profile = value->tcp_proxy_outbounds.front().config.http_channel;
            return profile && settings(*profile).has_value();
        };
        require(!accepts("stream-one",R"(path "/")"),"forbid streaming on H1");
        require(!accepts("packet-up",R"(path "/../edge")"),"forbid unsafe prefix");
        require(!accepts("packet-up",R"(sc-max-buffered-posts 257)"),"cap reorder window");
        require(!accepts("packet-up",R"(x-padding-bytes "200-100")"),"forbid inverted padding");
        require(!accepts("packet-up",R"(header "connection" "upgrade")"),"forbid unsafe headers");
    }
}

int main() {
    wire();
    padding_storage();
    driver();
    state();
    h2_streaming();
    configuration();
    std::println("XHTTP UUID/path, padding placement, packet reassembly, pairing deadline, xmux budgets, HTTP/2 streaming and KDL passed");
}
