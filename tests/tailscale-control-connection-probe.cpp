#include "../include/nexus/protocol_wireguard.h"
#include "../include/nexus/protocol_mesh.h"

import std;
import plugin.tailscale.services;
import relay.plugin_keys;
import relay.module_loader;
import cli.tailscale_http;

#include "support/tailscale_fixture.hpp"
#include "support/tailscale_device.hpp"

std::size_t ordinary=0,aligned=0;
auto operator new(std::size_t n) -> void* {++ordinary;if (auto p=std::malloc(n ? n : 1)) return p;throw std::bad_alloc();}
auto operator new[](std::size_t n) -> void* {return ::operator new(n);}
auto operator delete(void* p) noexcept -> void {std::free(p);}
auto operator delete[](void* p) noexcept -> void {std::free(p);}
auto operator delete(void* p,std::size_t) noexcept -> void {std::free(p);}
auto operator delete[](void* p,std::size_t) noexcept -> void {std::free(p);}
auto operator new(std::size_t n,std::align_val_t a) -> void* {++aligned;auto align=static_cast<std::size_t>(a);auto size=(std::max(n,std::size_t{1})+align-1)/align*align;if (auto p=std::aligned_alloc(align,size)) return p;throw std::bad_alloc();}
auto operator new[](std::size_t n,std::align_val_t a) -> void* {return ::operator new(n,a);}
auto operator delete(void* p,std::align_val_t) noexcept -> void {std::free(p);}
auto operator delete[](void* p,std::align_val_t) noexcept -> void {std::free(p);}
auto operator delete(void* p,std::size_t,std::align_val_t) noexcept -> void {std::free(p);}
auto operator delete[](void* p,std::size_t,std::align_val_t) noexcept -> void {std::free(p);}

namespace {
    auto expect(bool ok,std::string_view what) -> void {
        if (!ok) {
            std::cerr<<"mesh connection probe: "<<what<<'\n';
            std::exit(1);
        }
    }
    auto text(std::string_view value) noexcept -> nx_option_text { return {value.data(),value.size()}; }
    auto const& http=cli::tailscale_endpoint::http_client::api;
    std::size_t opened{},discarded{};
    auto reply(std::size_t limit) -> nx_mesh_reply* {
        auto* parser=http.reply(limit);
        if (parser) ++opened;
        return parser;
    }
    auto discard(nx_mesh_reply* p) -> void {
        ++discarded;
        http.discard(p);
    }
}

auto main() -> int {
    auto descriptor=relay::module_descriptor("tailscale",NX_ENDPOINT);
    expect(descriptor.has_value(),"mesh descriptor");
    auto* ip=nx_protocol_ip(*descriptor);
    auto* mesh=nx_protocol_mesh(*descriptor);
    expect(nx_ip_port_valid(ip) && nx_mesh_valid(mesh),"mesh and IP roles");
    nx_option_value name{.kind=NX_OPTION_STRING,.file=NX_OPTION_NO_FILE,.text=text("probe")};
    nx_option_node node{.name=text("hostname"),.arguments=&name,.argument_count=1};
    nx_options_v1 options{.version=NX_OPTIONS_ABI,.size=sizeof(nx_options_v1),.nodes=&node,.count=1};
    std::unique_ptr<void,decltype((*descriptor)->release)> config(
        ip->prepare(&mesh_fixture::keys(),&options,0),(*descriptor)->release);
    expect(bool(config),"prepare with a declared WireGuard dependency");

    mesh_fixture::Host host;
    auto api=http;
    api.reply=reply;
    api.discard=discard;
    host.mesh.http=&api;
    nx_extension extension{NX_MESH_HOST_EXTENSION,&host.mesh};
    host.ip.extensions=&extension;
    host.ip.extension_count=1;
    expect(!ip->create(config.get(),&host.ip,1),"no channel before identity");
    tailscale::Key machine{3},device{71};
    nx_mesh_identity identity{{machine.data(),machine.size()},{device.data(),device.size()},{},text("linux")};
    expect(!mesh->identify(config.get(),&identity) && mesh->identify(config.get(),&identity)!=0,
           "install the identity once");
    expect(!http.create(0) && !http.create(1),"reject zero and undersized HTTP budgets");
    for (int mode=0;mode<5;++mode) {
        auto bad=host.ip;
        auto invalid=api;
        if (mode==0) bad.size=0;
        if (mode==1) bad.extension_count=0;
        if (mode==2) invalid.size=0;
        if (mode==3) invalid.destroy=nullptr;
        host.mesh.http=&invalid;
        expect(!ip->create(config.get(),&bad,mode==4 ? 0 : 1) && !opened,"reject incomplete host before admission");
        host.mesh.http=&api;
    }
    auto worker=[&](std::uint64_t generation) {
        return std::unique_ptr<void,decltype(ip->destroy)>(ip->create(config.get(),&host.ip,generation),ip->destroy);
    };
    auto owner=worker(1);
    expect(bool(owner) && !worker(2),"one admitted worker per configuration");
    auto* active=owner.get();
    nx_mesh_channel plan{};
    auto start=[&](std::uint64_t now) {
        return mesh->channel(active,0,now,&plan);
    };
    auto submit=[&](std::uint32_t kind,std::uint64_t generation,std::uint64_t now,int status=NX_TASK_OK) {
        nx_mesh_event event{.slot=0,.generation=generation,.now_ns=now,.kind=kind,.status=status};
        return mesh->event(active,&event);
    };
    std::uint64_t now=1'000'000'000;
    expect(start(now)==1 && (plan.flags&NX_MESH_TLS) && plan.deadline_ns>now,"initial TLS plan");
    auto first=plan.generation;
    expect(submit(NX_MESH_RELEASED,first,now,NX_TASK_FAILED)==NX_MESH_IDLE && !opened,
           "failed dial never creates an HTTP parser");
    expect(!start(now) && plan.deadline_ns>now,"honor failed-dial retry delay");
    now=plan.deadline_ns;
    expect(start(now)==1 && plan.generation>first,"retry with fresh generation");
    auto second=plan.generation;
    expect(submit(NX_MESH_CONNECTED,second,now)==NX_MESH_IDLE && opened==1,"start HTTP parser");
    expect(submit(NX_MESH_RELEASED,first,now)==NX_MESH_CLOSE && !discarded,"stale release cannot close retry");
    now=plan.deadline_ns;
    expect(submit(NX_MESH_WRITE,second,now)==NX_MESH_CLOSE && !discarded,"deadline precedes I/O");
    expect(submit(NX_MESH_RELEASED,second,now)==NX_MESH_IDLE && discarded==1,"release after draining");
    expect(submit(NX_MESH_RELEASED,second,now)==NX_MESH_CLOSE && discarded==1,"late release is harmless");

    expect(!start(now),"backoff after timeout");
    now=plan.deadline_ns;
    expect(start(now)==1 && submit(NX_MESH_CONNECTED,plan.generation,now)==NX_MESH_IDLE,"third admitted connection");
    std::array<std::uint8_t,4096> bytes{};
    nx_mesh_event write{.slot=0,.generation=plan.generation,.now_ns=now,.kind=NX_MESH_WRITE,
                        .output=bytes.data(),.capacity=bytes.size()};
    expect(mesh->event(active,&write)==NX_MESH_TRANSFER && write.written &&
           std::string_view(reinterpret_cast<char const*>(bytes.data()),write.written).starts_with("GET /key?v=148 "),
           "zero-pin bootstrap issues one key request");
    expect(submit(NX_MESH_SENT,plan.generation,now)==NX_MESH_IDLE,"acknowledge key write");
    auto before=ordinary,aligned_before=aligned;
    for (int i=0;i<1000;++i)
        expect(submit(NX_MESH_WRITE,plan.generation,now)==NX_MESH_IDLE,"idle write cannot repeat the request");
    expect(ordinary==before && aligned==aligned_before,"idle control events do not allocate");

    ip->stop(active);
    ip->stop(active);
    expect(opened==discarded && !worker(2) && start(now)<0,"stop releases parser but retains admission until destroy");
    owner.reset();
    auto rebound=worker(2);
    expect(rebound && !host.failed,"destroy releases the physical endpoint for rebinding");
    ip->stop(rebound.get());
    std::println("Mesh admission, failed dial, stale event, timeout, single release and zero-allocation idle progress passed");
}
