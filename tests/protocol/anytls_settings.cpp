#include "../../include/nexus/protocol_keyed.h"
#include "../../include/nexus/protocol_multiplex.h"
import std;
import relay.module_loader;
import relay.plugin;
import plugin.anytls.wire;
#include "../support/anytls_fixture.hpp"

auto main() -> int {
    using namespace anytls_test;
    using anytls::bytes;
    using anytls::parse_settings;
    constexpr std::string_view hash = "0123456789abcdef0123456789abcdef";
    auto first_text = std::format("v=2\nclient=\npadding-md5={}", hash);
    auto first = parse_settings(bytes(first_text), true);
    require(first && first->version == 2 && first->hash == hash);
    auto custom_text = std::format("v=2\nclient=deployment\npadding-md5={}", hash);
    auto custom = parse_settings(bytes(custom_text), true);
    require(custom && custom->version == 2 && custom->hash == hash);
    auto server_settings = parse_settings(bytes("v=2"), false);
    require(server_settings && server_settings->version == 2 && !parse_settings(bytes("v=2"), true));
    for (auto text : {"v=0", "v=-1", "v=4294967296", "v=2x", "v=", "v=2\nv=1", "v=2\nclient=a\nclient=b",
                      "v=2\nmissing-equals", "v=2\n=empty-key", "v=2\r"})
        require(!parse_settings(bytes(text), false));
    for (auto text : {"padding-md5=0123456789abcdef0123456789abcdef", "v=2\npadding-md5=0",
                      "v=2\npadding-md5=0123456789abcdef0123456789ABCDEF"})
        require(!parse_settings(bytes(text), true));
    auto future = std::format("unknown=ignored\nv=3\n\nclient=\npadding-md5={}\n", hash);
    auto compatible = parse_settings(bytes(future), true);
    require(compatible && compatible->version == 3 && compatible->hash == hash);
    require(!parse_settings(bytes(custom_text + "\npadding-md5=" + std::string(hash)), true));
    require(!parse_settings(bytes(std::string_view("v=2\nclient=a\0b", 14)), false));
    require(!parse_settings(bytes("v=2\nclient=" + std::string(257, 'a')), false));
    require(!parse_settings(bytes("v=2\nunknown=" + std::string(8192, 'a')), false));
    std::string lines = "v=2\n";
    for (int i = 0; i < 63; ++i) lines += "x=y\n";
    require(parse_settings(bytes(lines), false).has_value());
    require(!parse_settings(bytes(lines + "x=y\n"), false));

    Endpoint client(NX_OUTBOUND);
    Endpoint server(NX_INBOUND);
    auto auth = client.take();
    server.receive(auth);
    auto id = client.open();
    auto wire = client.drain();
    require(wire.size() > 63 && wire[0] == 4 && wire[5] == 0 && wire[6] == 56);
    auto settings = anytls::text(std::span(wire).subspan(7, 56));
    require(settings == "v=2\nclient=\npadding-md5=75cff2ad89aadf5e257059ee571ebe11");
    server.receive(wire);
    require(server.take() == frame(10, 0, "v=2"));
    require(!server.poll().length && id == 1);
    auto duplicate = frame(4, 0, settings);
    std::size_t used = 0;
    require(api().feed(server.get(), duplicate.data(), duplicate.size(), &used) < 0);

    server.restart();
    server.receive(auth);
    auto old = frame(4, 0, std::format("v=1\npadding-md5={}", hash));
    server.receive(old);
    auto update = server.take();
    require(update.size() > 7 && update[0] == 6 && !server.poll().length);
    auto syn = frame(1, 1);
    server.receive(syn);
    Id stream = 0, ticket = 0;
    require(api().accept(server.get(), &stream) == NX_READY && stream == 1);
    require(api().result(server.get(), stream, 0, &ticket) == NX_READY && ticket);
    require(server.take() == frame(3, 1));
    server.release(stream);
    std::println("AnyTLS settings bounds, compatible keys, v2 negotiation and legacy rejection passed");
}
