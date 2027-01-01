#include "../../include/nexus/protocol_plugin.h"
import std;
import relay.plugin_keys;
import plugin.vless.wire;
import plugin.vless.vision;

auto main() -> int {
    namespace v = nexus::vless;
    auto host = relay::plugin::base_services();
    std::array<std::uint8_t, 16384> storage{};
    for (bool tls : {false,true}) {
        for (int i = 0; i < 1000; ++i) {
            v::vision::Filter filter;
            if (tls) filter.observation.observe(std::array<std::uint8_t,6>{0x16,3,1,0,1,1});
            auto block = filter.writer.send(filter.observation, host, {}, v::bytes("*"), storage);
            if (!block || block->consumed != 1 || block->action != v::vision::Action::more) return 1;
            auto size = block->produced;
            if (tls ? (size < 921 || size > 1420) : (size < 22 || size > 277)) return 2;
            if (v::word(std::span(storage).subspan(19)) + 22u != size) return 3;
        }
    }
    v::vision::Filter filter;
    std::vector<std::uint8_t> large(8192,42);
    auto prepared = filter.writer.send(filter.observation, host, {}, large, storage);
    if (!prepared || prepared->consumed != large.size() || prepared->produced <= large.size()) return 4;
    auto short_buffer = filter.writer.send(filter.observation, host, {}, large, std::span(storage).first(4000));
    if (short_buffer || short_buffer.error() != v::Error::size) return 5;
    std::println("Vision secure random padding and split record sizes passed");
}
