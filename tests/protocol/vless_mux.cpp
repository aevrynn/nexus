import std;
import plugin.vless.wire;
import relay.plugin_keys;
#include "vless_fixture.hpp"

namespace v = nexus::vless;
namespace fixture = vless_fixture;

auto handshake(void* config, v::Bytes wire, bool mux, bool success) -> bool {
    auto* api = nx_builtin_vless();
    std::unique_ptr<void, decltype(nx_transport_v1::destroy)> session(
        api->transport->open(config, NX_INBOUND, nullptr, UINT64_MAX), api->transport->destroy);
    if (!session) return false;
    nx_destination target{};
    std::array<std::uint8_t, 320> scratch;
    std::size_t count{};
    for (std::size_t n = 0; n < wire.size(); ++n) {
        auto rc = api->handshake(session.get(), &target, scratch.data(), scratch.size(), n, &count);
        if (rc != NX_READ_PREFIX || count <= n) return false;
        scratch[n] = wire[n];
    }
    if (api->handshake(session.get(), &target, scratch.data(), scratch.size(), wire.size(), &count) != NX_READY ||
        count || target.network != (mux ? NX_UDP : NX_TCP) || target.port != (mux ? 0 : 443)) return false;
    auto* packets = nx_protocol_packet_stream(api);
    if (!nx_packet_stream_valid(packets) || packets->kind(config, session.get()) != NX_ASSOC_SHARED) return false;
    return api->result(session.get(), success, scratch.data(), scratch.size(), &count) == NX_READY &&
           count == (success ? 2u : 0u);
}

auto main(int argc, char** argv) -> int {
    for (bool vision : {false,true}) {
        auto wire = fixture::encode({fixture::user, v::Command::multiplex, vision});
        if (wire.size() != (vision ? 37 : 19)) return 1;
        if (argc == 2 && std::string_view(argv[1]) == "--vectors") {
            for (auto byte : wire) std::print("{:02x}", byte);
            std::println("");
            continue;
        }
        for (std::size_t n = 0; n < wire.size(); ++n) {
            auto parsed = v::parse_request(std::span(wire).first(n));
            if (parsed || parsed.error() != v::Error::incomplete) return 2;
        }
        wire.push_back(99);
        auto parsed = v::parse_request(wire);
        if (!parsed || parsed->consumed != wire.size() - 1 || parsed->command != v::Command::multiplex ||
            parsed->vision != vision || !std::ranges::equal(parsed->user, fixture::user)) return 3;
        wire.pop_back();
        fixture::Credentials credentials;
        auto settings = fixture::config(credentials, true, vision);
        if (!settings || !handshake(settings.get(), wire, true, true) ||
            !handshake(settings.get(), wire, true, false)) return 4;
        auto addr = std::array<std::uint8_t,4>{127,0,0,1};
        auto tcp = fixture::encode({fixture::user, v::Command::connect, vision, {v::Family::ipv4,443,addr}});
        if (!handshake(settings.get(), tcp, false, true)) return 5;
        wire[1] ^= 1;
        if (handshake(settings.get(), wire, true, true)) return 6;
        wire[1] ^= 1;
        wire.back() = 0xff;
        if (v::parse_request(wire)) return 7;
    }
    if (argc == 2) return 0;
    auto invalid = fixture::encode({fixture::user, v::Command::multiplex, true});
    invalid[18] = 0;
    if (v::parse_request(invalid)) return 8;
    invalid[17] = 255;
    invalid.insert(invalid.begin() + 20, 237, 0);
    if (v::parse_request(invalid)) return 9;
    std::println("VLESS multiplex framing, authorization and response boundaries passed");
}
