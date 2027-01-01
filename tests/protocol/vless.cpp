import std;
import config;
import platform.os_fs;
import plugin.vless.wire;
import plugin.vless.options;
import relay;
import relay.plugin;
#include "../support/stream_credentials.hpp"
#include "vless_fixture.hpp"

namespace v = nexus::vless;
namespace fixture = vless_fixture;
using Bytes = std::vector<std::uint8_t>;

auto carrier_requirements() -> bool {
    stream_test::Credential uuid(fixture::uuid_text);
    auto path = uuid.path.generic_string();
    relay::plugin::ListenerResources listeners;
    relay::plugin::ConfigurationBatch batch;
    for (std::string_view transport : {R"(transport "grpc" { authority "localhost"; })",
                                       R"(transport "httpupgrade";)", R"(transport "websocket";)"}) {
        for (bool vision : {false,true}) {
            auto flow = vision ? R"(flow "xtls-rprx-vision";)" : "";
            auto parsed = config::parse_kdl(std::format(R"kdl(
inbounds {{
    inbound "source" type="vless" {{
        listen host="127.0.0.1" port=8443
        authentication {{ user "alice" uuid-file={0:?}; }}
        tls {{ certificate-provider "acme"; }}
        {1}
        {2}
    }}
}}
outbounds {{
    outbound "direct" type="direct"
    outbound "edge" type="vless" {{
        server host="127.0.0.1" port=443
        authentication {{ uuid-file {0:?}; }}
        tls {{ server-name "localhost"; ca-file "/tmp/ca"; verify #true; }}
        {1}
        {2}
    }}
}}
services {{ acme directory-url="https://acme.example/dir" state-dir={3:?} {{ domain "edge.example"; }} }}
routing {{ final "edge"; }}
)kdl",path,flow,transport,uuid.path.parent_path().generic_string()));
            if (!parsed) throw std::runtime_error(parsed.error());
            if (parsed->inbounds.size() != 1 || parsed->tcp_proxy_outbounds.size() != 1) return false;
            auto const& server = parsed->inbounds.front();
            auto const& client = parsed->tcp_proxy_outbounds.front().config;
            if (!server.admission || !server.plugin || !client.plugin || !client.tls) return false;
            // The same credentials must bind with either flow. Applying
            // the actual carrier is what makes Vision unavailable.
            auto in = relay::plugin::load_admission(*server.plugin,*server.admission,&listeners);
            auto out = relay::plugin::load(*client.plugin,false,client.udp,true,&*client.tls,nullptr,&batch);
            if (!in) throw std::runtime_error(in.error());
            if (!out) throw std::runtime_error(out.error());
            if (!in->filter ||
                bool(in->filter->requirements & NX_REQUIRE_DETACHABLE) != vision ||
                bool((*out)->requirements & NX_REQUIRE_DETACHABLE) != vision) return false;
            auto listener = relay::validate_admission(*server.admission,*server.plugin,1,listeners);
            if (!vision) {
                if (!listener) throw std::runtime_error(listener.error());
                if (!*listener) return false;
                continue;
            }
            auto dial = relay::validate_tcp_proxy(client,false,batch);
            if (listener || dial || !listener.error().contains("detachable TLS") ||
                !dial.error().contains("detachable TLS")) return false;
        }
    }
    return true;
}

auto invalid(v::Bytes input, v::Error error) -> bool {
    auto parsed = v::parse_request(input);
    return !parsed && parsed.error() == error;
}

auto all_splits(void* config, v::Bytes wire, std::size_t header, bool vision) -> bool {
    auto* api = nx_builtin_vless();
    auto* constraints = nx_protocol_constraints(api);
    if (!nx_stream_constraints_valid(constraints) || !constraints->direct) return false;
    for (std::size_t i = 0; i <= header; ++i) {
        using Owner = std::unique_ptr<void, decltype(nx_transport_v1::destroy)>;
        Owner session(api->transport->open(config, NX_INBOUND, nullptr, UINT64_MAX), api->transport->destroy);
        if (!session) return false;
        nx_destination dest{};
        std::array<std::uint8_t, 1024> scratch{};
        std::size_t count = 0;
        if (api->result(session.get(), true, scratch.data(), scratch.size(), &count) >= 0) return false;
        std::ranges::copy(wire, scratch.begin());
        auto status = api->handshake(session.get(), &dest, scratch.data(), scratch.size(), i, &count);
        if (i != header) {
            if (status != NX_READ_PREFIX || count <= i || count > header + (vision ? 0 : v::max_request)) return false;
            status = api->handshake(session.get(), &dest, scratch.data(), scratch.size(), wire.size(), &count);
        }
        if (status != NX_READY || dest.network != NX_TCP || dest.port != 443 || dest.family != 0 ||
            count != (i == header ? 0 : wire.size() - header) ||
            !std::ranges::equal(std::span(scratch).first(count), wire.subspan(header, count))) return false;
        if (constraints->direct(session.get()) != (vision ? 0u : NX_STREAM_DIRECT_INPUT | NX_STREAM_DIRECT_OUTPUT))
            return false;
        auto name = api->principal(session.get(), &count);
        if (!name || std::string_view(name, count) != "user-0") return false;
        if (api->result(session.get(), true, scratch.data(), scratch.size(), &count) != NX_READY ||
            count != 2 || scratch[0] || scratch[1] ||
            api->result(session.get(), true, scratch.data(), scratch.size(), &count) >= 0) return false;
    }
    return true;
}

auto server(void* config, v::Bytes bytes, bool accept, std::string_view principal = "user-0") -> bool {
    auto* api = nx_builtin_vless();
    std::unique_ptr<void, decltype(nx_transport_v1::destroy)> session(
        api->transport->open(config, NX_INBOUND, nullptr, UINT64_MAX), api->transport->destroy);
    if (!session) return false;
    std::array<std::uint8_t, 1024> scratch;
    nx_destination dest{};
    std::size_t count{};
    for (std::size_t n = 0; n <= bytes.size(); ++n) {
        auto rc = api->handshake(session.get(), &dest, scratch.data(), scratch.size(), n, &count);
        if (rc < 0) return !accept;
        if (n == bytes.size()) {
            if (!accept || rc != NX_READY || count) return false;
            auto name = api->principal(session.get(), &count);
            if (!name || std::string_view(name, count) != principal) return false;
            return api->result(session.get(), false, scratch.data(), scratch.size(), &count) == NX_READY &&
                   !count && api->result(session.get(), true, scratch.data(), scratch.size(), &count) < 0;
        }
        if (rc != NX_READ_PREFIX || count <= n) return false;
        scratch[n] = bytes[n];
    }
    return false;
}

auto main() -> int {
    if (!carrier_requirements()) return 57;
    v::UserId id{};
    if (!v::uuid(fixture::uuid_text, id) || id != fixture::user) return 14;
    for (auto text : {"00010203-0405-0607-0809-0a0b0c0d0e0", "00010203-0405-0607-0809-0a0b0c0d0e0f\n",
                      "00010203_0405-0607-0809-0a0b0c0d0e0f", "00010203-0405-0607-0809-0a0b0c0d0e0g"})
        if (v::uuid(text, id)) return 16;
    v::Request request{fixture::user, v::Command::connect, false, {v::Family::domain, 443, v::bytes("example.com")}};
    Bytes expected{0,0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,0,1,1,187,2,11,'e','x','a','m','p','l','e','.','c','o','m'};
    auto encoded = fixture::encode(request);
    if (encoded != expected) return 1;
    for (std::size_t i = 0; i < encoded.size(); ++i)
        if (!invalid(std::span(encoded).first(i), v::Error::incomplete)) return 2;
    encoded.append_range(v::bytes("data"));
    auto parsed = v::parse_request(encoded);
    if (!parsed || parsed->consumed != expected.size() || parsed->vision || parsed->target.family != v::Family::domain ||
        parsed->target.port != 443 || !std::ranges::equal(parsed->user, fixture::user) ||
        v::text(parsed->target.host) != "example.com") return 3;
    for (auto family : {v::Family::ipv4, v::Family::ipv6}) {
        Bytes host(family == v::Family::ipv4 ? 4 : 16, 42);
        auto wire = fixture::encode({fixture::user, v::Command::connect, false, {family, 443, host}});
        if (wire.empty() || wire[21] != (host.size() == 4 ? 1 : 3)) return 4;
        for (std::size_t i = 0; i < wire.size(); ++i)
            if (!invalid(std::span(wire).first(i), v::Error::incomplete)) return 5;
        auto address = v::parse_request(wire);
        if (!address || address->consumed != wire.size() || address->target.family != family ||
            !std::ranges::equal(address->target.host, host)) return 6;
    }
    Bytes domain(256,'a');
    auto large = request;
    large.target.host = domain;
    if (large.valid()) return 8;
    large.target.host = std::span(domain).first(255);
    auto maximum = fixture::encode(large);
    if (maximum.size() != 278) return 7;
    auto bad = request;
    bad.target.host = std::span<std::uint8_t const>(expected).first(3);
    if (bad.valid()) return 9;
    bad = request;
    bad.target.port = 0;
    if (bad.valid()) return 10;
    for (auto [index, value, error] : {std::tuple{0u,1u,v::Error::unsupported}, {17u,1u,v::Error::malformed},
        {18u,4u,v::Error::unsupported}, {21u,4u,v::Error::unsupported}, {22u,0u,v::Error::malformed},
        {23u,0u,v::Error::malformed}}) {
        auto malformed = expected;
        malformed[index] = static_cast<std::uint8_t>(value);
        if (!invalid(malformed, error)) return 11;
    }
    auto zero = expected;
    zero[19] = zero[20] = 0;
    if (!invalid(zero, v::Error::malformed)) return 12;
    v::Response response, unsupported, no_addon;
    if (response.receive({}) != 0 || response.receive(Bytes{0}) != 1 || response.complete() ||
        response.receive(Bytes{1}) != 1 || response.complete() || response.receive(Bytes{0xaa,'x'}) != 1 ||
        !response.complete() || unsupported.receive(Bytes{1,0}) || no_addon.receive(Bytes{0,0,'x'}) != 2 ||
        !no_addon.complete()) return 13;

    auto* resource = nx_protocol_resource(nx_builtin_vless(), NX_RESOURCE_BATCH);
    if (!resource) return 17;
    std::unique_ptr<void, decltype(nx_resource_v1::destroy)> batch(resource->create(),resource->destroy);
    if (!batch) return 53;
    fixture::Credentials credentials;
    auto dial = fixture::config(credentials,false,false,{},{},batch.get());
    auto repeated = fixture::config(credentials,false,false,{},{},batch.get());
    if (!dial || !repeated || credentials.reads != 1) return 54;
    batch.reset();
    auto fixed = fixture::config(credentials,false,false,{},"fixed");
    auto addressed = fixture::config(credentials,false,false,{},"packetaddr");
    auto* packets = nx_protocol_packet_stream(nx_builtin_vless());
    if (!fixed || !addressed || !nx_packet_stream_valid(packets) || credentials.reads != 3 ||
        packets->kind(dial.get(),nullptr) != NX_ASSOC_SHARED ||
        packets->kind(repeated.get(),nullptr) != NX_ASSOC_SHARED ||
        packets->kind(fixed.get(),nullptr) != NX_ASSOC_FIXED ||
        packets->kind(addressed.get(),nullptr) != NX_ASSOC_ADDRESSED) return 55;
    if (fixture::config(credentials,false,true,{},"fixed") ||
        fixture::config(credentials,false,false,{},"unknown")) return 56;
    credentials.files.push_back("a5a5a5a5-a5a5-a5a5-a5a5-a5a5a5a5a5a5");
    auto plain = fixture::config(credentials, true);
    auto vision = fixture::config(credentials, true, true);
    if (!plain || !vision || !all_splits(plain.get(), encoded, expected.size(), false) ||
        !server(plain.get(), expected, true) || !server(plain.get(), maximum, true)) return 18;
    auto other = expected;
    std::ranges::fill(std::span(other).subspan(1,16), 0xa5);
    if (!server(plain.get(), other, true, "user-1")) return 22;
    other[1] ^= 1;
    if (!server(plain.get(), other, false)) return 23;
    credentials.files[1] = credentials.files.front();
    if (fixture::config(credentials, true) || fixture::config(credentials, true, true)) return 24;
    credentials.files.clear();
    if (fixture::config(credentials, true)) return 25;
    for (unsigned i = 0; i < 300; ++i)
        credentials.files.push_back(std::format("{:08x}-0000-0000-0000-000000000000", i));
    auto full = fixture::config(credentials, true);
    auto last = expected;
    std::ranges::fill(std::span(last).subspan(1,16), 0);
    last[3] = 1;
    last[4] = 43;
    if (!full || !server(full.get(), last, true, "user-299")) return 28;

    request.vision = true;
    auto wire = fixture::encode(request);
    Bytes addon{18,0x0a,16,'x','t','l','s','-','r','p','r','x','-','v','i','s','i','o','n'};
    auto expected_vision = expected;
    expected_vision.erase(expected_vision.begin()+17);
    expected_vision.insert_range(expected_vision.begin()+17, addon);
    if (wire != expected_vision) return 29;
    for (std::size_t i = 0; i < wire.size(); ++i)
        if (!invalid(std::span(wire).first(i), v::Error::incomplete)) return 30;
    wire.push_back(42);
    auto flow = v::parse_request(wire);
    if (!flow || !flow->vision || flow->consumed != expected_vision.size() ||
        v::text(flow->target.host) != "example.com") return 31;
    auto unknown = expected_vision;
    unknown.insert(unknown.begin()+36, {0x12,2,0x11,0x22,0x18,1,0x25,1,2,3,4});
    unknown[17] += 11;
    if (!v::parse_request(unknown)) return 32;
    auto malformed = expected_vision;
    malformed[19] = 127;
    if (!invalid(malformed, v::Error::malformed)) return 33;
    malformed = expected_vision;
    malformed[18] = 0;
    if (!invalid(malformed, v::Error::malformed)) return 34;
    malformed = expected_vision;
    malformed[20] = 'z';
    if (!invalid(malformed, v::Error::unsupported)) return 35;
    if (!server(plain.get(), expected_vision, false)) return 36;
    large.vision = true;
    auto longest = fixture::encode(large);
    if (longest.size() != 296 || !server(vision.get(), longest, true)) return 37;
    auto duplicate = expected_vision;
    duplicate.insert(duplicate.begin()+36, {0x0a,1,'x'});
    duplicate[17] += 3;
    if (!invalid(duplicate, v::Error::unsupported)) return 38;
    auto overflow = expected_vision;
    overflow.insert(overflow.begin()+36, {0x18,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,2});
    overflow[17] += 11;
    if (!invalid(overflow, v::Error::malformed)) return 39;
    auto group = expected_vision;
    group.insert(group.begin()+36, 0x1b);
    ++group[17];
    if (!invalid(group, v::Error::unsupported)) return 40;
    longest.insert(longest.begin()+36, {0x12,0xea,1});
    longest.insert(longest.begin()+39, 234, 0x42);
    longest[17] = 255;
    if (longest.size() != v::max_request || !server(vision.get(), longest, true)) return 42;
    longest.append_range(v::bytes("data"));
    if (!all_splits(vision.get(), longest, v::max_request, true)) return 43;
    expected_vision[1] ^= 128;
    if (!server(vision.get(), expected_vision, false) || !server(vision.get(), expected, true)) return 46;
    auto udp = expected;
    udp[18] = 2;
    if (!server(vision.get(), udp, true)) return 51;
    auto mux = fixture::encode({fixture::user, v::Command::multiplex, false});
    if (!server(vision.get(), mux, true)) return 52;
    std::println("VLESS version 0 TCP, UDP, Vision, extended addons and credential lookup passed");
}
