#include "../include/nexus/protocol_keyed.h"
#include "../include/nexus/protocol_multiplex.h"
import std;
import relay.module_loader;
import relay.plugin;
#include "support/anytls_fixture.hpp"

namespace {
    std::size_t cleansed = 0, credential_wipes = 0, random_requests = 0;

    auto wipe(std::uint8_t* data, std::size_t length) noexcept -> void {
        relay::plugin::host_services()->crypto->cleanse(data, length);
        if (!std::ranges::all_of(std::span(data, length), [](auto b) { return b == 0; })) return;
        if (length == 32) ++cleansed;
        if (length == 34) ++credential_wipes;
    }

    auto single_user(nx_host_v1 host) -> void {
        using namespace anytls_test;
        host.secure_random = [](Byte*, std::size_t) noexcept -> int {
            ++random_requests;
            return -1;
        };
        // A single key and the fixed authentication padding need no random
        // seed. Failure must still propagate when sampling the first record.
        Endpoint client(NX_OUTBOUND, {"password"}, host);
        auto auth = client.take();
        {
            Endpoint server(NX_INBOUND, {"password"}, host);
            server.receive(auth);
            require(server.poll().principal == 0 && credential_wipes == 1);
            server.restart();
            auth[31] ^= 1;
            std::size_t used = 0;
            require(api().feed(server.get(), auth.data(), auth.size(), &used) < 0);
            require(used == auth.size() && credential_wipes == 2);
            server.restart();
            server.receive(std::span(auth).first(13));
            require(!(server.poll().flags & NX_MULTIPLEX_READY) && credential_wipes == 2);
        }
        require(credential_wipes == 3 && random_requests == 0);
        Id id = 0, ticket = 0;
        require(api().open(client.get(), &target, UINT64_MAX, &id, &ticket) < 0 && random_requests == 1);
        nx_multiplex_state state{};
        require(api().poll(client.get(), host.monotonic_ms(), &state) < 0);
        if (id) client.release(id);

        std::array<std::string_view, 2> users{"one", "two"};
        nx_multiplex_policy policy{};
        require(!configure(host, NX_INBOUND, users, policy) && random_requests == 2);
    }
}

auto main() -> int {
    using namespace anytls_test;
    auto host = *relay::plugin::host_services();
    auto crypto = *host.crypto;
    crypto.cleanse = wipe;
    host.crypto = &crypto;
    Wire auth;
    {
        Endpoint client(NX_OUTBOUND, {"password"}, host);
        auth = client.take();
        require(auth.size() == 64);
        std::string encoded;
        for (auto byte : std::span(auth).first(32)) encoded += std::format("{:02x}", byte);
        require(encoded == "5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8");
    }
    require(cleansed == 1 && credential_wipes == 0);
    single_user(host);
    Endpoint server(NX_INBOUND, {"x", "password"});
    server.receive(auth);
    require(server.poll().principal == 1);
    server.restart();
    Endpoint second(NX_OUTBOUND, {"x"});
    auto other = second.take();
    server.receive(other);
    require(server.poll().principal == 0);
    server.restart();
    auth[31] ^= 1;
    std::size_t used = 0;
    require(api().feed(server.get(), auth.data(), auth.size(), &used) < 0);
    require(used == auth.size());

    nx_multiplex_policy policy{};
    std::array<std::string_view, 2> repeated{"same", "same"}, too_many{"a", "b"};
    require(!configure(host, NX_INBOUND, repeated, policy));
    require(!configure(host, NX_OUTBOUND, too_many, policy));
    require(!configure(host, NX_INBOUND, {}, policy));
    for (auto const& password : {std::string{}, std::string(4097, 'a')}) {
        std::array<std::string_view, 1> user{password};
        require(!configure(host, NX_OUTBOUND, user, policy));
    }
    std::string longest(4096, 'a');
    std::array<std::string_view, 1> user{longest};
    require(configure(host, NX_OUTBOUND, user, policy) != nullptr);

    // Read the advertised hash from the actual client settings. The first
    // packet always fits the 84-byte command group inside its 100..399 cover.
    Endpoint shaped(NX_OUTBOUND);
    for (int i = 0; i < 64; ++i) {
        shaped.restart();
        require(shaped.take().size() == 64);
        auto id = shaped.open();
        auto wire = shaped.take();
        require(wire.size() >= 100 && wire.size() < 400 && wire[0] == 4);
        auto fingerprint = std::string_view(reinterpret_cast<char const*>(wire.data() + 31), 32);
        require(fingerprint == "75cff2ad89aadf5e257059ee571ebe11");
        shaped.release(id);
    }
    auto truncated = *host.keys;
    truncated.size = offsetof(nx_key_services_v1, md5_fingerprint);
    host.keys = &truncated;
    require(!configure(host, NX_OUTBOUND, user, policy));
    std::println("AnyTLS password digests, credential cleanup, duplicate keys, host capabilities and entropy passed");
}
