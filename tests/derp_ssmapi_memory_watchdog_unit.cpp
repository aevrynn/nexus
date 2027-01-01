#include "../include/nexus/protocol_services.h"
#include "../include/nexus/protocol_keyed.h"
import std;
import config;
import plugin.tailscale.services;
import plugin.tailscale.derp_messages;
import plugin.sdk.stun;
import plugin.sdk.box;
import relay.plugin;
import relay.plugin_keys;
import cli.svc_listener_state;
import relay;
import control_api;
import control_api.types;
import memory.watchdog;
#include "support/control_service.hpp"

template <class T>
inline auto require(T const& cond, std::source_location loc = std::source_location::current()) -> void {
    if (!static_cast<bool>(cond)) { std::cerr << "FAIL " << loc.file_name() << ":" << loc.line() << "\n"; std::exit(1); }
}

#include "support/derp_fixture.hpp"
#include "support/derp_frames.hpp"

int main() {
    derp_fixture::relay_packets();
    derp_fixture::departure_notifications();
    derp_fixture::fragmented_frames();
    derp_fixture::changed_destination();
    derp_fixture::authorization();
    derp_fixture::verify_remote();
    derp_fixture::verify_directory();
    for (auto bad : {"unknown=42", "max-peers=-1", "listen-port=65536", "keepalive-timeout-ms=7200001",
                     R"(listen-host="not-an-address")", R"({ verify-client-key "short"; })"})
        require(!relay::plugin::load_service(derp_fixture::Service::options(bad)));
    auto mixed = derp_fixture::Service::options("max-peers=2");
    mixed.options = "derp-server max-peers=4";
    auto invalid = relay::plugin::load_service(mixed);
    require(!invalid && invalid.error().contains(config::PluginSpec::mixed_options_error));

    // Exercise the public service descriptor through the normal HTTP server.
    using Directory = relay::ListenerUserDirectory;
    using panel_fixture::request;
    control_api::HttpControlServer server;
    auto mounted = server.mount_services(panel_fixture::services());
    require(mounted && *mounted);
    auto& users = **mounted;
    auto post = [&](std::string_view body) { return request(server, "POST", "/server/v1/users", body); };
    require(post(panel_fixture::alice).contains("201 Created"));
    require(post(panel_fixture::alice).contains("400 Bad Request"));
    require(post(R"({"username":"other","uPSK":"kAAAA"})").contains("400 Bad Request"));
    require(post(R"({"username":"other","uPSK":"AQEBAQEBAQEBAQEBAQEBAQ==","byteQuot":1})").contains("400 Bad Request"));
    require(post(R"({"username":"other","username":"two","uPSK":"AQEBAQEBAQEBAQEBAQEBAQ=="})").contains("400 Bad Request"));
    require(request(server, "PUT", "/server/v1/users/absent", panel_fixture::rotate).contains("404 Not Found"));
    require(request(server, "GET", "/server/v10/users").contains("404 Not Found"));
    require(request(server, "GET", "/v1/ssmapi/users").contains("404 Not Found"));
    auto alice = users.find("alice");
    require(alice && alice->admits() && users.snapshot()->size() == 1);
    alice->record_bytes(true, 600);
    alice->record_bytes(false, 450);
    require(!alice->admits());
    auto response = request(server, "GET", "/ssmapi/stats");
    require(response.contains(R"("userCount":1)") && !response.contains("uPSK"));
    require(request(server, "PUT", "/server/v1/users/alice", panel_fixture::rotate).contains("204 No Content"));
    require(!users.find("alice")->admits() && !users.account("alice", alice->token));
    require(request(server, "DELETE", "/ssmapi/users/alice").contains("204 No Content"));
    require(!users.find("alice"));

    std::array<std::uint8_t, 16> key{};
    for (auto name : {"one", "two", "three", "four"})
        require(users.upsert(name, key, true, 0) == Directory::Result::ok);
    auto fourth = users.find("four");
    fourth->record_bytes(true, 17);
    fourth->record_bytes(false, 23);
    require(users.remove("two"));
    auto ordered = users.snapshot();
    require(ordered->size() == 3 && (*ordered)[0]->username == "one" &&
            (*ordered)[1]->username == "three" && (*ordered)[2]->username == "four");
    require(fourth->stats().up_bytes == 17 && users.find("three")->username == "three");
    require(users.upsert("four", key, true, 10) == Directory::Result::ok);
    auto reported = fourth->stats();
    require(reported.up_bytes == 17);
    fourth->record_bytes(true, 2);
    fourth->clear_stats(reported);
    fourth->clear_stats(reported);
    require(fourth->stats().up_bytes == 2 && !fourth->admits());

    // 3. Low-memory watchdog
    std::vector<memory::PressureLevel> events;
    memory::MemoryWatchdog wd(memory::WatchdogPolicy::ios_ne_50mib());
    require(wd.evaluate(20ull * 1024 * 1024, 1000, [&](auto lvl) { events.push_back(lvl); }) == memory::PressureLevel::normal);
    require(events.empty());
    require(wd.evaluate(38ull * 1024 * 1024, 2000, [&](auto lvl) { events.push_back(lvl); }) == memory::PressureLevel::soft);
    require(wd.evaluate(39ull * 1024 * 1024, 2500, [&](auto lvl) { events.push_back(lvl); }) == memory::PressureLevel::soft);
    require(events.size() == 1); // cooldown prevents spam
    auto record = [&](auto l) { events.push_back(l); };
    require(wd.evaluate(35ull * 1024 * 1024, 2510, record) == memory::PressureLevel::normal);
    require(wd.evaluate(38ull * 1024 * 1024, 2520, record) == memory::PressureLevel::soft);
    require(events.size() == 2 && events.back() == memory::PressureLevel::normal && wd.stats().soft_reclaims == 1);
    require(wd.evaluate(45ull * 1024 * 1024, 2530, record) == memory::PressureLevel::hard);
    require(events.size() == 3 && wd.stats().hard_reclaims == 1);
    require(wd.evaluate(49ull * 1024 * 1024, 2600, [&](auto lvl) { events.push_back(lvl); }) == memory::PressureLevel::emergency);
    require(!wd.should_admit_new_session() && events.size() == 4 && wd.stats().emergency_sheds == 1);
    require(memory::sample_process_rss_bytes() > 0);

    // Large directories retain insertion order after slot compaction.
    {
        Directory scale;
        for (int i = 0; i < 2500; ++i) {
            key[0] = static_cast<std::uint8_t>(i);
            require(scale.upsert(std::format("u{:04d}", i), key, i % 2 == 0, 1000) == Directory::Result::ok);
        }
        require(scale.find("u1500")->admits() && !scale.find("u1501")->admits());
        for (int i = 0; i < 1400; ++i) require(scale.remove(std::format("u{:04d}", i)));
        require(!scale.find("u0000") && !scale.find("u1399"));
        auto live = scale.snapshot();
        require(live->size() == 1100);
        for (int i = 1400; i < 2500; ++i) {
            auto got = scale.find(std::format("u{:04d}", i));
            require(got == (*live)[i - 1400] && got->key_span()[0] == static_cast<std::uint8_t>(i));
        }
        constexpr auto max = std::numeric_limits<std::uint64_t>::max();
        require(scale.upsert("quota-overflow", key, true, max - 5, Directory::Write::create,
                             {max - 10, 0, max - 1, 0}) == Directory::Result::ok);
        auto ov = scale.find("quota-overflow");
        ov->record_bytes(false, 20);
        ov->record_datagram(true, 0);
        ov->record_datagram(true, 0);
        require(!ov->admits() && ov->stats().up_packets == max);
    }

    // The host persists the traffic baseline independently of the service.
    {
        auto cache_dir = std::filesystem::temp_directory_path() /
            std::format("nexus-listener-cache-{}", std::chrono::steady_clock::now().time_since_epoch().count());
        auto cache_file = cache_dir / "cache.json";
        auto config = panel_fixture::services(cache_file.string());
        auto start = [&] {
            auto attached = server.mount_services(config);
            require(attached && *attached);
            return *attached;
        };
        server.stop();
        auto accounts = start();
        require(request(server, "GET", "/server/v1/").contains(R"("apiVersion":"v1")"));
        require(post(R"({"username":"bob","uPSK":"AQEBAQEBAQEBAQEBAQEBAQ==","byteQuota":500})").contains("201 Created"));
        auto bob = accounts->find("bob");
        bob->record_datagram(true, 120);
        bob->record_datagram(false, 340);
        require(request(server, "GET", "/ssmapi/stats?clear=1&clear=0").contains("400 Bad Request"));
        auto st1 = request(server, "GET", "/server/v1/stats?clear=true");
        require(st1.contains("200 OK") && st1.contains(R"("uplinkBytes":120)") && st1.contains(R"("users":[)"));
        auto st2 = request(server, "GET", "/ssmapi/stats");
        require(st2.contains("200 OK") && st2.contains(R"("uplinkBytes":0)"));
        server.stop_accepting();
        bob->record_datagram(true, 77);
        bob->record_datagram(false, 88);
        server.stop();
        require(std::filesystem::is_regular_file(cache_file));
        auto restored = start();
        auto copy = restored->find("bob");
        require(restored->snapshot()->size() == 1 && copy && !copy->admits());
        require(std::ranges::equal(copy->key_span(), bob->key_span()));
        auto stats = copy->stats();
        require(stats.up_bytes == 77 && stats.down_bytes == 88 && stats.up_packets == 1 && stats.down_packets == 1);
        server.stop();
        std::string legacy = R"({"version":1,"users":[]})";
        { std::ofstream file(cache_file); file << legacy; }
        auto rejected = server.mount_services(config);
        require(!rejected && rejected.error().contains("version 2"));
        server.stop();
        std::string retained;
        { std::ifstream file(cache_file); file >> retained; }
        require(retained == legacy);
        std::error_code ec;
        std::filesystem::remove_all(cache_dir, ec);

        // Minimal 20-byte RFC 5389 STUN Binding Request (no SOFTWARE attribute)
        std::array<std::uint8_t, 20> bare_stun{};
        bare_stun[0] = 0x00; bare_stun[1] = 0x01;
        std::ranges::copy(nexus::stun::cookie, bare_stun.begin() + 4);
        bare_stun[8] = 0x42; bare_stun[19] = 0x99;
        auto parsed_tx = nexus::stun::parse_binding_request(bare_stun, std::nullopt);
        require(parsed_tx.has_value() && (*parsed_tx)[0] == 0x42 && (*parsed_tx)[11] == 0x99);
        derp_fixture::Service relay("stun-enabled=#true stun-port=0");
        nx_socket_address from{.ip = {4, {192, 0, 2, 1}}, .port = 3478};
        std::array<std::uint8_t, 44> buffer{};
        std::ranges::copy(bare_stun, buffer.begin());
        nx_buffer reply{buffer.data(), buffer.size()};
        require(relay.api->datagram(relay.owner->configuration, &from, buffer.data(), bare_stun.size(), &reply) == 1);
        auto answer = nexus::stun::parse_response({nx_buffer_data(&reply), reply.length}, *parsed_tx);
        require(answer && answer->mapped == nexus::stun::Endpoint{4, {192, 0, 2, 1}, 3478});
    }

    std::println("derp-ssmapi-memory-watchdog-unit passed");
    return 0;
}
