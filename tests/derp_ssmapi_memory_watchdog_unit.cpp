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
import control_api.ssmapi;
import memory.watchdog;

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

    // 2. ssmapi multi-user CRUD, quota & HTTP routing
    control_api::ssmapi::UserStore users;
    auto c1 = control_api::ssmapi::handle_http_request(users, "POST", "/v1/ssmapi/users",
        R"({"username":"alice","uPSK":"kAAAA","enabled":true,"byteQuota":1000})");
    require(c1.status == 201);
    require(users.within_quota("alice"));
    require(users.record_traffic("alice", 600, 450, 5, 6));
    require(!users.within_quota("alice"));
    require(control_api::ssmapi::handle_http_request(users, "GET", "/v1/ssmapi/stats", {}).json.contains("\"userCount\":1"));
    require(control_api::ssmapi::handle_http_request(users, "DELETE", "/v1/ssmapi/users/alice", {}).status == 204);
    require(!users.get_user("alice").has_value());

    for (auto name : {"one", "two", "three", "four"}) {
        control_api::ssmapi::UserRecord user;
        user.username = name;
        user.u_psk = "test";
        require(users.upsert_user(std::move(user)).has_value());
    }
    require(users.record_traffic("four", 17, 23) && users.remove_user("two"));
    auto ordered = users.list_users();
    require(ordered.size() == 3 && ordered[0].username == "one" &&
            ordered[1].username == "three" && ordered[2].username == "four");
    auto fourth = users.get_user("four");
    require(fourth && fourth->uplink_bytes == 17 && users.get_user("three")->username == "three");
    fourth->uplink_bytes = 0;
    require(users.upsert_user(*fourth).has_value() && users.get_user("four")->uplink_bytes == 17);
    require(users.restore_user(*fourth).has_value() && users.get_user("four")->uplink_bytes == 0);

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

    // 4. SSMAPI O(1) index & swap-pop > 1024 users
    {
        control_api::ssmapi::UserStore scale_store;
        for (int i = 0; i < 2500; ++i) {
            control_api::ssmapi::UserRecord rec;
            rec.username = std::format("u{:04d}", i);
            rec.u_psk = "psk-" + std::to_string(i);
            rec.enabled = (i % 2) == 0;
            rec.byte_quota = 1000;
            auto r = scale_store.upsert_user(std::move(rec));
            require(r.has_value());
        }
        require(scale_store.get_user("u1500").has_value() && scale_store.within_quota("u1500"));
        require(scale_store.get_user("u1501").has_value() && !scale_store.within_quota("u1501"));
        for (int i = 0; i < 1000; ++i) require(scale_store.remove_user(std::format("u{:04d}", i)));
        require(!scale_store.get_user("u0000").has_value() && !scale_store.get_user("u0999").has_value());
        for (int i = 1000; i < 2500; ++i) {
            auto got = scale_store.get_user(std::format("u{:04d}", i));
            require(got && got->u_psk == "psk-" + std::to_string(i));
        }
        control_api::ssmapi::UserRecord ov;
        ov.username = "quota-overflow";
        ov.u_psk = "k-ov";
        ov.enabled = true;
        ov.byte_quota = std::numeric_limits<std::uint64_t>::max() - 5ULL;
        require(scale_store.upsert_user(std::move(ov)).has_value());
        require(scale_store.record_traffic("quota-overflow", std::numeric_limits<std::uint64_t>::max() - 10ULL, 20ULL,
                                          std::numeric_limits<std::uint64_t>::max() - 1ULL, 5ULL));
        require(scale_store.record_traffic("quota-overflow", 0ULL, 0ULL, 5ULL, 0ULL));
        require(!scale_store.within_quota("quota-overflow"));
        auto ov_got = scale_store.get_user("quota-overflow");
        require(ov_got && ov_got->uplink_packets == std::numeric_limits<std::uint64_t>::max());
    }

    // 5. Wave 8: SSMAPI /server/v1/, GET /, GET /stats?clear=true, cache-path persistence;
    //    DERP allowlist, keepalive/idle timeout, and RFC 5389 STUN without tailnode SOFTWARE.
    {
        control_api::ssmapi::UserStore s;
        require(control_api::ssmapi::handle_http_request(s, "GET", "/server/v1/", {}).json.contains("\"apiVersion\":\"v1\""));
        require(control_api::ssmapi::handle_http_request(s, "POST", "/server/v1/users",
            R"({"username":"bob","uPSK":"kBBBB","enabled":true,"byteQuota":0})").status == 201);
        require(s.record_traffic("bob", 120, 340, 2, 3));
        auto st1 = control_api::ssmapi::handle_http_request(s, "GET", "/server/v1/stats?clear=true", {});
        require(st1.status == 200 && st1.json.contains("\"uplinkBytes\":120") && st1.json.contains("\"users\":["));
        auto st2 = control_api::ssmapi::handle_http_request(s, "GET", "/server/v1/stats", {});
        require(st2.status == 200 && st2.json.contains("\"uplinkBytes\":0"));

        auto cache_dir = std::filesystem::temp_directory_path() / "nexus-ssmapi-cache-unit";
        auto cache_file = cache_dir / "cache.json";
        std::error_code ec;
        std::filesystem::remove_all(cache_dir, ec);
        require(s.record_traffic("bob", 77, 88, 1, 2));
        require(s.save_to_file(cache_file.string()).has_value());
        control_api::ssmapi::UserStore reloaded;
        auto n = reloaded.load_from_file(cache_file.string());
        require(n && *n == 1);
        auto bob = reloaded.get_user("bob");
        require(bob && bob->u_psk == "kBBBB" && bob->uplink_bytes == 77 && bob->downlink_bytes == 88);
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
