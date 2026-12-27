
import std;
import crypto;
import tailscale.derp;
import tailscale.derp_messages;
import tailscale.derp_server;
import tailscale.stun;
import tailscale.box;
import control_api.ssmapi;
import memory.watchdog;

template <class T>
inline auto require(T const& cond, std::source_location loc = std::source_location::current()) -> void {
    if (!static_cast<bool>(cond)) { std::cerr << "FAIL " << loc.file_name() << ":" << loc.line() << "\n"; std::exit(1); }
}

namespace {
    auto make_client_info(crypto::X25519Private const& cli, tailscale::derp::Key const& srv_pub)
        -> std::vector<std::uint8_t> {
        auto cli_pub = *cli.public_key();
        auto shared = *tailscale::box::SharedKey::derive(cli, srv_pub);
        tailscale::derp::Nonce nonce{};
        require(crypto::random_bytes(nonce).has_value());
        std::string_view info = "{\"version\":2}";
        std::vector<std::uint8_t> sealed(info.size() + tailscale::box::tag_size);
        auto n = *shared.seal_to(sealed, nonce,
            std::span(reinterpret_cast<std::uint8_t const*>(info.data()), info.size()));
        sealed.resize(n);
        return *tailscale::derp::encode_client_info(cli_pub, nonce, sealed);
    }
}

int main() {
    // 1. Standalone DERP relay
    auto srv = tailscale::derp::DerpRelayServer::generate(16);
    require(srv.has_value());
    auto alice = *crypto::X25519Private::generate();
    auto bob = *crypto::X25519Private::generate();
    auto alice_pub = *alice.public_key();
    auto bob_pub = *bob.public_key();

    require(srv->accept_connection(1).has_value());
    require(srv->accept_connection(2).has_value());

    {
        tailscale::derp::Decoder d1, d2;
        auto ci1 = make_client_info(alice, srv->public_key());
        auto ci2 = make_client_info(bob, srv->public_key());
        require(d1.feed(ci1).ready && d2.feed(ci2).ready);
        auto r1 = srv->handle_frame(1, *d1.frame(), 100);
        auto r2 = srv->handle_frame(2, *d2.frame(), 101);
        require(r1 && r1->size() == 1 && r2 && r2->size() == 1);
        require(srv->has_peer(alice_pub) && srv->has_peer(bob_pub) && srv->stats().connected_peers == 2);
    }

    std::vector<std::uint8_t> payload{0xde, 0xad, 0xbe, 0xef};
    auto send_wire = *tailscale::derp::encode_packet(tailscale::derp::Type::send_packet, bob_pub, payload);
    {
        tailscale::derp::Decoder d;
        require(d.feed(send_wire).ready);
        auto fwd = srv->handle_frame(1, *d.frame(), 200);
        require(fwd && fwd->size() == 1 && (*fwd)[0].connection_id == 2);
        tailscale::derp::Decoder d_out;
        require(d_out.feed((*fwd)[0].frame).ready);
        auto recv = *tailscale::derp::parse_packet(*d_out.frame(), tailscale::derp::Type::recv_packet);
        require(recv.peer == alice_pub && std::ranges::equal(recv.bytes, payload));
    }

    std::array<std::uint8_t, 8> ping_tok{1, 2, 3, 4, 5, 6, 7, 8};
    auto ping_wire = *tailscale::derp::encode_ping(tailscale::derp::Type::ping, ping_tok);
    {
        tailscale::derp::Decoder d;
        require(d.feed(ping_wire).ready);
        auto pr = srv->handle_frame(1, *d.frame(), 210);
        require(pr && pr->size() == 1 && srv->stats().pings_replied == 1);
    }
    auto gone = srv->disconnect(2);
    require(gone.size() == 1 && !srv->has_peer(bob_pub) && srv->stats().connected_peers == 1);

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

        auto srv2 = *tailscale::derp::DerpRelayServer::generate(8);
        auto allowed = *crypto::X25519Private::generate();
        auto denied = *crypto::X25519Private::generate();
        srv2.set_allowed_peers({*allowed.public_key()});
        {
            auto w_denied = make_client_info(denied, srv2.public_key());
            tailscale::derp::Decoder dd;
            require(dd.feed(w_denied).ready);
            require(!srv2.handle_frame(1, *dd.frame(), 1000).has_value());
            auto w_allowed = make_client_info(allowed, srv2.public_key());
            tailscale::derp::Decoder da;
            require(da.feed(w_allowed).ready);
            require(srv2.handle_frame(2, *da.frame(), 1000).has_value());
        }
        auto ka_ok = srv2.collect_keepalives(1050, 500);
        require(ka_ok.size() == 1 && !ka_ok[0].close_after && !ka_ok[0].frame.empty());
        auto ka_evict = srv2.collect_keepalives(1600, 500);
        require(ka_evict.size() == 1 && ka_evict[0].close_after);

        // Minimal 20-byte RFC 5389 STUN Binding Request (no SOFTWARE attribute)
        std::array<std::uint8_t, 20> bare_stun{};
        bare_stun[0] = 0x00; bare_stun[1] = 0x01;
        std::ranges::copy(tailscale::stun::cookie, bare_stun.begin() + 4);
        bare_stun[8] = 0x42; bare_stun[19] = 0x99;
        auto parsed_tx = tailscale::stun::parse_rfc5389_binding_request(bare_stun);
        require(parsed_tx.has_value() && (*parsed_tx)[0] == 0x42 && (*parsed_tx)[11] == 0x99);
    }

    std::println("derp-ssmapi-memory-watchdog-unit passed");
    return 0;
}
