namespace {
    auto test_derp_ip_only() -> void {
        using namespace std::chrono_literals;
        ds::DerpMap map;
        auto update = [&](std::string_view fields) {
            std::string raw = R"({"Regions":{"1":{"RegionID":1,"Nodes":[{"RegionID":1,)";
            raw += fields;
            raw += "}]}}}";
            return ds::apply_derp_map_delta(map, {cm::Presence::value, raw});
        };
        require(update(R"("IPv4":"192.0.2.1","IPv6":"none")").has_value(), "DERP without HostName");
        ds::DerpMapSelector selector;
        auto now = Clock::now();
        selector.apply_map(map);
        auto v4 = selector.select_home(now);
        require(v4 && v4->authority == "192.0.2.1" && v4->tls_server_name == v4->authority &&
                v4->ipv6_disabled && v4->node_name == v4->authority, "IPv4 authority and TLS identity");
        auto probes = selector.probe_targets();
        require(probes.size() == 1 && probes[0].ipv4 == v4->ipv4 && probes[0].ipv6_disabled, "STUN family policy");
        require(update(R"("HostName":"","IPv4":"none","IPv6":"2001:db8::1","CertName":"relay.test","DERPPort":8443)").has_value(),
                "empty HostName with IPv6");
        selector.apply_map(map);
        auto v6 = selector.select_home(now);
        require(v6 && v6->authority == "[2001:db8::1]:8443" && v6->tls_server_name == "relay.test" &&
                v6->ipv4_disabled, "IPv6 authority keeps explicit CertName");
        auto previous = map;
        for (auto invalid : {R"("IPv4":"none")", R"("IPv4":"::1")", R"("IPv6":"0.0.0.1")",
                             R"("IPv4":"0.0.0.0","IPv6":"::")", R"("HostName":"bad name","IPv4":"192.0.2.1")"})
            require(!update(invalid) && map == previous, "bad DERP identity preserves previous map");

        auto& node = map.regions.at(1).nodes.front();
        selector.record_probe_rtt(1, node.name, 3ms, now);
        node.stun_port++;
        selector.apply_map(map);
        require(!selector.select_home(now)->measured_rtt, "changing STUN port expires RTT");
        selector.record_probe_rtt(1, node.name, 4ms, now);
        node.stun_test_ip = "2001:db8::2";
        selector.apply_map(map);
        require(!selector.select_home(now)->measured_rtt, "changing STUN address expires RTT");
        node.ipv6 = "none";
        selector.apply_map(map);
        require(!selector.select_home(now) && !selector.probe_target_count(), "both address families disabled");
    }

    auto test_derp_selection_edges() -> void {
        test_derp_ip_only();
        using namespace std::chrono_literals;
        ds::DerpMapSelector selector({.preferred_home_region=1, .home_min_dwell=60s, .probe_ttl=5s});
        ds::DerpMap map;
        auto const now = Clock::now();
        std::string long_name(60, 'x');
        for (std::uint16_t id = 1; id <= 3; ++id) {
            auto& region = map.regions[id];
            region.region_id = id;
            region.avoid = id == 1;
            region.nodes.push_back({.name=long_name, .region_id=id, .host_name="relay.example"});
        }
        selector.apply_map(map, 1);
        require(selector.probe_target_count() == 2 && selector.probe_targets().size() == 2, "probe budget skips avoided regions");
        auto generation = selector.generation();
        auto invalid = R"({"HomeParams":{"RegionScore":{"2":0.01}},"Regions":{"invalid":{}}})";
        require(!ds::apply_derp_map_delta(map, {cm::Presence::value, invalid}) && map.region_scores.empty() &&
                map.regions.size() == 3, "invalid region does not partially apply scores");
        require(!selector.apply_map(map, 1) && generation == selector.generation(), "unchanged map keeps probe generation");
        selector.record_probe_rtt(1, long_name, 1ms, now);
        selector.record_probe_rtt(2, long_name, 10ms, now);
        selector.record_probe_rtt(3, long_name, 10ms, now);
        auto selected = selector.select_home(now);
        require(selected && selected->region_id == 2 && selected->node_name == long_name, "avoid before anchor and stable RTT ties");
        selector.record_probe_rtt(3, long_name, 2ms, now + 2s);
        require(selector.select_home(now + 5s)->region_id == 2, "dwell includes probe TTL boundary");
        require(selector.select_home(now + 6s)->region_id == 3, "expired RTT cannot pin home during dwell");
        for (auto& [id, region] : map.regions) region.avoid = true;
        selector.apply_map(map);
        selector.record_probe_rtt(1, long_name, 1ms, now + 8s, generation);
        require(selector.probe_target_count() == 0 && selector.probe_targets().empty(), "no probes in avoided regions");
        require(selector.select_home(now + 8s)->region_id == 1, "all avoided regions remain available without probes");
        auto peer = selector.select_for_region(1, now + 8s);
        require(peer && !peer->measured_rtt && peer->effective_score_us == 0, "expired peer score");
    }
}
