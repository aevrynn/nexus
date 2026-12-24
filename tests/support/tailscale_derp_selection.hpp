namespace {
    auto test_derp_selection_edges() -> void {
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
