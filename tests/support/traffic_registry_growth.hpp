namespace {
    auto test_traffic_registry() -> void {
        relay::TrafficRegistry registry;
        int wakes=0;
        auto* slot=registry.add({.can_close=true}, {&wakes, [](void* p) noexcept { ++*static_cast<int*>(p); }});
        require(slot && registry.request_close(slot->connection.id)==relay::TrafficCloseRequest::queued && wakes==1, "child close wake");
        registry.remove(*slot);
        auto* reused=registry.add({.can_close=true});
        require(reused==slot && registry.request_close(reused->connection.id)==relay::TrafficCloseRequest::queued && wakes==1, "retired wake detached");
        registry.remove(*reused);
        std::vector<relay::TrafficRegistry::Slot*> burst;
        for (unsigned n=0; n<1025; ++n) {
            auto* item=registry.add({});
            require(item!=nullptr, "grow traffic registry");
            burst.push_back(item);
        }
        auto first_id=burst.front()->connection.id;
        require(registry.totals_snapshot().active_sessions==burst.size(), "all growth slots active");
        for (std::size_t i=1; i<burst.size(); i+=2) registry.remove(*burst[i]);
        require(registry.find_connection(first_id).has_value(), "stable traffic ID after compaction");
        for (std::size_t i=0; i<burst.size(); i+=2) registry.remove(*burst[i]);
        require(!registry.totals_snapshot().active_sessions, "all growth slots returned");
    }
}
