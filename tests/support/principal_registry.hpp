namespace {
    auto test_principal_registry() -> void {
        relay::PrincipalRegistry registry;
        std::vector<relay::PrincipalLimits> users;
        for (auto i = 257; i > 0; --i)
            users.push_back({.name = std::format("user-{:03}", i), .connections = 2, .streams = 1});
        auto original = registry.prepare("entry", users);
        auto const entries = original->entries();
        require(entries.size() == users.size(), "every named principal accounted for");
        for (std::size_t i = 0; i < entries.size(); ++i)
            require(&entries[i] == original->find(users[users.size() - i - 1].name), "ordered policy index");

        auto const* old = original->find("user-123");
        auto const id = old->id();
        auto held = old->acquire(relay::PrincipalResource::connection);
        require(held.has_value(), "old listener holds a quota slot");
        auto other = registry.prepare("another", users);
        require(other->find("user-123")->id() != id, "identical usernames on distinct listeners remain independent");

        // This generation no longer lists the user, but the retired listener
        // is still draining. Reintroducing the user must see its open slot.
        auto interim = registry.prepare("entry", std::span(users).first(10));
        require(!interim->find("user-123"), "removed user is hidden");
        std::array limits{relay::PrincipalLimits{.name = "user-123", .connections = 1}};
        auto staged = registry.prepare("entry", limits);
        auto* current = staged->find("user-123");
        require(current && current->id() == id && !current->acquire(relay::PrincipalResource::connection),
                "reintroduced principal inherits retired usage");
        require(old->usage().rejected_connections == 1, "shared rejection counters");
        staged.reset();
        require(old->acquire(relay::PrincipalResource::connection).has_value(), "rollback retains old limit");
        held.reset();
        original.reset();
        auto fresh = registry.prepare("entry", limits);
        auto* principal = fresh->find("user-123");
        require(principal && principal->id() != id && !principal->usage().rejected_connections,
                "last owning policy released its counters");
    }
}
