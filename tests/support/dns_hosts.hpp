    // Included with the hosts transport's synchronous coroutine harness.
    auto check_hosts_priority(dns::detail::ProtectedQuery const& query, corosio::io_context& io) -> void {
        auto addresses = [&](std::string name) {
            auto answer = sync_run(io, run_hosts_query(query, io, std::move(name), 1));
            require(answer.has_value(), "hosts query completed");
            std::vector<std::uint8_t> tails;
            for (auto const& rr : answer->records) {
                if (rr.type != 1) continue;
                require(rr.data_length == 4 && rr.data_offset + 4 <= answer->wire.size(), "A record bounds");
                tails.push_back(answer->wire[rr.data_offset + 3]);
            }
            return tails;
        };
        using Values = std::vector<std::uint8_t>;
        require(addresses("exact.wild.test") == Values{1}, "exact before wildcard and suffix");
        require(addresses("wild.test") == Values{4}, "wildcard excludes base");
        require(addresses("sub.wild.test") == Values{2}, "wildcard before equal suffix");
        require(addresses("A.WILD.TEST") == Values{5}, "longest matching suffix, normalized base");
        require(addresses("deep.child.a.wild.test") == Values{6, 7}, "longest wildcard, merged in source order");
        require(addresses("alias.test") == Values{2}, "CNAME target follows same precedence");
        require(addresses("notwild.test").empty(), "suffix begins on label boundary");
    }
