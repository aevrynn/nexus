#pragma once

    auto test_multi_provider_watch(cli::ProxyProviderManager::StagedReload& watch, std::string_view raw_cfg,
        std::filesystem::path const& sub_a, std::filesystem::path const& sub_b) -> void {
        auto summaries = watch.summaries();
        check(watch.has_providers() && !watch.needs_http_pool() && summaries.size() == 2 &&
              summaries[0].proxy_count == 1 && summaries[1].proxy_count == 1, "file watch reports both providers");
        watch.published();
        auto stamp = std::filesystem::last_write_time(sub_a) + std::chrono::seconds(5);
        write_text(sub_a, "proxies:\n  - {name: \"edge\", type: socks5, server: 127.0.0.1, port: 18803}\n");
        std::filesystem::last_write_time(sub_a, stamp);
        std::filesystem::remove(sub_b);
        std::vector<std::string> errors;
        constexpr auto all_due = std::chrono::steady_clock::time_point::max();
        check(watch.refresh_due(all_due, {}, nullptr, errors) && errors.size() == 1,
              "failed subscription keeps its last version while a sibling refreshes");
        auto next = watch.expand_kdl(raw_cfg);
        check(next && next->contains("18803") && next->contains("18802") && !next->contains("18801"),
              "candidate combines the updated and last usable subscriptions");
        write_text(sub_b, "proxies:\n  - {name: \"edge\", type: socks5, server: 127.0.0.1, port: 18802}\n");
        errors.clear();
        check(!watch.refresh_due(watch.next_refresh(), {}, nullptr, errors) && errors.empty(),
              "unchanged fast subscription cannot retry an unpublished slow subscription");
        check(watch.refresh_due(all_due, {}, nullptr, errors) && errors.empty(),
              "slow subscription retries its unchanged candidate at its own deadline");
        watch.published();
        check(!watch.refresh_due(all_due, {}, nullptr, errors), "published files skip redundant updates");
        write_text(sub_b,
            "proxies:\n"
            "  - {name: \"edge\", type: socks5, server: 127.0.0.1, port: 18802}\n"
            "  - {name: \"extra\", type: socks5, server: 127.0.0.1, port: 18804}\n");
        check(watch.refresh_due(watch.next_refresh(), {}, nullptr, errors) && errors.empty(),
              "adding another node triggers the next scheduled update");
        summaries = watch.summaries();
        check(summaries.size() == 2 && summaries[0].proxy_count == 1 && summaries[1].proxy_count == 2,
              "watch updates the count for only the changed subscription");
    }
