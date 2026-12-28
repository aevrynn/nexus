#pragma once

// Managed fetches may complete successfully after cancellation (for example,
// from an offline cache). Never let that success advance the candidate.
struct CanceledFetch {
    static inline int calls = 0;
    static inline int canceled = 0;
    static inline bool from_signal = false;

    static auto cancel(std::stop_token stop) -> void {
        ++calls;
        check(stop.stop_possible(), "foreground fetch receives a live stop token");
        if (!stop.stop_possible()) return;
        std::latch notified(1);
        std::stop_callback on_stop(stop, [&]() noexcept {
            // This takes the lifecycle mutex. Stop callbacks must run outside it.
            nexus_core_request_network_change();
            notified.count_down();
        });
        if (from_signal) cli::run_detail::handle_signal(0);
        else nexus_core_request_stop();
        notified.wait();
        ++canceled;
    }

    static auto rules(config::Config const&, config::BlockRules const&,
        cli::RulesetValidator const&, bool, std::stop_token stop, void*) -> std::expected<cli::ManagedRulesetFetchResult, std::string> {
        cancel(stop);
        return cli::ManagedRulesetFetchResult{"canceled.test\n", {"etag", {}}, false};
    }

    static auto provider(config::Config const&, config::ProxyProviderConfig const& spec,
        std::string_view, bool, std::stop_token stop, void*) -> std::expected<cli::ManagedProviderFetchResult, std::string> {
        cancel(stop);
        return cli::ManagedProviderFetchResult{.body = "socks5://127.0.0.1:1081#" + spec.name + "\n"};
    }
};

auto test_config_fetch_stop(TempDir const& tmp) -> void {
    using namespace cli::run_detail;
    cli::register_managed_ruleset_fetcher(&CanceledFetch::rules);
    cli::register_managed_provider_fetcher(&CanceledFetch::provider);
    struct Reset {
        ~Reset() {
            cli::register_managed_ruleset_fetcher(nullptr);
            cli::register_managed_provider_fetcher(nullptr);
            cli::reset_proxy_signals();
        }
    } reset;

    auto path = (tmp.path / "stop.kdl").string();
    constexpr std::string_view manifest = R"kdl(
dns { servers { udp "sys" host="127.0.0.1" port=53; }; final "sys"; }
http-clients { hc { outbound "direct"; domain-resolver "sys"; ca-file "/tmp/ca.pem"; }; }
proxy-providers {
    http "a" { url "https://mock.test/a"; http-client "hc"; format "uri"; }
    http "b" { url "https://mock.test/b"; http-client "hc"; format "uri"; }
}
inbounds { socks5 "in" { listen "127.0.0.1:1080"; authentication "none"; }; }
outbounds { direct; selector "g" { use "a"; use "b"; }; }
routing { final "g"; })kdl";
    cli::reset_proxy_signals();
    {
        ProxyRunStop run;
        auto stop = run.fetch_stop(false);
        auto staged = cli::ProxyProviderManager::prepare_readonly(manifest, path, true, stop);
        check(!staged && staged.error().contains("canceled") &&
            CanceledFetch::calls == 1 && CanceledFetch::canceled == 1,
            "stop cancels the first provider and skips later downloads");
        check(!cli::ProxyProviderManager::prepare_readonly(manifest, path, true, stop) && CanceledFetch::calls == 1,
            "pre-canceled provider startup never issues a request");
    }
    config::Config cfg;
    for (auto name : {"first", "second"})
        cfg.route_sets.push_back({name, {.format = config::RuleFormat::domain_list,
            .url = std::string("https://mock.test/") + name, .update_interval_ms = 60000}});
    RemoteRulesetManager manager;
    {
        cli::reset_proxy_signals();
        ProxyRunStop run;
        route_config::RuleFileInput input(path);
        auto initial = manager.fetch_initial(cfg, input, run.fetch_stop(false));
        check(!initial && initial.error().contains("canceled") && !manager.has_remote() &&
            CanceledFetch::calls == 2 && CanceledFetch::canceled == 2,
            "a second embedded run has a fresh stop source and skips the second rule-set on stop");
    }
    {
        cli::reset_proxy_signals();
        ProxyRunStop run;
#ifndef _WIN32
        CanceledFetch::from_signal = true;
#endif
        route_config::RuleFileInput input(path);
        auto candidate = manager.prepare_reload(cfg, input, run.fetch_stop(CanceledFetch::from_signal));
        check(!candidate && candidate.error().contains("canceled") && !manager.has_remote() &&
            CanceledFetch::calls == 3 && CanceledFetch::canceled == 3,
            "stop also interrupts a foreground rule-set refresh");
    }
    cli::reset_proxy_signals();
    {
        cli::request_proxy_stop();
        ProxyRunStop run;
        check(run.fetch_stop(false).stop_requested(), "stop before registration survives run initialization");
    }
    {
        cli::reset_proxy_signals();
        auto prior = [] {
            ProxyRunStop run;
            return ProxyRunStop::mark_stopping();
        }();
        cli::reset_proxy_signals();
        ProxyRunStop next;
        prior.request_stop();
        check(!next.fetch_stop(false).stop_requested(), "delayed stop callbacks only affect the captured generation");
    }
    {
        CanceledFetch::from_signal = false;
        // Embedded runs load native KDL only. Exercise cancellation during a
        // remote rule-set fetch before readiness, including the following run.
        write_text(path, R"kdl(
dns { servers { udp "sys" host="127.0.0.1" port=53; }; final "sys"; }
http-clients { hc { outbound "direct"; domain-resolver "sys"; ca-file "/tmp/ca.pem"; }; }
inbounds { socks5 "in" { listen "127.0.0.1:1080"; authentication "none"; }; }
outbounds { direct; }
routing {
    rulesets { rs url="https://mock.test/first" http-client="hc" format="domain-list" update-interval-ms=60000; }
    rules { - rule-set="rs" to="direct"; }
    final "direct"
})kdl");
        std::string command = "run", flag = "--config";
        char* argv[] = {command.data(), flag.data(), path.data()};
        bool ready = false;
        auto mark_ready = +[](void* raw) {
            *static_cast<bool*>(raw) = true;
            nexus_core_request_stop();
        };
        for (int i = 0; i < 2; ++i) {
            auto status = nexus_core_run_args_with_ready(3, argv, mark_ready, &ready);
            check(status == 0 && !ready && !nexus_core_is_running() &&
                CanceledFetch::calls == 4 + i && CanceledFetch::canceled == 4 + i,
                "embedded cancellation suppresses readiness and releases the lifecycle for another run");
        }
    }
    config::Config current;
    current.certificate_providers = {{.name = "web", .endpoint_tag = "ts-a"}, {.name = "api", .endpoint_tag = "ts-b"}};
    auto candidate = current;
    std::ranges::reverse(candidate.certificate_providers);
    check(reload_process_options_match(current, candidate) &&
        classify_reload_restart_reasons(current, candidate, true, false, false).empty(),
        "reordering named certificate providers keeps their bindings");
    candidate.certificate_providers.front().endpoint_tag = "ts-a";
    check(!reload_process_options_match(current, candidate) &&
        std::ranges::contains(classify_reload_restart_reasons(current, candidate, true, false, false), "services"),
        "changing a named certificate provider endpoint requires restarting its service");
}
