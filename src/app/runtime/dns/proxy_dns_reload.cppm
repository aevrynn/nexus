// Private DNS rule file loading, reverse cache creation and remote rule-set lifecycle.
export module cli.proxy_dns_reload;
import std;
import cli.proxy_run_state;
import cli.route_files;
import cli.outbounds;
import cli.dns_transports;
import config;
import coro.async_scheduler;
import dns.message_program;
import dns.policy;
import dns.reverse;
import logging;
import logging.cli;
import platform.network_state;
import relay;

export namespace cli::run_detail {
    inline auto make_reverse_cache(std::optional<std::size_t> capacity = {}) -> std::shared_ptr<dns::ReverseCache> {
        std::random_device rd;
        std::array<std::uint64_t, 2> key{
            (std::uint64_t(rd()) << 32) | std::uint64_t(rd()),
            (std::uint64_t(rd()) << 32) | std::uint64_t(rd())
        };
        return std::make_shared<dns::ReverseCache>(capacity.value_or(dns::ReverseCache::default_capacity), 1, key);
    }

    struct DnsRuleSource {
        std::shared_ptr<relay::RouteSnapshots> snapshots;
        std::shared_ptr<::platform::network::Monitor const> network;
        auto operator()() const -> dns::MessageRuleSnapshot {
            if (!snapshots) return {};
            auto generation = snapshots->load(std::memory_order_acquire);
            if (!generation || generation->empty() || !generation->front().dns) return {};
            auto const& dns = generation->front().dns;
            auto result = dns::MessageRuleSnapshot{{dns, &dns->rules}, dns->view};
            if (network) if (auto view = network->get()) result.gateway_macs = view->gateway_macs;
            result.transports = generation->front().dns_transports;
            return result;
        }
    };

    inline auto dns_rule_source(std::shared_ptr<relay::RouteSnapshots> snapshots,
        std::shared_ptr<::platform::network::Monitor const> network = {}) -> DnsRuleSource {
        return {std::move(snapshots), std::move(network)};
    }

    class RemoteRulesetManager {
        struct Entry {
            config::BlockRules spec;
            std::shared_ptr<std::string const> body;
            cli::RulesetValidator validator;
            std::string client_sig;
            std::uint64_t fetched_at = 0;
            std::chrono::steady_clock::time_point fetched_steady{};
            std::chrono::steady_clock::time_point next_refresh{};
        };
        mutable std::mutex mutex_;
        std::vector<Entry> entries_;
        std::uint64_t generation_ = 0;
        std::uint64_t active_generation_ = 0;
        std::atomic<bool> updated_{false};
        std::shared_ptr<void> http_pool_;
        coro::AsyncLoop loop_;

        static auto sha256_equal_ci(std::string_view a, std::string_view b) noexcept -> bool {
            if (a.size() != b.size()) return false;
            auto lower = [](char c) noexcept { return (c >= 'A' && c <= 'F') ? static_cast<char>(c - 'A' + 'a') : c; };
            return std::ranges::equal(a, b, {}, lower, lower);
        }

        static auto same_identity(Entry const& e, config::BlockRules const& spec, std::string_view csig) noexcept -> bool {
            return e.spec.url == spec.url && e.spec.format == spec.format &&
                sha256_equal_ci(e.spec.sha256, spec.sha256) && e.client_sig == csig;
        }

        static auto collect(config::Config const& config) -> std::expected<std::vector<config::BlockRules const*>, std::string> {
            std::vector<config::BlockRules const*> out;
            // Views point into config, not the growing output vector.
            std::map<std::string_view, std::string_view> hashes;
            auto add = [&](config::BlockRules const& spec) -> std::expected<void, std::string> {
                if (spec.url.empty()) return {};
                auto [it, inserted] = hashes.emplace(spec.url, spec.sha256);
                if (!inserted) {
                    if (!sha256_equal_ci(it->second, spec.sha256))
                        return std::unexpected("conflicting sha256 declarations for remote rule-set URL: " + spec.url);
                    return {};
                }
                out.push_back(&spec);
                return {};
            };
            for (auto const& [tag, spec] : config.route_sets)
                if (auto ok = add(spec); !ok) return std::unexpected(std::move(ok.error()));
            if (config.dns) for (auto const& ref : config.dns->rule_files)
                if (auto ok = add(ref.file); !ok) return std::unexpected(std::move(ok.error()));
            return out;
        }
    public:
        class StagedReload {
            friend class RemoteRulesetManager;
            std::vector<Entry> entries_;
        };

        ~RemoteRulesetManager() { stop(); }
        auto stop() noexcept -> void {
            loop_.stop();
            active_generation_ = 0;
            http_pool_.reset();
        }
        [[nodiscard]] auto has_remote() const noexcept -> bool {
            std::lock_guard lock(mutex_);
            return !entries_.empty();
        }
        [[nodiscard]] auto next_refresh_for(std::string_view url) const -> std::optional<std::chrono::steady_clock::time_point> {
            std::lock_guard lock(mutex_);
            auto it = std::ranges::find_if(entries_, [&](auto const& e) { return e.spec.url == url; });
            return it != entries_.end() ? std::optional(it->next_refresh) : std::nullopt;
        }
        [[nodiscard]] auto consume_updated() noexcept -> bool { return updated_.exchange(false, std::memory_order_acq_rel); }

        auto fetch_initial(config::Config const& config, route_config::RuleFileInput& input,
            ConfigFetchStop stop = {}) -> std::expected<void, std::string> {
            auto initial = prepare_reload(config, input, stop, true);
            if (!initial) return std::unexpected(std::move(initial.error()));
            if (stop.stop_requested()) return std::unexpected("remote rule-set load canceled");
            commit_reload(std::move(*initial));
            return {};
        }

        auto seed_cached(route_config::RuleFileInput& input) -> void {
            std::lock_guard lock(mutex_);
            for (auto const& entry : entries_) input.seed_shared(entry.spec.url, entry.body);
        }

        auto prepare_reload(config::Config const& config, route_config::RuleFileInput& input,
            ConfigFetchStop stop = {}, bool cold_start = false) -> std::expected<StagedReload, std::string> {
            if (stop.stop_requested()) return std::unexpected("remote rule-set load canceled");
            auto specs_exp = collect(config);
            if (!specs_exp) return std::unexpected(std::move(specs_exp.error()));
            auto const& specs = *specs_exp;
            StagedReload staged{};
            if (specs.empty()) return staged;
            std::vector<Entry> existing;
            if (!cold_start) {
                std::lock_guard lock(mutex_);
                existing = entries_;
            }
            std::map<std::string_view, Entry const*> by_url;
            for (auto const& entry : existing) by_url.emplace(entry.spec.url, &entry);
            staged.entries_.reserve(specs.size());
            auto now = std::chrono::steady_clock::now();
            auto now_unix = cli::current_unix_seconds();
            for (auto const* ref : specs) {
                auto const& spec = *ref;
                if (stop.stop_requested()) return std::unexpected("remote rule-set load canceled");
                auto csig = cli::http_client_signature(config, spec.http_client);
                if (cold_start) {
                    if (auto fresh = cli::probe_fresh_managed_ruleset_cache(config, spec, now_unix)) {
                        auto body = std::make_shared<std::string const>(std::move(fresh->body));
                        input.seed_shared(spec.url, body);
                        auto elapsed_ms = static_cast<std::uint64_t>(spec.update_interval_ms) - fresh->remaining_ms;
                        staged.entries_.push_back({spec, std::move(body), std::move(fresh->validator), std::move(csig),
                            fresh->fetched_at, now - std::chrono::milliseconds(elapsed_ms),
                            now + std::chrono::milliseconds(fresh->remaining_ms)});
                        continue;
                    }
                }
                auto found = by_url.find(spec.url);
                auto const* it = found == by_url.end() ? nullptr : found->second;
                // Entry bodies are immutable. The disk, initial fetch and
                // refresh paths all validate the pin before installing them.
                if (it && same_identity(*it, spec, csig) && it->body && !it->body->empty()) {
                    auto rem_unix = cli::compute_remaining_refresh_ms(it->fetched_at, now_unix, spec.update_interval_ms);
                    auto steady_elapsed_ms = (it->fetched_steady != std::chrono::steady_clock::time_point{})
                        ? std::chrono::duration_cast<std::chrono::milliseconds>(now - it->fetched_steady).count() : 0;
                    if (rem_unix && steady_elapsed_ms >= 0 &&
                        static_cast<std::uint64_t>(steady_elapsed_ms) < spec.update_interval_ms) {
                        auto next_refresh = it->next_refresh;
                        if (it->spec.update_interval_ms != spec.update_interval_ms) {
                            auto rem_ms = std::min<std::uint64_t>(*rem_unix,
                                static_cast<std::uint64_t>(spec.update_interval_ms) - static_cast<std::uint64_t>(steady_elapsed_ms));
                            next_refresh = now + std::chrono::milliseconds(rem_ms);
                        }
                        input.seed_shared(spec.url, it->body);
                        staged.entries_.push_back({spec, it->body, it->validator, std::move(csig),
                            it->fetched_at, it->fetched_steady, next_refresh});
                        continue;
                    }
                }
                if (!stop.arm()) return std::unexpected("cannot register remote rule-set cancellation");
                if (stop.stop_requested()) return std::unexpected("remote rule-set load canceled");
                auto fetched = cli::fetch_managed_ruleset(config, spec, {}, true, stop.token);
                if (stop.stop_requested()) return std::unexpected("remote rule-set load canceled");
                if (!fetched) return std::unexpected("remote rule-set " + spec.url + ": " + fetched.error());
                if (auto ok = route_config::verify_remote_ruleset_sha256(spec, fetched->body); !ok)
                    return std::unexpected(std::move(ok.error()));
                auto done_steady = std::chrono::steady_clock::now();
                auto fetched_at = fetched->fetched_at ? fetched->fetched_at : cli::current_unix_seconds();
                auto body = std::make_shared<std::string const>(std::move(fetched->body));
                input.seed_shared(spec.url, body);
                staged.entries_.push_back({spec, std::move(body), std::move(fetched->validator), std::move(csig),
                    fetched_at, done_steady, done_steady + std::chrono::milliseconds(spec.update_interval_ms)});
            }
            if (stop.stop_requested()) return std::unexpected("remote rule-set load canceled");
            return staged;
        }

        auto commit_reload(StagedReload&& staged) -> void {
            bool now_empty = staged.entries_.empty();
            {
                std::lock_guard lock(mutex_);
                entries_.swap(staged.entries_);
                ++generation_;
                updated_.store(false, std::memory_order_release);
            }
            staged.entries_.clear(); // Release old bodies outside the manager lock.
            if (now_empty) stop();
        }

        // fetch_initial and commit_reload already prepared the unique entries,
        // validators and deadlines. Never reconstruct them from the configuration
        // under the lock or keep an extra copy of the original KDL.
        auto start_background(config::Config const& config, logging::Runtime& logs) -> void {
            std::uint64_t current;
            std::vector<config::NamedHttpClient> clients;
            bool running = loop_.running();
            {
                std::lock_guard lock(mutex_);
                if (entries_.empty()) return;
                current = generation_;
                if (running && current == active_generation_) return;
                // A client used only by another feature must not pull its
                // entire outbound table into the ruleset worker.
                for (auto const& client : config.http_clients) {
                    if (std::ranges::any_of(entries_, [&](Entry const& e) {
                            return (e.spec.http_client.empty() ? config.default_http_client : e.spec.http_client) == client.name;
                        })) clients.push_back(client);
                }
            }
            if (running) stop();
            active_generation_ = current;
            if (!http_pool_) http_pool_ = cli::create_managed_http_pool();
            auto snapshot = cli::http_fetch_config(config, std::move(clients));
            loop_.start([this, cfg = std::move(snapshot), current, &logs](std::stop_token token)
                -> std::optional<coro::SchedulerClock::time_point> {
                auto now = coro::SchedulerClock::now();
                auto earliest = coro::SchedulerClock::time_point::max();
                bool changed = false;
                std::size_t index = 0;
                for (;;) {
                    // Pin a single immutable body. Downloads, comparisons, pin
                    // checks and final release of the old bytes all run unlocked.
                    config::BlockRules spec;
                    cli::RulesetValidator validator;
                    std::shared_ptr<std::string const> body;
                    {
                        std::lock_guard lock(mutex_);
                        if (current != generation_ || token.stop_requested()) return std::nullopt;
                        while (index < entries_.size() && now < entries_[index].next_refresh)
                            earliest = std::min(earliest, entries_[index++].next_refresh);
                        if (index == entries_.size()) {
                            changed = changed && !updated_.exchange(true, std::memory_order_acq_rel);
                            break;
                        }
                        auto const& entry = entries_[index];
                        spec = entry.spec;
                        validator = entry.validator;
                        body = entry.body;
                    }
                    auto res = cli::fetch_managed_ruleset(cfg, spec, validator, false, token, http_pool_.get());
                    if (token.stop_requested()) return std::nullopt;
                    auto done = coro::SchedulerClock::now();
                    auto next_at = done + std::chrono::milliseconds(spec.update_interval_ms);
                    earliest = std::min(earliest, next_at);
                    std::shared_ptr<std::string const> replacement;
                    if (res && !res->unchanged && !res->body.empty() && (!body || *body != res->body)) {
                        if (auto ok = route_config::verify_remote_ruleset_sha256(spec, res->body); !ok)
                            res = std::unexpected(std::move(ok.error()));
                        else replacement = std::make_shared<std::string const>(std::move(res->body));
                    }
                    {
                        std::lock_guard lock(mutex_);
                        if (current != generation_ || token.stop_requested()) return std::nullopt;
                        auto& entry = entries_[index++];
                        entry.next_refresh = next_at;
                        if (res) {
                            if (replacement) {
                                entry.body = std::move(replacement);
                                changed = true;
                            }
                            entry.fetched_at = res->fetched_at ? res->fetched_at : cli::current_unix_seconds();
                            entry.fetched_steady = done;
                            entry.validator = std::move(res->validator);
                        }
                    }
                    if (!res)
                        logs.emit(logging::Level::warn, logging::Domain::route, 103, {},
                            "remote rule-set refresh failed: {}", logs.private_text(res.error()));
                }
                if (changed) notify_proxy_control_wakeup();
                return earliest;
            });
        }
    };

    // One owner for the exact files of a single reload attempt, including
    // speculative live publication and the listener rebuild it may fall back to.
    class ReloadFiles {
        RemoteRulesetManager& manager_;
        std::string_view system_secrets_;
        std::optional<RemoteRulesetManager::StagedReload> staged_;

        auto seed(config::Config const& cfg) -> std::expected<void, std::string> {
            if (stop.stop_requested()) return std::unexpected("configuration reload canceled");
            if (staged_) return {};
            auto remote = manager_.prepare_reload(cfg, input, stop);
            if (!remote) return std::unexpected(std::move(remote.error()));
            staged_.emplace(std::move(*remote));
            return {};
        }
    public:
        route_config::RuleFileInput input;
        ConfigFetchStop stop;
        ReloadFiles(RemoteRulesetManager& manager, std::string_view path,
                    std::string_view system_secrets = {}, ConfigFetchStop cancel = {})
            : manager_(manager), system_secrets_(system_secrets), input(path), stop(std::move(cancel)) {}
        ReloadFiles(ReloadFiles const&) = delete;
        auto operator=(ReloadFiles const&) -> ReloadFiles& = delete;

        // The system endpoint fingerprint can include DNS rules. Do not fetch
        // unrelated remote files just to preflight local DNS sources.
        auto system_changed(config::Config const& cfg) -> std::expected<bool, std::string> {
            if (system_secrets_.empty()) return false;
            if (cfg.dns && std::ranges::any_of(cfg.dns->rule_files,
                    [](auto const& ref) { return !ref.file.url.empty(); })) {
                if (auto ok = seed(cfg); !ok) return std::unexpected(std::move(ok.error()));
            }
            auto current = cli::system_endpoint_secrets_fingerprint(cfg, &input);
            if (!current) return std::unexpected(std::move(current.error()));
            return *current != system_secrets_;
        }
        auto check_system(config::Config const& cfg) -> std::expected<void, std::string> {
            auto changed = system_changed(cfg);
            if (!changed) return std::unexpected(std::move(changed.error()));
            if (*changed) return std::unexpected("system endpoint credential change requires restart");
            return {};
        }
        auto prepare(config::Config const& cfg) -> std::expected<void, std::string> {
            if (auto ok = seed(cfg); !ok) return ok;
            // Credentials can change while an OpenVPN listener is staged.
            // Re-read those files, but use the same rule bodies throughout.
            return check_system(cfg);
        }
        auto commit() -> void { manager_.commit_reload(std::move(*staged_)); }
    };
}
