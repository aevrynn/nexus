module cli.route_files;
import std;
import config;
#ifdef NEXUS_HTTP_CLIENT
import cli.rule_fetch_url;
import cli.rule_fetch_alternative;
import cli.rule_fetch_cache;
import cli.rule_fetch_redirect;
import cli.rule_fetch_response;
import http.header;
import cli.rule_watch_client;
import rules.rule_input;
import state.core;
import state.ruleset_cache;
#endif

namespace cli {
    namespace {
        constinit std::atomic<ManagedRulesetFetcher> fetch_override{nullptr};
    }

    auto register_managed_ruleset_fetcher(ManagedRulesetFetcher fetcher) noexcept -> void {
        fetch_override.store(fetcher, std::memory_order_release);
    }

    auto create_managed_http_pool() noexcept -> std::shared_ptr<void> {
#ifdef NEXUS_HTTP_CLIENT
        // Pooling is optional. A failed allocation must not abort the service.
        try { return std::make_shared<rule_fetch_detail::ManagedClientPool>(); }
        catch (std::bad_alloc const&) { return {}; }
#else
        return {};
#endif
    }

    auto probe_fresh_managed_ruleset_cache(config::Config const& config,
        config::BlockRules const& spec, std::uint64_t now_unix) -> std::optional<FreshRulesetCacheHit> {
#ifdef NEXUS_HTTP_CLIENT
        return rule_fetch_detail::probe_fresh_managed_ruleset_cache_impl(config, spec, now_unix);
#else
        (void)config; (void)spec; (void)now_unix;
        return std::nullopt;
#endif
    }

    auto fetch_managed_ruleset(config::Config const& config,
        config::BlockRules const& spec,cli::RulesetValidator const& previous,bool offline_fallback,
        std::stop_token external_stop, void* client_pool)
        -> std::expected<cli::ManagedRulesetFetchResult,std::string> {
        if (auto fn = fetch_override.load(std::memory_order_acquire))
            return fn(config, spec, previous, offline_fallback, std::move(external_stop), client_pool);
#ifndef NEXUS_HTTP_CLIENT
        return std::unexpected("remote rule-set requires the http-client build feature");
#else
        using namespace rule_fetch_detail;
        if (external_stop.stop_requested()) return std::unexpected("remote rule-set fetch canceled");
        auto url=parse_url(spec.url);
        auto format = route_config::rule_input_format(spec.format);
        if (!url) return std::unexpected("invalid remote rule-set HTTPS URL: "+spec.url);
        std::optional<std::array<std::uint8_t,32>> pin;
        if (!spec.sha256.empty()) {
            pin=parse_sha256(spec.sha256);
            if (!pin) return std::unexpected("invalid remote rule-set SHA-256 pin");
        }
        // A live refresh must use the validator belonging to the installed
        // body, even if a different process wrote a newer cache entry.
        auto cache_st = lookup_managed_ruleset_cache(config, *url, format, spec, pin, offline_fallback);
        auto& cached = cache_st.cached;
        auto active = previous;
        if (cached.hit && previous.etag.empty())
            active = {cached.hit->metadata.etag, cached.hit->metadata.content_blake3};
        auto clean_tag = entity_tag(active.etag);
        std::string last_modified;
        auto extra_hdr = [&](std::string_view name, std::string_view value) {
            if (name == "last-modified" && value.size() <= 128 && http::valid_header_field_value(value))
                last_modified = value;
        };
        auto fetched = fetch_managed_with_redirects(
            client_pool, config, spec.http_client, *url, clean_tag, external_stop, "remote rule-set", extra_hdr);
        if (external_stop.stop_requested()) return std::unexpected("remote rule-set fetch canceled");
        auto& result = fetched.response;
        auto& validator = fetched.validator;
        if (!result) {
            if (offline_fallback && cached.hit && offline_error(result.error()))
                return cli::ManagedRulesetFetchResult{std::move(cached.hit->body),
                    {std::move(cached.hit->metadata.etag),cached.hit->metadata.content_blake3},true,cached.hit->metadata.fetched_at};
            return std::unexpected(result.error());
        }
        auto now = epoch_seconds();
        auto interval_s = std::max<std::uint64_t>(1, (std::uint64_t{spec.update_interval_ms} + 999u) / 1000u);
        if (result->status == 304) {
            if (!fetched.conditional || validator.invalid || (validator.seen && entity_tag(validator.value) != clean_tag))
                return std::unexpected("unexpected or mismatched HTTP 304 for remote rule-set");
            if (cache_st.key && active.content)
                (void)cache_st.disk_cache->revalidate(*cache_st.key,cached.clear_epoch,*active.content,active.etag,now,now+interval_s,last_modified);
            std::string body;
            if (cached.hit && cached.hit->metadata.content_blake3 == active.content) body=std::move(cached.hit->body);
            return cli::ManagedRulesetFetchResult{std::move(body), std::move(active), true, now};
        }
        if (auto ok = validate_download(result->body, format, pin); !ok) return std::unexpected(ok.error());
        if (external_stop.stop_requested()) return std::unexpected("remote rule-set fetch canceled");
        cli::RulesetValidator next;
        if (validator.seen && !validator.invalid) next.etag=std::move(validator.value);
        if (cache_st.key) {
            ::state::RulesetMetadata meta{.etag=next.etag,.last_modified=std::move(last_modified),
                .response_target=url->target,.fetched_at=now,.expires_at=now+interval_s};
            if (auto stored=cache_st.disk_cache->store(*cache_st.key,cached.clear_epoch,std::move(meta),result->body)) {
                next.content=*stored;
                prewarm_srs_cache_sidecar(config.state->cache_directory,format,result->body,config.state->ruleset_cache_max_bytes);
            }
        }
        return cli::ManagedRulesetFetchResult{std::move(result->body),std::move(next),false,now};
#endif
    }
}
