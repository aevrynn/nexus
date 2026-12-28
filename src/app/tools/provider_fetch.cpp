module cli.proxy_providers;
import std;
import config;
#ifdef NEXUS_HTTP_CLIENT
import cli.rule_fetch_url;
import cli.rule_fetch_alternative;
import cli.rule_fetch_cache;
import cli.rule_fetch_redirect;
import cli.rule_fetch_response;
import http.header;
import cli.route_files;
import provider;
#endif

namespace cli {
    namespace {
        constinit std::atomic<ManagedProviderFetcher> fetch_override{nullptr};
    }

    auto register_managed_provider_fetcher(ManagedProviderFetcher fetcher) noexcept -> void {
        fetch_override.store(fetcher, std::memory_order_release);
    }

    auto fetch_managed_provider(config::Config const& config,
        config::ProxyProviderConfig const& spec, std::string_view previous_etag, bool offline_fallback,
        std::stop_token external_stop, void* client_pool)
        -> std::expected<cli::ManagedProviderFetchResult, std::string> {
        if (auto fn = fetch_override.load(std::memory_order_acquire))
            return fn(config, spec, previous_etag, offline_fallback, std::move(external_stop), client_pool);
#ifndef NEXUS_HTTP_CLIENT
        return std::unexpected("HTTPS proxy-provider requires the http-client build feature");
#else
        using namespace rule_fetch_detail;
        if (external_stop.stop_requested()) return std::unexpected("proxy-provider fetch canceled");
        auto url = parse_url(spec.url);
        if (!url) return std::unexpected("invalid HTTPS provider URL: " + spec.url);
        auto csig = cli::http_client_signature(config, spec.http_client);
        std::filesystem::path cache_root = !spec.cache_dir.empty() ? std::filesystem::path(spec.cache_dir) :
            (config.state && !config.state->cache_directory.empty() ? std::filesystem::path(config.state->cache_directory) : std::filesystem::path{});
        std::optional<cli::ManagedProviderFetchResult> cached;
        if (offline_fallback && !cache_root.empty()) {
            cached = cli::read_provider_cache(cache_root, spec.name, spec.url);
            if (cached && !cached->http_client_sig.empty() &&
                (cached->http_client_sig != csig || cached->format != spec.format))
                cached.reset();
            // Only a verified body may supply the validator. When a live ETag
            // takes precedence, defer decoding the fallback until it is needed.
            if (cached && previous_etag.empty() && !entity_tag(cached->etag).empty() && !cached->ensure_nodes(spec.format))
                cached.reset();
            if (external_stop.stop_requested()) return std::unexpected("proxy-provider fetch canceled");
        }
        auto active_etag = !previous_etag.empty() ? previous_etag :
            (cached ? std::string_view(cached->etag) : std::string_view{});
        auto clean_tag = entity_tag(active_etag);
        std::optional<provider::SubscriptionUserinfo> userinfo;
        auto extra_hdr = [&](std::string_view lname, std::string_view value) {
            if (lname == "subscription-userinfo" && value.size() <= 512) {
                if (auto ui = provider::parse_subscription_userinfo(value)) userinfo = *ui;
            }
        };
        auto fetched = fetch_managed_with_redirects(
            client_pool, config, spec.http_client, *url, clean_tag, external_stop, "proxy-provider", extra_hdr);
        if (external_stop.stop_requested()) return std::unexpected("proxy-provider fetch canceled");
        auto& result = fetched.response;
        auto& validator = fetched.validator;
        if (!result) {
            if (cached && offline_error(result.error()) && cached->ensure_nodes(spec.format)) {
                if (external_stop.stop_requested()) return std::unexpected("proxy-provider fetch canceled");
                cached->from_cache = true;
                return std::move(*cached);
            }
            return std::unexpected(result.error());
        }
        auto now = epoch_seconds();
        if (result->status == 304) {
            if (!fetched.conditional || validator.invalid || (validator.seen && entity_tag(validator.value) != clean_tag))
                return std::unexpected("unexpected or mismatched HTTP 304 for proxy-provider");
            auto tag = validator.seen ? std::move(validator.value) : std::string(active_etag);
            if (!userinfo && cached && cached->userinfo && cached->ensure_nodes(spec.format))
                userinfo = cached->userinfo;
            if (external_stop.stop_requested()) return std::unexpected("proxy-provider fetch canceled");
            cli::ManagedProviderFetchResult next{{}, std::move(tag), userinfo, true, now, std::move(csig), spec.format};
            if (cached && previous_etag.empty()) {
                next.body = std::move(cached->body);
                next.nodes = std::move(cached->nodes);
            }
            return next;
        }
        if (result->body.empty()) return std::unexpected("empty HTTP 200 response for proxy-provider");
        auto tag = (validator.seen && !validator.invalid) ? std::move(validator.value) : std::string{};
        cli::ManagedProviderFetchResult next{std::move(result->body), std::move(tag), userinfo, false, now, std::move(csig), spec.format};
        if (cached && cached->nodes && cached->body == next.body) next.nodes = std::move(cached->nodes);
        cached.reset();
        if (auto ok = next.ensure_nodes(spec.format); !ok) return std::unexpected(std::move(ok.error()));
        if (external_stop.stop_requested()) return std::unexpected("proxy-provider fetch canceled");
        return next;
#endif
    }
}
