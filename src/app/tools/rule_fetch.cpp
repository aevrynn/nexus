import std;
import cli.commands;
import state.ruleset_cache;
import state.file;
import state.core;
import config;
import cli.route_files;
import cli.rule_fetch_response;
import crypto;
import http.connect;
import http.header;
import http.named_client;
import rulefile;
import rules.rule_input;
import cli.rule_fetch_url;
import cli.rule_fetch_alternative;
import cli.rule_watch_client;
import cli.rule_fetch_cache;
import cli.rule_fetch_redirect;
import cli.proxy_run_state;
import coro.async_scheduler;

namespace {
    namespace http=http;
    namespace fetch=cli::rule_fetch;
    using namespace cli::rule_fetch_detail;

    struct WatchState {
        std::string config;
        std::optional<Alternative> alternative;
        std::optional<PublishedValidator> validator;
        std::optional<WatchDependencies> dependencies;
        std::unique_ptr<http::NamedHttpClient> client;
    };
}

static auto fetch_once(int argc, char** argv, WatchState* watch = nullptr, std::stop_token token = {}) -> int {
    if(argc==2 && std::string_view(argv[1])=="--help") {
        std::cout << "usage: " << cli::management_binary << " rule fetch <config> <client> <https-url> <kdl|beve|srs|nxmm> <output> [--sha256 <hex>] [--cache-dir <dir>] [--ruleset-cache-max-bytes <bytes>] [--offline-cache]\n";
        return 0;
    }
    if(argc<6) {std::cerr << "use " << cli::management_binary << " rule fetch --help\n";return 2;}
    auto options=fetch_options(argc,argv);
    if (!options) {std::cerr << options.error() << '\n';return 2;}
    auto const& pin=options->pin;
    auto source=::rulefile::read_regular_file(argv[1]);
    if(!source) {std::cerr << source.error() << '\n';return 1;}
    auto config=config::parse_kdl(*source);
    if(!config) {std::cerr << config.error() << '\n';return 1;}
    auto cache_setup=configure_rule_cache(*options,*config);
    if (!cache_setup) {std::cerr << cache_setup.error() << '\n';return 1;}
    auto url=parse_url(argv[3]);
    auto name=std::string_view(argv[4]);
    using Format=::rules::InputFormat;
    std::optional<Format> format;
    if(name=="kdl")format=Format::kdl;
    if(name=="beve")format=Format::beve;
    if(name=="srs")format=Format::srs;
    if(name=="nxmm")format=Format::nxmm;
    if (!url || !format) {std::cerr << "invalid HTTPS URL or rule format\n";return 1;}
    std::optional<::state::RulesetKey> key;
    ::state::RulesetLookup cached{};
    if (options->cache) {
        if (std::ranges::any_of(std::array<std::filesystem::path,4>{argv[1],argv[5],config->selector_state_directory,
            config->dns && config->dns->fakeip ? config->dns->fakeip->state_directory : std::string{}},
            [&](auto const& path) { return cache_path_conflict(options->cache_root,path); })) {
            std::cerr << "rule cache overlaps configuration, destination or authoritative state\n";
            return 1;
        }
        key=cache_key(*url,*format,*source,argv[2]);
        if (!key) {std::cerr << "cannot construct rule cache key\n";return 1;}
        auto hit=options->cache->lookup(*key);
        if (!hit) return cache_error(hit.error());
        cached=std::move(*hit);
        if (cached.hit && !validate_download(cached.hit->body,*format,std::nullopt)) {
            auto discarded=options->cache->discard(*key,cached.clear_epoch,cached.hit->metadata.content_blake3);
            if (!discarded) return cache_error(discarded.error());
            cached.hit.reset();
        }
        if (cached.hit && pin && !::crypto::constant_time_equal(
            std::span(reinterpret_cast<std::uint8_t const*>(cached.hit->metadata.content_sha256.data()),pin->size()),*pin))
            cached.hit.reset();
    }
    if (watch && watch->config!=*source) {
        watch->client.reset();
        watch->config=std::move(*source);
        watch->alternative.reset();
        watch->validator.reset();
    }
    auto const initial_url = *url;
    std::unique_ptr<http::NamedHttpClient> transient, redirect_client;
    auto& stored=watch ? watch->client : transient;
    auto dependencies=watch ? watch_dependencies(*config,argv[2]) : std::nullopt;
    if (watch && stored && dependencies!=watch->dependencies) {
        stored.reset();
        watch->alternative.reset();
    }
    if (!stored) {
        auto created=http::NamedHttpClient::create(*config,argv[2],url->authority);
        if (!created) {std::cerr << created.error() << '\n';return 1;}
        if (dependencies) {
            watch->dependencies=std::move(dependencies);
            stored=std::move(*created);
        } else transient=std::move(*created);
    }
    auto* active_client = stored ? stored.get() : transient.get();
    auto const* selected=&active_client->settings();
    auto started=Clock::now();
    auto deadline=started+std::chrono::milliseconds(selected->timeout_ms);
    fetch::Result result=std::unexpected("HTTPS operation did not complete");
    std::vector<http::HeaderField> request_headers;
    bool manage_validator=(watch || options->cache) && std::ranges::none_of(selected->headers,[](auto const& field) {
        auto const& name=field.first;
        return name=="if-none-match" || name=="if-modified-since" || name=="if-match" ||
               name=="if-unmodified-since" || name=="if-range" || name=="range";
    });
    fetch::ResponsePolicy policy{.redirect=selected->max_redirects>0};
    auto automatic=watch && active_client->allows_http3_alternative();
    bool cross_origin = false;
    Advertisement advertisement;
    EntityTag validator;
    Location location;
    std::string last_modified;
    auto headers=[&](std::string_view name,std::string_view value) {
        if (manage_validator) validator.add(name,value);
        if (name=="last-modified" && value.size()<=128 && http::valid_header_field_value(value) &&
            std::ranges::none_of(value,[](unsigned char byte) {return byte<0x20 || byte==0x7f;})) last_modified=value;
        if (automatic && !cross_origin) advertisement.add(name,value);
        if (policy.redirect) location.add(name,value);
    };
    std::optional<http::HttpHeaderConsumer> observe;
    if (manage_validator || automatic || policy.redirect) observe.emplace(headers);
    auto run=[&](Clock::time_point until,std::optional<std::uint16_t> alternative={}) {
        result = fetch_response(*active_client,
            {url->target, request_headers, until, alternative, started, policy.conditional, policy.redirect, cross_origin},
            observe, token);
    };
    bool used_alternative=false;
    auto request=[&](bool try_alternative) {
        using namespace std::chrono_literals;
        if (try_alternative && automatic && !cross_origin && watch->alternative && started<watch->alternative->expires && deadline-started>=75ms) {
            run(deadline,watch->alternative->port);
            used_alternative=result.has_value();
            if (!used_alternative) {
                watch->alternative.reset();
                advertisement={};
                validator={};
                location={};
                last_modified.clear();
            }
        }
        if (!used_alternative && !token.stop_requested()) run(deadline);
    };
    auto saved_tag=[&]() -> std::string_view {
        if (options->cache) {
            if (cached.hit && url->target==cached.hit->metadata.response_target &&
                !entity_tag(cached.hit->metadata.etag).empty()) return cached.hit->metadata.etag;
        } else if (watch && watch->validator && url->target==watch->validator->target) return watch->validator->tag;
        return {};
    };
    std::vector<std::string> visited{canonical_redirect_key(*url)};
    for (unsigned hop=0;;++hop) {
        auto tag = (hop == 0 || !cross_origin) ? saved_tag() : std::string_view{};
        policy.conditional=manage_validator && !tag.empty();
        if (policy.conditional) request_headers.push_back({"if-none-match",tag});
        advertisement={};
        validator={};
        location={};
        last_modified.clear();
        used_alternative=false;
        request(hop==0);
        if (policy.conditional) request_headers.pop_back();
        if (!result || !http::redirect_status(result->status) || token.stop_requested()) break;
        if (hop>=selected->max_redirects || Clock::now()>=deadline) {
            result=std::unexpected("HTTPS rule redirect limit or deadline exceeded");
            break;
        }
        auto next=location.follow_url(*url);
        if (!next) {
            result=std::unexpected("HTTPS rule redirect has an invalid or non-HTTPS target");
            break;
        }
        auto canon = canonical_redirect_key(*next);
        if (std::ranges::find(visited,canon)!=visited.end()) {
            result=std::unexpected("HTTPS rule redirect loop detected");
            break;
        }
        bool const origin_changed = !same_origin(*url, *next);
        if (!same_origin(initial_url, *next)) cross_origin = true;
        *url = std::move(*next);
        visited.push_back(std::move(canon));
        if (origin_changed) {
            auto created = http::NamedHttpClient::create(*config, argv[2], url->authority);
            if (!created) { result = std::unexpected(created.error()); break; }
            redirect_client = std::move(*created);
            active_client = redirect_client.get();
        }
    }
    if(token.stop_requested())return 0;
    if (!result) {
        auto now=epoch_seconds();
        if (options->offline && cached.hit && offline_error(result.error()) &&
            now>=cached.hit->metadata.fetched_at && now<cached.hit->metadata.expires_at)
            return publish_rules(argv[5],cached.hit->body);
        std::cerr << result.error() << '\n';
        return 1;
    }
    auto updated_alternative=[&] {
        if (automatic && !used_alternative && (!advertisement.values.empty() || advertisement.invalid))
            watch->alternative=advertisement.select(started);
    };
    auto persist=[&](std::string_view body, ::state::RulesetMetadata metadata, bool unchanged=false) -> int {
        auto now=epoch_seconds();
        metadata.response_target=url->target;
        metadata.fetched_at=now;
        metadata.expires_at=now+86400;
        if (unchanged) {
            auto refreshed=options->cache->revalidate(*key,cached.clear_epoch,metadata.content_blake3,
                metadata.etag,metadata.fetched_at,metadata.expires_at,metadata.last_modified);
            if (!refreshed) return cache_error(refreshed.error());
            auto published=::rulefile::read_regular_file(argv[5]);
            if (published && *published==body) return 0;
        } else {
            auto stored=options->cache->store(*key,cached.clear_epoch,std::move(metadata),body);
            if (!stored) return cache_error(stored.error());
            prewarm_srs_cache_sidecar(options->cache_root,*format,body,options->max_bytes.value_or(64ull*1024*1024));
        }
        return publish_rules(argv[5],body);
    };
    if (result->status==304) {
        auto valid=policy.conditional && !validator.invalid &&
            (!validator.seen || entity_tag(validator.value)==entity_tag(saved_tag()));
        if (options->cache && valid && cached.hit) {
            auto metadata=cached.hit->metadata;
            if (!last_modified.empty()) metadata.last_modified=last_modified;
            auto status=persist(cached.hit->body,std::move(metadata),true);
            if (!status) updated_alternative();
            return status;
        }
        if (options->cache && cached.hit) {
            auto discarded=options->cache->discard(*key,cached.clear_epoch,cached.hit->metadata.content_blake3);
            if (!discarded) return cache_error(discarded.error());
        }
        auto saved=::rulefile::read_regular_file(argv[5]);
        if (!valid || !watch || !watch->validator ||
            !saved || saved->size()>selected->max_bytes || rule_digest(*saved)!=watch->validator->digest) {
            if (watch) watch->validator.reset();
            std::cerr << "cannot validate unchanged rules; next refresh will request a complete response\n";
            return 1;
        }
        updated_alternative();
        return 0;
    }
    auto const& body=result->body;
    auto checked=validate_download(body,*format,pin);
    if (!checked) {std::cerr << checked.error() << '\n';return 1;}
    if (token.stop_requested()) return 0;
    auto tag=validator.seen && !validator.invalid ? std::move(validator.value) : std::string{};
    auto status=options->cache ? persist(body,{.etag=tag,.last_modified=last_modified}) : publish_rules(argv[5],body);
    if (status) return status;
    if (watch && !options->cache && manage_validator) {
        auto digest=tag.empty() ? std::nullopt : rule_digest(body);
        if (digest) watch->validator=PublishedValidator{std::move(tag),std::move(url->target),*digest};
        else watch->validator.reset();
    }
    if (automatic && !used_alternative) watch->alternative=advertisement.select(started);
    return 0;
}

auto nexus_rule_fetch(int argc,char** argv) -> int {
    if (argc==3 && std::string_view(argv[1])=="--clear-cache") {
        auto path=std::filesystem::path(argv[2]);
        if (!path.is_absolute()) {std::cerr << "cache directory must be absolute\n";return 2;}
        auto cleared=::state::RulesetCache(path).clear();
        return cleared ? 0 : cache_error(cleared.error());
    }
    return fetch_once(argc,argv);
}

auto nexus_rule_watch(int argc,char** argv) -> int {
    using namespace std::chrono_literals;
    constexpr cli::Usage usage{
        "usage: {} rule watch <interval-ms> <config> <client> <https-url> <kdl|beve|srs|nxmm> <output> [--sha256 <hex>] [--cache-dir <dir>] [--ruleset-cache-max-bytes <bytes>] [--offline-cache]\n"};
    if(argc==2 && std::string_view(argv[1])=="--help") {std::cout << usage;return 0;}
    if(argc<7) {std::cerr << usage;return 2;}
    auto input=std::string_view(argv[1]);
    std::uint32_t ms=0;
    auto [end,error]=std::from_chars(input.data(),input.data()+input.size(),ms);
    if(error!=std::errc{} || end!=input.data()+input.size() || ms<100 || ms>86400000) {
        std::cerr << "watch interval must be 100..86400000 ms\n";return 2;
    }
    cli::reset_proxy_signals();
    cli::run_detail::SignalGuard signals;
    if (auto ok = signals.install(false, false); !ok) { std::cerr << ok.error() << '\n'; return 1; }
    cli::run_detail::ProxyRunStop lifecycle;
    auto stop = lifecycle.fetch_stop(true);
    if (!stop.arm()) { std::cerr << "cannot register rule watch cancellation\n"; return 1; }
    WatchState watch;
    while (!stop.stop_requested()) {
        if (fetch_once(argc - 1, argv + 1, &watch, stop.token) == 2) return 2;
        auto next = Clock::now() + std::chrono::milliseconds(ms);
        if (watch.client) coro::wait_on_executor(watch.client->executor(), next, stop.token);
        else (void)coro::async_wait_until(next, stop.token);
        if (!stop.stop_requested() && Clock::now() < next) {
            std::cerr << "rule watch: timer interrupted\n";
            return 1;
        }
    }
    return 0;
}
