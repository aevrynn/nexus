module cli.proxy_providers;
import std;
import blake3;
import cli.proxy_run_state;
import cli.route_files;
import config;
import crypto;
import logging;
import logging.cli;
import platform.os_fs;
import provider;
import rulefile;

namespace cli {
    namespace {
        std::atomic<ManagedProviderFetcher> g_provider_fetcher{nullptr};

        using provider_detail::sanitize_key;
        using provider_detail::effective_fallback_ca;
        using provider_detail::parse_provider_meta;

        auto format_userinfo_file(provider::SubscriptionUserinfo const& u) -> std::string {
            std::string out;
            out.reserve(120);
            auto append = [&](std::string_view key, std::optional<std::uint64_t> value, std::string_view suffix = "; ") {
                if (!value) return;
                char digits[20];
                auto end = std::to_chars(digits, digits + sizeof(digits), *value).ptr;
                out.append(key).append(digits, static_cast<std::size_t>(end - digits)).append(suffix);
            };
            append("upload=", u.upload);
            append("download=", u.download);
            append("total=", u.total);
            append("expire=", u.expire, ";");
            return out;
        }

        auto ensure_dir_0700(std::filesystem::path const& dir) -> std::expected<void, std::string> {
            return platform::ensure_private_directory(dir);
        }

        auto write_file_0600(std::filesystem::path const& path, std::string_view data) -> std::expected<void, std::string> {
            return platform::write_private_file_atomic(path, data, false, true);
        }

        auto base_directory_for(std::string_view config_path) -> std::filesystem::path {
            auto wd = route_config::working_directory();
            if (config_path.empty()) return wd.value_or(std::filesystem::current_path());
            std::filesystem::path p(config_path);
            if (p.is_relative() && wd) p = *wd / p;
            std::error_code ec;
            if (std::filesystem::is_directory(p, ec) && !ec) return std::filesystem::weakly_canonical(p, ec);
            auto parent = p.parent_path();
            if (parent.empty()) return wd.value_or(std::filesystem::current_path());
            auto canon = std::filesystem::weakly_canonical(parent, ec);
            return ec ? std::filesystem::absolute(parent, ec) : canon;
        }

        auto blake3_hex16(std::initializer_list<std::string_view> parts) -> std::string {
            blake3::blake3_hasher hasher{};
            blake3::blake3_hasher_init(&hasher);
            for (auto part : parts) {
                auto pfx = std::to_string(part.size()) + ":";
                blake3::blake3_hasher_update(&hasher, pfx.data(), pfx.size());
                blake3::blake3_hasher_update(&hasher, part.data(), part.size());
                blake3::blake3_hasher_update(&hasher, ";", 1);
            }
            std::array<std::uint8_t, 16> digest{};
            blake3::blake3_hasher_finalize(&hasher, digest.data(), digest.size());
            static constexpr char kHex[] = "0123456789abcdef";
            std::string out;
            out.reserve(32);
            for (auto b : digest) { out.push_back(kHex[b >> 4]); out.push_back(kHex[b & 0x0fu]); }
            return out;
        }
        auto provider_namespace_dir(std::string_view name) -> std::string {
            auto key = sanitize_key(name);
            if (key.size() > 48) key.resize(48);
            return key + "-" + blake3_hex16({name});
        }
        auto provider_cache_stem(std::string_view name, std::string_view canonical_url) -> std::string {
            auto key = sanitize_key(name);
            if (key.size() > 64) key.resize(64);
            return key + "-" + blake3_hex16({name, canonical_url});
        }
        auto effective_secret_dir(config::ProxyProviderConfig const& spec, config::Config const& manifest,
            std::filesystem::path const& base_dir) -> std::pair<std::filesystem::path, std::filesystem::path> {
            auto ns = provider_namespace_dir(spec.name);
            std::filesystem::path dir = !spec.cache_dir.empty() ? std::filesystem::path(spec.cache_dir) / "secrets" / ns
                : (manifest.state && !manifest.state->cache_directory.empty()
                    ? std::filesystem::path(manifest.state->cache_directory) / "provider-secrets" / ns
                    : base_dir / ".nexus-provider-secrets" / ns);
            std::error_code ec;
            auto abs = std::filesystem::weakly_canonical(dir, ec);
            if (ec || abs.empty() || !abs.is_absolute()) abs = std::filesystem::absolute(dir, ec);
            return {std::move(dir), std::move(abs)};
        }
    }

    auto register_managed_provider_fetcher(ManagedProviderFetcher fetcher) noexcept -> void {
        g_provider_fetcher.store(fetcher, std::memory_order_release);
    }

    auto fetch_managed_provider(config::Config const& cfg, config::ProxyProviderConfig const& spec,
        std::string_view previous_etag, bool offline_fallback, std::stop_token stop, void* client_pool)
        -> std::expected<ManagedProviderFetchResult, std::string> {
        cli::ensure_http_fetchers_registered();
        auto fn = g_provider_fetcher.load(std::memory_order_acquire);
        if (!fn) return std::unexpected("HTTPS proxy-provider requires the http-client build feature");
        return fn(cfg, spec, previous_etag, offline_fallback, std::move(stop), client_pool);
    }

    auto provider_cache_paths(std::filesystem::path const& cache_root, std::string_view name, std::string_view url)
        -> std::tuple<std::filesystem::path, std::filesystem::path, std::filesystem::path> {
        auto dir = cache_root / "providers";
        auto stem = provider_cache_stem(name, canonical_provider_url(url));
        return {dir / (stem + ".sub"), dir / (stem + ".etag"), dir / (stem + ".userinfo")};
    }

    auto provider_cache_meta_path(std::filesystem::path const& cache_root, std::string_view name, std::string_view url)
        -> std::filesystem::path {
        return (cache_root / "providers") / (provider_cache_stem(name, canonical_provider_url(url)) + ".meta");
    }

    auto read_provider_cache(std::filesystem::path const& cache_root, std::string_view name, std::string_view url)
        -> std::optional<ManagedProviderFetchResult> {
        auto canon = canonical_provider_url(url);
        if (canon.empty()) return std::nullopt;
        auto dir = cache_root / "providers";
        auto stem = provider_cache_stem(name, canon);
        auto stored_url = ::rulefile::read_regular_file((dir / (stem + ".url")).string());
        if (!stored_url || *stored_url != canon) return std::nullopt;
        auto body = ::rulefile::read_regular_file((dir / (stem + ".sub")).string());
        if (!body || body->empty()) return std::nullopt;
        ManagedProviderFetchResult res;
        res.body = std::move(*body);
        res.unchanged = true;
        if (auto et = ::rulefile::read_regular_file((dir / (stem + ".etag")).string())) res.etag = std::move(*et);
        if (auto ui = ::rulefile::read_regular_file((dir / (stem + ".userinfo")).string()))
            res.userinfo = provider::parse_subscription_userinfo(*ui);
        if (auto meta = ::rulefile::read_regular_file((dir / (stem + ".meta")).string()))
            parse_provider_meta(*meta, res);
        return res;
    }

    static auto store_provider_cache(std::filesystem::path const& cache_root, std::string_view name,
        std::string_view url, std::string_view body, ManagedProviderFetchResult const& res) -> std::expected<void, std::string> {
        auto canon = canonical_provider_url(url);
        if (canon.empty()) return std::unexpected("provider cache requires resource URL");
        auto dir = cache_root / "providers";
        auto stem = provider_cache_stem(name, canon);
        if (auto ok = ensure_dir_0700(dir); !ok) return ok;
        if (auto ok = write_file_0600(dir / (stem + ".url"), canon); !ok) return ok;
        if (auto ok = write_file_0600(dir / (stem + ".sub"), body); !ok) return ok;
        if (auto ok = write_file_0600(dir / (stem + ".etag"), res.etag); !ok) return ok;
        auto meta = std::format("fetched_at={}\nclient={}\nformat={}\n",
            res.fetched_at, res.http_client_sig, static_cast<unsigned>(res.format));
        if (auto ok = write_file_0600(dir / (stem + ".meta"), meta); !ok) return ok;
        auto ui_p = dir / (stem + ".userinfo");
        if (res.userinfo) {
            if (auto ok = write_file_0600(ui_p, format_userinfo_file(*res.userinfo)); !ok) return ok;
        } else {
            std::error_code ec;
            std::filesystem::remove(ui_p, ec);
        }
        return {};
    }

    auto write_provider_cache(std::filesystem::path const& root, std::string_view name, std::string_view url,
        ManagedProviderFetchResult const& res) -> std::expected<void, std::string> {
        return store_provider_cache(root, name, url, res.body, res);
    }

    auto ProxyProviderManager::flush_cache_writes(std::span<Entry> entries, Manifest const& manifest) -> void {
        for (auto& e : entries) {
            e.needs_apply = false;
            if (!std::exchange(e.cache_dirty, false)) continue;
            auto root = resolve_cache_root(*manifest, e.spec);
            if (!root.empty()) (void)store_provider_cache(root, e.spec.name, e.spec.url, e.content->body,
                {{}, e.etag, e.userinfo, false, e.fetched_at, e.client_sig, e.spec.format, false});
        }
    }

    auto ProxyProviderManager::flush_secrets(std::vector<PendingSecret>& secrets) -> std::expected<void, std::string> {
        struct WipeSecrets {
            std::vector<PendingSecret>& items;
            ~WipeSecrets() {
                for (auto& s : items)
                    if (!s.content.empty())
                        crypto::cleanse({reinterpret_cast<std::uint8_t*>(s.content.data()), s.content.size()});
            }
        } wipe{secrets};
        std::set<std::filesystem::path> ensured;
        for (auto const& s : secrets) {
            if (ensured.insert(s.dir).second) {
                if (auto ok = ensure_dir_0700(s.dir); !ok) return std::unexpected(std::move(ok.error()));
            }
            if (auto cur = ::rulefile::read_private_file(s.path.string()); cur) {
                auto cb = cur->bytes();
                auto want = std::span(reinterpret_cast<std::uint8_t const*>(s.content.data()), s.content.size());
                auto have = std::span(reinterpret_cast<std::uint8_t const*>(cb.data()), cb.size());
                if (crypto::constant_time_equal(have, want)) continue;
            }
            if (auto ok = write_file_0600(s.path, s.content); !ok) return std::unexpected(std::move(ok.error()));
        }
        for (auto& s : secrets)
            if (!s.content.empty())
                crypto::cleanse({reinterpret_cast<std::uint8_t*>(s.content.data()), s.content.size()});
        secrets.clear();
        return {};
    }

    auto ProxyProviderManager::materialize_entry(Entry& entry, config::Config const& manifest,
        std::filesystem::path const& base_dir, std::string next_body, std::string next_etag,
        std::optional<provider::SubscriptionUserinfo> next_ui, bool persist,
        std::vector<PendingSecret>* pending_secrets) -> std::expected<void, std::string> {
        auto parsed = provider::parse_subscription(next_body, entry.spec.format);
        if (!parsed) return std::unexpected("proxy-provider '" + entry.spec.name + "': " + parsed.error());
        auto doc = std::move(*parsed);
        if (auto ok = provider::apply_filter(doc.proxies, entry.spec.filter); !ok)
            return std::unexpected("proxy-provider '" + entry.spec.name + "': " + ok.error());
        auto [sec_dir, sec_abs] = effective_secret_dir(entry.spec, manifest, base_dir);
        std::string pname = sanitize_key(entry.spec.name);
        std::set<std::string> used_secrets;
        std::vector<PendingSecret> all_staged_secrets;
        std::string fallback_ca = effective_fallback_ca(entry.spec, manifest);
        std::vector<std::pair<std::string, std::string>> next_outbounds;
        bool const is_remote = entry.spec.type == config::ProxyProviderType::http;
        for (auto const& proxy : doc.proxies) {
            if (is_remote) if (auto ok = provider_detail::reject_untrusted_local_paths(proxy); !ok) return std::unexpected("proxy-provider '" + entry.spec.name + "': " + ok.error());
            std::set<std::string> pending_names;
            std::vector<PendingSecret> node_staged;
            provider::SecretWriter writer = [&](std::string_view hint, std::string_view content) -> std::expected<std::string, std::string> {
                auto stem = pname + "-" + sanitize_key(hint), unique = stem;
                for (std::size_t n = 2; used_secrets.contains(unique) || pending_names.contains(unique); ++n)
                    unique = stem + "-" + std::to_string(n);
                pending_names.insert(unique);
                auto f = sec_abs / (unique + "-" + blake3_hex16({content}) + ".secret");
                node_staged.push_back({sec_abs, f, std::string(content)});
                return f.string();
            };
            auto kdl = provider::emit_outbound_kdl(proxy, writer, fallback_ca);
            if (!kdl) { doc.warnings.push_back(kdl.error()); continue; }
            for (auto const& u : pending_names) used_secrets.insert(u);
            for (auto& item : node_staged) all_staged_secrets.push_back(std::move(item));
            next_outbounds.emplace_back(proxy.tag, std::move(*kdl));
        }
        if (next_outbounds.empty())
            return std::unexpected("proxy-provider '" + entry.spec.name + "' yielded no valid Nexus outbounds");
        if (pending_secrets) { for (auto& s : all_staged_secrets) pending_secrets->push_back(std::move(s)); }
        else if (persist) { if (auto ok = flush_secrets(all_staged_secrets); !ok) return std::unexpected(std::move(ok.error())); }
        entry.content = std::make_shared<Content>(std::move(next_body), std::move(next_outbounds), std::move(doc.warnings));
        entry.etag = std::move(next_etag); entry.userinfo = next_ui;
        entry.materialized_ca = std::move(fallback_ca); entry.materialized_sec_dir = std::move(sec_abs);
        return {};
    }

    auto ProxyProviderManager::load_entry(Entry& entry, config::Config const& manifest,
        std::filesystem::path const& base_dir, bool offline_fallback, run_detail::ConfigFetchStop stop, void* http_pool,
        bool persist, std::vector<PendingSecret>* pending_secrets) -> std::expected<bool, std::string> {
        std::string next_body, next_etag = entry.etag, next_csig = entry.client_sig;
        std::optional<provider::SubscriptionUserinfo> next_ui = entry.userinfo;
        bool is_http = entry.spec.type == config::ProxyProviderType::http, from_cache = false;
        std::uint64_t next_ts = entry.fetched_at;
        auto next_steady = entry.fetched_steady;
        std::filesystem::file_time_type next_mtime = entry.file_mtime;
        auto queue_cache = [&] {
            if (is_http && persist && !from_cache) entry.cache_dirty = true;
        };
        if (!is_http) {
            std::filesystem::path src(entry.spec.path);
            if (src.is_relative()) src = base_dir / src;
            std::error_code ec;
            auto mtime = std::filesystem::last_write_time(src, ec);
            if (!ec && entry.content && mtime == entry.file_mtime) return false;
            auto content = ::rulefile::read_regular_file(src.string());
            if (!content) return std::unexpected("proxy-provider '" + entry.spec.name + "': " + content.error());
            next_body = std::move(*content); next_mtime = mtime;
        } else {
            if (!stop.arm()) return std::unexpected("cannot register proxy-provider cancellation");
            if (stop.stop_requested()) return std::unexpected("proxy-provider load canceled");
            auto fetched = fetch_managed_provider(manifest, entry.spec, entry.etag, offline_fallback, stop.token, http_pool);
            if (stop.stop_requested()) return std::unexpected("proxy-provider load canceled");
            if (!fetched) return std::unexpected("proxy-provider '" + entry.spec.name + "': " + fetched.error());
            from_cache = fetched->from_cache;
            next_ts = fetched->fetched_at ? fetched->fetched_at : cli::current_unix_seconds();
            next_steady = std::chrono::steady_clock::now();
            next_csig = cli::http_client_signature(manifest, entry.spec.http_client);
            if (fetched->userinfo) next_ui = fetched->userinfo;
            if (fetched->unchanged) {
                if (!fetched->etag.empty()) next_etag = fetched->etag;
                if (entry.content) {
                    entry.fetched_at = next_ts; entry.fetched_steady = next_steady; entry.client_sig = next_csig;
                    entry.etag = next_etag; entry.userinfo = next_ui;
                    queue_cache();
                    return false;
                }
            } else next_etag = fetched->etag;
            next_body = std::move(fetched->body);
        }
        auto [_, want_sec] = effective_secret_dir(entry.spec, manifest, base_dir);
        bool same_mat = entry.materialized_ca == effective_fallback_ca(entry.spec, manifest) &&
            entry.materialized_sec_dir == want_sec;
        if (entry.content && next_body == entry.content->body && same_mat) {
            if (is_http) { entry.fetched_at = next_ts; entry.fetched_steady = next_steady; entry.client_sig = next_csig; }
            else entry.file_mtime = next_mtime;
            entry.etag = next_etag; entry.userinfo = next_ui;
            queue_cache();
            return false;
        }
        if (auto ok = materialize_entry(entry, manifest, base_dir, std::move(next_body), std::move(next_etag), next_ui,
                persist, pending_secrets); !ok) return std::unexpected(std::move(ok.error()));
        if (is_http) { entry.fetched_at = next_ts; entry.fetched_steady = next_steady; entry.client_sig = next_csig; }
        else entry.file_mtime = next_mtime;
        queue_cache();
        return true;
    }

    auto ProxyProviderManager::prepare_candidate(std::string_view raw_kdl, std::string_view config_path,
        bool offline_fallback, bool persist, run_detail::ConfigFetchStop stop) const -> std::expected<StagedReload, std::string> {
        if (stop.stop_requested()) return std::unexpected("proxy-provider load canceled");
        auto has_kdl_escape = [](std::string_view s) noexcept {
            for (std::size_t i = s.find('\\'); i != std::string_view::npos && i + 1 < s.size(); i = s.find('\\', i + 1)) {
                auto c = static_cast<unsigned char>(s[i + 1]);
                if ((c == 'u' && i + 2 < s.size() && s[i + 2] == '{') || c <= ' ' || c >= 0x80) return true;
            }
            return false;
        };
        if (!raw_kdl.contains("proxy-providers") && !raw_kdl.contains("use") && !has_kdl_escape(raw_kdl)) {
            StagedReload staged{}; staged.expanded_kdl.assign(raw_kdl); return staged;
        }
        auto manifest = config::parse_provider_manifest(raw_kdl);
        if (!manifest) return std::unexpected(manifest.error());
        StagedReload staged{};
        if (manifest->proxy_providers.empty()) { staged.expanded_kdl.assign(raw_kdl); return staged; }
        staged.manifest_ = std::make_shared<config::Config>(std::move(*manifest));
        auto const& cfg = *staged.manifest_;
        std::vector<Entry> prior;
        { std::lock_guard lock(mutex_); prior = entries_; }
        auto bdir = base_directory_for(config_path);
        std::vector<Entry> next_entries;
        next_entries.reserve(cfg.proxy_providers.size());
        auto now = std::chrono::steady_clock::now();
        auto now_unix = cli::current_unix_seconds();
        for (auto const& spec : cfg.proxy_providers) {
            if (stop.stop_requested()) return std::unexpected("proxy-provider load canceled");
            bool reused = false;
            if (spec.type == config::ProxyProviderType::http) {
                auto canon = canonical_provider_url(spec.url);
                auto csig = cli::http_client_signature(cfg, spec.http_client);
                auto pit = std::ranges::find_if(prior, [&](Entry const& e) { return e.spec.name == spec.name; });
                if (pit != prior.end()) {
                    bool const same_fetch = pit->spec.type == config::ProxyProviderType::http &&
                        canonical_provider_url(pit->spec.url) == canon && pit->client_sig == csig &&
                        pit->spec.format == spec.format && pit->content;
                    if (same_fetch) {
                        auto rem_unix = cli::compute_remaining_refresh_ms(pit->fetched_at, now_unix, spec.update_interval_ms);
                        auto steady_elapsed_ms = (pit->fetched_steady != std::chrono::steady_clock::time_point{})
                            ? std::chrono::duration_cast<std::chrono::milliseconds>(now - pit->fetched_steady).count() : 0;
                        if (rem_unix && steady_elapsed_ms >= 0 && static_cast<std::uint64_t>(steady_elapsed_ms) < spec.update_interval_ms) {
                            Entry e = *pit; e.spec = spec;
                            if (pit->spec.update_interval_ms != spec.update_interval_ms) {
                                auto rem_ms = std::min<std::uint64_t>(*rem_unix,
                                    static_cast<std::uint64_t>(spec.update_interval_ms) - static_cast<std::uint64_t>(steady_elapsed_ms));
                                e.next_refresh = now + std::chrono::milliseconds(rem_ms);
                            }
                            auto next_ca = effective_fallback_ca(spec, cfg);
                            auto [_, next_sec] = effective_secret_dir(spec, cfg, bdir);
                            if (pit->spec.filter != spec.filter || pit->spec.cache_dir != spec.cache_dir ||
                                pit->materialized_ca != next_ca || pit->materialized_sec_dir != next_sec) {
                                if (auto ok = materialize_entry(e, cfg, bdir, pit->content->body, pit->etag, pit->userinfo,
                                        persist, &staged.pending_secrets_); !ok) return std::unexpected(std::move(ok.error()));
                            }
                            next_entries.push_back(std::move(e)); reused = true;
                        }
                    }
                } else if (prior.empty()) {
                    auto cache_root = resolve_cache_root(cfg, spec);
                    if (!cache_root.empty()) {
                        auto cached = read_provider_cache(cache_root, spec.name, spec.url);
                        if (cached && !cached->body.empty() && !cached->http_client_sig.empty() &&
                            cached->http_client_sig == csig && cached->format == spec.format) {
                            if (auto rem = cli::compute_remaining_refresh_ms(cached->fetched_at, now_unix, spec.update_interval_ms)) {
                                Entry e{.spec = spec, .client_sig = csig, .fetched_at = cached->fetched_at};
                                if (materialize_entry(e, cfg, bdir, std::move(cached->body),
                                        std::move(cached->etag), cached->userinfo, persist, &staged.pending_secrets_).has_value()) {
                                    auto elapsed_ms = static_cast<std::uint64_t>(spec.update_interval_ms) - *rem;
                                    e.fetched_steady = now - std::chrono::milliseconds(elapsed_ms);
                                    e.next_refresh = now + std::chrono::milliseconds(*rem);
                                    next_entries.push_back(std::move(e)); reused = true;
                                }
                            }
                        }
                    }
                }
            }
            if (reused) continue;
            Entry e{.spec = spec, .next_refresh = now + std::chrono::milliseconds(spec.update_interval_ms)};
            if (auto ok = load_entry(e, cfg, bdir, offline_fallback, stop, nullptr, persist,
                    &staged.pending_secrets_); !ok) return std::unexpected(ok.error());
            e.next_refresh = (e.fetched_steady != std::chrono::steady_clock::time_point{} ? e.fetched_steady : now) +
                std::chrono::milliseconds(spec.update_interval_ms);
            next_entries.push_back(std::move(e));
        }
        auto expanded = expand(raw_kdl, next_entries);
        if (!expanded) return std::unexpected(std::move(expanded.error()));
        if (stop.stop_requested()) return std::unexpected("proxy-provider load canceled");
        if (persist) {
            if (auto ok = staged.persist_secrets(); !ok) return std::unexpected(std::move(ok.error()));
        }
        staged.base_dir_ = std::move(bdir); staged.entries_ = std::move(next_entries); staged.expanded_kdl = std::move(*expanded);
        return staged;
    }

    auto ProxyProviderManager::sync_once(bool offline_fallback, run_detail::ConfigFetchStop stop) -> std::expected<bool, std::string> {
        if (stop.stop_requested()) return std::unexpected("proxy-provider refresh canceled");
        auto pending = snapshot();
        bool any = false;
        for (auto& e : pending.entries_) {
            if (stop.stop_requested()) return std::unexpected("proxy-provider refresh canceled");
            auto changed = load_entry(e, *pending.manifest_, pending.base_dir_, offline_fallback, stop, nullptr, true,
                &pending.pending_secrets_);
            if (!changed) return std::unexpected(std::move(changed.error()));
            any |= *changed;
            e.next_refresh = std::chrono::steady_clock::now() + std::chrono::milliseconds(e.spec.update_interval_ms);
        }
        if (stop.stop_requested()) return std::unexpected("proxy-provider refresh canceled");
        if (auto ok = pending.persist_secrets(); !ok) return std::unexpected(std::move(ok.error()));
        if (stop.stop_requested()) return std::unexpected("proxy-provider refresh canceled");
        if (publish(std::move(pending))) loop_.notify();
        return any;
    }

    auto ProxyProviderManager::start_background(logging::Runtime& logs) -> void {
        if (loop_.running() || !has_providers()) return;
        if (!http_pool_ && has_http_providers()) http_pool_ = cli::create_managed_http_pool();
        loop_.start([this, &logs](std::stop_token token) -> std::optional<coro::SchedulerClock::time_point> {
            using Clock = coro::SchedulerClock;
            auto now = Clock::now(), earliest = Clock::time_point::max();
            StagedReload next;
            {
                std::lock_guard lock(mutex_);
                if (publishing_ || updated_.load(std::memory_order_relaxed)) return earliest;
                auto const& source = pending_ ? pending_->entries_ : entries_;
                for (auto const& e : source) earliest = std::min(earliest, e.next_refresh);
                if (now < earliest) return earliest;
                if (pending_) {
                    next = std::move(*pending_);
                    pending_.reset();
                } else {
                    next.manifest_ = manifest_;
                    next.entries_ = entries_;
                    next.base_dir_ = base_dir_;
                    next.base_generation_ = generation_;
                }
            }
            bool apply = false, revalidated = false;
            earliest = Clock::time_point::max();
            for (auto& e : next.entries_) {
                if (token.stop_requested()) return std::nullopt;
                if (now >= e.next_refresh) {
                    auto res = load_entry(e, *next.manifest_, next.base_dir_, false, token, http_pool_.get());
                    if (token.stop_requested()) return std::nullopt;
                    e.next_refresh = Clock::now() + std::chrono::milliseconds(e.spec.update_interval_ms);
                    if (!res) {
                        logs.emit(logging::Level::warn, logging::Domain::route, 104, {},
                            "proxy-provider refresh failed: {}", logs.private_text(res.error()));
                    } else {
                        // A 304 or unchanged file validates the downloaded version.
                        // It does not imply that listeners ever accepted that version.
                        e.needs_apply |= *res;
                        revalidated |= e.needs_apply;
                    }
                }
                apply |= e.needs_apply;
                earliest = std::min(earliest, e.next_refresh);
            }
            if (!apply) {
                (void)publish(std::move(next));
                return earliest;
            }
            {
                std::lock_guard lock(mutex_);
                if (next.base_generation_ != generation_) return earliest;
                pending_.emplace(std::move(next));
                updated_.store(revalidated, std::memory_order_release);
            }
            if (revalidated) run_detail::notify_proxy_control_wakeup();
            return revalidated ? Clock::time_point::max() : earliest;
        });
    }
}
