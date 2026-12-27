module cli.proxy_providers;
import std;
import blake3;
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
            auto wd = cli::working_directory();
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

    auto write_provider_cache(std::filesystem::path const& cache_root, std::string_view name, std::string_view url,
        ManagedProviderFetchResult const& res) -> std::expected<void, std::string> {
        auto canon = canonical_provider_url(url);
        if (canon.empty()) return std::unexpected("provider cache requires resource URL");
        auto dir = cache_root / "providers";
        auto stem = provider_cache_stem(name, canon);
        if (auto ok = ensure_dir_0700(dir); !ok) return ok;
        if (auto ok = write_file_0600(dir / (stem + ".url"), canon); !ok) return ok;
        if (auto ok = write_file_0600(dir / (stem + ".sub"), res.body); !ok) return ok;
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
        entry.body = std::move(next_body); entry.etag = std::move(next_etag);
        entry.userinfo = next_ui; entry.outbounds_kdl = std::move(next_outbounds); entry.warnings = std::move(doc.warnings);
        entry.materialized_ca = std::move(fallback_ca); entry.materialized_sec_dir = std::move(sec_abs);
        return {};
    }

    auto ProxyProviderManager::load_entry(Entry& entry, config::Config const& manifest,
        std::filesystem::path const& base_dir, bool offline_fallback, std::stop_token stop, void* http_pool,
        bool persist, std::vector<PendingSecret>* pending_secrets,
        std::vector<PendingCacheWrite>* pending_caches) -> std::expected<bool, std::string> {
        std::string next_body, next_etag = entry.etag, next_csig = entry.client_sig;
        std::optional<provider::SubscriptionUserinfo> next_ui = entry.userinfo;
        bool is_http = entry.spec.type == config::ProxyProviderType::http, from_cache = false;
        std::uint64_t next_ts = entry.fetched_at;
        auto next_steady = entry.fetched_steady;
        std::filesystem::file_time_type next_mtime = entry.file_mtime;
        auto queue_cache = [&](std::string const& body, std::string const& etag,
            std::optional<provider::SubscriptionUserinfo> const& ui, bool unchanged) {
            if (!is_http || !persist || from_cache) return;
            auto root = resolve_cache_root(manifest, entry.spec);
            if (root.empty()) return;
            ManagedProviderFetchResult res{body, etag, ui, unchanged, next_ts, next_csig, entry.spec.format, false};
            if (pending_caches) pending_caches->push_back({std::move(root), entry.spec.name, entry.spec.url, std::move(res)});
            else (void)write_provider_cache(root, entry.spec.name, entry.spec.url, res);
        };
        if (!is_http) {
            std::filesystem::path src(entry.spec.path);
            if (src.is_relative()) src = base_dir / src;
            std::error_code ec;
            auto mtime = std::filesystem::last_write_time(src, ec);
            if (!ec && !entry.body.empty() && mtime == entry.file_mtime) return false;
            auto content = ::rulefile::read_regular_file(src.string());
            if (!content) return std::unexpected("proxy-provider '" + entry.spec.name + "': " + content.error());
            next_body = std::move(*content); next_mtime = mtime;
        } else {
            auto fetched = fetch_managed_provider(manifest, entry.spec, entry.etag, offline_fallback, std::move(stop), http_pool);
            if (!fetched) return std::unexpected("proxy-provider '" + entry.spec.name + "': " + fetched.error());
            from_cache = fetched->from_cache;
            next_ts = fetched->fetched_at ? fetched->fetched_at : cli::current_unix_seconds();
            next_steady = std::chrono::steady_clock::now();
            next_csig = cli::http_client_signature(manifest, entry.spec.http_client);
            if (fetched->userinfo) next_ui = fetched->userinfo;
            if (fetched->unchanged) {
                if (!fetched->etag.empty()) next_etag = fetched->etag;
                if (!entry.body.empty()) {
                    entry.fetched_at = next_ts; entry.fetched_steady = next_steady; entry.client_sig = next_csig;
                    entry.etag = next_etag; entry.userinfo = next_ui;
                    queue_cache(entry.body, entry.etag, entry.userinfo, true);
                    return false;
                }
            } else next_etag = fetched->etag;
            next_body = std::move(fetched->body);
        }
        auto [_, want_sec] = effective_secret_dir(entry.spec, manifest, base_dir);
        bool same_mat = entry.materialized_ca == effective_fallback_ca(entry.spec, manifest) &&
            entry.materialized_sec_dir == want_sec;
        if (next_body == entry.body && !entry.outbounds_kdl.empty() && same_mat) {
            if (is_http) { entry.fetched_at = next_ts; entry.fetched_steady = next_steady; entry.client_sig = next_csig; }
            else entry.file_mtime = next_mtime;
            entry.etag = next_etag; entry.userinfo = next_ui;
            queue_cache(entry.body, entry.etag, entry.userinfo, false);
            return false;
        }
        if (auto ok = materialize_entry(entry, manifest, base_dir, std::move(next_body), std::move(next_etag), next_ui,
                persist, pending_secrets); !ok) return std::unexpected(std::move(ok.error()));
        if (is_http) { entry.fetched_at = next_ts; entry.fetched_steady = next_steady; entry.client_sig = next_csig; }
        else entry.file_mtime = next_mtime;
        queue_cache(entry.body, entry.etag, entry.userinfo, false);
        return true;
    }

    auto ProxyProviderManager::prepare_candidate(std::string_view raw_kdl, std::string_view config_path,
        bool offline_fallback, bool persist) const -> std::expected<StagedReload, std::string> {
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
        staged.manifest_ = std::move(*manifest);
        std::vector<Entry> prior;
        { std::lock_guard lock(mutex_); prior = entries_; }
        auto bdir = base_directory_for(config_path);
        std::vector<Entry> next_entries;
        next_entries.reserve(staged.manifest_.proxy_providers.size());
        auto now = std::chrono::steady_clock::now();
        auto now_unix = cli::current_unix_seconds();
        std::map<std::string, std::vector<std::pair<std::string, std::string>>> map;
        for (auto const& spec : staged.manifest_.proxy_providers) {
            bool reused = false;
            if (spec.type == config::ProxyProviderType::http) {
                auto canon = canonical_provider_url(spec.url);
                auto csig = cli::http_client_signature(staged.manifest_, spec.http_client);
                auto pit = std::ranges::find_if(prior, [&](Entry const& e) { return e.spec.name == spec.name; });
                if (pit != prior.end()) {
                    bool const same_fetch = pit->spec.type == config::ProxyProviderType::http &&
                        canonical_provider_url(pit->spec.url) == canon && pit->client_sig == csig &&
                        pit->spec.format == spec.format && !pit->body.empty();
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
                            auto next_ca = effective_fallback_ca(spec, staged.manifest_);
                            auto [_, next_sec] = effective_secret_dir(spec, staged.manifest_, bdir);
                            if (pit->spec.filter != spec.filter || pit->spec.cache_dir != spec.cache_dir ||
                                pit->materialized_ca != next_ca || pit->materialized_sec_dir != next_sec || e.outbounds_kdl.empty()) {
                                if (auto ok = materialize_entry(e, staged.manifest_, bdir, pit->body, pit->etag, pit->userinfo,
                                        persist, &staged.pending_secrets_); !ok) return std::unexpected(std::move(ok.error()));
                            }
                            map.emplace(e.spec.name, e.outbounds_kdl); next_entries.push_back(std::move(e)); reused = true;
                        }
                    }
                } else if (prior.empty()) {
                    auto cache_root = resolve_cache_root(staged.manifest_, spec);
                    if (!cache_root.empty()) {
                        auto cached = read_provider_cache(cache_root, spec.name, spec.url);
                        if (cached && !cached->body.empty() && !cached->http_client_sig.empty() &&
                            cached->http_client_sig == csig && cached->format == spec.format) {
                            if (auto rem = cli::compute_remaining_refresh_ms(cached->fetched_at, now_unix, spec.update_interval_ms)) {
                                Entry e{.spec = spec, .client_sig = csig, .fetched_at = cached->fetched_at};
                                if (materialize_entry(e, staged.manifest_, bdir, std::move(cached->body),
                                        std::move(cached->etag), cached->userinfo, persist, &staged.pending_secrets_).has_value()) {
                                    auto elapsed_ms = static_cast<std::uint64_t>(spec.update_interval_ms) - *rem;
                                    e.fetched_steady = now - std::chrono::milliseconds(elapsed_ms);
                                    e.next_refresh = now + std::chrono::milliseconds(*rem);
                                    map.emplace(e.spec.name, e.outbounds_kdl); next_entries.push_back(std::move(e)); reused = true;
                                }
                            }
                        }
                    }
                }
            }
            if (reused) continue;
            Entry e{.spec = spec, .next_refresh = now + std::chrono::milliseconds(spec.update_interval_ms)};
            if (auto ok = load_entry(e, staged.manifest_, bdir, offline_fallback, {}, nullptr, persist,
                    &staged.pending_secrets_, &staged.pending_caches_); !ok) return std::unexpected(ok.error());
            e.next_refresh = (e.fetched_steady != std::chrono::steady_clock::time_point{} ? e.fetched_steady : now) +
                std::chrono::milliseconds(spec.update_interval_ms);
            map.emplace(e.spec.name, e.outbounds_kdl); next_entries.push_back(std::move(e));
        }
        auto expanded = provider::expand_providers_in_kdl(raw_kdl, map);
        if (!expanded) return std::unexpected(std::move(expanded.error()));
        if (persist) {
            if (auto ok = staged.persist_secrets(); !ok) return std::unexpected(std::move(ok.error()));
        }
        staged.base_dir_ = std::move(bdir); staged.entries_ = std::move(next_entries); staged.expanded_kdl = std::move(*expanded);
        return staged;
    }

    auto ProxyProviderManager::sync_once(bool offline_fallback) -> std::expected<bool, std::string> {
        std::vector<Entry> snap; config::Config manifest_snap; std::filesystem::path bdir_snap; std::uint64_t gen_snap = 0;
        { std::lock_guard lock(mutex_); snap = entries_; manifest_snap = manifest_; bdir_snap = base_dir_; gen_snap = generation_; }
        std::vector<PendingSecret> pending_secrets;
        std::vector<PendingCacheWrite> pending_caches;
        bool any = false;
        for (auto& e : snap) {
            auto changed = load_entry(e, manifest_snap, bdir_snap, offline_fallback, {}, nullptr, true, &pending_secrets, &pending_caches);
            if (!changed) return std::unexpected(changed.error());
            if (*changed) any = true;
            e.next_refresh = std::chrono::steady_clock::now() + std::chrono::milliseconds(e.spec.update_interval_ms);
        }
        if (auto ok = flush_secrets(pending_secrets); !ok) return std::unexpected(std::move(ok.error()));
        bool commit_ok = false;
        {
            std::lock_guard lock(mutex_);
            if (generation_ == gen_snap) {
                entries_ = std::move(snap);
                commit_ok = true;
            }
        }
        if (commit_ok) flush_cache_writes(pending_caches);
        return any;
    }

    auto ProxyProviderManager::start_background(logging::Runtime& logs) -> void {
        if (loop_.running() || !has_providers()) return;
        if (!http_pool_ && has_http_providers()) http_pool_ = cli::create_managed_http_pool();
        loop_.start([this, &logs](std::stop_token token) -> std::optional<coro::SchedulerClock::time_point> {
            auto now = coro::SchedulerClock::now();
            std::vector<std::pair<std::size_t, Entry>> due; config::Config manifest_snap; std::filesystem::path bdir_snap; std::uint64_t gen_snap = 0;
            auto earliest = coro::SchedulerClock::time_point::max();
            {
                std::lock_guard lock(mutex_);
                gen_snap = generation_; manifest_snap = manifest_; bdir_snap = base_dir_;
                for (std::size_t i = 0; i < entries_.size(); ++i) {
                    if (now >= entries_[i].next_refresh) due.emplace_back(i, entries_[i]);
                    else if (entries_[i].next_refresh < earliest) earliest = entries_[i].next_refresh;
                }
            }
            bool any_changed = false;
            for (auto& [idx, copy] : due) {
                if (token.stop_requested()) return std::nullopt;
                std::vector<PendingCacheWrite> pending_caches;
                auto res = load_entry(copy, manifest_snap, bdir_snap, false, token, http_pool_.get(), true, nullptr, &pending_caches);
                if (token.stop_requested()) return std::nullopt;
                auto next_at = coro::SchedulerClock::now() + std::chrono::milliseconds(copy.spec.update_interval_ms);
                bool accepted = false;
                {
                    std::lock_guard lock(mutex_);
                    if (generation_ == gen_snap && idx < entries_.size() && entries_[idx].spec.name == copy.spec.name) {
                        entries_[idx].next_refresh = next_at;
                        if (next_at < earliest) earliest = next_at;
                        if (!res) {
                            logs.emit(logging::Level::warn, logging::Domain::route, 104, {},
                                "proxy-provider refresh failed: {}", logs.private_text(res.error()));
                        } else {
                            accepted = true;
                            if (*res) {
                                entries_[idx] = std::move(copy); entries_[idx].next_refresh = next_at; any_changed = true;
                            } else {
                                entries_[idx].etag = std::move(copy.etag); entries_[idx].userinfo = copy.userinfo;
                                entries_[idx].fetched_at = copy.fetched_at; entries_[idx].fetched_steady = copy.fetched_steady;
                            }
                        }
                    }
                }
                if (accepted) flush_cache_writes(pending_caches);
            }
            if (any_changed) updated_.store(true, std::memory_order_release);
            return earliest;
        });
    }
}
