module cli.proxy_providers;
import std;
import blake3;
import cli.proxy_run_state;
import cli.route_files;
import config;
import crypto;
import platform.os_fs;
import provider;
import rulefile;

namespace cli {
    namespace {
        using provider_detail::sanitize_key;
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
            std::filesystem::path const& base_dir) -> std::filesystem::path {
            auto ns = provider_namespace_dir(spec.name);
            std::filesystem::path dir = !spec.cache_dir.empty() ? std::filesystem::path(spec.cache_dir) / "secrets" / ns
                : (manifest.state && !manifest.state->cache_directory.empty()
                    ? std::filesystem::path(manifest.state->cache_directory) / "provider-secrets" / ns
                    : base_dir / ".nexus-provider-secrets" / ns);
            std::error_code ec;
            auto abs = std::filesystem::weakly_canonical(dir, ec);
            if (ec || abs.empty() || !abs.is_absolute()) abs = std::filesystem::absolute(dir, ec);
            return abs;
        }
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

    auto ProxyProviderManager::StagedReload::published() -> void {
        for (auto& e : entries_) {
            e.needs_apply = false;
            if (!std::exchange(e.cache_dirty, false)) continue;
            auto root = resolve_cache_root(*manifest_, e.spec);
            if (!root.empty()) (void)store_provider_cache(root, e.spec.name, e.spec.url, e.body,
                {{}, e.etag, e.userinfo, false, e.fetched_at, e.client_sig, e.spec.format, false});
        }
    }

    auto ProxyProviderManager::flush_secrets(std::vector<PendingSecret>& secrets) -> std::expected<void, std::string> {
        if (secrets.empty()) return {};
        auto const dir = secrets.front().path.parent_path();
        if (auto ok = ensure_dir_0700(dir); !ok) return std::unexpected(std::move(ok.error()));
        for (auto const& s : secrets) {
            if (auto cur = ::rulefile::read_private_file(s.path.string()); cur) {
                auto cb = cur->bytes();
                auto want = std::span(reinterpret_cast<std::uint8_t const*>(s.content.data()), s.content.size());
                auto have = std::span(reinterpret_cast<std::uint8_t const*>(cb.data()), cb.size());
                if (crypto::constant_time_equal(have, want)) continue;
            }
            if (auto ok = write_file_0600(s.path, s.content); !ok) return std::unexpected(std::move(ok.error()));
        }
        // New subscriptions bring their own batch. A watcher does not reuse this storage.
        std::vector<PendingSecret>{}.swap(secrets);
        return {};
    }

    auto ManagedProviderFetchResult::ensure_nodes(provider::ProviderFormat input_format) -> std::expected<void, std::string> {
        if (nodes && format == input_format) return {};
        nodes.reset();
        auto parsed = provider::parse_subscription(body, input_format);
        if (!parsed) return std::unexpected(std::move(parsed.error()));
        if (!parsed->tailscale_exits.empty())
            return std::unexpected("Tailscale exit references require a full configuration or workspace import");
        nodes.emplace(std::move(parsed->proxies), std::move(parsed->warnings));
        format = input_format;
        return {};
    }

    auto ProxyProviderManager::materialize_entry(Entry& entry, config::Config const& manifest,
        std::filesystem::path const& base_dir, ManagedProviderFetchResult& next) -> std::expected<void, std::string> {
        if (auto ok = next.ensure_nodes(entry.spec.format); !ok)
            return std::unexpected("proxy-provider '" + entry.spec.name + "': " + ok.error());
        auto doc = std::move(*next.nodes);
        next.nodes.reset();
        if (auto ok = provider::apply_filter(doc.proxies, entry.spec.filter); !ok)
            return std::unexpected("proxy-provider '" + entry.spec.name + "': " + ok.error());
        auto sec_abs = effective_secret_dir(entry.spec, manifest, base_dir);
        std::string pname = sanitize_key(entry.spec.name);
        std::set<std::string> used_secrets;
        std::vector<PendingSecret> all_staged_secrets;
        std::string_view fallback_ca = entry.spec.filter.ca_file;
        if (fallback_ca.empty() && manifest.certificate) fallback_ca = manifest.certificate->ca_file;
        std::vector<std::pair<std::string, std::string>> next_outbounds;
        next_outbounds.reserve(doc.proxies.size());
        bool const is_remote = entry.spec.type == config::ProxyProviderType::http;
        for (auto& proxy : doc.proxies) {
            if (is_remote) if (auto ok = provider_detail::reject_untrusted_local_paths(proxy); !ok) return std::unexpected("proxy-provider '" + entry.spec.name + "': " + ok.error());
            std::set<std::string> pending_names;
            std::vector<PendingSecret> node_staged;
            provider::SecretWriter writer = [&](std::string_view hint, std::string_view content) -> std::expected<std::string, std::string> {
                auto stem = pname + "-" + sanitize_key(hint), unique = stem;
                for (std::size_t n = 2; used_secrets.contains(unique) || pending_names.contains(unique); ++n)
                    unique = stem + "-" + std::to_string(n);
                pending_names.insert(unique);
                auto f = sec_abs / (unique + "-" + blake3_hex16({content}) + ".secret");
                node_staged.emplace_back(f, content);
                return f.string();
            };
            auto kdl = provider::emit_outbound_kdl(proxy, std::move(writer), fallback_ca);
            if (!kdl) { doc.warnings.push_back(std::move(kdl.error())); continue; }
            used_secrets.merge(pending_names);
            for (auto& item : node_staged) all_staged_secrets.push_back(std::move(item));
            next_outbounds.emplace_back(std::move(proxy.tag), std::move(*kdl));
        }
        if (next_outbounds.empty())
            return std::unexpected("proxy-provider '" + entry.spec.name + "' yielded no valid Nexus outbounds");
        // Commit only after the complete subscription passed filtering and conversion.
        entry.pending_secrets = std::move(all_staged_secrets);
        entry.body = std::move(next.body);
        entry.outbounds = std::move(next_outbounds);
        entry.warnings = std::move(doc.warnings);
        entry.etag = std::move(next.etag); entry.userinfo = std::move(next.userinfo);
        entry.materialized_sec_dir = std::move(sec_abs);
        return {};
    }

    auto ProxyProviderManager::load_entry(Entry& entry, config::Config const& manifest,
        std::filesystem::path const& base_dir, bool offline_fallback, run_detail::ConfigFetchStop stop, void* http_pool) -> std::expected<bool, std::string> {
        ManagedProviderFetchResult next;
        bool const is_http = entry.spec.type == config::ProxyProviderType::http;
        platform::OsFileStat next_stat;
        if (!is_http) {
            auto const& path = entry.spec.path;
            next_stat = platform::stat_file(path);
            if (!entry.outbounds.empty() && next_stat.is_regular && next_stat == entry.file_stat) return false;
            auto content = ::rulefile::read_regular_file(path);
            if (!content) return std::unexpected("proxy-provider '" + entry.spec.name + "': " + content.error());
            // Editors can replace a file without changing its size or timestamp.
            // Publish only a stable read and retry the next generation on change.
            if (!next_stat.is_regular || next_stat != platform::stat_file(path))
                return std::unexpected("proxy-provider '" + entry.spec.name + "' changed during read");
            next.body = std::move(*content);
        } else {
            if (!stop.arm()) return std::unexpected("cannot register proxy-provider cancellation");
            if (stop.stop_requested()) return std::unexpected("proxy-provider load canceled");
            auto fetched = fetch_managed_provider(manifest, entry.spec, entry.etag, offline_fallback, stop.token, http_pool);
            if (stop.stop_requested()) return std::unexpected("proxy-provider load canceled");
            if (!fetched) return std::unexpected("proxy-provider '" + entry.spec.name + "': " + fetched.error());
            next = std::move(*fetched);
            if (!next.fetched_at) next.fetched_at = cli::current_unix_seconds();
            if (!next.userinfo) next.userinfo = entry.userinfo;
            if (next.unchanged && next.etag.empty()) next.etag = entry.etag;
        }
        bool const reuse = !entry.outbounds.empty() && (next.unchanged ||
            (next.body == entry.body && entry.materialized_sec_dir == effective_secret_dir(entry.spec, manifest, base_dir)));
        if (reuse) {
            entry.etag = std::move(next.etag); entry.userinfo = std::move(next.userinfo);
        } else if (auto ok = materialize_entry(entry, manifest, base_dir, next); !ok) {
            return std::unexpected(std::move(ok.error()));
        }
        if (is_http) {
            entry.fetched_at = next.fetched_at;
            if (!next.from_cache) entry.cache_dirty = true;
        } else entry.file_stat = next_stat;
        return !reuse;
    }

    auto ProxyProviderManager::prepare_readonly(std::string_view raw_kdl, std::string_view config_path,
        bool offline_fallback, run_detail::ConfigFetchStop stop) -> std::expected<StagedReload, std::string> {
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
        if (!manifest->has_provider_block) { staged.expanded_kdl.assign(raw_kdl); return staged; }
        if (manifest->providers.empty()) {
            auto expanded = provider::expand_provider_views(raw_kdl, {});
            if (!expanded) return std::unexpected(std::move(expanded.error()));
            staged.expanded_kdl = std::move(*expanded);
            return staged;
        }
        staged.manifest_ = std::make_unique<config::Config>(std::move(manifest->config));
        auto const& cfg = *staged.manifest_;
        staged.base_dir_ = base_directory_for(config_path);
        staged.entries_.reserve(manifest->providers.size());
        auto now = std::chrono::steady_clock::now();
        auto now_unix = cli::current_unix_seconds();
        for (auto& source : manifest->providers) {
            if (stop.stop_requested()) return std::unexpected("proxy-provider load canceled");
            auto& entry = staged.entries_.emplace_back();
            entry.spec = std::move(source);
            auto const& spec = entry.spec;
            bool const http = spec.type == config::ProxyProviderType::http;
            if (http) {
                entry.client_sig = cli::http_client_signature(cfg, spec.http_client);
                auto root = resolve_cache_root(cfg, spec);
                if (!root.empty()) {
                    auto cached = read_provider_cache(root, spec.name, spec.url);
                    if (cached && cached->http_client_sig == entry.client_sig && cached->format == spec.format) {
                        auto remaining = cli::compute_remaining_refresh_ms(cached->fetched_at, now_unix, spec.update_interval_ms);
                        if (remaining && materialize_entry(entry, cfg, staged.base_dir_, *cached)) {
                            entry.fetched_at = cached->fetched_at;
                            entry.next_refresh = now + std::chrono::milliseconds(*remaining);
                            continue;
                        }
                    }
                }
            }
            auto loaded = load_entry(entry, cfg, staged.base_dir_, offline_fallback, stop, nullptr);
            if (!loaded) return std::unexpected(std::move(loaded.error()));
            entry.next_refresh = (http ? std::chrono::steady_clock::now() : now) +
                std::chrono::milliseconds(spec.update_interval_ms);
        }
        auto expanded = staged.expand_kdl(raw_kdl);
        if (!expanded) return std::unexpected(std::move(expanded.error()));
        if (stop.stop_requested()) return std::unexpected("proxy-provider load canceled");
        staged.expanded_kdl = std::move(*expanded);
        return staged;
    }

    auto ProxyProviderManager::StagedReload::references_file(std::filesystem::path const& path) const -> bool {
        for (auto const& entry : entries_) {
            std::error_code ec;
            if (entry.spec.type == config::ProxyProviderType::file &&
                std::filesystem::equivalent(path, entry.spec.path, ec)) return true;
            if (path.parent_path() == entry.materialized_sec_dir && path.extension() == ".secret") return true;
            if (entry.spec.type != config::ProxyProviderType::http) continue;
            auto root = resolve_cache_root(*manifest_, entry.spec);
            if (root.empty() || path.parent_path() != std::filesystem::weakly_canonical(root / "providers", ec)) continue;
            if (path.stem() == provider_cache_stem(entry.spec.name, canonical_provider_url(entry.spec.url))) return true;
        }
        return false;
    }

    auto ProxyProviderManager::StagedReload::refresh_due(std::chrono::steady_clock::time_point now,
        run_detail::ConfigFetchStop stop, void* http_pool, std::vector<std::string>& errors) -> bool {
        bool pending = false, revalidated = false, dirty = false;
        for (auto& e : entries_) {
            pending |= e.needs_apply;
            if (e.next_refresh > now) continue;
            if (stop.stop_requested()) return false;
            auto changed = load_entry(e, *manifest_, base_dir_, false, stop, http_pool);
            if (stop.stop_requested()) return false;
            e.next_refresh = std::chrono::steady_clock::now() + std::chrono::milliseconds(e.spec.update_interval_ms);
            if (!changed) { errors.push_back(std::move(changed.error())); continue; }
            // A 304 or unchanged file can revalidate a candidate whose publication failed.
            e.needs_apply |= *changed;
            revalidated |= e.needs_apply;
            dirty |= e.cache_dirty;
        }
        // A failed source keeps its last usable content. Only the subscription that
        // changed or revalidated its pending content should cause publication.
        if (dirty && !pending && !revalidated) published();
        return revalidated;
    }
}
