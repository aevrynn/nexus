export module cli.proxy_providers;
import std;
import cli.proxy_run_state;
import config;
import config.rule_set_parse;
import coro.async_scheduler;
import crypto;
import logging;
import logging.cli;
import provider;

export namespace cli {
    struct ManagedProviderFetchResult {
        std::string body;
        std::string etag;
        std::optional<provider::SubscriptionUserinfo> userinfo;
        bool unchanged = false;
        std::uint64_t fetched_at = 0;
        std::string http_client_sig;
        provider::ProviderFormat format = provider::ProviderFormat::auto_detect;
        bool from_cache = false;
    };

    using ManagedProviderFetcher = std::expected<ManagedProviderFetchResult, std::string> (*)(
        config::Config const& cfg, config::ProxyProviderConfig const& spec,
        std::string_view previous_etag, bool offline_fallback, std::stop_token stop, void* client_pool);

    auto register_managed_provider_fetcher(ManagedProviderFetcher fetcher) noexcept -> void;

    [[nodiscard]] auto fetch_managed_provider(
        config::Config const& cfg, config::ProxyProviderConfig const& spec,
        std::string_view previous_etag = {}, bool offline_fallback = true,
        std::stop_token stop = {}, void* client_pool = nullptr)
        -> std::expected<ManagedProviderFetchResult, std::string>;

    [[nodiscard]] inline auto canonical_provider_url(std::string_view raw) -> std::string {
        return config::kdl::normalize_remote_url(raw);
    }

    [[nodiscard]] auto provider_cache_paths(std::filesystem::path const& cache_root, std::string_view name, std::string_view url)
        -> std::tuple<std::filesystem::path, std::filesystem::path, std::filesystem::path>;
    [[nodiscard]] auto provider_cache_meta_path(std::filesystem::path const& cache_root, std::string_view name, std::string_view url)
        -> std::filesystem::path;
    [[nodiscard]] auto read_provider_cache(std::filesystem::path const& cache_root, std::string_view name, std::string_view url)
        -> std::optional<ManagedProviderFetchResult>;
    [[nodiscard]] auto write_provider_cache(std::filesystem::path const& cache_root, std::string_view name, std::string_view url,
        ManagedProviderFetchResult const& res) -> std::expected<void, std::string>;

    namespace provider_detail {
        [[nodiscard]] inline auto sanitize_key(std::string_view raw) -> std::string {
            std::string out;
            for (unsigned char c : raw) out.push_back((std::isalnum(c) || c == '-' || c == '_') ? static_cast<char>(c) : '-');
            return out.empty() ? std::string("provider") : out;
        }
        [[nodiscard]] inline auto effective_fallback_ca(config::ProxyProviderConfig const& spec, config::Config const& manifest) -> std::string {
            return !spec.filter.ca_file.empty() ? spec.filter.ca_file :
                (manifest.certificate ? manifest.certificate->ca_file : std::string{});
        }
        [[nodiscard]] inline auto reject_untrusted_local_paths(provider::ParsedProxy const& p) -> std::expected<void, std::string> {
            auto has_path = [](std::string_view v) noexcept { return !v.empty(); };
            if (has_path(p.ca_file) || has_path(p.client_cert_file) || has_path(p.client_key_file) ||
                has_path(p.ech_config_file) || has_path(p.ovpn_static_key_file) || has_path(p.ts_state_dir)) {
                return std::unexpected("remote subscription proxy '" + p.tag + "' must not reference local file paths");
            }
            if (p.ep_system || has_path(p.ep_interface_name)) {
                return std::unexpected("remote subscription proxy '" + p.tag + "' must not configure kernel TUN or host interface");
            }
            return {};
        }
        inline auto parse_provider_meta(std::string_view text, ManagedProviderFetchResult& res) noexcept -> void {
            std::uint64_t ts = 0; std::string sig; unsigned fmt = 0;
            bool ok_ts = false, ok_sig = false, ok_fmt = false;
            constexpr auto kMaxFmt = static_cast<unsigned>(provider::ProviderFormat::ovpn);
            while (!text.empty()) {
                auto nl = text.find('\n');
                auto line = nl == text.npos ? text : text.substr(0, nl);
                text = nl == text.npos ? std::string_view{} : text.substr(nl + 1);
                if (!line.empty() && line.back() == '\r') line.remove_suffix(1);
                if (line.starts_with("fetched_at=")) {
                    auto sv = line.substr(11);
                    auto [end, ec] = std::from_chars(sv.data(), sv.data() + sv.size(), ts);
                    ok_ts = !ok_ts && ec == std::errc{} && end == sv.data() + sv.size() && ts > 0;
                } else if (line.starts_with("client=")) {
                    auto sv = line.substr(7);
                    ok_sig = !ok_sig && !sv.empty();
                    if (ok_sig) sig.assign(sv);
                } else if (line.starts_with("format=")) {
                    auto sv = line.substr(7);
                    auto [end, ec] = std::from_chars(sv.data(), sv.data() + sv.size(), fmt);
                    ok_fmt = !ok_fmt && ec == std::errc{} && end == sv.data() + sv.size() && fmt <= kMaxFmt;
                }
            }
            if (ok_ts && ok_sig && ok_fmt) {
                res.fetched_at = ts; res.http_client_sig = std::move(sig);
                res.format = static_cast<provider::ProviderFormat>(fmt);
            } else { res.fetched_at = 0; res.http_client_sig.clear(); res.format = provider::ProviderFormat::auto_detect; }
        }
    }

    struct ProviderSummary {
        std::string name;
        config::ProxyProviderType type = config::ProxyProviderType::file;
        std::size_t proxy_count = 0;
        std::string etag;
        std::optional<provider::SubscriptionUserinfo> userinfo;
        std::vector<std::string> warnings;
    };

    class ProxyProviderManager {
        struct PendingSecret {
            std::filesystem::path dir, path;
            std::string content;
        };
        // The document and generated outbounds are immutable. A refresh
        // shares both with the running generation until the body changes.
        struct Content {
            std::string body;
            std::vector<std::pair<std::string, std::string>> outbounds;
            std::vector<std::string> warnings;
        };
        struct Entry {
            config::ProxyProviderConfig spec;
            std::filesystem::file_time_type file_mtime{};
            std::shared_ptr<Content const> content;
            std::string etag, client_sig, materialized_ca;
            std::filesystem::path materialized_sec_dir;
            std::optional<provider::SubscriptionUserinfo> userinfo;
            std::uint64_t fetched_at = 0;
            std::chrono::steady_clock::time_point fetched_steady{}, next_refresh{};
            bool needs_apply = false;
            bool cache_dirty = false;
        };
        using Manifest = std::shared_ptr<config::Config const>;
        mutable std::mutex mutex_;
        Manifest manifest_;
        std::filesystem::path base_dir_;
        std::vector<Entry> entries_;
        std::uint64_t generation_ = 0;
        std::atomic<bool> updated_{false};
        std::shared_ptr<void> http_pool_;
        coro::AsyncLoop loop_;

        static auto expand(std::string_view raw, std::span<Entry const> entries) -> std::expected<std::string,std::string> {
            if (entries.empty()) return std::string(raw);
            provider::ProviderKdlViews views;
            for (auto const& e : entries) views.emplace(e.spec.name,e.content->outbounds);
            return provider::expand_provider_views(raw, views);
        }
        static auto summarize(std::span<Entry const> entries) -> std::vector<ProviderSummary> {
            std::vector<ProviderSummary> out;
            out.reserve(entries.size());
            for (auto const& e : entries)
                out.push_back({e.spec.name, e.spec.type, e.content->outbounds.size(), e.etag, e.userinfo, e.content->warnings});
            return out;
        }
        static auto flush_cache_writes(std::span<Entry> entries, Manifest const& manifest) -> void;
        static auto flush_secrets(std::vector<PendingSecret>& secrets) -> std::expected<void, std::string>;
        static auto resolve_cache_root(config::Config const& manifest, config::ProxyProviderConfig const& spec)
            -> std::filesystem::path {
            if (!spec.cache_dir.empty()) return std::filesystem::path(spec.cache_dir);
            if (manifest.state && !manifest.state->cache_directory.empty()) return std::filesystem::path(manifest.state->cache_directory);
            return {};
        }

        static auto materialize_entry(Entry& entry, config::Config const& manifest,
            std::filesystem::path const& base_dir, std::string next_body, std::string next_etag,
            std::optional<provider::SubscriptionUserinfo> next_ui, bool persist = true,
            std::vector<PendingSecret>* pending_secrets = nullptr) -> std::expected<void, std::string>;
        static auto load_entry(Entry& entry, config::Config const& manifest,
            std::filesystem::path const& base_dir, bool offline_fallback,
            run_detail::ConfigFetchStop stop = {}, void* http_pool = nullptr, bool persist = true,
            std::vector<PendingSecret>* pending_secrets = nullptr) -> std::expected<bool, std::string>;
    public:
        class StagedReload {
            friend class ProxyProviderManager;
            Manifest manifest_;
            std::filesystem::path base_dir_;
            std::vector<Entry> entries_;
            std::vector<PendingSecret> pending_secrets_;
            std::optional<std::uint64_t> base_generation_;
        public:
            std::string expanded_kdl;
            StagedReload() = default;
            StagedReload(StagedReload const&) = delete;
            auto operator=(StagedReload const&) -> StagedReload& = delete;
            StagedReload(StagedReload&&) noexcept = default;
            auto operator=(StagedReload&& other) noexcept -> StagedReload& {
                if (this == &other) return *this;
                StagedReload old(std::move(*this));
                manifest_ = std::move(other.manifest_);
                base_dir_ = std::move(other.base_dir_);
                entries_ = std::move(other.entries_);
                pending_secrets_ = std::move(other.pending_secrets_);
                base_generation_ = other.base_generation_;
                expanded_kdl = std::move(other.expanded_kdl);
                return *this;
            }
            ~StagedReload() {
                for (auto& s : pending_secrets_)
                    if (!s.content.empty())
                        crypto::cleanse({reinterpret_cast<std::uint8_t*>(s.content.data()), s.content.size()});
            }
            auto expand_kdl(std::string_view raw) const -> std::expected<std::string,std::string> {
                return ProxyProviderManager::expand(raw,entries_);
            }
            [[nodiscard]] auto persist_secrets() -> std::expected<void, std::string> {
                return ProxyProviderManager::flush_secrets(pending_secrets_);
            }
            [[nodiscard]] auto has_providers() const noexcept -> bool { return !entries_.empty(); }
            [[nodiscard]] auto summaries() const -> std::vector<ProviderSummary> {
                return ProxyProviderManager::summarize(entries_);
            }
        };

    private:
        // The worker waits for the host's decision before touching the next
        // candidate. Failed publication keeps the candidate for revalidation.
        std::optional<StagedReload> pending_;
        bool publishing_ = false;
        std::mutex publish_mutex_;
        auto snapshot() const -> StagedReload {
            std::lock_guard lock(mutex_);
            StagedReload result;
            result.manifest_ = manifest_;
            result.entries_ = entries_;
            result.base_dir_ = base_dir_;
            result.base_generation_ = generation_;
            return result;
        }
        auto publish(StagedReload&& staged) -> bool {
            std::lock_guard writer(publish_mutex_);
            {
                std::lock_guard lock(mutex_);
                if (staged.base_generation_ && *staged.base_generation_ != generation_) return false;
            }
            flush_cache_writes(staged.entries_, staged.manifest_);
            std::lock_guard lock(mutex_);
            entries_.swap(staged.entries_);
            manifest_.swap(staged.manifest_);
            base_dir_.swap(staged.base_dir_);
            ++generation_;
            pending_.reset();
            publishing_ = false;
            updated_.store(false, std::memory_order_release);
            return true;
        }

    public:
        [[nodiscard]] auto take_refresh() -> std::optional<StagedReload> {
            if (!updated_.load(std::memory_order_acquire)) return {};
            std::lock_guard lock(mutex_);
            if (!updated_.exchange(false, std::memory_order_acq_rel)) return {};
            publishing_ = true;
            return std::exchange(pending_, std::nullopt);
        }
        auto retry_refresh(StagedReload&& candidate) -> void {
            {
                std::lock_guard lock(mutex_);
                if (candidate.base_generation_ != generation_) return;
                pending_.emplace(std::move(candidate));
                publishing_ = false;
            }
            loop_.notify();
        }
        ~ProxyProviderManager() { stop(); }
        [[nodiscard]] auto prepare_candidate(std::string_view raw_kdl, std::string_view config_path,
            bool offline_fallback = true, bool persist = true, run_detail::ConfigFetchStop stop = {}) const
            -> std::expected<StagedReload, std::string>;
        [[nodiscard]] auto prepare_readonly(std::string_view raw_kdl, std::string_view config_path,
            bool offline_fallback = true) const -> std::expected<StagedReload, std::string> {
            return prepare_candidate(raw_kdl, config_path, offline_fallback, false);
        }
        auto commit_candidate(StagedReload&& staged) -> void {
            bool now_empty = staged.entries_.empty();
            if (!publish(std::move(staged))) return;
            if (now_empty) stop();
            else loop_.notify();
        }
        [[nodiscard]] auto prepare_initial(std::string_view raw_kdl, std::string_view config_path,
            bool offline_fallback = true, run_detail::ConfigFetchStop stop = {}) -> std::expected<std::string, std::string> {
            auto staged = prepare_candidate(raw_kdl, config_path, offline_fallback, true, stop);
            if (!staged) return std::unexpected(std::move(staged.error()));
            if (stop.stop_requested()) return std::unexpected("proxy-provider load canceled");
            auto out = std::move(staged->expanded_kdl);
            commit_candidate(std::move(*staged));
            return out;
        }
        [[nodiscard]] auto expand_kdl(std::string_view raw_kdl) const -> std::expected<std::string, std::string> {
            return snapshot().expand_kdl(raw_kdl);
        }
        [[nodiscard]] auto sync_once(bool offline_fallback = false, run_detail::ConfigFetchStop stop = {})
            -> std::expected<bool, std::string>;
        [[nodiscard]] auto summaries() const -> std::vector<ProviderSummary> {
            std::lock_guard lock(mutex_);
            return summarize(entries_);
        }
        [[nodiscard]] auto next_refresh_for(std::string_view name) const
            -> std::optional<std::chrono::steady_clock::time_point> {
            std::lock_guard lock(mutex_);
            auto it = std::ranges::find_if(entries_, [&](Entry const& e) { return e.spec.name == name; });
            return it != entries_.end() ? std::optional(it->next_refresh) : std::nullopt;
        }
        [[nodiscard]] auto has_providers() const noexcept -> bool {
            std::lock_guard lock(mutex_);
            return !entries_.empty();
        }
        [[nodiscard]] auto has_http_providers() const noexcept -> bool {
            std::lock_guard lock(mutex_);
            return std::ranges::any_of(entries_, [](Entry const& e) {
                return e.spec.type == config::ProxyProviderType::http;
            });
        }
        auto start_background(logging::Runtime& logs) -> void;
        auto stop() noexcept -> void {
            loop_.stop();
            http_pool_.reset();
        }
    };
}
