export module cli.proxy_providers;
import std;
import cli.proxy_run_state;
import config;
import config.rule_set_parse;
import crypto;
import provider;
import platform.os_fs;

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

        // Transfer only what materialization consumes. Neither the disk cache nor
        // the watcher retains the parsed subscription.
        struct Nodes {
            std::vector<provider::ParsedProxy> proxies;
            std::vector<std::string> warnings;
        };
        std::optional<Nodes> nodes{}; // valid only for this body and input format
        [[nodiscard]] auto ensure_nodes(provider::ProviderFormat input_format) -> std::expected<void, std::string>;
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
            std::filesystem::path path;
            std::string content;
            PendingSecret(std::filesystem::path file, std::string_view bytes)
                : path(std::move(file)), content(bytes) {}
            PendingSecret(PendingSecret&&) noexcept = default;
            ~PendingSecret() {
                if (!content.empty()) crypto::cleanse({reinterpret_cast<std::uint8_t*>(content.data()),content.size()});
            }
        };
        struct Entry {
            config::ProxyProviderConfig spec;
            platform::OsFileStat file_stat{};
            std::string body;
            std::vector<std::pair<std::string, std::string>> outbounds;
            std::vector<std::string> warnings;
            std::vector<PendingSecret> pending_secrets;
            std::string etag, client_sig;
            std::filesystem::path materialized_sec_dir;
            std::optional<provider::SubscriptionUserinfo> userinfo;
            std::uint64_t fetched_at = 0;
            std::chrono::steady_clock::time_point next_refresh{};
            bool needs_apply = false;
            bool cache_dirty = false;
        };

        static auto flush_secrets(std::vector<PendingSecret>& secrets) -> std::expected<void, std::string>;
        static auto resolve_cache_root(config::Config const& manifest, config::ProxyProviderConfig const& spec)
            -> std::filesystem::path {
            if (!spec.cache_dir.empty()) return std::filesystem::path(spec.cache_dir);
            if (manifest.state && !manifest.state->cache_directory.empty()) return std::filesystem::path(manifest.state->cache_directory);
            return {};
        }

        static auto materialize_entry(Entry& entry, config::Config const& manifest,
            std::filesystem::path const& base_dir, ManagedProviderFetchResult& next) -> std::expected<void, std::string>;
        static auto load_entry(Entry& entry, config::Config const& manifest,
            std::filesystem::path const& base_dir, bool offline_fallback,
            run_detail::ConfigFetchStop stop, void* http_pool) -> std::expected<bool, std::string>;
    public:
        // A watch reads one manifest and owns all current subscription state.
        class StagedReload {
            friend class ProxyProviderManager;
            std::unique_ptr<config::Config const> manifest_;
            std::filesystem::path base_dir_;
            std::vector<Entry> entries_;
        public:
            std::string expanded_kdl;
            StagedReload() = default;
            StagedReload(StagedReload const&) = delete;
            auto operator=(StagedReload const&) -> StagedReload& = delete;
            StagedReload(StagedReload&&) noexcept = default;
            auto operator=(StagedReload&&) noexcept -> StagedReload& = default;
            [[nodiscard]] auto next_refresh() const noexcept -> std::chrono::steady_clock::time_point {
                auto next = std::chrono::steady_clock::time_point::max();
                for (auto const& e : entries_) next = std::min(next, e.next_refresh);
                return next;
            }
            [[nodiscard]] auto needs_http_pool() const noexcept -> bool {
                return std::ranges::any_of(entries_, [](auto const& e) { return e.spec.type == config::ProxyProviderType::http; });
            }
            [[nodiscard]] auto references_file(std::filesystem::path const& path) const -> bool;
            [[nodiscard]] auto refresh_due(std::chrono::steady_clock::time_point now, run_detail::ConfigFetchStop stop,
                void* http_pool, std::vector<std::string>& errors) -> bool;
            auto published() -> void;
            [[nodiscard]] auto expand_kdl(std::string_view raw) const -> std::expected<std::string,std::string> {
                if (entries_.empty()) return std::string(raw);
                provider::ProviderKdlViews views;
                for (auto const& e : entries_) views.emplace(e.spec.name, e.outbounds);
                return provider::expand_provider_views(raw, views);
            }
            [[nodiscard]] auto persist_secrets() -> std::expected<void, std::string> {
                for (auto& e : entries_)
                    if (auto ok = flush_secrets(e.pending_secrets); !ok) return ok;
                return {};
            }
            [[nodiscard]] auto has_providers() const noexcept -> bool { return !entries_.empty(); }
            [[nodiscard]] auto summaries() const -> std::vector<ProviderSummary> {
                std::vector<ProviderSummary> out;
                out.reserve(entries_.size());
                for (auto const& e : entries_)
                    out.push_back({e.spec.name, e.spec.type, e.outbounds.size(), e.etag, e.userinfo, e.warnings});
                return out;
            }
        };

        [[nodiscard]] static auto prepare_readonly(std::string_view raw_kdl, std::string_view config_path,
            bool offline_fallback = true, run_detail::ConfigFetchStop stop = {}) -> std::expected<StagedReload, std::string>;
    };
}
