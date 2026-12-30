module;
#include "../../include/nexus/protocol_plugin.h"
module relay;
import std;
import config;
import crypto;
import snell.record;
import snell.replay;
import :snell_common;

namespace relay {
    struct SnellReplayRegistry {
        using CachePair = std::pair<std::shared_ptr<snell::ReplayCache<0>>, std::shared_ptr<snell::ReplayCache<0>>>;
        struct Entry {
            std::shared_ptr<snell::ReplayCache<0>> replay;
            std::shared_ptr<snell::ReplayCache<0>> ping_replay;
            std::uint32_t window;
            std::size_t cap;
            snell::Bytes psk;
            Entry(snell::View key, std::uint32_t seconds, std::size_t main_cap, std::size_t ping_cap)
                : replay(std::make_shared<snell::ReplayCache<0>>(main_cap)),
                  ping_replay(std::make_shared<snell::ReplayCache<0>>(ping_cap)),
                  window(seconds), cap(main_cap), psk(key.begin(), key.end()) {}
            ~Entry() { crypto::cleanse(psk); }
        };
        std::mutex mutex;
        std::vector<std::unique_ptr<Entry>> entries;
        auto acquire_caches(snell::View key, std::uint32_t window,
                            std::optional<std::size_t> replay_cap = std::nullopt) -> std::expected<CachePair, std::string> {
            std::size_t main_cap = snell::ReplayCache<0>::kDefaultDynamicCap;
            std::size_t ping_cap = 65536;
            if (replay_cap) {
                main_cap = *replay_cap == 0 ? 0
                    : std::clamp<std::size_t>(*replay_cap, 16, snell::ReplayCache<0>::kUnlimitedDynamicCap);
                ping_cap = main_cap == 0 ? 0 : std::clamp<std::size_t>(main_cap / 4, 16, main_cap);
            }
            std::lock_guard lock(mutex);
            auto const now = std::chrono::steady_clock::now();
            std::erase_if(entries, [now](std::unique_ptr<Entry> const& e) {
                return e->replay.use_count() == 1 && e->ping_replay.use_count() == 1 &&
                    e->replay->prune_and_empty(now) && e->ping_replay->prune_and_empty(now);
            });
            for (auto const& entry : entries) {
                if (crypto::constant_time_equal(entry->psk, key)) {
                    if (entry->window != window || entry->cap != main_cap)
                        return std::unexpected("Snell listeners sharing a PSK require the same replay window and capacity");
                    return CachePair{entry->replay, entry->ping_replay};
                }
            }
            auto entry = std::make_unique<Entry>(key, window, main_cap, ping_cap);
            CachePair pair{entry->replay, entry->ping_replay};
            entries.push_back(std::move(entry));
            return pair;
        }
    };

#ifdef NEXUS_PROTOCOL_MODULES
    extern "C" const nx_resource_v1 nx_snell_resource{
        NX_RESOURCE_ABI, sizeof(nx_resource_v1), NX_RESOURCE_LISTENERS,
        []() noexcept -> void* { return new (std::nothrow) SnellReplayRegistry; },
        [](void* p) noexcept { delete static_cast<SnellReplayRegistry*>(p); }
    };
#define make_snell_factory nx_snell
#define make_snell_inbound_factory nx_snell_inbound
#else
    auto create_snell_replay_registry() -> std::shared_ptr<SnellReplayRegistry> {
        return std::make_shared<SnellReplayRegistry>();
    }
#endif

    namespace snell_detail {
        auto acquire_snell_replay_pair(SnellReplayRegistry& registry, snell::View key, std::uint32_t window,
                                       std::optional<std::size_t> replay_cap)
            -> std::expected<std::pair<std::shared_ptr<snell::ReplayCache<0>>, std::shared_ptr<snell::ReplayCache<0>>>, std::string> {
            return registry.acquire_caches(key, window, replay_cap);
        }
    }

    auto make_snell_v4_factory(config::SnellOutbound const&) -> std::expected<TunnelFactory, std::string>;
    auto make_snell_v5_factory(config::SnellInbound const&, SnellReplayRegistry&)
        -> std::expected<InboundFactory, std::string>;

    auto make_snell_factory(config::SnellOutbound const& cfg) -> std::expected<TunnelFactory, std::string> {
        if (!snell::filter_codec()) return std::unexpected("invalid Snell filter ABI");
        if (cfg.host.empty() || cfg.host.size() > 253 || !cfg.port ||
            !cfg.connect_timeout_ms || cfg.connect_timeout_ms > 3600000 || !cfg.tcp_options.valid())
            return std::unexpected("invalid Snell dial options");
        if (cfg.version == 6) return snell_detail::make_snell_v6_factory(cfg);
        if (cfg.version != 4) return std::unexpected("Snell outbound requires version 4 or 6");
        return make_snell_v4_factory(cfg);
    }

    auto make_snell_inbound_factory(config::SnellInbound const& cfg, SnellReplayRegistry* registry)
        -> std::expected<InboundFactory, std::string> {
        if (!snell::filter_codec()) return std::unexpected("invalid Snell filter ABI");
        if (!cfg.replay_window_seconds || cfg.replay_window_seconds > 86400)
            return std::unexpected("invalid Snell replay window");
        if (cfg.replay_cache_capacity && ((*cfg.replay_cache_capacity > 0 && *cfg.replay_cache_capacity < 16) ||
            *cfg.replay_cache_capacity > snell::ReplayCache<0>::kUnlimitedDynamicCap))
            return std::unexpected("invalid Snell replay cache capacity");
        if (!registry) return std::unexpected("Snell replay registry is required");
        if (cfg.version == 6) return snell_detail::make_snell_v6_inbound_factory(cfg, *registry);
        if (cfg.version != 5) return std::unexpected("unsupported Snell inbound version (expected 5 or 6)");
        return make_snell_v5_factory(cfg, *registry);
    }
}
