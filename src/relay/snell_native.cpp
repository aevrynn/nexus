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
                            nx_snell_plan const& plan) -> std::expected<CachePair, std::string> {
            auto const main_cap = plan.replay_capacity;
            auto const ping_cap = plan.ping_capacity;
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
#endif

    namespace snell_detail {
        auto acquire_snell_replay_pair(SnellReplayRegistry& registry, snell::View key, std::uint32_t window,
                                       Plan const& plan)
            -> std::expected<std::pair<std::shared_ptr<snell::ReplayCache<0>>, std::shared_ptr<snell::ReplayCache<0>>>, std::string> {
            return registry.acquire_caches(key, window, plan);
        }
    }

    auto make_snell_v4_factory(nx_snell_options const&, nx_snell_plan const&, TcpSocketOptions const&)
        -> std::expected<TunnelFactory, std::string>;
    auto make_snell_v5_factory(nx_snell_options const&, nx_snell_plan const&, SnellReplayRegistry&)
        -> std::expected<InboundFactory, std::string>;

    auto nx_snell_bind(nx_snell_options const& cfg, nx_snell_plan const& plan, TcpSocketOptions const& tcp)
        -> std::expected<TunnelFactory, std::string> {
        if (plan.framing == NX_SNELL_LEGACY) return make_snell_v4_factory(cfg, plan, tcp);
        return snell_detail::make_snell_v6_factory(cfg, plan, tcp);
    }
    auto nx_snell_bind_inbound(nx_snell_options const& cfg, nx_snell_plan const& plan, SnellReplayRegistry* registry)
        -> std::expected<InboundFactory, std::string> {
        if (plan.framing == NX_SNELL_LEGACY) return make_snell_v5_factory(cfg, plan, *registry);
        return snell_detail::make_snell_v6_inbound_factory(cfg, plan, *registry);
    }
#ifndef NEXUS_PROTOCOL_MODULES
    auto create_snell_replay_registry() -> std::shared_ptr<SnellReplayRegistry> {
        return std::make_shared<SnellReplayRegistry>();
    }
#endif
}
