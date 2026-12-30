// Per-executor TLS transport workers for standalone and multiplexed clients.
module relay:transport_workers;
import std;
import proxy.v4;
import corosio;
import tls.connector;
import :types;
import :relay_pool;
import :tunnel_facade;
import :session_interface;

namespace relay::transport_workers {
    using Mode = tls::detail::TransportMode;

    template<class Profile>
    auto slots(Profile& profile, Mode mode) noexcept -> auto& {
        if (mode == Mode::layered) return profile.layered;
        if (mode == Mode::fast_open) return profile.fast;
        return profile.physical;
    }

    template<class Profile>
    auto find(Profile& profile, Mode mode, corosio::io_context& context) noexcept {
        for (auto const& slot : slots(profile, mode))
            if (slot && &slot->environment().context == &context) return slot.get();
        return static_cast<typename std::remove_reference_t<decltype(slots(profile, mode))>::value_type::element_type*>(nullptr);
    }

    inline auto direct_mode(bool configured, TcpSocketOptions const* inherited) noexcept -> Mode {
        bool fast = inherited ? inherited->tcp_fast_open.value_or(false) : configured;
        return fast ? Mode::fast_open : Mode::physical;
    }

    template<class Profile>
    auto find_cached(Profile& profile, Mode mode, corosio::io_context& context) noexcept {
        using Worker = typename decltype(profile.physical)::value_type::element_type;
        return cached_worker_ptr<Worker, Mode>(profile.workers_epoch, profile.mutex, &context, mode,
            [&]() noexcept { return find(profile, mode, context); });
    }

    // Slots are owned by their executor until finish_context. Collect
    // under one lock, then run cancellation and reclamation outside it.
    template<class Profile>
    auto workers(Profile& profile, corosio::io_context& context, bool stopping) noexcept {
        std::lock_guard lock(profile.mutex);
        std::array result{find(profile, Mode::physical, context), find(profile, Mode::layered, context),
                          find(profile, Mode::fast_open, context)};
        if (stopping) profile.workers_epoch.bump();
        return result;
    }

    template<class Profile>
    auto drained(Profile& profile, corosio::io_context& context) noexcept -> bool {
        std::lock_guard lock(profile.mutex);
        for (auto mode : {Mode::physical, Mode::layered, Mode::fast_open})
            for (auto const& worker : slots(profile, mode))
                if (worker && &worker->environment().context == &context && !worker->drained()) return false;
        return true;
    }

    template<class Profile>
    auto finish(Profile& profile, corosio::io_context& context) noexcept -> void {
        std::lock_guard lock(profile.mutex);
        for (auto mode : {Mode::physical, Mode::layered, Mode::fast_open})
            for (auto& worker : slots(profile, mode))
                if (worker && &worker->environment().context == &context) {
                    if (!worker->drained()) std::terminate();
                    worker.reset();
                    profile.workers_epoch.bump();
                    break;
                }
    }

    template<class Profile, class MakeWorker>
    auto install_worker(Profile& profile, Mode mode, OutboundContext const& environment,
                        bool direct, MakeWorker&& make_worker) -> bool {
        std::lock_guard lock(profile.mutex);
        if (direct && !environment.direct_options) return false;
        auto& entries = slots(profile, mode);
        auto slot = entries.end();
        for (auto it = entries.begin(); it != entries.end(); ++it) {
            if (*it) {
                if (&(*it)->environment().context == &environment.context) return false;
            } else if (slot == entries.end()) slot = it;
        }
        // Allocate the destination before make_worker starts its I/O tasks.
        if (slot == entries.end()) slot = entries.emplace(entries.end());
        auto worker = make_worker(direct ? *environment.direct_options : profile.options);
        if (!worker) return false;
        *slot = std::move(worker);
        profile.workers_epoch.bump();
        return true;
    }

    template<class Profile, class MakeTunnel, class InitWorker>
    auto make_tunnel_factory(std::unique_ptr<Profile> profile, std::uint32_t timeout,
                             MakeTunnel make_tunnel, InitWorker init_worker) -> TunnelFactory {
        auto need_direct = profile->options.configured() || profile->fast_open;
        auto* borrowed = profile.get();
        TunnelFactory factory{
            [profile = std::move(profile), make_tunnel](Session& session, corosio::io_context& context,
                                                        bool local, TcpSocketOptions const* inherited) -> pro::proxy<TunnelFacade> {
                auto* worker = find_cached(*profile, direct_mode(profile->fast_open, inherited), context);
                return worker ? make_tunnel(session, *worker, *profile, local) : pro::proxy<TunnelFacade>{};
            },
            timeout,
            [borrowed, make_tunnel](Session& session, corosio::io_context& context,
                                    TunnelFactory const&, bool local) -> pro::proxy<TunnelFacade> {
                auto* worker = find_cached(*borrowed, Mode::layered, context);
                return worker ? make_tunnel(session, *worker, *borrowed, local) : pro::proxy<TunnelFacade>{};
            },
            std::nullopt, need_direct};
        factory.pinned_egress = PinnedEgress::from(borrowed->options.binding);
        factory.start_context = [borrowed, init_worker](OutboundContext const& environment,
                                                        TunnelFactory const* detour, bool direct) {
            auto mode = detour ? Mode::layered : direct_mode(borrowed->fast_open, direct ? environment.direct_options : nullptr);
            return init_worker(*borrowed, mode, environment, detour, direct);
        };
        factory.stop_context = [borrowed](corosio::io_context& context) noexcept {
            for (auto* w : workers(*borrowed, context, true)) if (w) w->stop();
        };
        factory.reap_context = [borrowed](corosio::io_context& context, ReclaimReason reason) noexcept {
            for (auto* w : workers(*borrowed, context, false)) if (w) w->reap(reason == ReclaimReason::network);
        };
        factory.quiesced_context = [borrowed](corosio::io_context& context) noexcept { return drained(*borrowed, context); };
        factory.finish_context = [borrowed](corosio::io_context& context) noexcept { finish(*borrowed, context); };
        return factory;
    }
}
