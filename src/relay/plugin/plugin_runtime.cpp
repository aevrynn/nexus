// Runtime callbacks and operation ownership are confined to a relay executor.
module;
#include "../../../include/nexus/protocol_plugin.h"
#include "../../../include/nexus/protocol_services.h"
module relay;
import std;
import relay.session_quota;
import corosio;
import platform.wall_clock;
import :plugin_scope;
#ifdef NEXUS_PLUGIN_QUIC
import :plugin_quic;
import :plugin_h3;
import tls.fingerprint;
import tls.profiles;
import quic.transport_options;
#endif
import :plugin_tcp;
import relay.plugin;
import relay.plugin_udp;
import :server_interface;
import :tunnel_facade;
import :internal_decls;

namespace relay {
    namespace {
        using namespace plugin_worker;
        static auto owns(nx_task_scope* scope) noexcept -> bool {
            return active_scope && active_scope->opaque() == scope;
        }

        auto publish_wall_offset(nx_task_scope* s, std::uint64_t generation, std::int32_t offset,
                                 std::uint32_t valid_ms) noexcept -> int {
            static_assert(NX_WALL_OFFSET_MAX_MS == platform::WallClock::max_offset_ms);
            static_assert(NX_WALL_OFFSET_MAX_VALID_MS == platform::WallClock::max_valid_ms);
            if (!owns(s) || !active_scope->clock_source) return 0;
            auto& scope = *active_scope;
            if (scope.staged && !scope.stopping && scope.generation == generation && !offset && !valid_ms) return 1;
            return scope.accepts(generation) && scope.clock_source->publish(offset, valid_ms);
        }

#ifdef NEXUS_PLUGIN_QUIC
        constexpr nx_quic_v1 quic_services{
            NX_QUIC_ABI, sizeof(nx_quic_v1),
            [](nx_task_scope* s, std::uint64_t gen, nx_socket_address const* local, nx_socket_address const* peer,
               std::uint32_t timeout, nx_quic_event event, void* user) noexcept -> std::uint64_t {
                if (!owns(s) || !local || !peer || local->ip.family != peer->ip.family ||
                    !active_scope->accepts(gen) || !active_scope->profile->quic_identity) return 0;
                try {
                    auto src = plugin::tcp::endpoint(*local), dst = plugin::tcp::endpoint(*peer);
                    if (!src || !dst) return 0;
                    return active_scope->quic.create(active_scope->owner, *active_scope->profile->quic_identity,
                                                     *src, *dst, timeout, event, user);
                } catch (...) { return 0; }
            },
            [](nx_task_scope* s, std::uint64_t id, nx_quic_op* ops, std::size_t count, std::uint32_t* delay) noexcept -> int {
                return owns(s) && !active_scope->stopping && active_scope->quic.step(id, ops, count, delay);
            },
            [](nx_task_scope* s, std::uint64_t id) noexcept -> int {
                return owns(s) && active_scope->quic.close(id);
            },
            [](nx_task_scope* s, std::uint64_t gen, nx_socket_address const* local, nx_socket_address const* peer,
               std::uint8_t const* packet, std::size_t length, std::uint32_t timeout, nx_quic_event event,
               void* user, int* created) noexcept -> std::uint64_t {
                if (!created) return 0;
                *created = 0;
                if (!owns(s) || !local || !peer || local->ip.family != peer->ip.family || !packet || length > 65535 ||
                    !active_scope->accepts(gen) || !active_scope->profile->quic_server) return 0;
                try {
                    auto src = plugin::tcp::endpoint(*local), dst = plugin::tcp::endpoint(*peer);
                    if (!src || !dst) return 0;
                    return active_scope->quic.accept(active_scope->owner, *active_scope->profile->quic_server,
                        *src, *dst, {packet, length}, timeout, event, user, *created);
                } catch (...) { return 0; }
            },
            [](nx_task_scope* s, std::uint64_t id, std::uint8_t const* label, std::size_t length,
               std::uint8_t const* context, std::size_t size, std::uint8_t* out) noexcept -> int {
                if (!owns(s) || !label || (!context && size)) return 0;
                auto* session = active_scope->quic.find(id);
                try { return session && session->export32({label, length}, {context, size}, out); }
                catch (...) { return 0; }
            },
            [](nx_task_scope* s, std::uint64_t id, std::uint64_t key) noexcept -> int {
                try { return owns(s) && !active_scope->stopping && active_scope->quic.publish(id, key); }
                catch (...) { return 0; }
            },
            [](nx_task_scope* s, std::uint64_t gen, std::uint64_t key, nx_socket_address const* peer,
               std::int64_t* stream) noexcept -> std::uint64_t {
                if (!owns(s) || !peer || !stream || !active_scope->accepts(gen)) return 0;
                auto remote = plugin::tcp::endpoint(*peer);
                return remote ? active_scope->quic.acquire(key, *remote, *stream) : 0;
            },
            [](nx_task_scope* s, std::uint64_t id, nx_h3_headers callback) noexcept -> int {
                if (!owns(s) || !callback || active_scope->stopping) return 0;
                auto* session = active_scope->quic.find(id);
                if (!session || session->now_ns || !session->h3_alpn || session->bootstrap) return 0;
                try { session->bootstrap = std::make_unique<plugin::quic_host::Bootstrap>(callback, session->user); }
                catch (...) { return 0; }
                return 1;
            },
            [](nx_task_scope* s, std::uint64_t id, nx_h3_field const* fields, std::size_t count) noexcept -> int {
                if (!owns(s) || !fields || active_scope->stopping) return 0;
                auto* session = active_scope->quic.find(id);
                return session && session->ready && session->bootstrap && session->bootstrap->submit({fields, count});
            },
            [](nx_task_scope* s, std::uint64_t id) noexcept -> std::uint32_t {
                return owns(s) ? active_scope->quic.state(id) : NX_QUIC_UNKNOWN;
            }
        };
#endif

        template<bool send>
        static auto transfer(nx_task_scope* scope, std::uint64_t generation, std::uint64_t socket,
                             nx_udp_packet const* packets, std::size_t count, std::uint32_t timeout,
                             nx_udp_done done, void* user) noexcept -> std::uint64_t {
            if (!owns(scope) || !packets || !count || count > plugin::udp_batch_max || !timeout || !done) return 0;
            return active_scope->transfer(send, generation, socket, {packets, count}, timeout, done, user);
        }

        static constexpr nx_udp_v1 udp_services{
            NX_UDP_ABI, sizeof(nx_udp_v1),
            [](nx_task_scope* s, std::uint64_t generation, std::uint8_t family,
               std::uint32_t flags, std::uint16_t* port) noexcept -> std::uint64_t {
                return owns(s) ? active_scope->udp_open(generation, family, flags, port) : 0;
            },
            [](nx_task_scope* s, std::uint64_t id) noexcept -> int { return owns(s) && active_scope->udp_close(id); },
            [](nx_task_scope* s, std::size_t cap, nx_udp_packet* out) noexcept -> int {
                return owns(s) && out && active_scope->borrow(cap, *out);
            },
            [](nx_task_scope* s, std::uint64_t id) noexcept -> int { return owns(s) && active_scope->release(id); },
            transfer<true>, transfer<false>,
            [](nx_task_scope* s, std::uint64_t gen, nx_socket_address const* address,
               std::uint32_t flags, std::uint16_t* port) noexcept -> std::uint64_t {
                return owns(s) && address ? active_scope->udp_open(gen, address->ip.family, flags, port, address) : 0;
            },
            [](nx_task_scope* s, std::uint64_t gen, std::uint8_t family, nx_socket_address const* local,
               std::uint32_t flags, std::uint32_t ms, nx_udp_open_done done, void* user) noexcept -> std::uint64_t {
                return owns(s) ? active_scope->open_async(gen, family, local, flags, ms, done, user) : 0;
            },
            [](nx_task_scope* s, std::uint64_t gen, nx_socket_address const* peer, nx_socket_address const* local,
               std::uint32_t flags, std::uint32_t ms, nx_udp_open_done done, void* user) noexcept -> std::uint64_t {
                if (!owns(s) || !peer || !peer->port) return 0;
                return active_scope->open_async(gen, peer->ip.family, local, flags, ms, done, user, peer);
            }
        };

        static constexpr nx_pool_v1 pool_services{
            NX_POOL_ABI, sizeof(nx_pool_v1),
            [](nx_task_scope* s, std::size_t const* sizes, nx_block_lease* out, std::size_t n) noexcept -> int {
                return owns(s) && !active_scope->stopping && !active_scope->draining && sizes && out && n && n <= NX_POOL_BATCH_MAX &&
                       active_scope->buffers.borrow_batch({sizes, n}, out);
            },
            [](nx_task_scope* s, std::uint64_t const* ids, std::size_t n) noexcept -> int {
                return owns(s) && ids && n && n <= NX_POOL_BATCH_MAX &&
                       active_scope->buffers.release_batch({ids, n}, !active_scope->stopping);
            }
        };

        template<Kind kind, bool exact = false>
        auto stream_io(nx_task_scope* scope, std::uint64_t epoch, std::uint64_t handle,
                       nx_block_lease const* views, std::size_t n, std::uint32_t ms,
                       nx_tcp_done done, void* user) noexcept -> std::uint64_t {
            if (!owns(scope) || !views || !n || n > NX_POOL_BATCH_MAX) return 0;
            return active_scope->tcp(kind, epoch, handle, nullptr, {views, n}, ms, done, user, nullptr, exact);
        }

        constexpr nx_tcp_v1 tcp_services{
            NX_TCP_ABI, sizeof(nx_tcp_v1),
            [](nx_task_scope* s, std::uint64_t gen, nx_socket_address const* addr, std::uint16_t* port) noexcept -> std::uint64_t {
                return owns(s) && addr ? active_scope->listen(gen, *addr, port) : 0;
            },
            [](nx_task_scope* s, std::uint64_t gen, std::uint64_t id, std::uint32_t ms, nx_tcp_done done, void* user) noexcept -> std::uint64_t {
                return owns(s) ? active_scope->tcp(Kind::accept, gen, id, nullptr, {}, ms, done, user) : 0;
            },
            [](nx_task_scope* s, std::uint64_t gen, nx_socket_address const* addr, std::uint32_t ms, nx_tcp_done done, void* user) noexcept -> std::uint64_t {
                return owns(s) ? active_scope->tcp(Kind::dial, gen, 0, addr, {}, ms, done, user) : 0;
            },
            stream_io<Kind::read>, stream_io<Kind::write>,
            [](nx_task_scope* s, std::uint64_t id) noexcept -> int { return owns(s) && active_scope->streams.shutdown(id); },
            [](nx_task_scope* s, std::uint64_t id) noexcept -> int { return owns(s) && active_scope->close_stream(id); },
            [](nx_task_scope* s, std::uint64_t gen, nx_destination const* target, std::uint32_t ms, nx_tcp_done done, void* user) noexcept -> std::uint64_t {
                return owns(s) ? active_scope->tcp(Kind::route, gen, 0, nullptr, {}, ms, done, user, target) : 0;
            },
            [](nx_task_scope* s, std::uint64_t gen, std::uint64_t id, std::uint32_t ms, nx_tcp_done done, void* user) noexcept -> std::uint64_t {
                return owns(s) ? active_scope->tcp(Kind::finish, gen, id, nullptr, {}, ms, done, user) : 0;
            },
            [](nx_task_scope* s, std::uint64_t gen, nx_destination const* target, std::uint32_t ms, nx_tcp_done done, void* user) noexcept -> std::uint64_t {
                if (!owns(s) || active_scope->profile->requires_tls()) return 0;
                return active_scope->tcp(Kind::carrier, gen, 0, nullptr, {}, ms, done, user, target);
            },
            [](nx_task_scope* s, std::uint64_t gen, nx_destination const* target, std::uint32_t ms, nx_tcp_done done, void* user) noexcept -> std::uint64_t {
                if (!owns(s) || !active_scope->profile->requires_tls()) return 0;
                return active_scope->tcp(Kind::carrier, gen, 0, nullptr, {}, ms, done, user, target);
            },
            [](nx_task_scope* s, std::uint64_t id, std::uint8_t const** data, std::size_t* size) noexcept -> int {
                if (!owns(s) || !data || !size) return 0;
                auto value = active_scope->streams.alpn(id);
                if (!value) return 0;
                *data = value->data();
                *size = value->size();
                return 1;
            },
            [](nx_task_scope* s, std::uint64_t gen, std::uint64_t id, std::uint32_t ms,
               nx_tcp_retire retire, void* user) noexcept -> std::uint64_t {
                if (!owns(s) || !active_scope->accepts(gen) || active_scope->accepting == id) return 0;
                return active_scope->streams.park(id, ms, retire, user);
            },
            [](nx_task_scope* s, std::uint64_t gen, std::uint64_t ticket) noexcept -> std::uint64_t {
                if (!owns(s) || !active_scope->accepts(gen)) return 0;
                return active_scope->streams.resume(ticket);
            },
            [](nx_task_scope* s, std::uint64_t gen, std::uint64_t ticket) noexcept -> int {
                if (!owns(s) || active_scope->generation != gen) return 0;
                return active_scope->streams.discard(ticket);
            },
            stream_io<Kind::read, true>, stream_io<Kind::write, true>
        };
        auto resolve_task(nx_task_scope* scope, std::uint64_t generation, char const* name, std::size_t length, std::uint32_t timeout,
                          nx_task_done done, void* user) noexcept -> std::uint64_t {
            if (!owns(scope) || !name || !length || length > 254 || !timeout) return 0;
            return active_scope->submit(generation, {name, length}, timeout, done, user);
        }
        auto schedule_task(nx_task_scope* scope, std::uint64_t generation, std::uint32_t delay, nx_task_done done, void* user) noexcept -> std::uint64_t {
            return owns(scope) ? active_scope->submit(generation, {}, delay, done, user) : 0;
        }
        auto cancel_task(nx_task_scope* scope, std::uint64_t id) noexcept -> int {
            return owns(scope) && active_scope->cancel(id);
        }
        auto scope_stats(nx_task_scope* scope, nx_scope_stats_v1* out) noexcept -> int {
            if (!owns(scope) || !out) return 0;
            *out = active_scope->totals;
            out->tcp_handles = active_scope->streams.channels.size() + active_scope->streams.idle.size();
            out->udp_handles = active_scope->sockets.size();
            out->pending = active_scope->tasks.size();
            return 1;
        }
    }

    extern "C" const nx_runtime_v1 nexus_host_runtime{
        NX_RUNTIME_ABI, sizeof(nx_runtime_v1),
        resolve_task, schedule_task, cancel_task, &udp_services, &pool_services, &tcp_services,
        scope_stats,
#ifdef NEXUS_PLUGIN_QUIC
        &quic_services,
#else
        nullptr,
#endif
        publish_wall_offset,
    };

    struct PluginTasks {
        std::vector<std::unique_ptr<Scope>> scopes;
        Scope* local = nullptr;
    };

    auto start_plugin_tasks(Server& server, plugin::Handle const& inbound, std::span<TunnelFactory const> factories)
        -> std::shared_ptr<PluginTasks> {
        std::shared_ptr<PluginTasks> group;
        auto add = [&](plugin::Handle const& handle) {
            if (!handle) return;
            auto const& base = handle->parent ? handle->parent : handle;
            if (!base->lifecycle) return;
            if (!group) group = std::make_shared<PluginTasks>();
            for (auto const& scope : group->scopes) if (scope->profile == base) return;
            group->scopes.push_back(std::make_unique<Scope>(server, base));
        };
        add(inbound);
        if (inbound && inbound->local_accept) group->local = group->scopes.front().get();
        for (auto const& factory : factories) add(factory.plugin_profile);
        if (group) for (auto& s : group->scopes)
            s->invoke(s->profile->lifecycle->start, s->profile->configuration, s->opaque(), s->generation);
        return group;
    }

    auto accept_plugin_local(PluginTasks& tasks, corosio::tcp_socket&& socket, SessionQuota::Lease&& lease) noexcept -> void {
        auto* scope = tasks.local;
        if (!scope || !scope->accepts(scope->generation)) return;
        std::uint64_t id;
        try {
            id = scope->streams.insert(std::make_shared<plugin::tcp::Channel>(std::move(lease), std::move(socket)));
        } catch (...) { return; }
        if (!id) return;
        auto& profile = *scope->profile;
        int status;
        {
            ScopeGuard guard(scope);
            scope->accepting = id;
            status = profile.transport->accept_local(profile.configuration, scope->opaque(), scope->generation, id);
            scope->accepting = 0;
        }
        if (status != NX_READY) scope->close_stream(id);
    }

    auto reap_plugin_streams(PluginTasks& tasks, Clock::time_point now) noexcept -> void {
        for (auto& scope : tasks.scopes) {
            scope->streams.reap(now);
            if (now == Clock::time_point::max()) scope->tasks.trim();
        }
    }

    auto change_plugin_network(PluginTasks& tasks) noexcept -> void {
        for (auto& s : tasks.scopes) s->changed();
    }

    auto stop_plugin_tasks(PluginTasks& tasks) noexcept -> void {
        for (auto& s : tasks.scopes) s->stop();
    }

    auto plugin_tasks_drained(PluginTasks const& tasks) noexcept -> bool {
        return std::ranges::all_of(tasks.scopes, [](auto const& s) { return s->drained; });
    }

    struct ServiceTasks {
        Server owner;
        Scope scope;
        bool bound = false;

        ServiceTasks(io::io_context& io, plugin::Handle profile) : owner(RoutingOnly{}, io),
            scope(owner, std::move(profile), true) {}

        ~ServiceTasks() {
            if (!bound) return;
            scope.stop();
            auto& io = owner.executor_context();
            while (!scope.drained) {
                if (io.stopped()) io.restart();
                (void)io.run_one();
            }
        }
    };

    auto bind_service_tasks(io::io_context& io, plugin::Handle profile, TcpSocketOptions const& options,
                            std::shared_ptr<platform::WallClock> clock)
        -> std::expected<std::shared_ptr<ServiceTasks>, std::string> {
        auto* active = nx_service_active(profile->api->service);
        auto tasks = std::make_shared<ServiceTasks>(io, std::move(profile));
        if (auto result = tasks->owner.set_direct_tcp_options(options); !result)
            return std::unexpected(std::move(result.error()));
        if (nx_service_requirements(active) & NX_SERVICE_NEEDS_LOCAL_DNS) {
            if (auto result = tasks->owner.prepare_routing(1); !result)
                return std::unexpected("cannot prepare service bootstrap DNS: " + result.error().message());
        }
        if (auto result = tasks->owner.activate_context(); !result)
            return std::unexpected("cannot activate service executor: " + result.error().message());
        tasks->bound = true;
        auto& scope = tasks->scope;
        scope.clock_source = std::move(clock);
        if (scope.invoke(active->bind, scope.profile->configuration, scope.opaque(), scope.generation) != NX_READY)
            return std::unexpected("cannot bind plugin service resources");
        return tasks;
    }

    auto publish_service_tasks(ServiceTasks& tasks) noexcept -> void {
        auto& scope = tasks.scope;
        if (scope.stopping || !std::exchange(scope.staged, false)) return;
        scope.draining = false;
        scope.invoke(scope.profile->lifecycle->start, scope.profile->configuration, scope.opaque(), scope.generation);
    }

    auto change_service_network(ServiceTasks& tasks) noexcept -> void { tasks.scope.changed(); }

    auto stop_service_tasks(ServiceTasks& tasks) noexcept -> void { tasks.scope.stop(); }
}
