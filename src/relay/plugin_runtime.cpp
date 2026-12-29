// Runtime callbacks and operation ownership are confined to a relay executor.
module;
#include "../../include/nexus/protocol_runtime.h"
module relay;
import std;
import capy;
import corosio;
import dns.local_config;
import relay.plugin;
import relay.plugin_udp;
import :plugin_tcp;
import platform.socket_options;
import relay.session_quota;
import :types;
import :route_interface;
import :session_interface;
import :server_interface;
import :tunnel_facade;
import :internal_decls;

namespace relay {
    namespace {
        using plugin::tcp::Kind;
        using Tcp = plugin::tcp::Operation;
        using Udp = plugin::udp::Operation;
        struct Lookup {
            plugin::TaskDone done = nullptr;
            std::string name;
            DnsSlot dns;
            std::vector<plugin::TaskAddress> addresses;
        };
        struct Task {
            std::uint64_t generation;
            Clock::time_point deadline;
            void* user;
            std::stop_source stop;
            int status = plugin::task_failed;
            std::variant<Lookup, Udp, Tcp, plugin::udp::Opening> operation;
        };

        struct Scope;
        thread_local Scope* active_scope = nullptr;
        struct Scope final {
            auto opaque() noexcept -> nx_task_scope* { return reinterpret_cast<nx_task_scope*>(this); }
            Server& owner;
            plugin::Handle profile;
            plugin::udp::Pool buffers;
            plugin::tcp::Registry streams;
            std::map<std::uint64_t, Task> tasks;
            std::map<std::uint64_t, std::shared_ptr<plugin::udp::Channel>> sockets;
            std::uint64_t generation = 1, next_id = 1, next_socket = 1;
            bool stopping = false;
            bool drained = false;

            Scope(Server& server, plugin::Handle handle) : owner(server), profile(std::move(handle)) {}

            // Only lifecycle and completion callbacks may use this scope.
            template<class Fn, class... Args>
            auto invoke(Fn fn, Args... args) noexcept -> void {
                auto* previous = std::exchange(active_scope, this);
                fn(args...);
                active_scope = previous;
            }

            auto notify_drained() noexcept -> void {
                if (!stopping || !tasks.empty() || drained) return;
                drained = true;
                invoke(profile->lifecycle->drained, profile->configuration, opaque());
                buffers = {};
            }

            auto finish(std::uint64_t id) noexcept -> void {
                // Extract before calling the plugin so cancel(id) is a no-op
                // and completion may immediately use the released slot.
                auto entry = tasks.extract(id);
                auto& task = entry.mapped();
                int status = task.generation != generation ? plugin::task_stale :
                    task.stop.stop_requested() ? plugin::task_cancelled : task.status;
                if (auto open = std::get_if<plugin::udp::Opening>(&task.operation)) {
                    auto port = status == plugin::task_ok ? open->channel->socket.local_endpoint().port() : 0;
                    std::uint64_t socket = 0;
                    if (status == plugin::task_ok && next_socket && port) {
                        try {
                            sockets.emplace(next_socket, std::move(open->channel));
                            socket = next_socket++;
                        } catch (...) {}
                    }
                    if (!socket && status == plugin::task_ok) status = plugin::task_failed;
                    invoke(open->done, task.user, id, task.generation, status, socket, socket ? port : 0);
                } else if (auto tcp = std::get_if<Tcp>(&task.operation)) {
                    auto& op = *tcp;
                    op.release_views();
                    if (op.channel && op.channel->routed && op.bytes) {
                        auto& session = *op.channel->routed;
                        session.touched = Clock::now();
                        if (!op.shaped) session.count_traffic(op.kind == Kind::write, op.bytes);
                    }
                    if (op.kind == Kind::finish && status == plugin::task_ok) op.channel->half_closed = true;
                    if (op.channel) op.channel->pending(op.kind) = 0;
                    if (op.result && status == plugin::task_ok) {
                        try { op.handle = streams.insert(std::move(op.result)); }
                        catch (...) { op.handle = 0; }
                        if (!op.handle) status = plugin::task_failed;
                    }
                    op.result.reset();
                    invoke(op.done, task.user, id, task.generation, status, op.handle, op.bytes);
                } else if (auto udp = std::get_if<Udp>(&task.operation)) {
                    auto& op = *udp;
                    unpin(op);
                    invoke(op.done, task.user, id, task.generation, status,
                           op.completed ? op.packets.data() : nullptr, op.completed);
                } else {
                    auto& lookup = std::get<Lookup>(task.operation);
                    auto count = status == plugin::task_ok ? lookup.addresses.size() : 0;
                    invoke(lookup.done, task.user, id, task.generation, status, count ? lookup.addresses.data() : nullptr, count);
                }
                notify_drained();
            }

            auto execute(Task& task) -> capy::task<> {
                // Never complete inside submit(), including cache hits and immediate cancellation.
                co_await capy::yield_to_executor();
                if (task.stop.stop_requested()) co_return;
                if (auto open = std::get_if<plugin::udp::Opening>(&task.operation)) {
                    task.status = co_await open->run(owner.direct_socket_options().binding, task.deadline);
                    co_return;
                }
                if (auto op = std::get_if<Tcp>(&task.operation)) {
                    task.status = co_await op->run(task.deadline, owner, *profile);
                    co_return;
                }
                if (auto op = std::get_if<Udp>(&task.operation)) {
                    task.status = co_await op->run(task.deadline, task.stop.get_token());
                    co_return;
                }
                auto& lookup = std::get<Lookup>(task.operation);
                if (lookup.name.empty()) {
                    if (Clock::now() < task.deadline) {
                        auto [ec] = co_await corosio::delay(task.deadline);
                        if (ec) co_return;
                    }
                    task.status = plugin::task_ok;
                    co_return;
                }
                if (Clock::now() >= task.deadline) { task.status = plugin::task_timeout; co_return; }
                auto lease = owner.acquire_session();
                if (!lease) co_return;
                auto& io = owner.executor_context();
                Session session(io);
                owner.attach_session(session, std::move(*lease));
                session.handshake_deadline = task.deadline;
                // Infrastructure lookups must not recurse through this outbound.
                // The local bootstrap path uses the host's DNS coordinator, cache,
                // interface binding, fake-IP exclusions and cancellable DnsSlot.
                auto endpoints = co_await resolve_local_owned(session, io, lookup.dns, std::move(lookup.name), 1, task.deadline);
                session.close();
                if (task.stop.stop_requested()) co_return;
                if (Clock::now() >= task.deadline) { task.status = plugin::task_timeout; co_return; }
                if (!endpoints || endpoints->empty()) co_return;
                lookup.addresses.reserve(endpoints->size());
                for (auto const& ep : *endpoints) {
                    auto& address = lookup.addresses.emplace_back();
                    auto ip = ep.address();
                    if (ip.is_v4()) {
                        address.family = 4;
                        std::ranges::copy(ip.to_v4().to_bytes(), address.bytes);
                    } else {
                        address.family = 6;
                        std::ranges::copy(ip.to_v6().to_bytes(), address.bytes);
                    }
                }
                task.status = plugin::task_ok;
            }

            auto udp_open(std::uint64_t epoch, std::uint8_t family, std::uint32_t flags,
                          std::uint16_t* port, nx_socket_address const* local_addr = nullptr) noexcept -> std::uint64_t {
                if (stopping || epoch != generation || !next_socket || (family != 4 && family != 6) ||
                    (flags & ~plugin::udp_gro)) return 0;
                try {
                    auto lease = owner.acquire_session();
                    if (!lease) return 0;
                    auto ch = std::make_shared<plugin::udp::Channel>(owner.executor_context(), std::move(*lease), family);
                    auto const& binding = owner.direct_socket_options().binding;
                    if (!ch->open_bound(binding, flags & plugin::udp_gro, local_addr)) return 0;
                    auto local = ch->socket.local_endpoint().port();
                    if (!local) return 0;
                    sockets.emplace(next_socket, std::move(ch));
                    if (port) *port = local;
                    return next_socket++;
                } catch (...) { return 0; }
            }

            auto open_async(std::uint64_t gen, std::uint8_t family, nx_socket_address const* local,
                            std::uint32_t flags, std::uint32_t ms, nx_udp_open_done done, void* user) noexcept -> std::uint64_t {
                if (!ms || !done || !next_socket || (family != 4 && family != 6) ||
                    (flags & ~plugin::udp_gro) || (local && local->ip.family != family)) return 0;
                return launch(gen, ms, user, [&](Task& task, std::uint64_t) {
                    auto lease = owner.acquire_session();
                    if (!lease) return false;
                    auto& op = task.operation.emplace<plugin::udp::Opening>();
                    op.channel = std::make_shared<plugin::udp::Channel>(owner.executor_context(), std::move(*lease), family);
                    if (local) op.local = *local;
                    op.coalesce = flags & plugin::udp_gro;
                    op.done = done;
                    return true;
                });
            }

            auto udp_close(std::uint64_t id) noexcept -> bool {
                auto entry = sockets.extract(id);
                if (entry.empty()) return false;
                auto& ch = *entry.mapped();
                if (ch.reader) cancel(ch.reader);
                if (ch.writer) cancel(ch.writer);
                ch.socket.close();
                return true;
            }

            auto borrow(std::size_t bytes, plugin::UdpPacket& out) noexcept -> bool {
                try { return !stopping && buffers.borrow(bytes, out); }
                catch (...) { return false; }
            }

            auto release(std::uint64_t id) noexcept -> bool { return buffers.release(id, !stopping); }

            auto unpin(plugin::udp::Operation& op) noexcept -> void {
                op.channel->pending(op.sending) = 0;
                op.pins.clear();
            }

            template<class Init>
            auto launch(std::uint64_t epoch, std::uint32_t ms, void* user, Init init) noexcept -> std::uint64_t {
                if (stopping || generation != epoch || !next_id) return 0;
                auto id = next_id++;
                try {
                    auto& task = tasks.try_emplace(id).first->second;
                    task.generation = epoch;
                    task.deadline = Clock::now() + std::chrono::milliseconds(ms);
                    task.user = user;
                    if (!init(task, id)) { tasks.erase(id); return 0; }
                    capy::run_async(owner.executor_context().get_executor(), task.stop.get_token(),
                        [this, id]() noexcept { finish(id); },
                        [this, id](std::exception_ptr) noexcept { finish(id); })(execute(task));
                    return id;
                } catch (...) {
                    auto entry = tasks.extract(id);
                    if (!entry.empty()) {
                        auto& task = entry.mapped();
                        if (auto udp = std::get_if<Udp>(&task.operation)) unpin(*udp);
                        if (auto tcp = std::get_if<Tcp>(&task.operation); tcp && tcp->channel) tcp->channel->pending(tcp->kind) = 0;
                    }
                    return 0;
                }
            }

            auto listen(std::uint64_t epoch, nx_socket_address const& addr, std::uint16_t* port) noexcept -> std::uint64_t {
                if (stopping || generation != epoch) return 0;
                try {
                    auto ep = plugin::tcp::endpoint(addr);
                    if (!ep) return 0;
                    auto lease = owner.acquire_session();
                    if (!lease) return 0;
                    corosio::tcp_acceptor listener(owner.executor_context());
                    if (listener.open(ep->address().family()) || listener.bind(*ep) || listener.listen()) return 0;
                    auto bound = listener.local_endpoint().port();
                    auto id = streams.insert(std::make_shared<plugin::tcp::Channel>(std::move(*lease), std::move(listener)));
                    if (id && port) *port = bound;
                    return id;
                } catch (...) { return 0; }
            }

            auto close_stream(std::uint64_t id) noexcept -> bool {
                auto entry = streams.channels.extract(id);
                if (entry.empty()) return false;
                auto& ch = *entry.mapped();
                if (ch.reader) cancel(ch.reader);
                if (ch.writer) cancel(ch.writer);
                if (ch.routed) ch.routed->close();
                else if (auto socket = ch.socket()) socket->close();
                else ch.listener()->close();
                return true;
            }

            auto tcp(Kind kind, std::uint64_t epoch, std::uint64_t handle, nx_socket_address const* address,
                     std::span<nx_block_lease const> blocks, std::uint32_t ms, nx_tcp_done done, void* user, plugin::RouteTarget const* target = nullptr) noexcept -> std::uint64_t {
                if (!ms || !done) return 0;
                auto ch = streams.find(handle);
                if (kind == Kind::dial) {
                    if (!address || !address->port) return 0;
                } else if (kind == Kind::route) {
                    if (!target) return 0;
                } else if (!ch || (*ch)->pending(kind) || (kind == Kind::accept) != bool((*ch)->listener()) ||
                           ((kind == Kind::write || kind == Kind::finish) && (*ch)->half_closed)) return 0;
                return launch(epoch, ms, user, [&](Task& task, std::uint64_t id) {
                    bool opening = kind == Kind::dial || kind == Kind::route || kind == Kind::accept;
                    auto& op = task.operation.emplace<Tcp>(kind, done, opening ? 0 : handle);
                    if (opening) {
                        if (target && !op.set_target(*target)) return false;
                        if (address && !(op.peer = plugin::tcp::endpoint(*address))) return false;
                        auto lease = owner.acquire_session();
                        if (!lease) return false;
                        op.result = std::make_shared<plugin::tcp::Channel>(std::move(*lease),
                            corosio::tcp_socket(owner.executor_context()));
                    }
                    if (ch) {
                        op.channel = *ch;
                        if (!opening && kind != Kind::finish && !op.prepare(buffers, blocks)) return false;
                        op.channel->pending(kind) = id;
                    }
                    return true;
                });
            }

            auto transfer(bool sending, std::uint64_t epoch, std::uint64_t socket,
                          std::span<plugin::UdpPacket const> packets, std::uint32_t ms,
                          plugin::UdpDone done, void* user) noexcept -> std::uint64_t {
                auto it = sockets.find(socket);
                if (it == sockets.end() || it->second->pending(sending)) return 0;
                return launch(epoch, ms, user, [&](Task& task, std::uint64_t id) {
                    auto& op = task.operation.emplace<Udp>(it->second, packets, done, sending);
                    if (!buffers.pin(std::span<plugin::UdpPacket const>(op.packets), op.channel.get(), sending, op.pins)) return false;
                    op.channel->pending(sending) = id;
                    return true;
                });
            }

            auto submit(std::uint64_t epoch, std::string_view name, std::uint32_t ms,
                        plugin::TaskDone done, void* user) noexcept -> std::uint64_t {
                if (!done) return 0;
                return launch(epoch, ms, user, [&](Task& task, std::uint64_t) {
                    if (!name.empty() && (name.contains('\0') || !dns::normalize_local_name(name))) return false;
                    auto& lookup = std::get<Lookup>(task.operation);
                    lookup.done = done;
                    lookup.name = name;
                    return true;
                });
            }

            auto cancel(std::uint64_t id) noexcept -> bool {
                auto it = tasks.find(id);
                if (it == tasks.end() || it->second.stop.stop_requested()) return false;
                auto& task = it->second;
                auto* lookup = std::get_if<Lookup>(&task.operation);
                task.stop.request_stop();
                if (lookup) lookup->dns.cancel();
                return true;
            }

            auto cancel_all() noexcept -> void {
                while (!streams.channels.empty()) close_stream(streams.channels.begin()->first);
                while (!sockets.empty()) udp_close(sockets.begin()->first);
                buffers.clear_idle();
                for (auto it = tasks.begin(); it != tasks.end();) {
                    auto id = (it++)->first;
                    cancel(id);
                }
            }

            auto changed() noexcept -> void {
                if (stopping) return;
                ++generation;
                cancel_all();
                invoke(profile->lifecycle->network_changed, profile->configuration, opaque(), generation);
            }

            auto stop() noexcept -> void {
                if (std::exchange(stopping, true)) return;
                invoke(profile->lifecycle->stop, profile->configuration, opaque());
                cancel_all();
                notify_drained();
            }
        };
        static auto owns(nx_task_scope* scope) noexcept -> bool {
            return active_scope && active_scope->opaque() == scope;
        }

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
            }
        };

        static constexpr nx_pool_v1 pool_services{
            NX_POOL_ABI, sizeof(nx_pool_v1),
            [](nx_task_scope* s, std::size_t const* sizes, nx_block_lease* out, std::size_t n) noexcept -> int {
                return owns(s) && !active_scope->stopping && sizes && out && n && n <= NX_POOL_BATCH_MAX &&
                       active_scope->buffers.borrow_batch({sizes, n}, out);
            },
            [](nx_task_scope* s, std::uint64_t const* ids, std::size_t n) noexcept -> int {
                return owns(s) && ids && n && n <= NX_POOL_BATCH_MAX &&
                       active_scope->buffers.release_batch({ids, n}, !active_scope->stopping);
            }
        };

        template<Kind kind>
        auto stream_io(nx_task_scope* scope, std::uint64_t epoch, std::uint64_t handle,
                       nx_block_lease const* views, std::size_t n, std::uint32_t ms,
                       nx_tcp_done done, void* user) noexcept -> std::uint64_t {
            if (!owns(scope) || !views || !n || n > NX_POOL_BATCH_MAX) return 0;
            return active_scope->tcp(kind, epoch, handle, nullptr, {views, n}, ms, done, user);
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
            }
        };
    }

    extern "C" const nx_runtime_v1 nexus_host_runtime{
        NX_RUNTIME_ABI, sizeof(nx_runtime_v1),
        [](nx_task_scope* scope, std::uint64_t generation, char const* name, std::size_t length, std::uint32_t timeout,
           nx_task_done done, void* user) noexcept -> std::uint64_t {
            if (!owns(scope) || !name || !length || length > 254 || !timeout) return 0;
            return active_scope->submit(generation, {name, length}, timeout, done, user);
        },
        [](nx_task_scope* scope, std::uint64_t generation, std::uint32_t delay, nx_task_done done, void* user) noexcept -> std::uint64_t {
            return owns(scope) ? active_scope->submit(generation, {}, delay, done, user) : 0;
        },
        [](nx_task_scope* scope, std::uint64_t id) noexcept -> int {
            return owns(scope) && active_scope->cancel(id);
        }, &udp_services, &pool_services, &tcp_services
    };

    struct PluginTasks {
        std::vector<std::unique_ptr<Scope>> scopes;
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
        for (auto const& factory : factories) add(factory.plugin_profile);
        if (group) for (auto& s : group->scopes)
            s->invoke(s->profile->lifecycle->start, s->profile->configuration, s->opaque(), s->generation);
        return group;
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
}
