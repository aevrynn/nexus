// Runtime callbacks and operation ownership are confined to a relay executor.
module relay;
import std;
import capy;
import corosio;
import dns.local_config;
import relay.plugin;
import relay.plugin_udp;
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
        struct Task {
            std::uint64_t generation;
            Clock::time_point deadline;
            plugin::TaskDone done = nullptr;
            void* user;
            std::string name;
            std::optional<plugin::udp::Operation> udp;
            DnsSlot dns;
            std::stop_source stop;
            int status = plugin::task_failed;
            std::vector<plugin::TaskAddress> addresses;
        };

        struct Scope final : plugin::RuntimeScope {
            Server& owner;
            plugin::Handle profile;
            std::map<std::uint64_t, Task> tasks;
            plugin::udp::Pool buffers;
            std::map<std::uint64_t, std::shared_ptr<plugin::udp::Channel>> sockets;
            std::uint64_t generation = 1, next_id = 1, next_socket = 1;
            bool stopping = false;
            bool drained = false;

            Scope(Server& server, plugin::Handle handle) : owner(server), profile(std::move(handle)) {}

            // Completion and lifecycle callbacks are the only places from
            // which a plugin may operate on this scope.
            template<class Fn, class... Args>
            auto invoke(Fn fn, Args... args) noexcept -> void {
                auto* previous = std::exchange(plugin::active_scope, static_cast<plugin::RuntimeScope*>(this));
                fn(args...);
                plugin::active_scope = previous;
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
                if (task.udp) {
                    auto& op = *task.udp;
                    unpin(op);
                    invoke(op.done, task.user, id, task.generation, status,
                           op.completed ? op.packets.data() : nullptr, op.completed);
                } else {
                    auto count = status == plugin::task_ok ? task.addresses.size() : 0;
                    invoke(task.done, task.user, id, task.generation, status, count ? task.addresses.data() : nullptr, count);
                }
                notify_drained();
            }

            auto execute(Task& task) -> capy::task<> {
                // Never complete inside submit(), including cache hits and immediate cancellation.
                co_await capy::yield_to_executor();
                if (task.stop.stop_requested()) co_return;
                if (task.udp) {
                    task.status = co_await task.udp->run(task.deadline, task.stop.get_token());
                    co_return;
                }
                if (task.name.empty()) {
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
                auto endpoints = co_await resolve_local_owned(session, io, task.dns, std::move(task.name), 1, task.deadline);
                session.close();
                if (task.stop.stop_requested()) co_return;
                if (Clock::now() >= task.deadline) { task.status = plugin::task_timeout; co_return; }
                if (!endpoints || endpoints->empty()) co_return;
                task.addresses.reserve(endpoints->size());
                for (auto const& ep : *endpoints) {
                    auto& address = task.addresses.emplace_back();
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
                          std::uint16_t* port) noexcept -> std::uint64_t override {
                if (stopping || epoch != generation || !next_socket || (family != 4 && family != 6) ||
                    (flags & ~plugin::udp_gro)) return 0;
                try {
                    auto lease = owner.acquire_session();
                    if (!lease) return 0;
                    auto ch = std::make_shared<plugin::udp::Channel>(owner.executor_context(), std::move(*lease), family);
                    if (!ch->open(owner.direct_socket_options().binding, flags & plugin::udp_gro)) return 0;
                    auto local = ch->socket.local_endpoint().port();
                    if (!local) return 0;
                    sockets.emplace(next_socket, std::move(ch));
                    if (port) *port = local;
                    return next_socket++;
                } catch (...) { return 0; }
            }

            auto udp_close(std::uint64_t id) noexcept -> bool override {
                auto entry = sockets.extract(id);
                if (entry.empty()) return false;
                auto& ch = *entry.mapped();
                if (ch.reader) cancel(ch.reader);
                if (ch.writer) cancel(ch.writer);
                ch.socket.close();
                return true;
            }

            auto borrow(std::size_t bytes, plugin::UdpPacket& out) noexcept -> bool override {
                try { return !stopping && buffers.borrow(bytes, out); }
                catch (...) { return false; }
            }

            auto release(std::uint64_t id) noexcept -> bool override { return buffers.release(id, !stopping); }

            auto unpin(plugin::udp::Operation& op) noexcept -> void {
                op.channel->pending(op.sending) = 0;
                buffers.unpin(op.packets);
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
                    if (!entry.empty() && entry.mapped().udp) unpin(*entry.mapped().udp);
                    return 0;
                }
            }

            auto transfer(bool sending, std::uint64_t epoch, std::uint64_t socket,
                          std::span<plugin::UdpPacket const> packets, std::uint32_t ms,
                          plugin::UdpDone done, void* user) noexcept -> std::uint64_t override {
                auto it = sockets.find(socket);
                if (it == sockets.end() || it->second->pending(sending)) return 0;
                return launch(epoch, ms, user, [&](Task& task, std::uint64_t id) {
                    auto& op = task.udp.emplace(it->second, packets, done, sending);
                    if (!buffers.pin(op.packets, *op.channel, sending)) return false;
                    op.channel->pending(sending) = id;
                    return true;
                });
            }

            auto submit(std::uint64_t epoch, std::string_view name, std::uint32_t ms,
                        plugin::TaskDone done, void* user) noexcept -> std::uint64_t override {
                if (!done) return 0;
                return launch(epoch, ms, user, [&](Task& task, std::uint64_t) {
                    if (!name.empty() && (name.contains('\0') || !dns::normalize_local_name(name))) return false;
                    task.done = done;
                    task.name = name;
                    return true;
                });
            }

            auto cancel(std::uint64_t id) noexcept -> bool override {
                auto it = tasks.find(id);
                if (it == tasks.end() || it->second.stop.stop_requested()) return false;
                auto& task = it->second;
                if (task.udp) { task.stop.request_stop(); return true; }
                task.stop.request_stop();
                task.dns.cancel();
                return true;
            }

            auto cancel_all() noexcept -> void {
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
    }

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
