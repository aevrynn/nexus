// Runtime callbacks and operation ownership are confined to a relay executor.
module;
#include "../../../include/nexus/protocol_runtime.h"
module relay:plugin_scope;
import std;
import capy;
import corosio;
import dns.local_config;
import relay.plugin;
import relay.plugin_udp;
import :plugin_tcp;
#ifdef NEXUS_PLUGIN_QUIC
import :plugin_quic;
#endif
import platform.socket_options;
import platform.wall_clock;
import relay.session_quota;
import :types;
import :route_interface;
import :session_interface;
import :server_interface;
import :tunnel_facade;
import :internal_decls;

namespace relay::plugin_worker {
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
    // Index and incarnation form an opaque ticket. Only the small directory
    // moves on growth. Operations keep a stable Task& across executor yields.
    class Tasks {
        using Index = std::uint32_t;
        static constexpr Index none = UINT32_MAX;
        struct Slot {
            std::unique_ptr<std::optional<Task>> storage;
            Index incarnation = 0, next = none;
            bool active = false;
        };
        std::vector<Slot> slots_;
        Index free_ = none;
        std::size_t count_ = 0;

        static auto ticket(Index index, Slot const& slot) noexcept -> std::uint64_t {
            return (std::uint64_t(slot.incarnation) << 32) | index;
        }
    public:
        auto size() const noexcept -> std::size_t { return count_; }
        auto empty() const noexcept -> bool { return !count_; }
        auto create() -> std::uint64_t {
            if (free_ == none) {
                if (slots_.size() == none) return 0;
                slots_.emplace_back();
                free_ = static_cast<Index>(slots_.size() - 1);
            }
            auto i = free_;
            auto& slot = slots_[i];
            if (!slot.storage) slot.storage = std::make_unique<std::optional<Task>>();
            slot.storage->emplace();
            free_ = slot.next;
            ++slot.incarnation;
            slot.active = true;
            ++count_;
            return ticket(i, slot);
        }
        auto find(std::uint64_t id) noexcept -> Task* {
            auto i = static_cast<Index>(id);
            if (i >= slots_.size()) return nullptr;
            auto& slot = slots_[i];
            return slot.active && ticket(i, slot) == id ? &**slot.storage : nullptr;
        }
        // Detach before invoking user code. Keep the storage unavailable
        // for reuse until borrowed completion data is no longer observable.
        auto detach(std::uint64_t id) noexcept -> Task* {
            auto* task = find(id);
            if (task) {
                slots_[static_cast<Index>(id)].active = false;
                --count_;
            }
            return task;
        }
        auto recycle(std::uint64_t id) noexcept -> void {
            auto i = static_cast<Index>(id);
            slots_[i].storage->reset();
            auto& slot = slots_[i];
            if (slot.incarnation == UINT32_MAX) {
                slot.storage.reset();
                return;
            }
            slot.next = free_;
            free_ = i;
        }
        auto trim() noexcept -> void {
            for (auto& slot : slots_)
                if (slot.storage && !slot.storage->has_value()) slot.storage.reset();
        }
        template<class Fn>
        auto cancel_all(Fn cancel) noexcept -> void {
            // Admission is closed during a reset. Never retain a slot
            // reference across a callback that may complete adjacent tasks.
            for (Index i = 0; i < slots_.size(); ++i)
                if (slots_[i].active) cancel(ticket(i, slots_[i]));
        }
    };
    struct Scope final {
        auto opaque() noexcept -> nx_task_scope* { return reinterpret_cast<nx_task_scope*>(this); }
        Server& owner;
        plugin::Handle profile;
        std::shared_ptr<platform::WallClock> clock_source;
        plugin::udp::Pool buffers;
        plugin::tcp::Registry streams;
        Tasks tasks;
        std::map<std::uint64_t, std::shared_ptr<plugin::udp::Channel>> sockets;
        std::uint64_t generation = 1, next_socket = 1, accepting = 0;
#ifdef NEXUS_PLUGIN_QUIC
        plugin::quic_host::Registry quic;
#endif
        nx_scope_stats_v1 totals{};
        bool stopping = false;
        bool draining = false;
        bool drained = false;
        bool service = false;
        bool staged = false;
        bool restarting = false;
        auto accepts(std::uint64_t epoch) const noexcept -> bool {
            return !stopping && !draining && generation == epoch;
        }
        Scope(Server& server, plugin::Handle handle, bool active_service = false)
            : owner(server), profile(std::move(handle)), draining(active_service),
              service(active_service), staged(active_service) {}
        // Only lifecycle and completion callbacks may use this scope.
        template<class Fn, class... Args>
        auto invoke(Fn fn, Args... args) noexcept -> decltype(auto) {
            ScopeGuard guard(this);
            return fn(args...);
        }
        auto notify_drained() noexcept -> void {
            if (!stopping || draining || active_scope == this || !tasks.empty() || drained) return;
            drained = true;
            invoke(profile->lifecycle->drained, profile->configuration, opaque());
            buffers = {};
        }
        auto finish(std::uint64_t id) noexcept -> void {
            auto* finished = tasks.detach(id);
            if (!finished) return;
            auto& task = *finished;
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
                if (op.bytes) (op.kind == Kind::write ? totals.tcp_written : totals.tcp_read) += op.bytes;
                if (op.channel && op.channel->routed && op.bytes) {
                    auto& session = *op.channel->routed;
                    session.touched = Clock::now();
                    if (!op.shaped) session.count_traffic(op.kind == Kind::write, op.bytes);
                }
                if (op.kind == Kind::finish && status == plugin::task_ok) op.channel->half_closed = true;
                if (op.channel) {
                    if (status != plugin::task_ok && op.kind != Kind::accept) op.channel->reuse_failed = true;
                    op.channel->pending(op.kind) = 0;
                }
                // An opening owns its unpublished channel until this point.
                // Never hand a delayed success to a cancelled or expired caller.
                if (op.result && status == plugin::task_ok && Clock::now() >= task.deadline)
                    status = plugin::task_timeout;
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
                auto& counter = op.sending ? totals.udp_sent : totals.udp_received;
                for (std::size_t i = 0; i < op.completed; ++i) counter += op.packets[i].buffer.length;
                invoke(op.done, task.user, id, task.generation, status,
                       op.completed ? op.packets.data() : nullptr, op.completed);
            } else {
                auto& lookup = std::get<Lookup>(task.operation);
                auto count = status == plugin::task_ok ? lookup.addresses.size() : 0;
                invoke(lookup.done, task.user, id, task.generation, status, count ? lookup.addresses.data() : nullptr, count);
            }
            tasks.recycle(id);
            if (restarting) resume_service();
            else notify_drained();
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
            std::stop_callback cancel_dns(task.stop.get_token(), [&lookup]() noexcept { lookup.dns.cancel(); });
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
            if (!accepts(epoch) || !next_socket || (family != 4 && family != 6) ||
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
                        std::uint32_t flags, std::uint32_t ms, nx_udp_open_done done, void* user,
                        nx_socket_address const* peer = nullptr) noexcept -> std::uint64_t {
            if (!ms || !done || !next_socket || (family != 4 && family != 6) ||
                (flags & ~plugin::udp_gro) || (local && local->ip.family != family)) return 0;
            return launch(gen, ms, user, [&](Task& task, std::uint64_t) {
                auto lease = owner.acquire_session();
                if (!lease) return false;
                auto& op = task.operation.emplace<plugin::udp::Opening>();
                op.channel = std::make_shared<plugin::udp::Channel>(owner.executor_context(), std::move(*lease), family);
                if (peer) {
                    op.channel->peer = plugin::tcp::endpoint(*peer);
                    if (!op.channel->peer || op.channel->peer->address().is_unspecified()) return false;
                }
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
            try { return !stopping && !draining && buffers.borrow(bytes, out); }
            catch (...) { return false; }
        }
        auto release(std::uint64_t id) noexcept -> bool { return buffers.release(id, !stopping); }
        auto unpin(plugin::udp::Operation& op) noexcept -> void {
            op.channel->pending(op.sending) = 0;
            op.pins.clear();
        }
        template<class Init>
        auto launch(std::uint64_t epoch, std::uint32_t ms, void* user, Init init) noexcept -> std::uint64_t {
            if (!accepts(epoch)) return 0;
            std::uint64_t id = 0;
            try {
                id = tasks.create();
                if (!id) return 0;
                auto& task = *tasks.find(id);
                task.generation = epoch;
                task.deadline = Clock::now() + std::chrono::milliseconds(ms);
                task.user = user;
                if (!init(task, id)) { tasks.detach(id); tasks.recycle(id); return 0; }
                capy::run_async(owner.executor_context().get_executor(), task.stop.get_token(),
                    [this, id]() noexcept { finish(id); },
                    [this, id](std::exception_ptr) noexcept { finish(id); })(execute(task));
                return id;
            } catch (...) {
                if (auto* failed = tasks.detach(id)) {
                    auto& task = *failed;
                    if (auto udp = std::get_if<Udp>(&task.operation)) unpin(*udp);
                    if (auto tcp = std::get_if<Tcp>(&task.operation); tcp && tcp->channel) tcp->channel->pending(tcp->kind) = 0;
                    tasks.recycle(id);
                }
                return 0;
            }
        }
        auto listen(std::uint64_t epoch, nx_socket_address const& addr, std::uint16_t* port) noexcept -> std::uint64_t {
            if (stopping || (draining && !staged) || generation != epoch) return 0;
            try {
                auto ep = plugin::tcp::endpoint(addr);
                if (!ep) return 0;
                auto lease = owner.acquire_session();
                if (!lease) return 0;
                corosio::tcp_acceptor listener(owner.executor_context());
                if (listener.open(ep->address().family()) ||
                    (service && corosio::set_listener_address_reuse(listener)) || listener.bind(*ep) || listener.listen()) return 0;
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
                 std::span<nx_block_lease const> blocks, std::uint32_t ms, nx_tcp_done done, void* user, plugin::RouteTarget const* target = nullptr,
                 bool exact = false) noexcept -> std::uint64_t {
            if (!ms || !done) return 0;
            auto ch = handle ? streams.find(handle) : nullptr;
            if (kind == Kind::dial) {
                if (!address || !address->port) return 0;
            } else if (kind == Kind::route || kind == Kind::carrier) {
                if (!target || service || (kind == Kind::carrier && !profile->carrier)) return 0;
            } else if (!ch || (*ch)->pending(kind) || (kind == Kind::accept) != bool((*ch)->listener()) ||
                       ((kind == Kind::write || kind == Kind::finish) && (*ch)->half_closed)) return 0;
            return launch(epoch, ms, user, [&](Task& task, std::uint64_t id) {
                auto& op = task.operation.emplace<Tcp>(kind, done, handle);
                op.exact = exact;
                if (op.opening()) {
                    op.handle = 0;
                    if (target && !op.set_target(*target)) return false;
                    if (address && (!(op.peer = plugin::tcp::endpoint(*address)) || !valid_destination(*op.peer))) return false;
                    auto lease = owner.acquire_session();
                    if (!lease) return false;
                    op.result = std::make_shared<plugin::tcp::Channel>(std::move(*lease));
                }
                if (ch) {
                    op.channel = *ch;
                    if ((kind == Kind::read || kind == Kind::write) && !op.prepare(buffers, blocks)) return false;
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
                if (!buffers.pin(std::span(op.packets), op.channel.get(), sending, op.pins)) return false;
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
            auto* task = tasks.find(id);
            if (!task || task->stop.stop_requested()) return false;
            // Completions can retire their task during stop notification.
            auto stop = task->stop;
            return stop.request_stop();
        }
        auto cancel_all(bool keep_listeners = false) noexcept -> void {
#ifdef NEXUS_PLUGIN_QUIC
            quic.clear();
#endif
            streams.reap(Clock::time_point::max());
            for (auto it = streams.channels.begin(); it != streams.channels.end();) {
                auto const& [id, channel] = *it++;
                if (!keep_listeners || !channel->listener()) close_stream(id);
            }
            while (!sockets.empty()) udp_close(sockets.begin()->first);
            buffers.clear_idle();
            tasks.cancel_all([this](std::uint64_t id) { cancel(id); });
            tasks.trim();
        }
        auto resume_service() noexcept -> void {
            if (!tasks.empty()) return;
            restarting = false;
            draining = false;
            invoke(profile->lifecycle->network_changed, profile->configuration, opaque(), generation);
        }
        auto changed() noexcept -> void {
            if (stopping || draining) return;
            if (clock_source) clock_source->clear();
            ++generation;
            draining = true;
            cancel_all(service);
            if (service) {
                restarting = true;
                resume_service();
                return;
            }
            draining = false;
            invoke(profile->lifecycle->network_changed, profile->configuration, opaque(), generation);
        }
        auto stop() noexcept -> void {
            if (std::exchange(stopping, true)) return;
            if (clock_source) clock_source->clear();
            restarting = false;
            draining = true;
            invoke(profile->lifecycle->stop, profile->configuration, opaque());
            cancel_all();
            draining = false;
            notify_drained();
        }
    };
}
