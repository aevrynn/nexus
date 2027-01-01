// I/O owned by one IP port. Plugin buffers stay pinned through completion.
// The negotiation, retry policy and record boundaries stay in the module.
module;
#include "../../../include/nexus/protocol_ip.h"
module relay:plugin_ip_io;
import std;
import capy;
import corosio;
import net.udp_socket;
import platform.socket_options;
import :types;
import :route_interface;
import :session_interface;
import :tunnel_facade;
import :internal_decls;
import :plugin_ip;
import :plugin_ip_channel;

namespace relay::endpoints::ip_detail {
    class Io {
        enum class Kind { timer, dial, read, write };
        struct Job {
            std::uint64_t task, channel_id;
            Kind kind;
            Time until;
            nx_ip_done done;
            void* user;
            std::shared_ptr<Channel> channel;
            std::uint8_t* read_data = nullptr;
            std::uint8_t const* write_data = nullptr;
            std::size_t length = 0, bytes = 0;
            int status = NX_TASK_FAILED;
            std::stop_source cancel{};
        };
        // Slots stay put across yields, and can be reused before a callback
        // resubmits the same direction. IDs never identify a reused slot.
        std::vector<std::unique_ptr<std::optional<Job>>> jobs_;
        std::map<std::uint64_t, std::shared_ptr<Channel>> channels_;
        std::uint64_t next_ = 1;
        std::size_t pending_ = 0;
        capy::async_event idle_;
        bool closing_ = false, stale_ = false;
        Time final_until_{};
        std::unique_ptr<Session> basis_;

        auto final_write(Job const& j) const noexcept -> bool {
            return !stale_ && j.kind == Kind::write && j.channel->udp && final_until_ != Time{};
        }
        auto find(std::uint64_t id) noexcept -> Job* {
            for (auto const& j : jobs_) if (*j && (**j).task == id) return &**j;
            return nullptr;
        }
        auto execute(Job& j) -> capy::task<> {
            co_await capy::yield_to_executor();
            if ((closing_ && !final_write(j)) || j.cancel.stop_requested()) co_return;
            if (j.kind == Kind::timer) {
                if (Clock::now() < j.until) {
                    auto [ec] = co_await io::delay(j.until);
                    if (ec) co_return;
                }
                j.status = NX_TASK_OK;
                co_return;
            }
            if (Clock::now() >= j.until) { j.status = NX_TASK_TIMEOUT; co_return; }
            auto& channel = *j.channel;
            if (channel.closed) co_return;
            if (j.kind == Kind::dial) {
                if (co_await channel.open(context, binding, options, lower, j.until)) j.status = NX_TASK_OK;
            } else if (j.kind == Kind::read) {
                j.status = co_await channel.read({j.read_data, j.length}, j.until, j.bytes);
            } else {
                j.status = co_await channel.write({j.write_data, j.length}, j.until, j.bytes);
            }
        }

        auto finish(std::optional<Job>& slot) noexcept -> void {
            auto& j = *slot;
            auto status = j.status;
            if (stale_) status = NX_TASK_STALE;
            else if ((closing_ && !final_write(j)) || j.cancel.stop_requested() || (j.channel && j.channel->closed))
                status = NX_TASK_CANCELLED;
            if (j.kind != Kind::timer && Clock::now() >= j.until &&
                (status == NX_TASK_FAILED || (j.kind == Kind::dial && status == NX_TASK_OK))) status = NX_TASK_TIMEOUT;
            auto id = j.channel_id;
            nx_socket_address peer{};
            if (j.kind == Kind::dial && status == NX_TASK_OK) {
                try {
                    auto const& p = j.channel->peer;
                    if (p.port) {
                        peer.ip.family = p.family;
                        std::ranges::copy(p.address, peer.ip.bytes);
                        peer.port = p.port;
                        peer.scope_id = j.channel->address.scope_id;
                    }
                    for (auto const& ep : j.channel->physical)
                        if (ep.port && !std::ranges::contains(observed, ep)) observed.push_back(ep);
                    channels_.emplace(j.task, j.channel);
                    id = j.task;
                } catch (...) { status = NX_TASK_FAILED; }
            }
            if (j.kind == Kind::read) j.channel->reader = 0;
            if (j.kind == Kind::write) j.channel->writer = 0;
            auto done = j.done;
            auto* user = j.user;
            auto task = j.task;
            auto bytes = j.bytes;
            slot.reset();
            --pending_;
            try { done(user, task, generation, status, id, bytes, peer.port && id ? &peer : nullptr); }
            catch (...) {
                quiesce(true);
                if (failure_event) failure_event->set();
            }
            if (closing_ && !pending_) idle_.set();
        }

        auto post(Job job) noexcept -> std::uint64_t {
            std::optional<Job>* slot = nullptr;
            try {
                for (auto const& j : jobs_) if (!*j) { slot = j.get(); break; }
                if (!slot) slot = jobs_.emplace_back(std::make_unique<std::optional<Job>>()).get();
                auto& j = slot->emplace(std::move(job));
                auto id = j.task;
                if (j.kind == Kind::read) j.channel->reader = id;
                if (j.kind == Kind::write) j.channel->writer = id;
                ++pending_;
                capy::run_async(context.get_executor(), j.cancel.get_token(),
                    [this, slot]() noexcept { finish(*slot); },
                    [this, slot](std::exception_ptr) noexcept { finish(*slot); })(execute(j));
                return id;
            } catch (...) {
                if (slot && *slot) {
                    auto& j = **slot;
                    if (j.kind == Kind::read) j.channel->reader = 0;
                    if (j.kind == Kind::write) j.channel->writer = 0;
                    slot->reset();
                    --pending_;
                }
                return 0;
            }
        }

        auto accepts(std::uint64_t epoch) const noexcept -> bool {
            return !closing_ && basis_ && epoch == generation && next_;
        }
        auto transfer(std::uint64_t epoch, std::uint64_t id, std::uint8_t* read_data,
                      std::uint8_t const* write_data, std::size_t size, std::uint64_t until,
                      nx_ip_done done, void* user) noexcept -> std::uint64_t {
            if (!done || (!read_data && !write_data) || size > PTRDIFF_MAX) return 0;
            auto at = deadline(until);
            if (!accepts(epoch)) {
                if (!closing_ || epoch != generation || !next_ || !write_data || Clock::now() >= final_until_) return 0;
                at = std::min(at, final_until_);
            }
            auto it = channels_.find(id);
            if (it == channels_.end() || it->second->closed) return 0;
            auto& ch = *it->second;
            if ((closing_ && !ch.udp) || (read_data ? ch.reader : ch.writer) || (!size && (read_data || !ch.udp))) return 0;
            try {
                return post(Job{next_++, id, read_data ? Kind::read : Kind::write, at, done,
                                user, it->second, read_data, write_data, size});
            } catch (...) { return 0; }
        }

        auto cancel(std::uint64_t id) noexcept -> int {
            auto* j = find(id);
            if (!j || j->cancel.stop_requested()) return 0;
            auto source = j->cancel;
            if (j->kind == Kind::dial) j->channel->close();
            source.request_stop();
            return 1;
        }
        auto close(std::uint64_t id) noexcept -> int {
            auto entry = channels_.extract(id);
            if (entry.empty()) return 0;
            auto& ch = *entry.mapped();
            if (ch.reader) cancel(ch.reader);
            if (ch.writer) cancel(ch.writer);
            ch.close();
            return 1;
        }

    public:
        io::io_context& context;
        IpBinding const& binding;
        TcpSocketOptions options;
        TunnelFactory const* lower;
        std::uint64_t generation;
        std::vector<net::UdpEndpoint> observed;
        std::optional<OutboundContext> environment;
        capy::async_event* failure_event = nullptr;
        [[nodiscard]] auto closing() const noexcept -> bool { return closing_; }

        Io(io::io_context& ctx, IpBinding const& config, TcpSocketOptions selected,
           TunnelFactory const* via, std::uint64_t epoch)
            : context(ctx), binding(config), options(std::move(selected)), lower(via), generation(epoch) {}

        auto attach(std::unique_ptr<Session> session) noexcept -> void { basis_ = std::move(session); }
        auto quiesce(bool stale) noexcept -> void {
            closing_ = true;
            if (stale) {
                stale_ = true;
                final_until_ = {};
                idle_.set();
            }
        }
        auto begin_close() noexcept -> void {
            if (!stale_) final_until_ = Clock::now() + std::chrono::milliseconds(200);
        }
        auto drain() -> capy::task<> {
            bool finishing = false;
            for (std::size_t i = 0; i < jobs_.size(); ++i) {
                if (!*jobs_[i]) continue;
                auto& j = **jobs_[i];
                if (final_write(j)) finishing = true;
                else cancel(j.task);
            }
            if (finishing && pending_ && Clock::now() < final_until_) {
                idle_.clear();
                (void)co_await io::timeout(idle_.wait(), final_until_);
            }
            final_until_ = {};
            while (!channels_.empty()) close(channels_.begin()->first);
            while (pending_) {
                idle_.clear();
                (void)co_await idle_.wait();
            }
            basis_.reset();
        }

        static nx_ip_io_v1 const api;
    };

    inline constexpr nx_ip_io_v1 Io::api{
        NX_IP_IO_ABI, sizeof(nx_ip_io_v1),
        [](void* ctx, std::uint64_t gen, std::uint32_t kind, nx_destination const* d, std::uint64_t until,
           nx_ip_done done, void* user) noexcept -> std::uint64_t {
            auto& self = *static_cast<Io*>(ctx);
            if (!self.accepts(gen) || !done || !d ||
                (kind != NX_IP_STREAM && kind != NX_IP_TLS && kind != NX_IP_DATAGRAM) ||
                (kind == NX_IP_DATAGRAM ? (self.lower || d->network != NX_UDP) : d->network != NX_TCP)) return 0;
#ifdef MCPP_FEATURE_TLS_DIAL
            if (kind == NX_IP_TLS && !self.binding.tls_profile) return 0;
#else
            if (kind == NX_IP_TLS) return 0;
#endif
            try {
                auto target = destination(*d, self.binding.bootstrap);
                if (!target) return 0;
                auto channel = std::make_shared<Channel>(kind, std::move(*target), self.context,
                                                         self.environment, *self.basis_);
                return self.post(Job{self.next_++, 0, Kind::dial, deadline(until), done, user, std::move(channel)});
            } catch (...) { return 0; }
        },
        [](void* ctx, std::uint64_t gen, std::uint64_t id, std::uint8_t* data, std::size_t size,
           std::uint64_t until, nx_ip_done done, void* user) noexcept -> std::uint64_t {
            return static_cast<Io*>(ctx)->transfer(gen, id, data, nullptr, size, until, done, user);
        },
        [](void* ctx, std::uint64_t gen, std::uint64_t id, std::uint8_t const* data, std::size_t size,
           std::uint64_t until, nx_ip_done done, void* user) noexcept -> std::uint64_t {
            static constexpr std::uint8_t empty{};
            if (!data && size) return 0;
            return static_cast<Io*>(ctx)->transfer(gen, id, nullptr, data ? data : &empty, size, until, done, user);
        },
        [](void* ctx, std::uint64_t gen, std::uint32_t ms, nx_ip_done done, void* user) noexcept -> std::uint64_t {
            auto& self = *static_cast<Io*>(ctx);
            if (!self.accepts(gen) || !done) return 0;
            try {
                return self.post(Job{self.next_++, 0, Kind::timer, Clock::now() + std::chrono::milliseconds(ms), done, user, {}});
            } catch (...) { return 0; }
        },
        [](void* ctx, std::uint64_t task) noexcept -> int { return static_cast<Io*>(ctx)->cancel(task); },
        [](void* ctx, std::uint64_t channel) noexcept -> int { return static_cast<Io*>(ctx)->close(channel); },
        [](void* ctx, std::uint64_t id, std::uint8_t const* data, std::size_t size) noexcept -> int {
            auto& self = *static_cast<Io*>(ctx);
            if ((self.closing_ && Clock::now() >= self.final_until_) || (!data && size) || size > 65535) return -1;
            auto it = self.channels_.find(id);
            return it == self.channels_.end() ? -1 : it->second->try_send({data, size});
        }
    };
}
