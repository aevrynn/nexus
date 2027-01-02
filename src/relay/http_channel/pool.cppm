module relay:http_channel_pool;
import std;
import dns.corosio_query;
import platform.socket_options;
import http.channel.config;
import http.channel.wire;
import net.connection_pool;
import capy;
import corosio;
import :types;
import :route_interface;
import :session_interface;
import :relay_pool;
import :http_channel_http1_dial;

namespace relay::http_channel {
    template<class Carrier>
    class HttpPool {
        using Limits = http::channel::ConnectionLimits;
        struct Key {
            TcpSocketOptions options;
            std::shared_ptr<RouteSnapshot const> route;
            std::shared_ptr<dns::detail::TransportSnapshot const> dns;
            std::optional<std::string> inbound, user, source_interface;
        };
        struct Entry {
            Key key;
            Carrier carrier;
            capy::async_event& changed;
            Limits const& limits;
            Clock::time_point created = Clock::now();
            std::uint64_t sessions = 0, requests = 0;
            bool stopped = false;

            Entry(Key settings, Session& session, corosio::io_context& context, Peer const& peer,
                  std::optional<std::size_t> bootstrap, capy::async_event& event, Limits const& policy)
                : key(std::move(settings)), carrier(session, context, peer, bootstrap, key.options),
                  changed(event), limits(policy) {}

            auto usable() const noexcept -> bool { return !stopped; }
            auto available() const noexcept -> bool { return usable(); }
            auto drained() const noexcept -> bool { return true; }
            auto acquired() noexcept -> void {
                if (limits.reuses) ++sessions;
            }
            auto released() noexcept -> void { changed.set(); }
            auto can_request(Clock::time_point now) const noexcept -> bool {
                return !stopped && !carrier.failed() && (!limits.requests || requests < limits.requests) &&
                    (!limits.lifetime.count() || now - created < limits.lifetime);
            }
            auto reusable(Clock::time_point now) const noexcept -> bool {
                return can_request(now) && (!limits.reuses || sessions <= limits.reuses);
            }
            auto request() noexcept -> bool {
                if (!can_request(Clock::now())) return false;
                if (limits.requests) ++requests;
                return true;
            }
            auto stop() noexcept -> void {
                if (!std::exchange(stopped, true)) carrier.cancel();
            }
            auto cancel() noexcept -> void {
                if (!std::exchange(stopped, true)) carrier.retire();
            }
        };
        using Pool = net::ConnectionPool<Entry, true>;
        using NativeLease = typename Pool::Lease;
        corosio::io_context& context_;
        Limits limits_;
        capy::async_event changed_;
        std::shared_ptr<std::atomic<std::size_t>> tasks_;
        Pool pool_;
        PoolReaper& reaper_;
        bool stopped_ = false;

    public:
        class Lease {
            std::optional<NativeLease> lease_;
        public:
            Lease() = default;
            explicit Lease(NativeLease&& lease) noexcept : lease_(std::move(lease)) {}
            auto reset() noexcept -> void { lease_.reset(); }
            explicit operator bool() const noexcept { return lease_.has_value(); }
            auto operator->() const noexcept -> Carrier* { return &lease_->connection().carrier; }
            auto request() noexcept -> bool { return lease_->connection().request(); }
        };

        HttpPool(corosio::io_context& context, Limits limits, PoolReaper& reaper,
                 std::shared_ptr<std::atomic<std::size_t>> tasks)
            : context_(context), limits_(limits), tasks_(std::move(tasks)),
              pool_(net::PoolOptions{.max_sessions = limits_.connections, .idle_timeout = std::chrono::seconds(2),
                                     .max_leases = std::size_t{0}, .limit_draining = true}),
              reaper_(reaper) {}

        auto size() const noexcept -> std::size_t { return pool_.size(); }
        auto drained() const noexcept -> bool { return pool_.drained(); }
        auto tick(Clock::time_point now) noexcept -> void {
            auto before = pool_.size();
            pool_.reap(now);
            if (before != pool_.size()) changed_.set();
        }
        auto invalidate(bool network) noexcept -> void {
            if (network) {
                pool_.retire_or_keep([](Entry& entry) noexcept {
                    return entry.carrier.can_active_migrate() && entry.carrier.migrate();
                });
            } else pool_.reset_network();
            changed_.set();
        }
        auto stop() noexcept -> void {
            stopped_ = true;
            pool_.stop();
            changed_.set();
        }

        auto acquire(Session& session, Peer const& peer, std::optional<std::size_t> bootstrap,
                     TcpSocketOptions const& options, Clock::time_point until) -> capy::task<Lease> {
            auto matches = [&](Entry const& entry) noexcept {
                auto const& key = entry.key;
                return options == key.options && (!bootstrap || (session.route_snapshot == key.route &&
                    session.dns_transport_override == key.dns && session.inbound == key.inbound &&
                    session.auth_user == key.user && session.source_interface == key.source_interface));
            };
            while (!stopped_ && !session.closed) {
                auto now = Clock::now();
                if (now >= until) break;
                tick(now);
                if (auto reused = pool_.acquire_if(matches, 0, now, limits_.concurrency)) {
                    auto& carrier = reused->connection().carrier;
                    if (!co_await carrier.wait_ready(until) || session.closed || stopped_) co_return Lease{};
                    carrier.record_peer(session);
                    co_return Lease(std::move(*reused));
                }
                auto pending = pool_.reserve(now);
                if (!pending && pending.error() == net::PoolError::full) {
                    pool_.trim_idle_if([&](Entry const& entry) noexcept { return !matches(entry); });
                    pending = pool_.reserve(now);
                }
                if (!pending) {
                    if (pending.error() != net::PoolError::full) break;
                    changed_.clear();
                    auto [error] = co_await corosio::timeout(changed_.wait(), until);
                    if (error) break;
                    continue;
                }
                Key key{options};
                if (bootstrap) {
                    key.route = session.route_snapshot;
                    key.dns = session.dns_transport_override;
                    if (session.inbound) key.inbound.emplace(*session.inbound);
                    if (session.auth_user) key.user.emplace(*session.auth_user);
                    if (session.source_interface) key.source_interface.emplace(*session.source_interface);
                }
                auto entry = std::make_unique<Entry>(std::move(key), session, context_, peer, bootstrap, changed_, limits_);
                entry->carrier.set_task_counter(tasks_);
                auto lease = pending->commit(std::move(entry), now);
                if (!lease) co_return Lease{};
                reaper_.added(pool_.size());
                auto& active = lease->connection();
                struct Dial {
                    Entry& entry;
                    bool ready = false;
                    ~Dial() { if (!ready) entry.stop(); }
                } dial{active};
                dial.ready = co_await active.carrier.connect(context_, until);
                if (!dial.ready || session.closed || stopped_) co_return Lease{};
                active.carrier.record_peer(session);
                co_return Lease(std::move(*lease));
            }
            co_return Lease{};
        }
    };

    template<class Carrier>
    class HttpWorker {
        using Limits = http::channel::ConnectionLimits;
        using Version = http::channel::HttpVersion;
        PoolReaper reaper_;
        std::shared_ptr<std::atomic<std::size_t>> tasks_ = std::make_shared<std::atomic<std::size_t>>(0);

        static auto for_version(Limits limits, Version version) noexcept -> Limits {
            if (version == Version::http1) limits.concurrency = 1;
            return limits;
        }
    public:
        corosio::io_context& context;
        HttpPool<Carrier> up, down;
        HttpWorker(corosio::io_context& io, Limits limits, Version upload, Version download)
            : context(io), up(io, for_version(limits, upload), reaper_, tasks_),
              down(io, for_version(limits, download), reaper_, tasks_) {}
        auto start() -> void { reaper_.start(context, *this); }
        auto size() const noexcept -> std::size_t { return up.size() + down.size(); }
        auto next_reap() const noexcept -> Clock::time_point { return Clock::now() + std::chrono::seconds(1); }
        auto reap(Clock::time_point now) noexcept -> void { up.tick(now); down.tick(now); }
        auto invalidate(bool network) noexcept -> void { up.invalidate(network); down.invalidate(network); }
        auto drained() const noexcept -> bool {
            return !reaper_.active() && up.drained() && down.drained() && !tasks_->load(std::memory_order_acquire);
        }
        auto stop() noexcept -> void {
            reaper_.stop();
            up.stop();
            down.stop();
        }
    };
}
