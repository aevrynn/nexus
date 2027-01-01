#include "../../include/nexus/protocol_keyed.h"
#include "../../include/nexus/protocol_multiplex.h"
import std;
import config;
import net.connection_pool;
import relay.module_loader;
import relay.plugin;
import relay.plugin_options;
#include "../support/anytls_fixture.hpp"

namespace {
    using namespace anytls_test;

    auto policy(std::string_view input) -> std::optional<nx_multiplex_policy> {
        relay::plugin::Options options;
        auto block = config::PluginSpec::parse_options(input);
        require(block.has_value());
        auto assigned = options.assign(config::PluginSpec{.library = "builtin:anytls",
                                                          .structured_options = std::move(*block)});
        require(assigned.has_value());
        std::array<std::string_view, 1> passwords{"password"};
        nx_multiplex_policy limits{};
        auto cfg = configure(*relay::plugin::host_services(), NX_OUTBOUND, passwords, limits, *options.get());
        if (!cfg) {
            require(!options.error().empty());
            return {};
        }
        require(nx_multiplex_policy_valid(&limits));
        return limits;
    }

    auto options() -> void {
        auto defaults = policy("");
        require(defaults && !defaults->max_sessions && !defaults->min_idle && defaults->max_streams == 1 &&
                defaults->idle_timeout_ms == 30000 && defaults->check_interval_ms == 30000);
        auto configured = policy("pool { max-sessions 8; min-idle 2; idle-timeout-ms 60000; check-interval-ms 1000; }");
        require(configured && configured->max_sessions == 8 && configured->min_idle == 2 &&
                configured->idle_timeout_ms == 60000 && configured->check_interval_ms == 1000);
        auto unbounded = policy("pool { max-sessions 0; min-idle 4; }");
        auto large = policy("pool { max-sessions 512; min-idle 128; }");
        auto empty = policy("pool { min-idle 1 {} }");
        require(unbounded && !unbounded->max_sessions && unbounded->min_idle == 4);
        require(large && large->max_sessions == 512 && large->min_idle == 128);
        require(empty && empty->min_idle == 1);
        for (auto bad : {"pool { max-sessions -1; }", "pool { idle-timeout-ms 0; }",
                         "pool { idle-timeout-ms 86400001; }", "pool { check-interval-ms -1; }",
                         "pool { max-sessions 1; min-idle 2; }", "pool { min-idle 0; min-idle 1; }",
                         "pool { unknown 1; }", "pool value=1", "pool {}\npool {}",
                         "pool { max-sessions #true; }", "pool { min-idle 1 { unexpected 0; } }"})
            require(!policy(bad));
    }

    auto retries() -> void {
        Endpoint client(NX_OUTBOUND);
        nx_multiplex_attempt attempt{.operation = NX_MULTIPLEX_OPEN, .reused = 1};
        auto retry = [&] { return api().retry(client.config.get(), &attempt); };
        require(retry() == NX_MULTIPLEX_RETIRE);
        attempt.retry = 1;
        require(!retry());
        attempt = {.operation = NX_MULTIPLEX_CARRIER, .reused = 1, .usable = 1};
        require(retry() == NX_MULTIPLEX_RETRY);
        attempt.opened = 1;
        require(!retry());
        attempt.failed = 1;
        require(retry() == NX_MULTIPLEX_RETRY);
        attempt.usable = 0;
        require(retry() == NX_MULTIPLEX_RETIRE);
        attempt.reused = 0;
        require(!retry());
    }

    struct Connection {
        static inline unsigned destroyed=0;
        unsigned id;
        bool good=true,canceled=false,done=false,leased=false;
        auto acquired(this Connection& self) noexcept -> void { self.leased = true; }
        auto released(this Connection& self) noexcept -> void { self.leased = false; }
        auto available(this Connection const& self) noexcept -> bool { return !self.leased; }
        explicit Connection(unsigned value) : id(value) {}
        ~Connection() { ++destroyed; }
        auto usable() const noexcept -> bool { return good && !canceled; }
        auto cancel() noexcept -> void { canceled=true; }
        auto drained() const noexcept -> bool { return done; }
    };
}
auto main() -> int {
    options();
    retries();
    using namespace net;
    using namespace std::chrono_literals;
    ConnectionPool<Connection, true> pool({.max_sessions=3,.min_idle=1,.idle_timeout=100ms,.max_leases=0});
    auto now=PoolClock::now();
    if (pool.prewarm_needed()!=1 || pool.acquire() || !pool.drained()) return 1;
    auto first_creation=pool.reserve();
    if (!first_creation || pool.prewarm_needed()) return 2;
    auto first=first_creation->commit(std::make_unique<Connection>(1),now);
    if (!first || first->connection().id!=1 || pool.size()!=1 || pool.idle_count() || pool.prewarm_needed()!=1) return 3;
    first->reset(now);
    auto second_creation=pool.reserve(); if (!second_creation) return 4;
    auto second=second_creation->commit(std::make_unique<Connection>(2),now); if (!second) return 5;
    second->reset(now);
    auto newest=pool.acquire();
    if (!newest || newest->connection().id!=2 || newest->sequence()!=2) return 6;
    auto older=pool.acquire();
    if (!older || older->connection().id!=1 || older->sequence()!=1 || pool.acquire()) return 7;
    auto pending=pool.reserve();
    if (!pending || pool.reserve()) return 8;
    pending->reset();
    if (!pool.reserve()) return 9;
    newest->reset(now); older->reset(now+1ms);
    // Creation sequence takes precedence over idle release order.
    auto reused=pool.acquire();
    if (!reused || reused->connection().id!=2) return 10;
    reused->reset(now);
    auto stale=pool.acquire(); if (!stale) return 11;
    auto& failed=stale->connection(); failed.good=false; stale->reset(now);
    pool.reap(now+200ms);
    if (!failed.canceled || pool.idle_count()!=1 || pool.size()!=2 || Connection::destroyed) return 12;
    failed.done=true; pool.reap(now+200ms);
    if (pool.size()!=1 || Connection::destroyed!=1 || pool.prewarm_needed()) return 13;
    auto held=pool.acquire(); if (!held) return 14;
    held->connection().done=true;
    auto creation=pool.reserve(); if (!creation) return 15;
    pool.stop();
    if (pool.acquire() || pool.reserve() || !held->connection().canceled || pool.drained()) return 16;
    creation->reset(); held->reset(now); pool.reap(now);
    if (!pool.drained() || pool.size() || Connection::destroyed!=2 || pool.prewarm_needed()) return 17;
    ConnectionPool<Connection, true> changed({.max_sessions=1, .max_leases=0});
    auto pending_old = changed.reserve(now);
    if (!pending_old) return 18;
    changed.reset_network();
    auto late = pending_old->commit(std::make_unique<Connection>(3), now);
    if (late || late.error() != PoolError::closed || changed.acquire()) return 19;
    pending_old->reset();
    auto fresh = changed.reserve(now);
    if (!fresh) return 20;
    auto current = fresh->commit(std::make_unique<Connection>(4), now);
    if (!current) return 21;
    changed.reset_network();
    if (current->connection().canceled || changed.acquire()) return 22;
    current->connection().done = true;
    current->reset(now);
    changed.reap(now);
    if (changed.size() || !changed.drained()) return 23;
    std::println("AnyTLS latest-session reuse, bounded creation, minimum idle, retirement/drain and stop ownership passed");
}
