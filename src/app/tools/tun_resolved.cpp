module;
#include <fcntl.h>

module cli.tun_resolved;
import std;
import packet.tun_network;
import dns.local_config;
import relay.endpoints.host_dns_types;
import relay.endpoints.resolved_dns;
import platform.unique_fd;
import platform.resolved_bus;
import capy;
import corosio;

namespace cli::tun_enabled {
    using namespace std::chrono_literals;
    using Clock = std::chrono::steady_clock;
    constexpr auto resolver_budget = 3s;

    // A resolved ownership check can involve several D-Bus round trips.
    // Keep it off the packet loop and wake immediately for shutdown.
    struct TunResolvedLease::State {
        endpoint::ResolvedHostDns<> resolver;
        enum class Status { starting, online, conflict, ownership, unavailable };
        std::atomic<Status> status{Status::starting};
        std::jthread worker;

        auto monitor(std::stop_token stop, Clock::time_point startup_deadline) noexcept -> void {
            Status failure = Status::unavailable;
            try {
                resolver.set_stop_token(stop);
                auto io = corosio::make_io_context(false);
                corosio::posix_stream_descriptor bus(io);
                platform::UniqueFd copy{::fcntl(resolver.native_handle(), F_DUPFD_CLOEXEC, 0)};
                if (copy && !bus.assign(copy.get())) {
                    (void)copy.release();
                    auto watch = [&]() -> capy::task<> {
                        auto expires = startup_deadline;
                        while (!stop.stop_requested()) {
                            auto now = Clock::now();
                            if (now >= expires) co_return;
                            auto result = resolver.poll(now, std::min(expires, now + resolver_budget));
                            if (!result) {
                                using Error = platform::resolved::Error;
                                if (result.error().code == Error::conflict) failure = Status::conflict;
                                if (result.error().code == Error::ownership) failure = Status::ownership;
                                co_return;
                            }
                            if (*result) {
                                if (expires != Clock::time_point::max() && status.load(std::memory_order_relaxed) == Status::starting) {
                                    status.store(Status::online, std::memory_order_release);
                                    status.notify_one();
                                }
                                expires = Clock::time_point::max();
                            } else if (expires == Clock::time_point::max()) {
                                expires = now + resolver_budget;
                            }
                            auto until = std::min(expires, resolver.next_poll());
                            if (until <= Clock::now()) continue;
                            auto [ec] = co_await corosio::timeout(bus.wait(corosio::wait_type::read), until);
                            if (ec && !capy::is_timeout(ec)) co_return;
                        }
                    };
                    capy::run_async(io.get_executor(), stop, [] {}, [](std::exception_ptr) noexcept {})(watch());
                    io.run();
                }
            } catch (...) {}
            if (!stop.stop_requested()) {
                status.store(failure, std::memory_order_release);
                status.notify_one();
            }
        }
    };

    TunResolvedLease::TunResolvedLease() = default;
    TunResolvedLease::~TunResolvedLease() { (void)stop(); }

    auto TunResolvedLease::start(packet::TunNetworkLease<>& network, std::string_view address) -> bool {
        auto parsed = dns::parse_local_address(address);
        if (!parsed || state_) return false;
        state_ = std::make_unique<State>();
        endpoint::HostDnsOptions options{endpoint::HostDnsBackend::resolved, {*parsed}, 1};
        auto deadline = Clock::now() + resolver_budget;
        if (!state_->resolver.prepare(network, options, true, deadline, true)) return false;
        state_->worker = std::jthread([s = state_.get(), deadline](std::stop_token stop) { s->monitor(stop, deadline); });
        // Startup is transactional. The monitor owns the bus until joined.
        state_->status.wait(State::Status::starting, std::memory_order_acquire);
        return state_->status.load(std::memory_order_acquire) == State::Status::online;
    }

    auto TunResolvedLease::error() const noexcept -> std::string_view {
        if (state_) {
            switch (state_->status.load(std::memory_order_acquire)) {
                case State::Status::conflict: return "TUN host DNS conflict";
                case State::Status::ownership: return "TUN host DNS ownership changed";
                case State::Status::unavailable: return "TUN host DNS unavailable";
                default: break;
            }
        }
        return {};
    }

    auto TunResolvedLease::stop() noexcept -> bool {
        if (!state_) return true;
        if (state_->worker.joinable()) {
            state_->worker.request_stop();
            state_->worker.join();
        }
        auto result = state_->resolver.stop(Clock::now() + 2s);
        state_.reset();
        return result.restored || result.preserved;
    }
}
