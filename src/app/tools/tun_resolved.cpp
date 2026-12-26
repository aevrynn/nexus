module;
#include <fcntl.h>

module cli.tun_resolved;
import std;
import packet.tun_network;
import dns.local_config;
import relay.endpoints.host_dns_types;
import relay.endpoints.resolved_dns;
import platform.unique_fd;
import capy;
import corosio;

namespace cli::tun_enabled {
    using namespace std::chrono_literals;
    using Clock = std::chrono::steady_clock;

    // A resolved ownership check can involve several D-Bus round trips.
    // Keep it off the packet loop and wake immediately for shutdown.
    struct TunResolvedLease::State {
        endpoint::ResolvedHostDns<> resolver;
        std::atomic<bool> failed{false};
        std::jthread worker;

        auto monitor(std::stop_token stop) noexcept -> void {
            try {
                auto io = corosio::make_io_context(false);
                corosio::posix_stream_descriptor bus(io);
                platform::UniqueFd copy{::fcntl(resolver.native_handle(), F_DUPFD_CLOEXEC, 0)};
                if (copy && !bus.assign(copy.get())) {
                    (void)copy.release();
                    auto watch = [&]() -> capy::task<> {
                        while (!stop.stop_requested()) {
                            auto [ec] = co_await corosio::timeout(bus.wait(corosio::wait_type::read), resolver.next_poll());
                            if (stop.stop_requested() || (ec && !capy::is_timeout(ec))) co_return;
                            auto now = Clock::now();
                            if (!resolver.poll(now, now + 200ms)) co_return;
                        }
                    };
                    capy::run_async(io.get_executor(), stop, [] {}, [](std::exception_ptr) noexcept {})(watch());
                    io.run();
                }
            } catch (...) {}
            if (!stop.stop_requested()) failed.store(true, std::memory_order_release);
        }
    };

    TunResolvedLease::TunResolvedLease() = default;
    TunResolvedLease::~TunResolvedLease() { (void)stop(); }

    auto TunResolvedLease::start(packet::TunNetworkLease<>& network, std::string_view address) -> bool {
        auto parsed = dns::parse_local_address(address);
        if (!parsed || state_) return false;
        state_ = std::make_unique<State>();
        endpoint::HostDnsOptions options{endpoint::HostDnsBackend::resolved, {*parsed}, 1};
        auto deadline = Clock::now() + 3s;
        if (!state_->resolver.start(network, options, true, deadline, deadline + 2s, true))
            return false;
        state_->worker = std::jthread([s = state_.get()](std::stop_token stop) { s->monitor(stop); });
        return true;
    }

    auto TunResolvedLease::healthy() const noexcept -> bool {
        return !state_ || !state_->failed.load(std::memory_order_acquire);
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
