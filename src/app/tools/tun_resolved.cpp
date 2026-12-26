module;
#include <cerrno>
#include <poll.h>
#include <sys/eventfd.h>
#include <unistd.h>

module cli.tun_resolved;
import std;
import packet.tun_network;
import dns.local_config;
import relay.endpoints.host_dns_types;
import relay.endpoints.resolved_dns;
import platform.unique_fd;

namespace cli::tun_enabled {
    using namespace std::chrono_literals;
    using Clock = std::chrono::steady_clock;

    // A resolved ownership check can involve several D-Bus round trips.
    // Keep it off the packet loop and wake immediately for shutdown.
    struct TunResolvedLease::State {
        endpoint::ResolvedHostDns<> resolver;
        platform::UniqueFd cancel{::eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC)};
        std::thread worker;
        std::atomic<bool> failed{false};

        auto monitor() noexcept -> void {
            pollfd fds[]{{cancel.get(), POLLIN, 0}, {resolver.native_handle(), POLLIN, 0}};
            try {
                for (;;) {
                    auto wait = std::chrono::ceil<std::chrono::milliseconds>(resolver.next_poll() - Clock::now());
                    auto ready = ::poll(fds, std::size(fds), static_cast<int>(std::max(0ms, wait).count()));
                    if (ready < 0 && errno == EINTR) continue;
                    if (fds[0].revents) return;
                    if (ready < 0 || (fds[1].revents & (POLLERR | POLLHUP | POLLNVAL))) break;
                    auto now = Clock::now();
                    if (!resolver.poll(now, now + 200ms)) break;
                }
            } catch (...) {}
            failed.store(true, std::memory_order_release);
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
        if (!state_->cancel || !state_->resolver.start(network, options, true, deadline, deadline + 2s, true))
            return false;
        state_->worker = std::thread(&State::monitor, state_.get());
        return true;
    }

    auto TunResolvedLease::healthy() const noexcept -> bool {
        return !state_ || !state_->failed.load(std::memory_order_acquire);
    }

    auto TunResolvedLease::stop() noexcept -> bool {
        if (!state_) return true;
        if (state_->worker.joinable()) {
            std::uint64_t value = 1;
            while (::write(state_->cancel.get(), &value, sizeof(value)) < 0 && errno == EINTR) {}
            state_->worker.join();
        }
        auto result = state_->resolver.stop(Clock::now() + 2s);
        state_.reset();
        return result.restored || result.preserved;
    }
}
