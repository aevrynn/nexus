module cli.tun_resolved;
import std;
import proxy.v4;
import packet.tun_network;
import dns.local_config;
import relay.endpoints.host_dns_types;
import relay.endpoints.resolved_dns;

namespace cli::tun_enabled {
    namespace {
        class ResolvedLease {
        public:
            using Clock=TunResolvedClock;
            endpoint::ResolvedHostDns<> resolver;
            auto native_handle() const noexcept -> int { return resolver.native_handle(); }
            auto next_poll() const noexcept -> Clock::time_point { return resolver.next_poll(); }
            auto poll(Clock::time_point now,Clock::time_point deadline) -> bool {
                return resolver.poll(now,deadline).has_value();
            }
            auto stop(Clock::time_point deadline) noexcept -> bool {
                auto result=resolver.stop(deadline);
                return result.restored || result.preserved;
            }
        };
    }

    auto start_tun_resolved(packet::TunNetworkLease<>& network,std::string_view address,
        TunResolvedClock::time_point deadline,TunResolvedClock::time_point rollback_deadline)
        -> std::expected<TunResolvedLease,TunResolvedError> {
        auto parsed=dns::parse_local_address(address);
        if (!parsed) return std::unexpected(TunResolvedError::rejected);
        auto lease=std::make_unique<ResolvedLease>();
        endpoint::HostDnsOptions options{endpoint::HostDnsBackend::resolved,{*parsed},1};
        if (!lease->resolver.start(network,options,true,deadline,rollback_deadline,true))
            return std::unexpected(lease->stop(rollback_deadline) ?
                TunResolvedError::rejected : TunResolvedError::cleanup_failed);
        return TunResolvedLease{std::move(lease)};
    }
}
