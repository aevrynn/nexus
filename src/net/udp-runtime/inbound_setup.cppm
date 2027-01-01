export module net.udp_runtime.inbound_setup;
import std;
import config;
import dns.tls_query;
import dns.https_query;
import dns.quic_query;
import relay;
export import net.udp_runtime.listener;

export namespace relay::detail {
    struct UdpDnsConfig {
        net::udp_flow::detail::UdpDnsRouting routing;
        net::udp_flow::detail::UdpResolveOptions options;
    };
    // The listener validates the copied routing before opening any socket.
    inline auto udp_dns_config(DnsRouting const& source) -> std::expected<UdpDnsConfig,std::error_code> {
        UdpDnsConfig result;
        using dns::detail::AddressStrategy;
        switch (source.strategy) {
        case DnsStrategy::automatic:
        case DnsStrategy::prefer_ipv4: result.options.strategy=AddressStrategy::prefer_ipv4; break;
        case DnsStrategy::prefer_ipv6: result.options.strategy=AddressStrategy::prefer_ipv6; break;
        case DnsStrategy::ipv4_only: result.options.strategy=AddressStrategy::ipv4_only; break;
        case DnsStrategy::ipv6_only: result.options.strategy=AddressStrategy::ipv6_only; break;
        default: return std::unexpected(std::make_error_code(std::errc::invalid_argument));
        }
        result.options.disable_cache=source.disable_cache; result.options.edns=source.edns;
        result.routing.fallback=source.final;
        result.routing.servers.reserve(source.servers.size());
        for (auto const& server:source.servers) {
            net::udp_flow::detail::udp_io::endpoint endpoint;
            if (server.ipv6) endpoint={net::udp_flow::detail::udp_io::ipv6_address(server.address),server.port};
            else {
                net::udp_flow::detail::udp_io::ipv4_address::bytes_type bytes{};
                std::copy_n(server.address.begin(),4,bytes.begin());
                endpoint={net::udp_flow::detail::udp_io::ipv4_address(bytes),server.port};
            }
            // System resolution ignores transport settings in the TCP path too.
            result.routing.servers.push_back({endpoint,server.port!=0 && server.tcp,server.host,server.resolver,server.protection});
        }
        result.routing.rules.reserve(source.rules.size());
        for (auto const& rule:source.rules) result.routing.rules.push_back(rule);
        return result;
    }
}

export namespace relay::udp_runtime {
    namespace udp_io=net::udp_flow::detail::udp_io;
    namespace udp_capy=net::udp_flow::detail::udp_capy;
    auto udp_dns_config(config::Config const& config) -> relay::DnsRouting {
        relay::DnsRouting result;
        if (config.dns) {
            auto const& dns=*config.dns; result.final=dns.final; result.disable_cache=dns.disable_cache; result.edns=dns.edns;
            result.optimistic_cache_seconds=dns.optimistic_cache_seconds;
            switch (dns.strategy) {
            case config::DnsStrategy::automatic: break;
            case config::DnsStrategy::prefer_ipv4: result.strategy=relay::DnsStrategy::prefer_ipv4; break;
            case config::DnsStrategy::prefer_ipv6: result.strategy=relay::DnsStrategy::prefer_ipv6; break;
            case config::DnsStrategy::ipv4_only: result.strategy=relay::DnsStrategy::ipv4_only; break;
            case config::DnsStrategy::ipv6_only: result.strategy=relay::DnsStrategy::ipv6_only; break;
            }
            for (auto const& server:dns.servers) {
                relay::DnsServer entry;
                if (server.upstream) { auto const& up=*server.upstream;
                    entry={up.address,up.ipv6,up.port,up.tcp,up.host,up.resolver}; }
                result.servers.push_back(std::move(entry));
            }
            result.rules.reserve(dns.rules.size());
            for (auto const& rule:dns.rules) result.rules.push_back(rule);
        } else result.servers.push_back({});
        return result;
    }

    // A fresh cache for each start prevents DNS views crossing reloads.
    class DefaultCacheSetup {
        std::optional<dns::AddressCache> cache_;
    public:
        using Lookup=net::udp_flow::detail::UdpDefaultLookup;
        [[nodiscard]] auto active() const noexcept -> bool { return cache_.has_value(); }
        [[nodiscard]] auto start(udp_io::io_context&,DnsRouting const&) -> std::error_code {
            cache_.emplace(256); return {};
        }
        [[nodiscard]] auto cache() noexcept -> Lookup::Cache& { return *cache_; }
        [[nodiscard]] auto reader() noexcept -> Lookup::Reader* { return nullptr; }
        [[nodiscard]] auto extra() noexcept -> Lookup::Extra { return {}; }
        auto stop_begin() noexcept -> void {}
        [[nodiscard]] auto drained() const noexcept -> bool {return true;}
        auto stop_end() noexcept -> void { cache_.reset(); }
    };

    [[nodiscard]] inline auto make_udp_listen_endpoint(std::uint16_t port, bool ipv6,
        std::optional<std::array<std::uint8_t, 16>> const& address) -> std::expected<udp_io::endpoint, std::string> {
        if (!port) return std::unexpected("invalid UDP listener port");
        if (!address)
            return ipv6 ? udp_io::endpoint(udp_io::ipv6_address::loopback(), port)
                        : udp_io::endpoint(udp_io::ipv4_address::loopback(), port);
        if (ipv6) return udp_io::endpoint(udp_io::ipv6_address(*address), port);
        if (std::ranges::any_of(std::span(*address).subspan(4), [](auto byte) { return byte != 0; }))
            return std::unexpected("invalid IPv4 UDP listener address");
        udp_io::ipv4_address::bytes_type bytes{};
        std::copy_n(address->begin(), bytes.size(), bytes.begin());
        return udp_io::endpoint(udp_io::ipv4_address(bytes), port);
    }

    // Drain a context until all_drained() holds, retrying recoverable scheduler
    // exceptions (e.g., Windows IOCP system_error or borrowed-context handler
    // throws) while bounding both consecutive errors and non-throwing zero-progress stalls.
    template<class Context, class Pred>
    inline auto drain_udp_stop_context(Context& context, bool owned, Pred&& all_drained,
        std::size_t max_consecutive_errors = 64, std::size_t max_zero_progress = 64,
        std::optional<std::chrono::steady_clock::time_point> deadline_override = {}) noexcept -> bool {
        using Clock = std::chrono::steady_clock;
        constexpr auto kStep = std::chrono::milliseconds(5);
        auto const deadline = deadline_override.value_or(
            Clock::now() + kStep * std::max<std::size_t>(1, max_zero_progress));
        std::size_t consecutive_errors = 0, zero_progress = 0;
        auto backoff = [&]() noexcept {
            if (++consecutive_errors >= max_consecutive_errors) return false;
            std::this_thread::yield(); return true;
        };
        while (!all_drained()) {
            if (Clock::now() >= deadline) return false;
            if (owned) {
                try {
                    context.restart();
                    auto const now = Clock::now();
                    if (now >= deadline) return all_drained();
                    auto const rem = std::chrono::ceil<std::chrono::milliseconds>(deadline - now);
                    if (context.run_for(std::min(kStep, rem))) { consecutive_errors = 0; zero_progress = 0; }
                    else if (!all_drained() && (++zero_progress >= max_zero_progress || Clock::now() >= deadline)) return false;
                } catch (...) { if (!backoff()) return false; }
            } else {
                std::size_t polled = 0; bool threw = false;
                try { context.restart(); } catch (...) { if (!backoff()) return false; continue; }
                auto const poll_until = std::min(deadline, Clock::now() + kStep);
                while (!all_drained() && polled < 64 && Clock::now() < poll_until) {
                    try {
                        if (!context.poll_one()) break;
                        ++polled; consecutive_errors = 0; zero_progress = 0;
                    } catch (...) {
                        threw = true;
                        if (++consecutive_errors >= max_consecutive_errors) return false;
                        try { context.restart(); } catch (...) {}
                    }
                }
                if (!all_drained() && polled == 0) {
                    if (threw) { std::this_thread::yield(); continue; }
                    try {
                        auto const wait_until = std::min(deadline, Clock::now() + kStep);
                        if (wait_until <= Clock::now()) return all_drained();
                        if (context.run_one_until(wait_until)) { consecutive_errors = 0; zero_progress = 0; }
                        else if (!all_drained() && (++zero_progress >= max_zero_progress || Clock::now() >= deadline)) return false;
                    } catch (...) { if (!backoff()) return false; }
                }
            }
        }
        return true;
    }
}
