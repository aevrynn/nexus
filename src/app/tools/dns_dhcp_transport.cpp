module cli.dns_transports;
import std;
import capy;
import corosio;
import coro.async_scheduler;
import config;
import dns.corosio_query;
import dns.dhcp_upstream;
import dns.input_budget;
import dns.message;
import platform.ip_address;
import platform.socket_options;

namespace cli {
    namespace {
        auto build_dhcp_socket_binding(std::string_view interface_name,
            platform::SocketBinding const* fallback) -> std::expected<platform::SocketBinding, std::string> {
            platform::SocketBinding binding = fallback ? *fallback : platform::SocketBinding{};
            if (!interface_name.empty()) {
                if (interface_name.size() >= binding.bind_interface.size())
                    return std::unexpected("invalid DHCP interface name");
                binding.bind_interface.fill('\0');
                std::ranges::copy(interface_name, binding.bind_interface.begin());
                binding.interface_index = 0;
                binding.network.reset();
                binding.auto_detect_interface = false;
            }
            if (!binding.valid()) return std::unexpected("invalid DHCP socket binding");
            return binding;
        }

        struct DhcpServerCache : std::enable_shared_from_this<DhcpServerCache> {
            std::string interface_name;
            std::mutex mutex;
            std::vector<corosio::endpoint> endpoints;
            dns::DhcpRetentionState retention{};
            bool force_refresh = false;
            std::uint64_t reset_hook_id = 0;
            coro::AsyncLoop loop;

            explicit DhcpServerCache(std::string iface) : interface_name(std::move(iface)) {
                refresh();
                loop.start([this, initial = true](std::stop_token) mutable -> std::optional<coro::SchedulerClock::time_point> {
                    bool forced = false;
                    {
                        std::lock_guard lk(mutex);
                        forced = std::exchange(force_refresh, false);
                    }
                    if (initial && !forced) {
                        initial = false;
                        return coro::SchedulerClock::now() + std::chrono::seconds(30);
                    }
                    initial = false;
                    refresh();
                    return coro::SchedulerClock::now() + std::chrono::seconds(30);
                });
            }
            ~DhcpServerCache() {
                dhcp_reset_detail::unregister_callback(reset_hook_id);
                loop.stop();
            }
            auto register_reset_hook() -> void {
                std::weak_ptr<DhcpServerCache> weak = weak_from_this();
                reset_hook_id = dhcp_reset_detail::register_callback([weak]() {
                    if (auto self = weak.lock()) self->reset_network();
                });
            }
            auto reset_network() noexcept -> void {
                {
                    std::lock_guard lk(mutex);
                    retention.active.clear();
                    retention.stamp_deadlines.clear();
                    retention.stamp_order.clear();
                    endpoints.clear();
                    force_refresh = true;
                }
                loop.notify();
            }
            auto rebuild_endpoints_locked() -> void {
                endpoints.clear();
                endpoints.reserve(retention.active.size());
                for (auto const& item : retention.active) {
                    if (auto ep = resolve_dhcp_endpoint(item.server.address, item.server.scope, interface_name, 53))
                        endpoints.push_back(*ep);
                }
            }
            auto refresh() -> void {
                bool authoritative_empty = false, partial_failure = false;
                auto found = dns::discover_dhcp_dns_servers({}, interface_name, &authoritative_empty, &partial_failure);
                std::vector<dns::DhcpServerEntry> valid;
                valid.reserve(found.size());
                for (auto const& e : found) {
                    if (resolve_dhcp_endpoint(e.address, e.scope, interface_name, 53).has_value())
                        valid.push_back(e);
                }
                auto const now = std::chrono::steady_clock::now();
                std::lock_guard lk(mutex);
                dns::reconcile_dhcp_retention(retention, valid, now,
                    !partial_failure && (authoritative_empty || (!found.empty() && valid.empty())), partial_failure);
                rebuild_endpoints_locked();
            }
            auto snapshot() -> std::vector<corosio::endpoint> {
                auto const now = std::chrono::steady_clock::now();
                std::lock_guard lk(mutex);
                auto const before = retention.active.size();
                dns::prune_dhcp_retention(retention, now);
                if (retention.active.size() != before) rebuild_endpoints_locked();
                return endpoints;
            }
        };
    }

    auto resolve_dhcp_endpoint(platform::IpAddress const& ip, std::string_view scope,
        std::string_view fallback_iface, std::uint16_t port) noexcept -> std::optional<corosio::endpoint> {
        if (ip.size == 4) {
            corosio::ipv4_address::bytes_type b{};
            std::copy_n(ip.bytes.begin(), 4, b.begin());
            return corosio::endpoint{corosio::ipv4_address(b), port};
        }
        if (ip.size == 16) {
            bool const link_local = dns::is_ipv6_link_local(ip);
            std::string_view zone = !scope.empty() ? scope : (link_local ? fallback_iface : std::string_view{});
            std::uint32_t scope_id = 0;
            if (!zone.empty()) {
                scope_id = dns::resolve_ipv6_scope_id(zone);
                if (scope_id == 0 && link_local) return std::nullopt;
            }
            return corosio::endpoint{corosio::ipv6_address(ip.bytes, scope_id), port};
        }
        return std::nullopt;
    }

    namespace {
        auto query_dhcp_endpoints_bound(corosio::io_context& context, std::span<corosio::endpoint const> endpoints,
            dns::QueryMessage const& query, std::uint16_t id, std::chrono::steady_clock::time_point deadline,
            dns::InputBudget& budget, std::stop_token stop, platform::SocketBinding const* binding)
            -> capy::task<std::expected<dns::Response, dns::detail::UdpError>> {
            using Error = dns::detail::UdpError;
            using Clock = std::chrono::steady_clock;
            if (stop.stop_requested()) co_return std::unexpected(Error::canceled);
            auto now = Clock::now();
            if (now >= deadline) co_return std::unexpected(Error::timeout);
            if (endpoints.empty()) co_return std::unexpected(Error::transport);

            if (endpoints.size() == 1) {
                dns::detail::FallbackQuery transport(context, false, &budget, nullptr, binding);
                std::stop_callback cancel(stop, [&]() noexcept { transport.cancel(); });
                auto res = co_await transport.query_borrowed(endpoints[0], query, deadline, id);
                if (!res && stop.stop_requested()) co_return std::unexpected(Error::canceled);
                co_return res;
            }

            auto const count = std::min<std::size_t>(endpoints.size(), 8);
            auto const remaining_ms = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count();
            auto const stagger = std::chrono::milliseconds(
                std::clamp<std::int64_t>(remaining_ms / static_cast<std::int64_t>(count), 1, 300));

            struct RaceState {
                std::stop_source race_stop;
                capy::async_event progress;
                std::optional<dns::Response> winner;
                Error last_error = Error::transport;
                std::size_t active = 0;
                bool fast_failed = false;
            };
            RaceState state{};
            std::stop_callback forward_stop(stop, [&]() noexcept { state.race_stop.request_stop(); });

            auto probe = [](RaceState& st, corosio::io_context& ctx, corosio::endpoint ep,
                dns::QueryMessage const& q, std::uint16_t qid, Clock::time_point dl,
                dns::InputBudget& b, platform::SocketBinding const* sock_binding) -> capy::task<void> {
                dns::detail::FallbackQuery transport(ctx, false, &b, nullptr, sock_binding);
                std::stop_callback cancel(st.race_stop.get_token(), [&]() noexcept { transport.cancel(); });
                if (!st.race_stop.stop_requested()) {
                    auto res = co_await transport.query_borrowed(ep, q, dl, qid);
                    if (res && !st.winner) {
                        st.winner.emplace(std::move(*res));
                        st.race_stop.request_stop();
                    } else if (!res && !st.race_stop.stop_requested()) {
                        st.last_error = res.error();
                        st.fast_failed = true;
                    }
                }
                --st.active;
                st.progress.set();
            };

            auto wait_progress = [](capy::async_event& ev) -> capy::task<void> {
                (void)co_await ev.wait();
            };

            auto wait_progress_until = [](capy::async_event& ev, Clock::time_point dl) -> capy::task<void> {
                (void)co_await corosio::timeout(ev.wait(), dl);
            };

            for (std::size_t idx = 0; idx < count; ++idx) {
                if (state.winner || state.race_stop.stop_requested() || Clock::now() >= deadline) break;
                state.fast_failed = false;
                ++state.active;
                capy::run_async(context.get_executor(), state.race_stop.get_token(),
                    []() noexcept {},
                    [&](std::exception_ptr) noexcept {
                        --state.active;
                        state.progress.set();
                    })(probe(state, context, endpoints[idx], query, id, deadline, budget, binding));

                if (idx + 1 >= count) break;
                auto const next_launch = std::min(deadline, Clock::now() + stagger);
                while (!state.winner && !state.race_stop.stop_requested() &&
                       !state.fast_failed && state.active > 0 && Clock::now() < next_launch) {
                    state.progress.clear();
                    if (state.winner || state.race_stop.stop_requested() || state.fast_failed || state.active == 0) break;
                    co_await capy::run(state.race_stop.get_token())(
                        wait_progress_until(state.progress, next_launch));
                }
            }

            while (!state.winner && state.active > 0) {
                state.progress.clear();
                if (state.winner || state.active == 0) break;
                if (state.race_stop.stop_requested() || Clock::now() >= deadline) {
                    state.race_stop.request_stop();
                    break;
                }
                co_await capy::run(state.race_stop.get_token())(
                    wait_progress_until(state.progress, deadline));
            }

            state.race_stop.request_stop();
            while (state.active > 0) {
                state.progress.clear();
                if (state.active == 0) break;
                co_await capy::run(std::stop_token{})(wait_progress(state.progress));
            }

            if (state.winner) co_return std::move(*state.winner);
            if (stop.stop_requested()) co_return std::unexpected(Error::canceled);
            if (Clock::now() >= deadline) co_return std::unexpected(Error::timeout);
            co_return std::unexpected(state.last_error);
        }
    }

    auto query_dhcp_endpoints(corosio::io_context& context, std::span<corosio::endpoint const> endpoints,
        dns::QueryMessage const& query, std::uint16_t id, std::chrono::steady_clock::time_point deadline,
        dns::InputBudget& budget, std::stop_token stop)
        -> capy::task<std::expected<dns::Response, dns::detail::UdpError>> {
        co_return co_await query_dhcp_endpoints_bound(context, endpoints, query, id, deadline, budget, stop, nullptr);
    }

    auto prepare_dhcp_dns_transport(config::DnsServer const& server)
        -> std::expected<dns::detail::ProtectedQuery, std::string> {
        auto binding_res = build_dhcp_socket_binding(server.interface_name, dhcp_binding_detail::current_slot());
        if (!binding_res) return std::unexpected(std::move(binding_res.error()));
        auto binding = std::move(*binding_res);
        auto cache = std::make_shared<DhcpServerCache>(server.interface_name);
        cache->register_reset_hook();
        return dns::detail::ProtectedQuery{
            [cache, binding = std::move(binding)](corosio::io_context& context, corosio::endpoint,
                dns::QueryMessage const& query, std::uint16_t id,
                std::chrono::steady_clock::time_point deadline, dns::InputBudget& budget, std::stop_token stop)
                -> capy::task<std::expected<dns::Response, dns::detail::UdpError>> {
                auto discovered = cache->snapshot();
                auto const* effective_binding = binding.configured() ? &binding : nullptr;
                co_return co_await query_dhcp_endpoints_bound(context, discovered, query, id, deadline, budget, stop, effective_binding);
            }
        };
    }
}
