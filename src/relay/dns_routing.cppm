export module relay.dns_routing;
import std;
import functional;
import dns.corosio_query;
import dns.corosio_resolver;
import dns.local_config;
import rules;
export import dns.policy;

export namespace relay {
    using DnsExchangeFailureCallback = functional::copyable_function<void(
        std::string_view, std::uint16_t, std::size_t, dns::detail::ResolveError) const>;

    struct DnsServer {
        std::array<std::uint8_t,16> address{};
        bool ipv6=false;
        std::uint16_t port=0;
        bool tcp=false;
        std::string host;
        std::optional<std::size_t> resolver;
        std::shared_ptr<dns::detail::ProtectedQuery const> protection{};
        bool proxy_detour=false;
        bool synthetic_placeholder=false;
        std::string name{};
        std::vector<std::string> search_domains{};
    };
    struct ActiveDnsServerAddress {
        std::string server{};
        rules::ProgramAddress address{};
    };
    struct ActiveDnsSearchDomain {
        std::string server{};
        std::string domain{};
    };
    struct ActiveDnsContextSnapshot {
        std::vector<ActiveDnsServerAddress> server_addresses{};
        std::vector<ActiveDnsSearchDomain> search_domains{};
    };
    using ActiveDnsContextProvider = functional::copyable_function<
        std::shared_ptr<ActiveDnsContextSnapshot const>() const>;

    using DnsRule=policy::DnsRule;
    enum class DnsStrategy { automatic, prefer_ipv4, prefer_ipv6, ipv4_only, ipv6_only };
    struct StackDnsContextScratch;

    struct DnsFakeIpUpstream {
        std::size_t upstream = 0;
        std::uint32_t first = 0;
        std::uint32_t ttl_seconds = 60;
        bool ipv6 = false;
    };

    struct DnsRouting {
        std::vector<DnsServer> servers;
        std::vector<DnsRule> rules;
        std::size_t final=0;
        DnsStrategy strategy=DnsStrategy::automatic;
        bool disable_cache=false;
        bool edns=false;
        std::uint32_t optimistic_cache_seconds=0;
        std::optional<std::size_t> cache_capacity;
        std::optional<std::size_t> cache_max_bytes;
        std::optional<DnsFakeIpUpstream> fakeip;
        std::vector<std::size_t> view_finals;
        DnsExchangeFailureCallback on_exchange_failure{};
        std::vector<ActiveDnsServerAddress> active_server_addresses{};
        std::vector<ActiveDnsSearchDomain> active_search_domains{};
        ActiveDnsContextProvider active_dns_context{};
        [[nodiscard]] auto resolver_count() const noexcept -> std::size_t { return servers.size()+view_finals.size(); }
        auto populate_program_input(rules::RouteProgram const& program, rules::ProgramInput& input,
                                    StackDnsContextScratch& scratch, dns::LocalConfig const* local = nullptr) const noexcept -> void;
        auto populate_match_input(rules::RouteProgram const& program, rules::MatchInput& input,
                                  StackDnsContextScratch& scratch, dns::LocalConfig const* local = nullptr) const noexcept -> void;
    };

    // Stack-resident zero-allocation scratch for populating active DNS server addresses
    // and search domains into DnsContext / MatchInput / ProgramInput on the hot path.
    struct StackDnsContextScratch {
        static constexpr std::size_t capacity = 64;
        std::array<rules::DnsServerAddress, capacity> server_addrs{};
        std::array<rules::DnsSearchDomain, capacity> search_doms{};
        std::size_t server_count = 0;
        std::size_t search_count = 0;
        std::shared_ptr<ActiveDnsContextSnapshot const> dynamic_snapshot{};

        auto push_server(std::string_view server, rules::ProgramAddress const& addr) noexcept -> void {
            if (server_count >= capacity || (addr.size != 4 && addr.size != 16)) return;
            server_addrs[server_count++] = rules::DnsServerAddress{server, addr};
        }
        auto push_search(std::string_view server, std::string_view domain) noexcept -> void {
            if (search_count >= capacity || domain.empty()) return;
            search_doms[search_count++] = rules::DnsSearchDomain{server, domain};
        }
        auto populate(policy::DnsContext& input, DnsRouting const& routing,
                      dns::LocalConfig const* local = nullptr) noexcept -> void {
            bool const need_addrs = !input.dns_server_addresses;
            bool const need_search = !input.dns_search_domains;
            if (!need_addrs && !need_search) return;
            if (routing.active_dns_context && !dynamic_snapshot) {
                try { dynamic_snapshot = routing.active_dns_context(); } catch (...) {}
            }
            if (need_addrs) {
                server_count = 0;
                for (auto const& srv : routing.servers) {
                    if (srv.synthetic_placeholder || !srv.port || !srv.host.empty()) continue;
                    rules::ProgramAddress pa{};
                    pa.size = srv.ipv6 ? std::uint8_t{16} : std::uint8_t{4};
                    std::copy_n(srv.address.begin(), pa.size, pa.bytes.begin());
                    push_server(srv.name, pa);
                }
                for (auto const& item : routing.active_server_addresses)
                    push_server(item.server, item.address);
                if (dynamic_snapshot) {
                    for (auto const& item : dynamic_snapshot->server_addresses)
                        push_server(item.server, item.address);
                }
                if (local) {
                    for (auto const& ls : local->servers) {
                        rules::ProgramAddress pa{};
                        pa.size = ls.ipv6 ? std::uint8_t{16} : std::uint8_t{4};
                        std::copy_n(ls.address.begin(), pa.size, pa.bytes.begin());
                        push_server({}, pa);
                    }
                }
                input.dns_server_addresses = std::span(server_addrs).first(server_count);
            }
            if (need_search) {
                search_count = 0;
                for (auto const& srv : routing.servers)
                    for (auto const& dom : srv.search_domains) push_search(srv.name, dom);
                for (auto const& item : routing.active_search_domains)
                    push_search(item.server, item.domain);
                if (dynamic_snapshot) {
                    for (auto const& item : dynamic_snapshot->search_domains)
                        push_search(item.server, item.domain);
                }
                if (local) {
                    for (auto const& dom : local->search) push_search({}, dom);
                }
                input.dns_search_domains = std::span(search_doms).first(search_count);
            }
        }
        auto populate_route(rules::MatchInput& input, DnsRouting const& routing,
                            dns::LocalConfig const* local = nullptr) noexcept -> void {
            policy::DnsContext tmp{};
            tmp.dns_server_addresses = input.dns_server_addresses;
            tmp.dns_search_domains = input.dns_search_domains;
            populate(tmp, routing, local);
            input.dns_server_addresses = tmp.dns_server_addresses;
            input.dns_search_domains = tmp.dns_search_domains;
        }
        auto populate_program(rules::ProgramInput& input, DnsRouting const& routing,
                              dns::LocalConfig const* local = nullptr) noexcept -> void {
            policy::DnsContext tmp{};
            tmp.dns_server_addresses = input.dns_server_addresses;
            tmp.dns_search_domains = input.dns_search_domains;
            populate(tmp, routing, local);
            input.dns_server_addresses = tmp.dns_server_addresses;
            input.dns_search_domains = tmp.dns_search_domains;
        }
        auto populate_program_if_needed(rules::RouteProgram const& program, rules::ProgramInput& input,
                                        DnsRouting const* routing, dns::LocalConfig const* local = nullptr) noexcept -> void {
            if (!program.uses_dns_context()) return;
            if (routing) { populate_program(input, *routing, local); return; }
            if (local) { DnsRouting empty{}; populate_program(input, empty, local); }
        }
        auto populate_route_if_needed(rules::RouteProgram const& program, rules::MatchInput& input,
                                      DnsRouting const* routing, dns::LocalConfig const* local = nullptr) noexcept -> void {
            if (!program.uses_dns_context()) return;
            if (routing) { populate_route(input, *routing, local); return; }
            if (local) { DnsRouting empty{}; populate_route(input, empty, local); }
        }
    };

    inline auto DnsRouting::populate_program_input(rules::RouteProgram const& program, rules::ProgramInput& input,
        StackDnsContextScratch& scratch, dns::LocalConfig const* local) const noexcept -> void {
        scratch.populate_program_if_needed(program, input, this, local);
    }

    inline auto DnsRouting::populate_match_input(rules::RouteProgram const& program, rules::MatchInput& input,
        StackDnsContextScratch& scratch, dns::LocalConfig const* local) const noexcept -> void {
        scratch.populate_route_if_needed(program, input, this, local);
    }

    namespace dns_outbounds_selector_detail {
        struct Active {
            void const* outbounds = nullptr;
            bool require_exact = false;
        };
        inline auto current() noexcept -> Active& {
            thread_local Active state{};
            return state;
        }
    }

    class ScopedDnsOutboundsSelector {
        dns_outbounds_selector_detail::Active prev_;
    public:
        explicit ScopedDnsOutboundsSelector(void const* outbounds, bool require_exact = true) noexcept
            : prev_(dns_outbounds_selector_detail::current()) {
            dns_outbounds_selector_detail::current() = {outbounds, require_exact};
        }
        ~ScopedDnsOutboundsSelector() { dns_outbounds_selector_detail::current() = prev_; }
        ScopedDnsOutboundsSelector(ScopedDnsOutboundsSelector const&) = delete;
        auto operator=(ScopedDnsOutboundsSelector const&) -> ScopedDnsOutboundsSelector& = delete;
    };

    [[nodiscard]] inline auto active_dns_outbounds_selector() noexcept -> std::pair<void const*, bool> {
        auto const& cur = dns_outbounds_selector_detail::current();
        return {cur.outbounds, cur.require_exact};
    }

    namespace dns_failure_hook_detail {
        struct State {
            std::mutex mutex;
            void const* owner = nullptr;
            DnsExchangeFailureCallback callback{};
        };
        inline auto state() -> State& {
            static State s;
            return s;
        }
    }

    inline auto set_dns_exchange_failure_hook(void const* owner, DnsExchangeFailureCallback cb) noexcept -> void {
        try {
            auto& s = dns_failure_hook_detail::state();
            std::lock_guard lk(s.mutex);
            if (!s.owner || s.owner == owner) { s.owner = owner; s.callback = std::move(cb); }
        } catch (...) {}
    }

    inline auto clear_dns_exchange_failure_hook(void const* owner) noexcept -> void {
        try {
            auto& s = dns_failure_hook_detail::state();
            std::lock_guard lk(s.mutex);
            if (s.owner == owner) { s.owner = nullptr; s.callback = {}; }
        } catch (...) {}
    }

    inline auto notify_dns_exchange_failure(DnsRouting const* routing, std::string_view name,
        std::uint16_t qtype, std::size_t server_index, dns::detail::ResolveError error) noexcept -> void {
        using E = dns::detail::ResolveError;
        if (error == E::canceled || error == E::policy_rejected || error == E::policy_dropped ||
            error == E::no_data || error == E::name_not_found) return;
        try {
            if (routing && routing->on_exchange_failure) {
                routing->on_exchange_failure(name, qtype, server_index, error);
                return;
            }
            auto& s = dns_failure_hook_detail::state();
            std::lock_guard lk(s.mutex);
            if (s.callback) s.callback(name, qtype, server_index, error);
        } catch (...) {}
    }
}
