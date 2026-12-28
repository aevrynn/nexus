export module relay.dns_routing;
import std;
import functional;
import containers.inplace_vector;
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
                                    StackDnsContextScratch& scratch, dns::LocalConfig const* local = nullptr) const -> void;
        auto populate_match_input(rules::RouteProgram const& program, rules::MatchInput& input,
                                  StackDnsContextScratch& scratch, dns::LocalConfig const* local = nullptr) const -> void;
    };

    // The input borrows the views until the next fill of that field or destruction.
    // The caller retains the routing and local snapshots. Keep the dynamic snapshot
    // here so its strings live across suspension and partial fills use one version.
    struct StackDnsContextScratch {
    private:
        static constexpr std::size_t inline_capacity = 64;
        template<class T>
        class Views {
            containers::inplace_vector<T, inline_capacity> local_;
            std::vector<T> spill_;
        public:
            auto clear() noexcept -> void {
                local_.clear();
                spill_.clear();
            }
            auto push(T value) -> void {
                if (local_.size() < inline_capacity) {
                    local_.push_back(value);
                    return;
                }
                // Consumers borrow one contiguous span, even on overflow.
                if (spill_.empty()) {
                    spill_.reserve(inline_capacity * 2);
                    spill_.insert(spill_.end(), local_.begin(), local_.end());
                }
                spill_.push_back(value);
            }
            [[nodiscard]] auto view() const noexcept -> std::span<T const> {
                if (!spill_.empty()) return spill_;
                return {local_.data(), local_.size()};
            }
        };
        Views<rules::DnsServerAddress> addresses_;
        Views<rules::DnsSearchDomain> domains_;
        std::shared_ptr<ActiveDnsContextSnapshot const> dynamic_snapshot_;

        auto collect(std::optional<std::span<rules::DnsServerAddress const>>& addresses,
                     std::optional<std::span<rules::DnsSearchDomain const>>& domains,
                     DnsRouting const* routing, dns::LocalConfig const* local) -> void {
            if (addresses && domains) return;
            if (routing && routing->active_dns_context && !dynamic_snapshot_) {
                try { dynamic_snapshot_ = routing->active_dns_context(); } catch (...) {}
            }
            if (!addresses) {
                addresses_.clear();
                auto server = [&](std::string_view name, auto const& srv) {
                    rules::ProgramAddress address;
                    address.size = srv.ipv6 ? 16 : 4;
                    std::copy_n(srv.address.begin(), address.size, address.bytes.begin());
                    addresses_.push({name, address});
                };
                auto active = [&](auto const& items) {
                    for (auto const& item : items)
                        if (item.address.size == 4 || item.address.size == 16)
                            addresses_.push({item.server, item.address});
                };
                if (routing) {
                    for (auto const& srv : routing->servers)
                        if (!srv.synthetic_placeholder && srv.port && srv.host.empty()) server(srv.name, srv);
                    active(routing->active_server_addresses);
                    if (dynamic_snapshot_) active(dynamic_snapshot_->server_addresses);
                }
                if (local) for (auto const& srv : local->servers) server({}, srv);
                addresses = addresses_.view();
            }
            if (!domains) {
                domains_.clear();
                auto search = [&](std::string_view server, std::string_view domain) {
                    if (!domain.empty()) domains_.push({server, domain});
                };
                if (routing) {
                    for (auto const& srv : routing->servers)
                        for (auto const& dom : srv.search_domains) search(srv.name, dom);
                    for (auto const& item : routing->active_search_domains) search(item.server, item.domain);
                    if (dynamic_snapshot_)
                        for (auto const& item : dynamic_snapshot_->search_domains) search(item.server, item.domain);
                }
                if (local) for (auto const& dom : local->search) search({}, dom);
                domains = domains_.view();
            }
        }
    public:
        // User-provided so optional::emplace() leaves the inline storage untouched.
        StackDnsContextScratch() noexcept {}
        StackDnsContextScratch(StackDnsContextScratch const&) = delete;
        auto operator=(StackDnsContextScratch const&) -> StackDnsContextScratch& = delete;

        auto populate(policy::DnsContext& input, DnsRouting const& routing,
                      dns::LocalConfig const* local = nullptr) -> void {
            collect(input.dns_server_addresses, input.dns_search_domains, &routing, local);
        }
        auto populate_route(rules::MatchInput& input, DnsRouting const& routing,
                            dns::LocalConfig const* local = nullptr) -> void {
            collect(input.dns_server_addresses, input.dns_search_domains, &routing, local);
        }
        auto populate_program(rules::ProgramInput& input, DnsRouting const& routing,
                              dns::LocalConfig const* local = nullptr) -> void {
            collect(input.dns_server_addresses, input.dns_search_domains, &routing, local);
        }
        auto populate_program_if_needed(rules::RouteProgram const& program, rules::ProgramInput& input,
                                        DnsRouting const* routing, dns::LocalConfig const* local = nullptr) -> void {
            if (program.uses_dns_context() && (routing || local))
                collect(input.dns_server_addresses, input.dns_search_domains, routing, local);
        }
        auto populate_route_if_needed(rules::RouteProgram const& program, rules::MatchInput& input,
                                      DnsRouting const* routing, dns::LocalConfig const* local = nullptr) -> void {
            if (program.uses_dns_context() && (routing || local))
                collect(input.dns_server_addresses, input.dns_search_domains, routing, local);
        }
    };

    inline auto DnsRouting::populate_program_input(rules::RouteProgram const& program, rules::ProgramInput& input,
        StackDnsContextScratch& scratch, dns::LocalConfig const* local) const -> void {
        scratch.populate_program_if_needed(program, input, this, local);
    }

    inline auto DnsRouting::populate_match_input(rules::RouteProgram const& program, rules::MatchInput& input,
        StackDnsContextScratch& scratch, dns::LocalConfig const* local) const -> void {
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
