export module cli.dns_message_runtime;
import std;
import cli.dns_cache_unified;
import cli.dns_fakeip_backend;
import cli.dns_live_query;
import cli.dns_transports;
import config;
import corosio;
import dns.corosio_query;
import dns.local_config;
import dns.message_cache;
import dns.message_program;
import dns.message_tcp_listener;
import dns.message_udp_listener;
import dns.reverse;
import dns.tls_query;
import functional;
import logging.cli;
import relay;
import utility;

export namespace cli {
    class DnsMessageRuntime {
        struct Program {
            config::DnsRouting routing;
            dns::MessageLocalSource local{dns::system_local_snapshots()};
#ifdef NEXUS_ENABLE_FAKEIP
            std::shared_ptr<dns::FakeIpShared> fakeip;
            std::optional<dns::FakeIpPublisher> publisher;
#endif
            std::vector<dns::MessageUpstream> upstreams;
            std::shared_ptr<dns::MessageCache> cache;
            std::shared_ptr<dns::ReverseCache> reverse_cache;
            std::optional<UnifiedDnsCache> unified_cache;
            bool restored = false, proxy_routes = false;
            std::optional<std::uint64_t> observed_view;
            dns::MessageRuleSource rules;
            dns::MessageUpstreamSnapshot resolver{};
            std::vector<EndpointDnsBindingKey> endpoint_bindings;
            std::uint64_t config_generation = 0;
            mutable std::mutex dns_ctx_mu;
            utility::atomic_shared_ptr<dns::MessageActiveDnsContext const> published_dns_ctx{};
            std::atomic<std::uint64_t> published_dns_epoch{std::numeric_limits<std::uint64_t>::max()};
            EndpointDnsMetadataSubscription dns_ctx_sub{};

            Program(config::DnsRouting const& config, dns::MessageRuleSource source);
            auto build_dns_ctx() const -> std::shared_ptr<dns::MessageActiveDnsContext const>;
            auto refresh_dns_ctx() noexcept -> void;
#ifdef NEXUS_ENABLE_FAKEIP
            auto initialize_fakeip(config::DnsFakeIp const& spec, logging::Runtime const* logs) -> std::expected<void, std::string>;
            auto configure_fakeip(config::DnsFakeIp const& spec, Program const* previous, logging::Runtime const* logs) -> std::expected<void, std::string>;
#endif
        };

        struct ResolverView {
            std::shared_ptr<Program> program;
            std::shared_ptr<dns::detail::TransportSnapshot const> transports;
            std::vector<dns::MessageUpstream> upstreams;
            dns::MessageUpstreamSnapshot state;

            ResolverView(std::shared_ptr<Program> owner, std::shared_ptr<dns::detail::TransportSnapshot const> selection)
                : program(std::move(owner)), transports(std::move(selection)), upstreams(program->upstreams),
                  state(program->resolver) {
                for (std::size_t i = 0; i < upstreams.size(); ++i) upstreams[i].protection = transports->queries[i];
                state.upstreams = upstreams;
            }
        };

        struct PendingLiveQuery {
            std::string name;
            std::uint16_t qtype = 1;
            std::string server;
            std::uint32_t timeout_ms = 5000;
            LiveDnsCompletion finish;
        };

        struct ActiveServer {
            logging::Runtime const& logs;
            mutable std::shared_ptr<ResolverView const> resolver_view;
            std::optional<corosio::io_context> context;
            std::unique_ptr<relay::Server> routes;
            dns::TlsQueryMaintenance dns_tls_maintenance;
            std::shared_ptr<Program> program;
            bool admitted = false, polling = false, paused = false, stopping = false, draining = false;
            std::unique_ptr<dns::MessageTcpListener> tcp;
            std::unique_ptr<dns::MessageUdpListener> udp;
            std::thread worker;
            std::mutex worker_mutex, live_query_mu;
            std::condition_variable worker_changed;
            std::atomic<bool> healthy{true}, drained{false};
            std::atomic<std::uint8_t> reclaim_requested{0};
            std::shared_ptr<LiveDnsHookGate> live_hook_gate;
            std::deque<PendingLiveQuery> live_queries;
            AsyncDnsCheckpointer checkpointer;

            ActiveServer(logging::Runtime const& log_rt, std::shared_ptr<Program> prog,
                         std::unique_ptr<relay::Server> route_srv, bool admit_now) noexcept
                : logs(log_rt), routes(std::move(route_srv)), program(std::move(prog)), admitted(admit_now) {}
            ~ActiveServer() { stop(); }

            auto executor() noexcept -> corosio::io_context& { return routes ? routes->executor_context() : *context; }
            auto drive() noexcept -> void;
            auto synchronize(functional::function_ref<void()> action) -> void;
            auto snapshot() const -> dns::MessageRuleSnapshot;
            auto start() -> std::expected<void, std::string>;
            auto admit() noexcept -> void;
            auto replace_program(std::shared_ptr<Program> candidate) noexcept -> void;
            auto save_checkpoint() noexcept -> void;
            auto checkpoint() noexcept -> void;
            auto begin_drain() noexcept -> void;
            auto reclaim_memory(bool hard) noexcept -> void;
            auto drain_live_queries(corosio::io_context& io) -> void;
            auto clear_live_cache(bool network_reset = false) noexcept -> void;
            auto reset_network() noexcept -> void;
            auto register_live_hooks() -> void;
            auto stop() noexcept -> void;
        };

        logging::Runtime const* logs_ = nullptr;
        void const* hook_owner_ = nullptr;
        std::shared_ptr<Program> staged_program_;
        std::unique_ptr<relay::Server> staged_routes_;
        std::unique_ptr<ActiveServer> active_;

        [[nodiscard]] auto current_program() const noexcept -> std::shared_ptr<Program> const& {
            return active_ ? active_->program : staged_program_;
        }
        [[nodiscard]] auto current_routes() const noexcept -> relay::Server const* {
            return active_ ? active_->routes.get() : staged_routes_.get();
        }
    public:
        explicit DnsMessageRuntime(logging::Runtime const& logs);
        ~DnsMessageRuntime();
        DnsMessageRuntime(DnsMessageRuntime const&) = delete;
        auto operator=(DnsMessageRuntime const&) -> DnsMessageRuntime& = delete;
        auto prepare(config::Config const&, std::span<DnsProtection const>, dns::MessageRuleSource = {},
            DnsMessageRuntime const* previous = nullptr, std::shared_ptr<dns::ReverseCache> reverse = {},
            relay::SharedOutboundsHandle shared_outbounds = {}, std::uint64_t config_generation = 0) -> std::expected<void, std::string>;
        [[nodiscard]] auto shared_outbounds_handle() const noexcept -> relay::SharedOutboundsHandle {
            auto const* r = current_routes();
            return r ? r->shared_outbounds_handle() : relay::SharedOutboundsHandle{};
        }
#ifdef NEXUS_ENABLE_FAKEIP
        auto fakeip() const -> std::shared_ptr<dns::FakeIpShared> {
            auto const& p = current_program();
            return p ? p->fakeip : nullptr;
        }
#endif
        auto start(bool admit = true) -> std::expected<void, std::string>;
        auto admit() noexcept -> void { if (active_) active_->admit(); }
        // Lifecycle operations are serialized by the host control thread.
        auto same_binding(DnsMessageRuntime const&) const noexcept -> bool;
        auto replace_program(DnsMessageRuntime& candidate) noexcept -> void {
            if (active_) active_->replace_program(std::move(candidate.staged_program_));
            else staged_program_ = std::move(candidate.staged_program_);
        }
        auto swap(DnsMessageRuntime& other) noexcept -> void {
            std::swap(logs_, other.logs_);
            std::swap(hook_owner_, other.hook_owner_);
            staged_program_.swap(other.staged_program_);
            staged_routes_.swap(other.staged_routes_);
            active_.swap(other.active_);
        }
        auto has_listeners() const noexcept -> bool { return active_ && active_->tcp != nullptr; }
        auto healthy() const noexcept -> bool { return !active_ || active_->healthy.load(std::memory_order_acquire); }
        auto begin_drain() noexcept -> void { if (active_) active_->begin_drain(); }
        auto drained() noexcept -> bool {
            return !active_ || !active_->tcp || active_->drained.load(std::memory_order_acquire);
        }
        auto checkpoint() noexcept -> void;
        auto clear_live_cache() noexcept -> void;
        auto reset_network() noexcept -> void;
        auto retire_idle_detours(std::span<std::size_t const> outbounds) noexcept -> void;
        [[nodiscard]] auto active_dns_context() const -> ActiveDnsContextSnapshot;
        auto reclaim_memory(bool hard) noexcept -> void;
        auto stop() noexcept -> void;
    };
}
