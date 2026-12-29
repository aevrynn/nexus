// Session state, tunnel chaining, and ingress endpoint helper declarations.
export module relay:session_interface;
import std;
import containers.inplace_vector;
import capy;
import corosio;
import proxy.v4;
import relay.request_backend;
import relay.session_quota;
import relay.principal_limits;
import relay.tun_tcp_resets;
import relay.dns_state;
import net.connect_stage;
import net.principal_bytes;
import net.stream_relay;
import net.udp_route;
import net.datagram_frame;
import net.udp_socket;
import dns.corosio_query;
import dns.policy;
import dns.reverse;
import dns.tls_query;
import rules;
import platform.network_state;
import :types;
import :tunnel_facade;
import :route_interface;
import :traffic_interface;
import :relay_pool;
import :shadowsocks_users;

namespace relay {
    export struct DirectWireShaping {
        enum class Stage : std::uint8_t { initial, await_hrr_or_done, await_hrr_ch, done };
        bool tls_record_fragment = false;
        std::uint16_t tls_fragment_min = 0, tls_fragment_max = 0;
        std::uint32_t tls_fragment_fallback_delay_ms = 0;
        std::array<std::uint8_t, 64> tcp_prefix{};
        std::uint8_t tcp_prefix_len = 0;
        Stage stage = Stage::initial;
        [[nodiscard]] auto pending() const noexcept -> bool {
            if (stage == Stage::done) return false;
            return tls_record_fragment || (stage == Stage::initial && tcp_prefix_len > 0);
        }
        [[nodiscard]] auto configured() const noexcept -> bool {
            return stage != Stage::initial || tls_record_fragment || tcp_prefix_len > 0;
        }
    };

    export struct NetworkMetadataSnapshot {
        std::optional<rules::NetworkType> network_type;
        std::optional<bool> network_is_expensive;
        std::optional<bool> network_is_constrained;
        std::string wifi_ssid;
        std::optional<rules::MacAddress> wifi_bssid;
        std::array<std::optional<rules::MacAddress>,2> gateways{};
        auto gateway(std::optional<std::span<std::uint8_t const>> source) const noexcept -> std::optional<rules::MacAddress> {
            if (source) return gateways[source->size()==16];
            if (gateways[0] && gateways[1] && gateways[0]!=gateways[1]) return {};
            return gateways[0] ? gateways[0] : gateways[1];
        }
        std::vector<rules::ProgramAddress> default_interface_addresses;
    };

    // Cold per-session metadata allocated on demand and copy-on-write shared
    // across multiplexed child streams.
    export struct SessionExtras {
        // Non-owning identity for a Host dial. The worker retains its profile.
        void const* originating_plugin = nullptr;
        std::string process_path;
        std::string source_user;
        std::string package_name;
        using ProcessPaths = containers::inplace_vector<std::string, 8>;
        // A single executable stays inline. Only a shared socket with several
        // holders needs the complete list, immutable across child streams.
        std::shared_ptr<ProcessPaths const> process_paths;
        DirectWireShaping direct_shaping;
        bool single_holder = false;
        auto set_process_paths(ProcessPaths&& paths) -> void;
        auto set_process_paths(ProcessPaths const& paths) -> void { set_process_paths(ProcessPaths(paths)); }
        [[nodiscard]] auto primary_path() const noexcept -> std::string_view {
            return process_paths ? process_paths->front() : process_path;
        }
        template<class Input>
        auto fill_process(Input& input) const noexcept -> void {
            if (!input.process_path && !primary_path().empty()) input.process_path = primary_path();
            if (!input.process_paths && process_paths) input.process_paths = std::span<std::string const>(*process_paths);
            if (!input.process_paths && single_holder) input.process_paths = std::span(&process_path, 1);
            if (!input.source_user && !source_user.empty()) input.source_user = source_user;
            if (!input.package_name && !package_name.empty()) input.package_name = package_name;
        }
    };

    // The worker owns these resources until its executor and all sessions have
    // drained. Standalone sessions can run without worker pools or policy.
    struct SessionResources {
        DirectBufferPool direct_buffers;
        SplicePipePool splice_pipe_pool;
        std::optional<SessionQuota> splice_pipes;
        std::size_t splice_max_idle_pipes = SplicePipePool::kMaxIdlePipes;
        std::shared_ptr<PrincipalPolicy const> principals;
        io::endpoint udp_advertise;
        [[nodiscard]] auto worker_splice_limit(std::size_t count) const noexcept -> std::size_t {
            return splice_pipes ? std::clamp<std::size_t>(splice_pipes->limit() / count, 2,
                std::max<std::size_t>(16, splice_max_idle_pipes)) : splice_max_idle_pipes;
        }
    };

    export struct Session {
        using DirectWireShaping = relay::DirectWireShaping;
        // Destroyed last, after sockets and all owners of this session.
        std::optional<SessionQuota::Lease> quota;
        std::optional<SessionQuota::Lease> principal_lease;
        SessionResources* resources = nullptr;
        PrincipalBudget const* principal = nullptr;
        [[nodiscard]] auto admit_principal(std::string_view user, PrincipalResource resource = PrincipalResource::connection) noexcept -> bool;
        [[nodiscard]] auto admit_principal_child(Session const& parent) noexcept -> bool;
        [[nodiscard]] auto meters_principal_bytes() const noexcept -> bool {
            return principal && principal->bytes().metered();
        }
        auto reserve_principal_stream(net::stream_relay::StreamCredit& credit,bool upstream,std::size_t size) {
            return credit.reserve(principal->bytes(),upstream,size,closed);
        }
        [[nodiscard]] auto reserve_principal_datagram(bool upstream, std::size_t size) -> std::optional<PrincipalBytes::Reservation>;
        std::optional<std::uint32_t> source_uid;
        std::optional<std::uint32_t> source_gid;
        std::optional<std::string_view> source_interface;
        platform::network::Monitor const* network_monitor = nullptr;
        std::shared_ptr<SessionExtras> extras;
        std::shared_ptr<NetworkMetadataSnapshot const> network_metadata;
        rules::IngressMetadata ingress;
        [[nodiscard]] auto ensure_mutable_extras() -> SessionExtras& {
            if (!extras) extras = std::make_shared<SessionExtras>();
            else if (extras.use_count() > 1) extras = std::make_shared<SessionExtras>(*extras);
            return *extras;
        }
        [[nodiscard]] auto process_path_view() const noexcept -> std::string_view {
            return extras ? extras->primary_path() : std::string_view{};
        }
        [[nodiscard]] auto direct_shaping_pending() const noexcept -> bool {
            return extras && extras->direct_shaping.pending();
        }
        [[nodiscard]] auto direct_shaping_ptr() const noexcept -> DirectWireShaping const* {
            return extras ? &extras->direct_shaping : nullptr;
        }
        auto populate_network_metadata() noexcept -> void;
        auto fill_match_input(rules::MatchInput& m) const noexcept -> rules::MatchInput& {
            if (!m.inbound) m.inbound = inbound;
            if (!m.auth_user) m.auth_user = auth_user;
            if (!m.source_uid) m.source_uid = source_uid;
            if (!m.source_gid) m.source_gid = source_gid;
            if (!m.source_interface) m.source_interface = source_interface;
            if (!m.route_mode) m.route_mode = active_route_mode();
            if (extras) extras->fill_process(m);
            if (auto const* net = network_metadata.get()) {
                if (!m.network_type) m.network_type = net->network_type;
                if (!m.network_is_expensive) m.network_is_expensive = net->network_is_expensive;
                if (!m.network_is_constrained) m.network_is_constrained = net->network_is_constrained;
                if (!m.wifi_ssid && !net->wifi_ssid.empty()) m.wifi_ssid = net->wifi_ssid;
                if (!m.wifi_bssid) m.wifi_bssid = net->wifi_bssid;
                if (!m.gateway_mac) m.gateway_mac = net->gateway(m.source_ip_bytes);
                if (!m.default_interface_addresses && !net->default_interface_addresses.empty())
                    m.default_interface_addresses = std::span<rules::ProgramAddress const>(net->default_interface_addresses);
            }
            return m;
        }
        auto fill_program_input(rules::ProgramInput& p) const noexcept -> rules::ProgramInput& {
            if (!p.inbound) p.inbound = inbound;
            if (!p.auth_user) p.auth_user = auth_user;
            if (!p.source_uid) p.source_uid = source_uid;
            if (!p.source_gid) p.source_gid = source_gid;
            if (!p.source_interface) p.source_interface = source_interface;
            if (!p.route_mode) p.route_mode = active_route_mode();
            if (extras) extras->fill_process(p);
            if (auto const* net = network_metadata.get()) {
                if (!p.network_type) p.network_type = net->network_type;
                if (!p.network_is_expensive) p.network_is_expensive = net->network_is_expensive;
                if (!p.network_is_constrained) p.network_is_constrained = net->network_is_constrained;
                if (!p.wifi_ssid && !net->wifi_ssid.empty()) p.wifi_ssid = net->wifi_ssid;
                if (!p.wifi_bssid) p.wifi_bssid = net->wifi_bssid;
                if (!p.gateway_mac) p.gateway_mac = net->gateway(p.source_ip_bytes);
                if (!p.default_interface_addresses && !net->default_interface_addresses.empty())
                    p.default_interface_addresses = std::span<rules::ProgramAddress const>(net->default_interface_addresses);
            }
            return p;
        }
        auto fill_dns_context(policy::DnsContext& d) const noexcept -> policy::DnsContext& {
            if (!d.inbound) d.inbound = inbound;
            if (!d.auth_user) d.auth_user = auth_user;
            if (!d.source_interface) d.source_interface = source_interface;
            if (!d.source_uid) d.source_uid = source_uid;
            if (!d.source_gid) d.source_gid = source_gid;
            if (extras) extras->fill_process(d);
            if (auto const* net = network_metadata.get()) {
                if (!d.network_type) d.network_type = net->network_type;
                if (!d.network_is_expensive) d.network_is_expensive = net->network_is_expensive;
                if (!d.network_is_constrained) d.network_is_constrained = net->network_is_constrained;
                if (!d.wifi_ssid && !net->wifi_ssid.empty()) d.wifi_ssid = net->wifi_ssid;
                if (!d.wifi_bssid) d.wifi_bssid = net->wifi_bssid;
                if (!d.gateway_mac) d.gateway_mac = net->gateway(d.source_ip_bytes);
                if (d.default_interface_addresses.empty() && !net->default_interface_addresses.empty())
                    d.default_interface_addresses = std::span<rules::ProgramAddress const>(net->default_interface_addresses);
            }
            if (!d.route_mode) d.route_mode = active_route_mode();
            return d;
        }
        // Set by packet hosts that must protect the physical endpoint from
        // their own routes. The caller owns this slot until the session ends.
        net::UdpEndpoint* physical_peer = nullptr;
        std::vector<net::UdpEndpoint>* physical_peers = nullptr;
        auto record_physical_peer(io::endpoint const& endpoint) noexcept -> void;
        [[nodiscard]] auto needs_source_owner(rules::RouteProgram const& policy) const noexcept -> bool {
            auto const* program = ordered_tcp ? &ordered_tcp->program : nullptr;
            return find_process || policy.uses_process() || policy.uses_source_uid() ||
                (program && (program->uses_process() || program->uses_source_uid()));
        }
        auto inspect_source_owner(io::io_context&, rules::RouteProgram const&, std::optional<io::endpoint> original = {}) -> capy::task<>;
        io::tcp_socket client;
        io::tcp_socket target;
        // The parent server holds the registry until all workers drain.
        TrafficRegistration traffic;
        std::shared_ptr<ShadowsocksUserDirectory> ss_dynamic_users;
        std::shared_ptr<ShadowsocksDynamicUser> user_accounting;
        auto begin_traffic(TrafficProtocol, std::uint16_t destination_port, std::optional<TransparentDatagram> = {}) -> void;
        auto end_traffic() noexcept -> void;
        auto register_child_traffic() -> void;
        [[nodiscard]] auto track_child_traffic(TrafficProtocol, ConnectPath, std::uint16_t destination_port, bool can_close = false, TrafficCloseWake = {}) -> TrafficRegistration;
        auto traffic_delivery() noexcept -> net::stream_relay::Delivery {
            if (!traffic.slot_ && !user_accounting) return {};
            return {this, [](void* owner, bool upstream, std::size_t size) noexcept {
                static_cast<Session*>(owner)->count_traffic(upstream, size);
            }};
        }
        // The owner drains both directions before releasing this session or
        // its transport. Share the touch callback type across all call sites.
        template<class Stream>
        auto byte_relay(Stream& stream,bool cancel_local) noexcept {
            return net::ByteRelayAdapter{client,stream,[this] { touched=Clock::now(); },
                                         cancel_local,traffic_delivery()};
        }
        static auto unavailable_transfer() -> capy::task<bool> { co_return false; }
        auto select_traffic_path(ConnectPath path) noexcept -> void {
            traffic.select_path(path);
        }
        auto set_traffic_group(std::string_view tag) noexcept -> void;
        auto record_traffic_route(TrafficRoute, ConnectPath) noexcept -> void;
        auto record_datagram_route(bool ordered, net::UdpSelection const&) noexcept -> void;
        auto record_dial_failure(TrafficRoute const&) noexcept -> void;
        auto record_dial_failure(std::size_t outbound) noexcept -> void;
        std::string_view group_tag;
        GroupRuntimeHooks* group_hooks = nullptr;
        bool find_process = false;
        auto count_traffic(bool upstream, std::size_t bytes, bool is_proxy, std::optional<std::size_t> outbound = {}) noexcept -> void {
            traffic.count(upstream, bytes, is_proxy, outbound);
            if (user_accounting) {
                user_accounting->record_bytes(upstream, bytes);
                if (!user_accounting->admits()) close();
            }
        }
        auto count_traffic(bool upstream, std::size_t bytes) noexcept -> void {
            count_traffic(upstream, bytes, tunnel != nullptr);
        }
        // Multiplexed children borrow the physical owner through their join.
        Session* transport_owner = nullptr;
        // Borrowed from immutable credentials or the VLESS inbound profile.
        std::optional<std::string_view> auth_user;
        // The policy referenced by inbound and ordered_tcp stays alive through the session.
        std::shared_ptr<RouteSnapshot const> route_snapshot;
        rules::RuntimeRouteMode const* runtime_mode = nullptr;
        [[nodiscard]] auto effective_runtime_mode() const noexcept -> rules::RuntimeRouteMode const* {
            if (route_snapshot && route_snapshot->matcher.runtime_mode())
                return route_snapshot->matcher.runtime_mode().get();
            return runtime_mode;
        }
        [[nodiscard]] auto active_route_mode() const noexcept -> rules::RouteMode {
            auto const* rm = effective_runtime_mode();
            return rm ? rm->mode.load(std::memory_order_acquire) : rules::RouteMode::rule;
        }
        [[nodiscard]] auto mode_override_outbound(std::string_view host, bool udp = false) const noexcept -> std::optional<std::size_t> {
            auto const* rm = effective_runtime_mode();
            if (!rm) return {};
            auto mode = rm->mode.load(std::memory_order_acquire);
            if (mode == rules::RouteMode::direct) return std::size_t{0};
            if (mode == rules::RouteMode::global) {
                auto target = rm->global_outbound.load(std::memory_order_acquire);
                return route_snapshot ? route_snapshot->matcher.choose_outbound(target, host, udp) : target;
            }
            return {};
        }
        std::shared_ptr<dns::detail::TransportSnapshot const> dns_transport_override;
        [[nodiscard]] auto dns_transports() const noexcept -> dns::detail::TransportSnapshot const* {
            if (dns_transport_override) return dns_transport_override.get();
            return route_snapshot ? route_snapshot->dns_transports.get() : nullptr;
        }
        [[nodiscard]] auto dns_rules() const noexcept -> std::span<policy::DnsRule const>;
        [[nodiscard]] auto dns_requirements() const noexcept -> policy::DnsContextRequirements;
        std::optional<std::string_view> inbound;
        // Transport peer when there is no client stream.
        std::optional<net::UdpEndpoint> datagram_source;
        OrderedTcpPolicy const* ordered_tcp = nullptr;
        DnsState* dns = nullptr;
        LocalDnsState* local_dns = nullptr;
        dns::ReverseCache* reverse_cache = nullptr;
        std::uint64_t reverse_view = 0;
#ifdef NEXUS_ENABLE_FAKEIP
        // Borrowed from the server, which outlives its suspended sessions.
        dns::FakeIpShared* fakeip = nullptr;
        std::unique_ptr<dns::FakeIpShared::Target> fakeip_target;
        std::uint64_t fakeip_view = 0;
#endif
        // Borrowed from the active DNS query on this session's executor.
        void* dns_operation = nullptr;
        void (*cancel_dns)(void*) noexcept = nullptr;
        // The server retains this snapshot until the context destroys its tasks.
        std::vector<TunnelFactory> const* tunnel_factories = nullptr;
        pro::proxy<TunnelFacade> tunnel;
        Clock::time_point started = Clock::now();
        Clock::time_point touched = started;
        Clock::time_point handshake_deadline = started + std::chrono::seconds(10);
        Clock::time_point lifetime_deadline = Clock::time_point::max();
        std::uint32_t direct_connect_timeout_ms = 10000;
        std::uint32_t relay_idle_timeout_ms = 300000;
        TcpSocketOptions const* direct_tcp_options = nullptr;
        std::stop_source stop;
        // The server registry only borrows this session and outlives its task.
        std::vector<Session*>* registry = nullptr;
        std::size_t registry_index = 0;
        bool relaying = false;
        bool half_closed = false;
        bool closed = false;
        bool done = false;
        bool http_draining = false;
        net::ConnectStage connect_stage = net::ConnectStage::other;
        // Read by TUN only on a failed setup, on the session's own executor.
        TcpResetReason tcp_failure = TcpResetReason::route;
        Clock::time_point half_close_started{};
        std::chrono::milliseconds half_close_timeout{15000};
        Clock::time_point http_drain_started{};
        auto mark_half_closed() noexcept -> void {
            if (!half_closed) {
                half_closed = true;
                half_close_started = Clock::now();
            }
        }
        explicit Session(io::io_context& ctx);
        Session(Session const&) = delete;
        auto operator=(Session const&) -> Session& = delete;
        Session(Session&&) = delete;
        auto operator=(Session&&) -> Session& = delete;
        ~Session();
        auto close() noexcept -> void;
    };
    // Views are borrowed only during a failed setup. No per-flow log state.
    export struct TcpSetupFailure {
        std::string_view name, name_source = "none";
        std::optional<rules::ProgramRuleLocation> rule;
        std::string_view reverse_match = "-";
        unsigned ip_version = 0;
    };
    export struct TcpSetupObserver {
        void const* context = nullptr;
        void (*emit)(void const*, Session const&, bool redirected, TcpSetupFailure const&) noexcept = nullptr;
        void (*unanswered)(void const*, ActiveConnection const&, bool redirected) noexcept = nullptr;
        auto finished(Session const& session, bool redirected) const noexcept -> void {
            if (unanswered && session.relaying)
                if (auto* connection = session.traffic.upload_only_connection())
                    unanswered(context, *connection, redirected);
        }
        auto report(Session const& session, bool redirected, TcpSetupFailure const& info = {}) const noexcept -> void {
            emit(context, session, redirected, info);
        }
    };
    struct OutboundContext {
        io::io_context& context;
        DnsState* dns;
        LocalDnsState* local_dns;
        std::vector<TunnelFactory> const* factories;
        TcpSocketOptions const* direct_options;
        Server const* owner = nullptr;
        std::size_t factory_index = 0;
        std::shared_ptr<SharedOutboundContextLease> shared_lease{};
        [[nodiscard]] auto resolve_dns() const noexcept -> DnsState*;
        [[nodiscard]] auto resolve_local_dns() const noexcept -> LocalDnsState*;
        [[nodiscard]] auto resolve_route_snapshot() const noexcept -> std::shared_ptr<RouteSnapshot const>;
        [[nodiscard]] auto prewarm_allowed() const noexcept -> bool;
    };

    [[nodiscard]] inline auto normalize_v4_mapped_endpoint(io::endpoint const& endpoint) noexcept -> io::endpoint {
        if (!endpoint.address().is_v6()) return endpoint;
        auto const bytes = endpoint.address().to_v6().to_bytes();
        if (std::ranges::all_of(std::span(bytes).first<10>(), [](auto byte) { return byte == 0; }) &&
            bytes[10] == 255 && bytes[11] == 255) {
            io::ipv4_address::bytes_type ipv4{};
            std::ranges::copy(std::span(bytes).last<4>(), ipv4.begin());
            return {io::ipv4_address(ipv4), endpoint.port()};
        }
        return endpoint;
    }
    [[nodiscard]] inline auto accepted_local(io::tcp_socket const& socket) noexcept -> io::endpoint {
        if (!socket.is_open()) return {};
        return normalize_v4_mapped_endpoint(socket.local_endpoint());
    }
    [[nodiscard]] inline auto accepted_peer(io::tcp_socket const& socket) noexcept -> io::endpoint {
        if (!socket.is_open()) return {};
        return normalize_v4_mapped_endpoint(socket.remote_endpoint());
    }
    inline auto traffic_endpoint(io::endpoint const& endpoint) noexcept -> net::UdpEndpoint {
        auto address = endpoint.address();
        net::UdpEndpoint result{address.is_v4() ? std::uint8_t{4} : std::uint8_t{6}, {}, endpoint.port()};
        if (address.is_v4()) std::ranges::copy(address.to_v4().to_bytes(), result.address.begin());
        else std::ranges::copy(address.to_v6().to_bytes(), result.address.begin());
        return result;
    }
    inline auto Session::record_physical_peer(io::endpoint const& endpoint) noexcept -> void {
        if (!endpoint.port() || endpoint.address().is_unspecified()) return;
        auto ep = traffic_endpoint(endpoint);
        if (physical_peer) *physical_peer = ep;
        if (physical_peers) { try { physical_peers->push_back(ep); } catch (...) {} }
    }
    // The immediate stream peer is the source for TCP and stream-carried UDP.
    inline auto source_endpoint(Session& session, bool required) -> std::optional<net::UdpEndpoint> {
        if (!required) return {};
        if (session.datagram_source) return session.datagram_source;
        auto& owner = session.transport_owner ? *session.transport_owner : session;
        auto remote = accepted_peer(owner.client);
        auto address = remote.address();
        if (!remote.port() || address.is_unspecified()) return {};
        return traffic_endpoint(remote);
    }
    auto ingress_metadata(platform::network::Monitor const*, net::UdpEndpoint const&,
        std::optional<std::uint8_t> dscp = {}, std::uint32_t index = 0) noexcept -> rules::IngressMetadata;

    inline auto source_endpoint(Session& session, rules::RouteProgram const& policy) -> std::optional<net::UdpEndpoint> {
        return source_endpoint(session, policy.needs_source() || session.dns_requirements().source);
    }

    // The root task owns the session. Capy's trampoline invokes this handler
    // before destroying that task's frame; abandonment invokes no handler.
    inline auto session_error(Session& session) {
        return [&session](std::exception_ptr) noexcept {
            session.close(); session.done = true;
        };
    }

    export inline auto init_multiplexed_child(Session& child, Session& parent, Clock::time_point deadline) -> void {
        child.transport_owner = &parent;
        child.user_accounting = parent.user_accounting;
        child.register_child_traffic();
        if (!child.auth_user) child.auth_user = parent.auth_user;
        child.datagram_source = parent.datagram_source;
        child.ingress = parent.ingress;
        child.route_snapshot = parent.route_snapshot;
        child.runtime_mode = parent.runtime_mode;
        child.dns_transport_override = parent.dns_transport_override;
        child.ordered_tcp = parent.ordered_tcp;
        child.resources = parent.resources;
        child.inbound = parent.inbound;
        child.dns = parent.dns;
        child.local_dns = parent.local_dns;
        child.reverse_cache = parent.reverse_cache;
        child.reverse_view = parent.reverse_view;
        child.network_monitor = parent.network_monitor;
        child.group_hooks = parent.group_hooks;
        child.group_tag = parent.group_tag;
        child.find_process = parent.find_process;
        child.source_uid = parent.source_uid;
        child.source_gid = parent.source_gid;
        child.source_interface = parent.source_interface;
        child.network_metadata = parent.network_metadata;
        if (parent.extras) {
            if (!parent.extras->direct_shaping.configured()) {
                child.extras = parent.extras;
            } else if (!parent.extras->process_path.empty() || parent.extras->process_paths ||
                       !parent.extras->source_user.empty() || !parent.extras->package_name.empty()) {
                auto& ce = child.ensure_mutable_extras();
                ce.process_path = parent.extras->process_path;
                ce.process_paths = parent.extras->process_paths;
                ce.single_holder = parent.extras->single_holder;
                ce.source_user = parent.extras->source_user;
                ce.package_name = parent.extras->package_name;
            }
        }
#ifdef NEXUS_ENABLE_FAKEIP
        child.fakeip = parent.fakeip;
        child.fakeip_view = parent.fakeip_view;
#endif
        child.tunnel_factories = parent.tunnel_factories;
        child.direct_connect_timeout_ms = parent.direct_connect_timeout_ms;
        child.direct_tcp_options = parent.direct_tcp_options;
        child.started = child.touched = Clock::now();
        child.handshake_deadline = deadline;
    }
}
