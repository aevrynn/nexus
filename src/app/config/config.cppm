export module config;
import std;
export import containers.flat_hash_map;
export import utility;
import logging.options;
import platform.socket_options;
import platform.network_state;
import platform.ip_address;
import rules;
export import dns.policy;
export import quic.receive_windows;
export import xhttp.config;
export import net.finalmask_config;
export import config.extra_types;
#ifdef NEXUS_CONFIG_PROVIDER
export import config.provider_types;
#endif
export import config.dns_extra_types;
export import config.group_types;
export import config.tun_types;
export import config.listen_types;
export import config.routing_defaults_types;
export import config.endpoint_types;
export namespace config {
    template<class V>
    using FlatNameMap = containers::FlatStringMap<V>;
    using TcpSocketOptions=platform::TcpSocketOptions;
    enum class RuleFormat { kdl, beve, srs, nxmm, json, domain_list, ipcidr_list, classical, adguard };
    struct BlockRules {
        std::string path;
        RuleFormat format = RuleFormat::kdl;
        bool ip_cidr_match_source = false;
        std::optional<rules::RuleSet> inline_rules{};
        std::string inline_kdl{}, url{}, http_client{}, sha256{};
        std::uint32_t update_interval_ms = 0;
    };
    struct NamedRouteFile { std::string name; BlockRules file; };
    enum class OrderedTcpAction { sniff,resolve,route,reject,route_options,hijack_dns,bypass };
    enum class OrderedTcpDomain { explicit_target,fakeip,reverse_dns,sniffed };
    struct OrderedTcpRule {
        // Index into Config::route_sets. The match direction belongs to the reference.
        std::optional<std::size_t> set_index{};
        OrderedTcpAction action;
        OrderedTcpDomain domain;
        std::size_t outbound = 0;
        std::uint32_t connect_timeout_ms = 0;
        std::optional<std::string> outbound_name{};
        bool route_only = false;
        rules::RuleSet predicates{};
        bool ip_cidr_match_source = false;
        rules::RejectMethod reject_method = rules::RejectMethod::default_rst;
        bool reject_no_drop = false, tls_record_fragment = false;
        std::uint16_t tls_fragment_min = 0, tls_fragment_max = 0;
        std::array<std::uint8_t,64> tcp_prefix{};
        std::uint8_t tcp_prefix_len = 0;
        std::uint32_t udp_timeout_ms = 0;
        bool udp_adaptive_timeout = false;
        std::optional<std::string> override_address{};
        std::uint16_t override_port = 0;
        std::uint32_t tls_fragment_fallback_delay_ms = 0, fallback_delay_ms = 0;
        OrderedTcpActionExtra extra{};
    };
    struct OrderedTcpConfig {
        std::uint32_t sniff_timeout_ms = 300;
        bool skip_unknown = true;
        bool udp = true;
        std::vector<OrderedTcpRule> rules;
        // 0 = unbounded; defaults (16 packets / 65535 bytes / 0 flows) align with sing-box.
        // nullopt sniff_skip_ports uses sing-box defaults (25,110,143,465,587,993,995); empty skips none.
        std::uint32_t sniff_max_packets = 16;
        std::uint32_t sniff_max_bytes = 65535;
        std::uint32_t sniff_max_flows = 0;
        std::optional<std::vector<std::uint16_t>> sniff_skip_ports{};
    };
    struct QuicAppOutbound {
        std::string host;
        std::uint16_t port = 0;
        std::string server_name, ca_file;
        std::vector<std::array<std::uint8_t,32>> certificate_sha256;
        TlsKeyExchange key_exchange = TlsKeyExchange::x25519;
        TlsFingerprint fingerprint = TlsFingerprint::native;
        std::uint32_t connect_timeout_ms = 10000;
        std::optional<std::string> bootstrap_resolver, detour;
        std::optional<std::size_t> bootstrap_index, detour_index;
        TcpSocketOptions tcp_options;
        QuicEchOptions ech;
        utility::IndirectOptional<net::finalmask::Config> finalmask;
        PluginSpec plugin;
        bool udp = true;
        auto operator==(QuicAppOutbound const&) const -> bool = default;
    };
    struct NamedQuicAppOutbound { std::string name; QuicAppOutbound config; };
    struct NamedHttp3Tunnel { std::string name; Http3TunnelPlan config; };
    enum class TcpProxyProtocol { socks5, http_connect, plugin };
    struct TcpProxyOutbound {
        TcpProxyProtocol protocol=TcpProxyProtocol::socks5;
        bool udp=false;
        HttpProxyVersion http_version=HttpProxyVersion::h1;
        std::uint32_t connection_rotation_ms=0;
        std::size_t max_sessions=0; // 0 = unbounded (aligned with Go http2.Transport)
        std::uint32_t handshake_timeout_ms=10000,idle_timeout_ms=60000;
        std::size_t native_bytes=8*1024*1024;
        std::optional<TcpProxyTls> tls;
        std::optional<PluginSpec> plugin;
        utility::IndirectOptional<net::finalmask::Config> finalmask;
        utility::IndirectOptional<HttpChannelProfile> http_channel;
        std::optional<MultiplexConfig> multiplex;
        utility::IndirectOptional<GrpcTransport> grpc;
        utility::IndirectOptional<HttpUpgradeTransport> transport;
        std::string host,username,password_file;
        std::uint16_t port=0;
        std::uint32_t connect_timeout_ms=10000;
        std::optional<std::string> bootstrap_resolver,detour;
        std::optional<std::size_t> bootstrap_index,detour_index;
        TcpSocketOptions tcp_options;
    };
    struct NamedTcpProxyOutbound { std::string name; TcpProxyOutbound config; };
    enum class DnsSecurity { tls, https, quic, https3 }; struct DnsTls {
        std::string server_name, ca_file;
        DnsSecurity transport=DnsSecurity::tls;
        std::string path;
        bool early_data=false;
        auto operator==(DnsTls const&) const -> bool = default;
    };
    struct DnsUpstream {
        std::array<std::uint8_t,16> address{};
        bool ipv6 = false;
        std::uint16_t port = 0;
        bool tcp = false;
        std::string host;
        std::optional<std::size_t> resolver;
        std::optional<DnsTls> tls{};
        std::optional<std::string> detour{};
        std::optional<std::size_t> detour_index{};
        bool detour_group=false;
        platform::SocketBinding binding{};
        auto operator==(DnsUpstream const&) const -> bool = default;
    };
    struct DnsServer {
        std::string name; std::optional<DnsUpstream> upstream;
        DnsServerKind kind=DnsServerKind::standard; std::string hosts_file, interface_name, bridge_socket;
        std::vector<DnsHostEntry> hosts_entries;
        std::string endpoint_tag;
        bool accept_default_resolvers = false, accept_search_domain = false;
        auto operator==(DnsServer const&) const -> bool = default;
    };
    using DnsRule=policy::DnsRule;
    enum class DnsStrategy { automatic, prefer_ipv4, prefer_ipv6, ipv4_only, ipv6_only };
    [[nodiscard]] constexpr auto parse_dns_strategy(std::string_view name) noexcept -> std::optional<DnsStrategy> {
        if (name=="prefer_ipv4") return DnsStrategy::prefer_ipv4;
        if (name=="prefer_ipv6") return DnsStrategy::prefer_ipv6;
        if (name=="ipv4_only") return DnsStrategy::ipv4_only;
        if (name=="ipv6_only") return DnsStrategy::ipv6_only;
        return {};
    }
    struct DnsListen {std::array<std::uint8_t,16> address{};bool ipv6=false;std::uint16_t port=0;};
    struct DnsRuleFile {std::vector<std::size_t> rules;BlockRules file;};
    struct DnsFakeIp {
        std::uint32_t first, last, ttl_seconds;
        std::string state_directory;
        std::size_t upstream;
        bool per_mapping=false;
        std::optional<std::pair<std::array<std::uint8_t,12>,std::uint8_t>> ipv6{};
    };
    struct DnsPolicyView { std::string name; std::size_t final; };
    struct DnsRouting {
        std::optional<DnsListen> listen;
        std::optional<DnsFakeIp> fakeip;
        std::vector<DnsServer> servers;
        std::vector<DnsRule> rules;
        std::vector<DnsRuleFile> rule_files;
        std::size_t final;
        DnsStrategy strategy = DnsStrategy::automatic;
        bool disable_cache = false;
        bool edns = false;
        bool reverse_mapping = false;
        std::uint32_t cache_flush_interval_ms = 60000;
        std::string message_cache_policy, policy_signature, unified_cache_root;
        std::size_t unified_cache_bytes=0;
        std::string cache_rule_fingerprints;
        std::uint32_t optimistic_cache_seconds=0;
        std::optional<std::size_t> cache_capacity;
        std::optional<std::size_t> cache_max_bytes;
        std::vector<DnsPolicyView> views;
        [[nodiscard]] auto resolver_index(std::string_view name) const -> std::optional<std::size_t> {
            auto server=std::ranges::find(servers,name,[](auto const& x) noexcept -> auto const& { return x.name; });
            if (server!=servers.end()) return server-servers.begin();
            auto view=std::ranges::find(views,name,[](auto const& x) noexcept -> auto const& { return x.name; });
            if (view!=views.end()) return servers.size()+(view-views.begin());
            return {};
        }
    };
    enum class HttpProtocol { http1, http2, http3, automatic };
    struct NamedHttpClient {
        std::string name, outbound, resolver, ca_file;
        std::uint32_t timeout_ms=10000;
        std::size_t max_bytes=1024*1024;
        std::size_t resolver_index=0, outbound_index=0;
        HttpProtocol protocol=HttpProtocol::http1;
        std::optional<DnsStrategy> domain_strategy;
        std::string ech_config_file;
        std::optional<std::size_t> max_udp_payload;
        std::vector<std::pair<std::string,std::string>> headers;
        TlsFingerprint fingerprint=TlsFingerprint::native;
        TlsKeyExchange key_exchange=TlsKeyExchange::x25519;
        std::optional<std::uint16_t> record_size_limit;
        std::optional<bool> disable_path_mtu_discovery;
        unsigned max_redirects=10;
    };
    struct StateOptions {
        std::string directory, cache_directory;
        std::size_t dns_cache_max_bytes=4*1024*1024, ruleset_cache_max_bytes=64*1024*1024;
        bool fakeip_per_mapping=false;
    };
    enum class ProtocolRole { inbound, outbound, endpoint, service };
    struct ProtocolUse {
        std::string name;
        ProtocolRole role;
    };
    struct Config {
        std::vector<ProtocolUse> protocols;
        std::optional<StateOptions> state;
        std::optional<logging::Config> log;
        std::vector<std::string> log_protected_paths;
        std::vector<NamedHttpClient> http_clients;
        std::string default_http_client;
        std::vector<InboundConfig> inbounds;
        unsigned workers = 1, host_parallelism = 1;
        std::optional<unsigned> workers_clamped_from;
        std::optional<std::uint32_t> sessions_per_listener;
        std::optional<std::uint32_t> tcp_splice_pipes;
        std::optional<std::uint32_t> shutdown_grace_ms;
        std::string control_socket;
        std::optional<std::uint32_t> control_read_uid;
        std::string selector_state_directory;
        std::optional<ControlHttpConfig> control_http;
        std::vector<NamedRouteFile> route_sets;
        std::optional<OrderedTcpConfig> ordered_tcp;
        std::size_t default_outbound = 0;
        std::string default_outbound_name, direct_outbound_name, global_outbound_name;
        std::optional<std::string> block_outbound_name;
        std::uint32_t direct_connect_timeout_ms = 10000;
        TcpSocketOptions direct_tcp_options;
        std::optional<platform::network::Policy> direct_network;
        std::vector<NamedQuicAppOutbound> quic_app_outbounds;
        std::vector<NamedHttp3Tunnel> masque_outbounds;
        std::vector<NamedTcpProxyOutbound> tcp_proxy_outbounds;
        std::vector<NamedEndpoint> endpoints;
        std::vector<CertificateProviderConfig> certificate_providers;
        std::vector<OutboundSelector> selectors;
        FlatNameMap<std::uint32_t> physical_index;
        FlatNameMap<std::uint32_t> selector_index;
        FlatNameMap<std::string> outbound_display_names;
        [[nodiscard]] auto outbound_display_name(std::string_view tag) const noexcept -> std::string_view {
            auto it = outbound_display_names.find(tag);
            return it == outbound_display_names.end() ? std::string_view{} : std::string_view(it->second);
        }
        [[nodiscard]] auto routable_endpoint_count() const noexcept -> std::size_t {
            std::size_t n = 0;
            for (auto const& ep : endpoints) if (ep.is_routable()) ++n;
            return n;
        }
        // Physical slots 0 and 1 are reserved for direct and block. These lists
        // start at 2, followed by routable endpoints. Return false to stop early.
        static auto visit_outbound_members(auto&& visit) -> bool {
            return visit(&Config::quic_app_outbounds, "QUIC") &&
                   visit(&Config::masque_outbounds, "MASQUE") &&
                   visit(&Config::tcp_proxy_outbounds, "TCP proxy");
        }
        auto visit_outbound_lists(this auto& self, auto&& visit) -> bool {
            return visit_outbound_members([&](auto field, auto const& name) { return visit(self.*field, name); });
        }
        [[nodiscard]] auto proxy_count() const noexcept -> std::size_t {
            std::size_t count = 0;
            visit_outbound_lists([&](auto const& entries, std::string_view) {
                count += entries.size();
                return true;
            });
            return count;
        }
        [[nodiscard]] auto tunnel_count() const noexcept -> std::size_t {
            return proxy_count() + routable_endpoint_count();
        }
        std::optional<DnsRouting> dns;
        std::optional<CertificateConfig> certificate;
        std::optional<NtpConfig> ntp;
        ServicesConfig services;
        RoutingDefaults defaults{};
        // Source provenance only. Native spellings can produce identical
        // PluginSpec values without a library declaration in the document.
        bool declares_libraries = false;
    };
    [[nodiscard]] auto selector_index(Config const& config,std::string_view name) noexcept
        -> std::optional<std::size_t>;
    [[nodiscard]] auto selector_member_index(OutboundSelector const& group,std::string_view name) noexcept
        -> std::optional<std::size_t>;
    // Indices refer to the running configuration. A missing member keeps TCP
    // unchanged. An empty UDP name lets the group choose a capable member.
    struct SelectorUpdate {
        std::size_t group;
        std::optional<std::size_t> member;
        std::string_view udp_member{};
    };
    [[nodiscard]] auto reselect_outbounds(Config const& running,std::span<SelectorUpdate const> updates)
        -> std::expected<Config,std::string>;
    [[nodiscard]] auto reselect_outbounds(Config const& running,Config const& requested)
        -> std::expected<Config,std::string>;
    [[nodiscard]] auto configured_outbound_index(Config const&,std::string_view) -> std::optional<std::size_t>;
    [[nodiscard]] auto distributed_outbound_index(Config const&,std::string_view) -> std::optional<std::size_t>;
    [[nodiscard]] auto outbound_distribution(Config const&) -> std::shared_ptr<rules::OutboundDistribution const>;
    [[nodiscard]] auto selected_outbound(Config const&,std::string_view) noexcept -> std::string_view;
    [[nodiscard]] auto selected_udp_outbound(Config const&,std::string_view) noexcept -> std::string_view;
    [[nodiscard]] auto outbound_supports_udp(Config const&,std::string_view) noexcept -> bool;
    struct ReloadIdentities { std::string full, dns_policy, tun_live; };
    [[nodiscard, gnu::cold, clang::minsize]] auto reload_identities(std::string_view input) -> std::expected<ReloadIdentities,std::string>;
    [[nodiscard]] auto detect_host_parallelism() noexcept -> unsigned;
    [[nodiscard]] auto detect_auto_parallelism() noexcept -> unsigned;
    [[nodiscard]] auto validate_workers_spec(std::string_view spec) noexcept -> bool;
    [[nodiscard]] auto resolve_workers_spec(std::string_view spec, std::optional<unsigned> max_cap, unsigned host_parallelism,
        std::optional<unsigned> auto_parallelism = {}) -> std::expected<unsigned, std::string>;
    void attach_source_monitor(Config&, std::shared_ptr<platform::network::Monitor>&);
    // Project launch settings without resolving providers or loading routing resources.
    struct LaunchSettings {
        std::optional<ControlHttpConfig> control_http;
        bool tun_inbound = false;
    };
    [[nodiscard]] auto parse_launch_settings(std::string_view input) -> std::expected<LaunchSettings, std::string>;
    [[nodiscard, gnu::cold, clang::minsize]] auto parse_kdl(std::string_view input, ReloadIdentities* identities = nullptr) -> std::expected<Config, std::string>;
#ifdef NEXUS_CONFIG_PROVIDER
    // Management callers resolve subscriptions using the statically available
    // configuration, then validate the expanded document with parse_kdl.
    struct ProviderManifest {
        Config config;
        std::vector<ProxyProviderConfig> providers;
        // An empty block still needs removal when publishing native KDL.
        bool has_provider_block = false;
    };
    [[nodiscard, gnu::cold, clang::minsize]] auto parse_provider_manifest(std::string_view input) -> std::expected<ProviderManifest, std::string>;
#endif
    auto outbound_index(Config const&,std::string_view,std::optional<std::string> const&,std::string_view) -> std::optional<std::size_t>;
    auto bind_outbound_selectors(Config&,std::string_view,std::optional<std::string> const&) -> std::expected<void,std::string>;
    auto bind_outbound_dependencies(Config&,std::string_view,std::optional<std::string> const&) -> std::expected<void,std::string>;
}
