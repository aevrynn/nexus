export module cli.dns_transports;
import std;
import config;
import dns.corosio_query;
import dns.input_budget;
import dns.message;
import dns.quic_query;
import functional;
import net.connect_stage;
import platform.ip_address;
import platform.socket_options;
import relay;
export import cli.dns_endpoint_transports;

namespace cli {
    using PinnedTrustAnchors = std::shared_ptr<void const>;
    auto prepare_encrypted_dns_transport(config::DnsTls const& profile,config::TcpSocketOptions const&,
        std::optional<std::chrono::milliseconds> connect_timeout,std::optional<std::size_t> proxy_outbound,
        dns::detail::TransportSnapshotRef,std::optional<std::string>* trust_identity_out=nullptr,
        PinnedTrustAnchors const* pinned_anchors=nullptr,
        PinnedTrustAnchors* trust_anchors_out=nullptr)
        -> std::expected<dns::detail::ProtectedQuery,std::string>;
    auto prepare_extra_dns_transport(config::DnsServer const&, EndpointDnsBinding binding = {},
        std::optional<std::string>* hosts_hash_out = nullptr)
        -> std::expected<dns::detail::ProtectedQuery,std::string>;
    auto prepare_dhcp_dns_transport(config::DnsServer const&)
        -> std::expected<dns::detail::ProtectedQuery,std::string>;
    auto prepare_mdns_transport(config::DnsServer const&)
        -> std::expected<dns::detail::ProtectedQuery,std::string>;
    auto prepare_local_bridge_dns_transport(config::DnsServer const&)
        -> std::expected<dns::detail::ProtectedQuery,std::string>;
    auto bind_mdns_ipv4_interface(std::uintptr_t native_socket, std::string const& iface) noexcept -> bool;
    auto prepare_proxy_plain_dns(bool tcp,std::size_t outbound,dns::detail::TransportSnapshotRef,
        std::weak_ptr<relay::SharedOutbounds const> outbounds = {},bool require_outbounds = false)
        -> std::expected<dns::detail::ProtectedQuery,std::string>;
    auto prepare_proxy_https(std::string_view server_name,std::string_view ca_file,std::string_view path,
        std::size_t outbound,dns::detail::TransportSnapshotRef)
        -> std::expected<dns::detail::ProtectedQuery,std::string>;
    auto make_proxy_quic_datagram(std::size_t outbound,dns::detail::TransportSnapshotRef)
        -> dns::QuicDnsDatagramFactory;
    auto prepare_proxy_quic(std::string_view server_name,std::string_view ca_file,std::size_t outbound,
        bool early_data,dns::detail::TransportSnapshotRef)
        -> std::expected<dns::detail::ProtectedQuery,std::string>;
    auto prepare_dns_https3(std::string_view server_name,std::string_view ca_file,std::string_view path,
        platform::SocketBinding,std::optional<std::chrono::milliseconds>,std::optional<std::size_t> outbound,
        dns::detail::TransportSnapshotRef)
        -> std::expected<dns::detail::ProtectedQuery,std::string>;

    namespace dhcp_binding_detail {
        inline auto current_slot() noexcept -> platform::SocketBinding const*& {
            thread_local platform::SocketBinding const* active = nullptr;
            return active;
        }
        struct ScopedFallback {
            platform::SocketBinding const* prev;
            explicit ScopedFallback(platform::SocketBinding const& binding) noexcept
                : prev(std::exchange(current_slot(), &binding)) {}
            ~ScopedFallback() { current_slot() = prev; }
        };
    }

    namespace dhcp_reset_detail {
        struct Registry {
            std::mutex mu;
            std::uint64_t next_id = 1;
            std::vector<std::pair<std::uint64_t, functional::copyable_function<void()>>> callbacks;
        };
        inline auto registry() -> Registry& { static Registry r; return r; }
        inline auto register_callback(functional::copyable_function<void()> cb) -> std::uint64_t {
            auto& r = registry();
            std::lock_guard lk(r.mu);
            auto id = r.next_id++;
            r.callbacks.emplace_back(id, std::move(cb));
            return id;
        }
        inline auto unregister_callback(std::uint64_t id) noexcept -> void {
            if (!id) return;
            try {
                auto& r = registry();
                std::lock_guard lk(r.mu);
                std::erase_if(r.callbacks, [id](auto const& e) { return e.first == id; });
            } catch (...) {}
        }
    }
}

export namespace cli {
    using DnsProtection=dns::detail::Protection;

    enum class DetourTimeout { connect, send, receive };
    inline auto detour_timeout_counts() noexcept -> std::array<std::atomic<std::uint64_t>, 3>& {
        static std::array<std::atomic<std::uint64_t>, 3> counters{};
        return counters;
    }
    inline auto detour_connect_timeout_counts() noexcept -> auto& {
        static std::array<std::atomic<std::uint64_t>, net::connect_stage_names.size()> counters{};
        return counters;
    }
    template<std::size_t N>
    inline auto read_detour_counts(std::array<std::atomic<std::uint64_t>, N> const& counts) noexcept {
        std::array<std::uint64_t, N> totals{};
        for (std::size_t i = 0; i < totals.size(); ++i)
            totals[i] = counts[i].load(std::memory_order_relaxed);
        return totals;
    }
    inline auto detour_timeouts() noexcept { return read_detour_counts(detour_timeout_counts()); }
    inline auto detour_connect_timeouts() noexcept { return read_detour_counts(detour_connect_timeout_counts()); }

    [[nodiscard]] auto convert_mdns_response(dns::Question const& question, std::uint16_t id,
        std::span<std::uint8_t const> mdns_wire) -> std::expected<std::optional<dns::Response>, dns::detail::UdpError>;
    [[nodiscard]] auto resolve_dhcp_endpoint(platform::IpAddress const& ip, std::string_view scope,
        std::string_view fallback_iface = {}, std::uint16_t port = 53) noexcept -> std::optional<corosio::endpoint>;
    [[nodiscard]] auto query_dhcp_endpoints(corosio::io_context& context,
        std::span<corosio::endpoint const> endpoints, dns::QueryMessage const& query, std::uint16_t id,
        std::chrono::steady_clock::time_point deadline, dns::InputBudget& budget, std::stop_token stop)
        -> capy::task<std::expected<dns::Response, dns::detail::UdpError>>;
    inline auto reset_dhcp_dns_caches() noexcept -> void {
        try {
            std::vector<functional::copyable_function<void()>> snapshot;
            {
                auto& r = dhcp_reset_detail::registry();
                std::lock_guard lk(r.mu);
                snapshot.reserve(r.callbacks.size());
                for (auto const& [id, fn] : r.callbacks) if (fn) snapshot.push_back(fn);
            }
            for (auto& fn : snapshot) { try { fn(); } catch (...) {} }
        } catch (...) {}
    }

    [[nodiscard]] inline auto uses_dns_groups(std::optional<config::DnsRouting> const& dns) noexcept -> bool {
        return dns && std::ranges::any_of(dns->servers,[](auto const& entry) {
            return entry.upstream && entry.upstream->detour_group;
        });
    }

    [[nodiscard]] inline auto uses_proxy_dns(std::optional<config::DnsRouting> const& dns) noexcept -> bool {
        return dns && std::ranges::any_of(dns->servers,[](auto const& entry) {
            return (entry.upstream && (entry.upstream->detour_index || entry.upstream->detour_group)) ||
                   entry.kind == config::DnsServerKind::tailscale ||
                   entry.kind == config::DnsServerKind::openvpn ||
                   entry.kind == config::DnsServerKind::openconnect;
        });
    }

    struct EndpointDnsBindingKey {
        config::DnsServerKind kind = config::DnsServerKind::standard;
        std::string endpoint_tag{};
        std::optional<std::size_t> outbound_index{};
        auto operator==(EndpointDnsBindingKey const&) const -> bool = default;
    };

    [[nodiscard]] inline auto endpoint_kind_matches_dns(config::EndpointKind ep_kind,
                                                        config::DnsServerKind dns_kind) noexcept -> bool {
        switch (dns_kind) {
        case config::DnsServerKind::tailscale: return ep_kind == config::EndpointKind::tailscale;
        case config::DnsServerKind::openvpn: return ep_kind == config::EndpointKind::openvpn_client;
        case config::DnsServerKind::openconnect: return ep_kind == config::EndpointKind::openconnect;
        default: return false;
        }
    }

    // A system endpoint can be known without occupying a routable slot.
    [[nodiscard]] inline auto dns_endpoint_slot(config::Config const& cfg, config::DnsServerKind kind,
        std::string_view tag, std::optional<std::size_t>& slot) noexcept -> bool {
        slot.reset();
        if (tag.empty()) return false;
        auto index = 2u + cfg.proxy_count();
        for (auto const& ep : cfg.endpoints) {
            bool routable = ep.is_routable();
            if (ep.name == tag && endpoint_kind_matches_dns(ep.kind, kind)) {
                if (routable) slot = index;
                return true;
            }
            index += routable;
        }
        return false;
    }

    [[nodiscard]] inline auto resolve_endpoint_outbound_index(config::Config const& cfg,
        config::DnsServerKind kind, std::string_view tag) noexcept -> std::optional<std::size_t> {
        std::optional<std::size_t> slot;
        (void)dns_endpoint_slot(cfg, kind, tag, slot);
        return slot;
    }

    [[nodiscard]] inline auto collect_endpoint_dns_bindings(config::Config const& config) -> std::vector<EndpointDnsBindingKey> {
        std::vector<EndpointDnsBindingKey> out;
        if (!config.dns) return out;
        out.reserve(config.dns->servers.size());
        for (auto const& s : config.dns->servers) {
            if (s.kind == config::DnsServerKind::tailscale || s.kind == config::DnsServerKind::openvpn ||
                s.kind == config::DnsServerKind::openconnect) {
                out.push_back({s.kind, s.endpoint_tag, resolve_endpoint_outbound_index(config, s.kind, s.endpoint_tag)});
            } else {
                out.push_back({s.kind, {}, s.upstream ? s.upstream->detour_index : std::nullopt});
            }
        }
        return out;
    }

    namespace dns_transport_trust_detail {
        struct TrustRecord { std::string identity; std::string ca_file; PinnedTrustAnchors anchors; std::string hosts_hash{}; };
        struct Registry { std::mutex mu; std::unordered_map<dns::detail::ProtectedQuery const*, TrustRecord> entries; };
        inline auto registry() -> Registry& { static Registry r; return r; }
        struct OwnedProtection {
            dns::detail::ProtectedQuery query;
            std::string trust_identity;
            OwnedProtection(dns::detail::ProtectedQuery q, std::string id, std::string ca = {}, PinnedTrustAnchors anchors = {},
                            std::string hosts_hash = {})
                : query(std::move(q)), trust_identity(std::move(id)) {
                auto& r = registry(); std::lock_guard lk(r.mu);
                r.entries[&query] = {trust_identity, std::move(ca), std::move(anchors), std::move(hosts_hash)};
            }
            ~OwnedProtection() {
                try { auto& r = registry(); std::lock_guard lk(r.mu); r.entries.erase(&query); } catch (...) {}
            }
        };
    }

    [[nodiscard]] inline auto dns_protection_trust_identity(dns::detail::ProtectedQuery const* ptr)
        -> std::optional<std::string> {
        if (!ptr) return std::nullopt;
        auto& r = dns_transport_trust_detail::registry();
        std::lock_guard lk(r.mu);
        auto it = r.entries.find(ptr);
        return it == r.entries.end() ? std::nullopt : std::optional<std::string>(it->second.identity);
    }

    [[nodiscard]] inline auto dns_protection_trust_anchors(dns::detail::ProtectedQuery const* ptr,
                                                           std::string_view ca_file) -> PinnedTrustAnchors {
        if (!ptr || ca_file.empty()) return {};
        auto& r = dns_transport_trust_detail::registry();
        std::lock_guard lk(r.mu);
        auto it = r.entries.find(ptr);
        return (it != r.entries.end() && it->second.ca_file == ca_file) ? it->second.anchors : PinnedTrustAnchors{};
    }

    [[nodiscard]] inline auto dns_protection_hosts_hash(dns::detail::ProtectedQuery const* ptr)
        -> std::optional<std::string> {
        if (!ptr) return std::nullopt;
        auto& r = dns_transport_trust_detail::registry();
        std::lock_guard lk(r.mu);
        auto it = r.entries.find(ptr);
        return (it != r.entries.end() && !it->second.hosts_hash.empty())
            ? std::optional<std::string>(it->second.hosts_hash) : std::nullopt;
    }

    [[nodiscard]] auto prepare_dns_transports(config::Config const& config,dns::detail::TransportSnapshotRef snapshot={},
        relay::SharedOutboundsHandle shared_outbounds={},std::uint64_t config_generation=0,
        std::span<DnsProtection const> pinned_protections={})
        -> std::expected<std::vector<DnsProtection>,std::string> {
        std::vector<DnsProtection> result;
        if (!config.dns) return result;
        result.reserve(config.dns->servers.size());
        std::weak_ptr<relay::SharedOutbounds const> outbounds_weak = shared_outbounds;
        bool const require_outbounds = static_cast<bool>(shared_outbounds);
        for (auto const& server : config.dns->servers) {
            if (server.kind != config::DnsServerKind::standard) {
                EndpointDnsBinding binding{};
                binding.kind = server.kind;
                binding.endpoint_tag = server.endpoint_tag;
                binding.outbounds = outbounds_weak;
                binding.require_outbounds = require_outbounds;
                binding.config_generation = config_generation;
                if (server.kind == config::DnsServerKind::tailscale ||
                    server.kind == config::DnsServerKind::openvpn ||
                    server.kind == config::DnsServerKind::openconnect) {
                    binding.outbound_index = resolve_endpoint_outbound_index(config, server.kind, server.endpoint_tag);
                }
                std::optional<std::string> hosts_hash;
                dhcp_binding_detail::ScopedFallback dhcp_fallback(config.direct_tcp_options.binding);
                auto query=prepare_extra_dns_transport(server, std::move(binding),
                    server.kind == config::DnsServerKind::hosts ? &hosts_hash : nullptr);
                if (!query) return std::unexpected("DNS "+server.name+": "+query.error());
                if (hosts_hash) {
                    auto owned=std::make_shared<dns_transport_trust_detail::OwnedProtection>(
                        std::move(*query),std::string{},std::string{},PinnedTrustAnchors{},std::move(*hosts_hash));
                    result.push_back(std::shared_ptr<dns::detail::ProtectedQuery const>(owned,&owned->query));
                } else {
                    result.push_back(std::make_shared<dns::detail::ProtectedQuery const>(std::move(*query)));
                }
                continue;
            }
            auto const& upstream=server.upstream;
            if (upstream && upstream->tls) {
                auto options=config.direct_tcp_options;
                std::optional<std::chrono::milliseconds> connect_timeout;
                if (upstream->detour && !upstream->detour_index) {
                    connect_timeout.emplace(config.direct_connect_timeout_ms);
                } else {
                    options.binding.network_namespace.clear();
                    options.binding.protect_path.clear();
                    options.tcp_fast_open.reset();
                }
                if (!upstream->binding.interface_name().empty()) {
                    options.binding.bind_interface=upstream->binding.bind_interface;
                    options.binding.interface_index=0;
                    options.binding.network.reset();
                }
                if (upstream->binding.routing_mark) options.binding.routing_mark=upstream->binding.routing_mark;
                std::optional<std::string> trust_id;
                PinnedTrustAnchors trust_anchors;
                auto const pinned = result.size() < pinned_protections.size()
                    ? dns_protection_trust_anchors(pinned_protections[result.size()].get(), upstream->tls->ca_file)
                    : PinnedTrustAnchors{};
                auto loaded=prepare_encrypted_dns_transport(*upstream->tls,options,connect_timeout,upstream->detour_index,
                    snapshot,&trust_id,pinned ? &pinned : nullptr,&trust_anchors);
                if (!loaded) return std::unexpected("DNS "+server.name+": "+loaded.error());
                if (trust_id) {
                    auto owned=std::make_shared<dns_transport_trust_detail::OwnedProtection>(
                        std::move(*loaded),std::move(*trust_id),upstream->tls->ca_file,std::move(trust_anchors));
                    result.push_back(std::shared_ptr<dns::detail::ProtectedQuery const>(owned,&owned->query));
                } else {
                    result.push_back(std::make_shared<dns::detail::ProtectedQuery const>(std::move(*loaded)));
                }
            } else if (upstream && upstream->detour_index && *upstream->detour_index>=2) {
                auto query=prepare_proxy_plain_dns(upstream->tcp,*upstream->detour_index,snapshot,outbounds_weak,require_outbounds);
                if (!query) return std::unexpected("DNS "+server.name+": "+query.error());
                result.push_back(std::make_shared<dns::detail::ProtectedQuery const>(std::move(*query)));
            } else if (upstream && upstream->binding.configured()) {
                auto query=dns::detail::make_bound_query(upstream->binding,upstream->tcp);
                result.push_back(std::make_shared<dns::detail::ProtectedQuery const>(std::move(query)));
            } else {
                result.emplace_back();
            }
        }
        return result;
    }

    namespace dns_transport_snapshot_detail {
        struct Meta {
            std::weak_ptr<relay::SharedOutbounds const> outbounds{};
            bool has_outbounds = false;
            std::uint64_t config_generation = 0;
            std::vector<EndpointDnsBindingKey> bindings{};
        };
        struct Registry {
            std::mutex mu;
            std::unordered_map<dns::detail::TransportSnapshot const*, Meta> entries;
        };
        inline auto registry() -> Registry& {
            static Registry r;
            return r;
        }
        struct OwnedSnapshot {
            dns::detail::TransportSnapshot snapshot;
            OwnedSnapshot(std::uint64_t gen, std::vector<std::optional<std::size_t>> obs, Meta meta)
                : snapshot{gen, std::move(obs), {}} {
                auto& r = registry();
                std::lock_guard lk(r.mu);
                r.entries[&snapshot] = std::move(meta);
            }
            ~OwnedSnapshot() {
                try {
                    auto& r = registry();
                    std::lock_guard lk(r.mu);
                    r.entries.erase(&snapshot);
                } catch (...) {}
            }
        };
        inline auto matches(dns::detail::TransportSnapshot const* ptr,
                            relay::SharedOutboundsHandle const& shared_outbounds,
                            std::uint64_t config_generation,
                            std::vector<EndpointDnsBindingKey> const& bindings) noexcept -> bool {
            if (!ptr) return false;
            auto& r = registry();
            std::lock_guard lk(r.mu);
            auto it = r.entries.find(ptr);
            if (it == r.entries.end()) return false;
            auto const& meta = it->second;
            if (meta.has_outbounds != static_cast<bool>(shared_outbounds)) return false;
            if (meta.has_outbounds) {
                auto prev_ob = meta.outbounds.lock();
                if (!prev_ob || prev_ob.get() != shared_outbounds.get()) return false;
            }
            return meta.config_generation == config_generation && meta.bindings == bindings;
        }
    }

    [[nodiscard]] auto prepare_dns_transport_snapshot(config::Config const& config,std::uint64_t generation,
        std::shared_ptr<dns::detail::TransportSnapshot const> const& running,bool rebuild,
        relay::SharedOutboundsHandle shared_outbounds={},std::uint64_t config_generation=0,
        std::span<DnsProtection const> pinned_protections={})
        -> std::expected<std::shared_ptr<dns::detail::TransportSnapshot const>,std::string> {
        if (!uses_dns_groups(config.dns)) return std::shared_ptr<dns::detail::TransportSnapshot const>{};
        std::vector<std::optional<std::size_t>> outbounds;
        outbounds.reserve(config.dns->servers.size());
        for (auto const& server:config.dns->servers)
            outbounds.push_back(server.upstream ? server.upstream->detour_index : std::nullopt);
        auto bindings = collect_endpoint_dns_bindings(config);
        if (!rebuild && running && running->outbounds==outbounds &&
            dns_transport_snapshot_detail::matches(running.get(), shared_outbounds, config_generation, bindings))
            return running;
        if (generation>=dns::detail::TransportSnapshot::generation_limit)
            return std::unexpected("DNS transport generation exhausted");

        dns_transport_snapshot_detail::Meta meta{
            .outbounds = shared_outbounds,
            .has_outbounds = static_cast<bool>(shared_outbounds),
            .config_generation = config_generation,
            .bindings = std::move(bindings),
        };
        auto owned = std::make_shared<dns_transport_snapshot_detail::OwnedSnapshot>(
            generation, std::move(outbounds), std::move(meta));
        auto snapshot = std::shared_ptr<dns::detail::TransportSnapshot>(owned, &owned->snapshot);
        auto eff_pinned = (pinned_protections.empty() && running)
            ? std::span<DnsProtection const>(running->queries) : pinned_protections;
        auto prepared=prepare_dns_transports(config,snapshot,std::move(shared_outbounds),config_generation,eff_pinned);
        if (!prepared) return std::unexpected(std::move(prepared.error()));
        owned->snapshot.queries=std::move(*prepared);
        return snapshot;
    }
}
