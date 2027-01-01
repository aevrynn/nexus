export module cli.tun_host;
import std;
import logging.cli;
import platform.network_state;
import capy;
import corosio;
import config;
import containers.cache_index;
import containers.ring_queue;
import net.datagram_frame;
import net.udp_dial;
import net.udp_socket;
import packet;
import packet.mux;
import platform.socket_options;
import platform.platform_defaults;
import relay;
import relay.dns_routing;
import rules;
import tcp.connection;
import tcp.engine;
import tcp.table;
import udp;
import udp.route;
import uot;
import net.packet_channel;
import cli.tun_device_runtime;
import cli.tun_event_wait;
import cli.tun_fakeip;
import cli.tun_owner_lookup;
import cli.tun_redirect_config;
import cli.tun_tcp;
import cli.tun_tcp_dns;
import cli.tun_udp;
import cli.tun_udp_fragments;
import cli.tun_udp_proxy;
import cli.tun_udp_quic;
import cli.tun_udp_reply_fragments;
export import packet.tun_device;
export import platform.tun_bridge;

export namespace cli::tun_enabled {
    class TunHost {
        using Clock = std::chrono::steady_clock;

        template<class, bool> friend struct TcpChannel;
        friend struct TunTcpOps;
        friend struct TunUdpOps;
        friend struct TunUdpDirectOps;
        friend struct TunUdpProxyOps;
        friend struct TunUdpQuicOps;
        friend struct TunTcpDnsOps;
        friend struct TunFakeIpOps;

        struct TcpFlowSlot {
            capy::async_event read_changed, write_changed;
            bool closed = false;
            auto wake() noexcept -> void { read_changed.set(); write_changed.set(); }
        };
        struct UdpProxyFlow;
#ifdef NEXUS_ENABLE_FAKEIP
        struct UdpAliasFlow;
#endif
        struct UdpReply {
            bool ipv6 = false;
            udp::FlowId flow = 0;
            std::array<std::uint8_t, 16> source{};
            std::uint16_t source_port = 0;
            std::vector<std::uint8_t> payload;
            std::shared_ptr<UdpProxyFlow> owner;
#ifdef NEXUS_ENABLE_FAKEIP
            std::shared_ptr<UdpAliasFlow> alias_owner{};
#endif
        };
        struct PendingWire {
            std::vector<std::uint8_t> wire;
            std::size_t payload_size = 0;
            Clock::time_point deadline{};
            net::UdpEndpoint target{};
        };
        using UdpTxQueue = containers::BoundedRing<PendingWire, 64>;
        // Framed packets are encoded at admission. Channels need the session ID
        // established by the first completed write, so queue its payload and peer.
        struct UdpPacketFlow {
            relay::Session session;
            std::unique_ptr<relay::PacketTunnel> tunnel;
            std::unique_ptr<net::PacketChannel<relay::PacketTunnel>> channel;
            net::DatagramFraming framing{};
            bool needs_uot_request = false;
            UdpTxQueue tx_queue;
            explicit UdpPacketFlow(corosio::io_context& ctx) : session(ctx) {}

            auto attach_packets() -> bool {
                if (!tunnel) return false;
                auto transport = tunnel->transport();
                if (transport.kind == net::PacketTransportKind::channel) {
                    channel = std::make_unique<net::PacketChannel<relay::PacketTunnel>>(*tunnel, transport);
                    if (!channel->active()) return false;
                }
                else if (transport.kind != net::PacketTransportKind::framed) return false;
                framing = transport.framing;
                needs_uot_request = transport.needs_uot_request;
                return true;
            }

            auto cancel_packets() noexcept -> void {
                if (channel) channel->cancel();
                else if (tunnel) tunnel->cancel();
            }

            auto enqueue(net::ProxyAddress const& target, std::span<std::uint8_t const> payload,
                std::chrono::steady_clock::time_point deadline, net::UdpEndpoint peer = {}) -> bool {
                if (tx_queue.full()) return false;
                if (channel) return tx_queue.push_back({{payload.begin(),payload.end()},payload.size(),deadline,peer});
                if (auto wire = net::encode_datagram(framing,target,payload))
                    return tx_queue.push_back({std::move(*wire),payload.size(),deadline});
                return false;
            }

        };
        struct UdpProxyFlow : UdpPacketFlow {
            uot::Address first_target{};
            Clock::time_point connect_deadline{};
            std::size_t outbound = 0;
            bool connected = false, failed = false;
            CachedUdpRoute cached_route{};
            capy::async_event work;
            using UdpPacketFlow::UdpPacketFlow;
        };
        // Late utun replies can loop back to a wildcard socket using the application's port.
        static constexpr auto avoid_udp_port(std::uint16_t source_port) noexcept -> std::uint16_t {
            return platform::host_os_name() == "darwin" ? source_port : 0;
        }
        struct UdpDirectFlow {
            net::UdpDialSockets socket;
            relay::TrafficRegistration traffic;
            std::shared_ptr<relay::RouteSnapshot const> route;
            CachedUdpRoute cached_route{};
            UdpDirectFlow(platform::SocketBinding const* binding, std::uint16_t source_port, relay::TrafficRegistration registration,
                std::shared_ptr<relay::RouteSnapshot const> snapshot)
                : socket(binding, avoid_udp_port(source_port)), traffic(std::move(registration)), route(std::move(snapshot)) {}
        };
#ifdef NEXUS_ENABLE_FAKEIP
        struct UdpAliasFlow : UdpPacketFlow {
            static constexpr std::size_t kMaxPendingPackets = 16;
            static constexpr std::size_t kMaxPendingBytes = 256 * 1024;
            struct PendingPacket {
                std::uint64_t token = 0;
                std::vector<std::uint8_t> payload;
            };
            // Close the socket before the session releases its mapping lease.
            net::UdpDialSockets socket;
            net::ProxyAddress proxy_target{};
            std::size_t outbound = 0;
            bool proxy_ready = false, proxy_failed = false;
            net::UdpEndpoint alias, target;
            std::uint64_t route_generation = 0;
            rules::RouteMode route_mode = rules::RouteMode::rule;
            std::size_t global_outbound = 0;
            std::size_t max_pending_packets = kMaxPendingPackets;
            std::size_t max_pending_bytes = kMaxPendingBytes;
            std::deque<PendingPacket> pending_packets;
            std::size_t pending_bytes = 0;
            auto pop_pending() noexcept -> PendingPacket {
                auto packet = std::move(pending_packets.front());
                pending_packets.pop_front();
                pending_bytes -= std::min(pending_bytes, packet.payload.size());
                return packet;
            }
            [[nodiscard]] auto pending_full() const noexcept -> bool {
                return max_pending_packets != 0 && pending_packets.size() >= max_pending_packets;
            }
            [[nodiscard]] auto pending_bytes_full(std::size_t extra = 0) const noexcept -> bool {
                return max_pending_bytes != 0 && pending_bytes + extra > max_pending_bytes;
            }
            capy::async_event pending_event;
            capy::async_event tx_work;
            [[nodiscard]] auto ready() const noexcept -> bool { return target.port != 0 || proxy_ready; }
            UdpAliasFlow(corosio::io_context& context, platform::SocketBinding const* binding,
                net::UdpEndpoint original, std::uint16_t source_port)
                : UdpPacketFlow(context), socket(binding, avoid_udp_port(source_port)), alias(original) {}
        };
        using UdpAliases = containers::SlotMap<udp::FlowId, std::shared_ptr<UdpAliasFlow>, 20>;
        UdpAliases udp4_aliases, udp6_aliases;
#endif
        TunRedirectConfig redirect;
        relay::Server& parent;
        config::TunInbound cfg;
        std::optional<relay::DnsRouting> initial_dns_routing;
        relay::Server routing{relay::RoutingOnly{}};
        TunDeviceRuntime device;
        TunEventWait events;
        std::shared_ptr<platform::ExternalTunBridge> bridge_handle;
        Clock::time_point next_udp_sweep{};
        std::atomic_bool tx_notify{false};
        static constexpr std::uint8_t reset_udp = 1, reclaim_dns = 2, drain_dns = 4;
        std::atomic<std::uint8_t> pending_control{0};
        packet::DeviceLimits link_limits;
        packet::MemoryLink link, tcp4_link, udp_link, tcp6_link;
        packet::MemorySwitch mux;
        std::optional<tcp::ConnectionTable> table4;
        std::optional<tcp::ConnectionTable6> table6;
        std::optional<tcp::MemoryEngine> engine4;
        std::optional<tcp::MemoryEngine6> engine6;
        std::optional<udp::RoutedBridge4> udp4;
        std::optional<udp::RoutedBridge6> udp6;
        TunUdpFragments udp_fragments;
        TunUdpReplyFragments udp_reply_fragments;
        bool proxy_replies_first = true;
#ifdef NEXUS_ENABLE_FAKEIP
        static constexpr std::size_t udp_groups = 4;
#else
        static constexpr std::size_t udp_groups = 2;
#endif
        std::size_t udp_group = 0;
        std::array<udp::FlowId, udp_groups> udp_next{};
        // Resume a portable socket scan at the next flow when a burst fills the link.
        auto scan_udp_group(std::size_t group, auto& flows, auto&& visit) -> void {
            auto it = flows.find(udp_next[group]);
            for (auto left = flows.size(); left && !udp_reply_fragments.blocked(); --left) {
                if (it == flows.end()) it = flows.begin();
                if (it == flows.end()) break;
                auto const& [id, flow] = *it++;
                visit(id, *flow);
            }
            udp_next[group] = it == flows.end() ? 0 : it->first;
        }
        TunUdpQuicPending udp_quic_pending;
        TunUdpDirectOps::State udp_protection;
        TunUdpOwnerCache udp_owner_cache;
        std::uint64_t udp_icmp_window_ms = 0;
        unsigned udp_icmp_replies = 0;
        std::uint64_t udp_self_loop_drops = 0;
        containers::FlatIdMap<std::uint64_t, std::shared_ptr<TcpFlowSlot>> tcp4_flows, tcp6_flows;
        containers::SlotMap<std::uint64_t, std::shared_ptr<UdpDirectFlow>, 20> udp4_direct, udp6_direct;
        using UdpProxyFlows = containers::FlatIdMap<udp::FlowId, std::vector<std::shared_ptr<UdpProxyFlow>>>;
        UdpProxyFlows udp4_proxy, udp6_proxy;
        containers::BoundedRing<UdpReply, TunUdpProxyOps::kMaxUdpReplies> udp_replies;
        std::unique_ptr<std::uint8_t[]> udp_poll_buf;
        std::uint64_t last_udp_expire_ms = 0;
        std::array<std::uint64_t, 2> iss_key_{};
        std::uint64_t iss_counter_ = 0;
        bool iss_seeded_ = false, in_blocking_poll_ = false, dns_detours_configured_ = false;
        std::thread::id pump_thread_id_{};
        std::atomic_bool stop_flag{false}, draining_flag{false}, failed_flag{false}, close_wake_{false};
        std::atomic<std::size_t> active_flows{0};
        std::optional<std::string> failure_msg;
        mutable std::mutex failure_mutex;
        void (*failure_wake_)() noexcept = nullptr;
        logging::Runtime const* logs_ = nullptr;
        std::mutex policy_mutex;
        std::thread worker;
        bool start_attempted = false;

        auto record_failure(std::string msg) -> void;
        auto udp_rx_buffer() -> std::span<std::uint8_t, 65536>;
        auto next_iss(std::uint64_t now) noexcept -> std::uint32_t;
        auto notify_tx() noexcept -> void;
        auto queue_udp_reply(packet::Bytes bytes) -> bool;
        auto drain_udp_replies(std::uint64_t now) -> bool;
        template<bool IsV6> auto step_tcp(std::uint64_t now, std::uint32_t iss) -> bool;
        auto valid_output(packet::QueuedPacket const& output) const noexcept -> bool;
        auto device_name() const noexcept -> std::string_view;
        auto configure_dns_detours(bool hijacked = true) noexcept -> void;
        auto init_engines_and_spawn() -> std::expected<void, std::string>;
        auto start_bridge_impl(std::shared_ptr<platform::ExternalTunBridge> bridge) -> std::expected<std::string, std::string>;
        auto start_impl(std::optional<packet::PlatformTun> supplied = {}) -> std::expected<std::string, std::string>;
        auto pump_loop() noexcept -> void;
        auto release_device() noexcept -> void;
        auto stop_internal() noexcept -> void;
    public:
        TunHost(relay::Server& routing_source, config::TunInbound options,
            TunRedirectConfig redirect = {}, std::optional<relay::DnsRouting> initial_dns = {},
            void (*failure_wake)() noexcept = nullptr, logging::Runtime const* logs = nullptr);
        ~TunHost();
        TunHost(TunHost const&) = delete;
        auto operator=(TunHost const&) -> TunHost& = delete;

        [[nodiscard]] auto start() -> std::expected<std::string, std::string>;
        // Uses an already configured TUN descriptor. The address and route
        // configuration belongs to the embedding host.
        [[nodiscard]] auto start(packet::PlatformTun device) -> std::expected<std::string, std::string>;
        [[nodiscard]] auto start(std::shared_ptr<platform::ExternalTunBridge> bridge)
            -> std::expected<std::string, std::string>;
        [[nodiscard]] auto healthy() const noexcept -> bool;
        auto request_memory_reclaim(std::uint8_t level) noexcept -> void;
        auto request_network_change(std::shared_ptr<platform::network::Snapshot const> const& previous,
            std::shared_ptr<platform::network::Snapshot const> const& current) noexcept -> void;
        [[nodiscard]] auto queue_outbound_probe(std::shared_ptr<relay::OutboundProbe>) -> bool;
        [[nodiscard]] auto failure() const -> std::optional<std::string>;
        [[nodiscard]] auto update_route_sets(config::TunInbound const& next_tun) -> std::expected<void, std::string>;
        auto begin_drain() noexcept -> void;
        [[nodiscard]] auto drained() const noexcept -> bool;
        auto stop() noexcept -> void;
    };

    [[nodiscard]] auto update_active_tun_host_route_sets(relay::Server const* server,
        config::TunInbound const& next_tun) -> std::expected<bool, std::string>;
}
