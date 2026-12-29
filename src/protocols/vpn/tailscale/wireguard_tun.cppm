export module tailscale.wireguard_tun;
import std;
import containers.inplace_vector;
import containers.swiss_group;
import containers.lru_slab;
import net.udp_socket;
import tailscale.control;
import tailscale.control_messages;
import tailscale.discovery;
import tailscale.magic_dns;
import tailscale.map_session;
import tailscale.netlink_worker;
import tailscale.packet_filter;
import tailscale.wireguard_routes;
import packet.endpoint_tun;
import wireguard;
import wireguard.port;
import wireguard.port_types;
import wireguard.routing;

export namespace tailscale::wireguard_tun {
    struct Options {
        std::string_view interface;
        net::UdpEndpoint local_endpoint;
        std::span<const net::UdpEndpoint> protected_endpoints;
        std::uint16_t mtu = 1280;
        bool accept_routes = false;
        std::uint16_t relay_region = 0;
        bool discover_paths = false;
        std::optional<net::UdpEndpoint> stun_server;
        std::optional<control::NodePublic> exit_node;
        std::string_view exit_node_name;
        bool exit_node_allow_lan_access = true;
        bool force_relay_only = false;
        std::span<const control_messages::Prefix> advertise_routes;
        std::shared_ptr<magic_dns::Resolver> magic_dns;
        std::vector<std::string> exit_nodes;
    };

    namespace detail {
        struct Flow {
            packet_filter::Address source, destination;
            std::uint8_t protocol = 0;
            std::uint16_t source_port = 0, destination_port = 0;
            auto operator==(Flow const&) const -> bool = default;
            auto reverse() const noexcept -> Flow { return {destination, source, protocol, destination_port, source_port}; }
        };

        // Each expiry queue has a single TTL, so its least recent entry expires first.
        class ReplyTable {
            using Time = std::chrono::steady_clock::time_point;
            using Peer = wireguard::routing::PeerHandle;
            struct Reply { Time expires; Peer peer; };
            struct Hash {
                auto operator()(Flow const& flow) const noexcept -> std::size_t {
                    auto addresses = containers::mul_mix64(
                        containers::fast_hash_bytes(std::span<const std::uint8_t>(flow.source.bytes)),
                        containers::fast_hash_bytes(std::span<const std::uint8_t>(flow.destination.bytes)));
                    auto ports = (std::uint64_t{flow.protocol} << 32) |
                        (std::uint64_t{flow.source_port} << 16) | flow.destination_port;
                    return containers::mul_mix64(addresses, containers::fast_hash_u64(ports));
                }
            };
            using Table = containers::LruSlab<Flow, Reply, Hash>;
            static constexpr auto limit = std::numeric_limits<std::uint32_t>::max();
            Table tcp_{limit}, other_{limit};

            auto table(Flow const& flow) noexcept -> Table& { return flow.protocol == 6 ? tcp_ : other_; }
            static auto expiry(Flow const& flow, Time now) noexcept -> Time {
                return now + std::chrono::seconds(flow.protocol == 6 ? 300 : 30);
            }
            static auto expire(Table& entries, Time now) noexcept -> void {
                while (auto id = entries.lru_index()) {
                    if (entries.slot_value(*id).expires > now) break;
                    entries.erase(*id);
                }
            }
        public:
            auto clear() noexcept -> void { tcp_ = Table{limit}; other_ = Table{limit}; }
            auto forget(Peer peer) noexcept -> void {
                for (auto* entries : {&tcp_, &other_}) {
                    entries->for_each([&](std::uint32_t id, Flow const&, Reply const& reply) noexcept {
                        if (reply.peer == peer) entries->erase(id);
                    });
                    if (entries->empty()) *entries = Table{limit};
                }
            }
            enum class Match { missing, wrong_peer, accepted };
            auto match(Flow const& flow, Peer peer, Time now, bool refresh) noexcept -> Match {
                auto& entries = table(flow);
                auto id = entries.find_index(flow);
                if (!id) return Match::missing;
                auto& reply = entries.slot_value(*id);
                if (reply.expires <= now) {
                    entries.erase(*id);
                    return Match::missing;
                }
                if (reply.peer != peer) return Match::wrong_peer;
                if (refresh) {
                    reply.expires = expiry(flow, now);
                    entries.touch(*id);
                }
                return Match::accepted;
            }
            auto remember(Flow const& outgoing, Peer peer, Time now) -> void {
                auto& entries = table(outgoing);
                expire(tcp_, now);
                expire(other_, now);
                if (auto id = entries.emplace(outgoing.reverse()))
                    entries.slot_value(*id) = Reply{expiry(outgoing, now), peer};
            }
        };
    }

    // Thread-safe WireGuard+TUN device wrapper for Tailscale control snapshots.
    // A failed update withdraws the device, peer permissions, and MagicDNS records.
    class Device {
    public:
        enum class SendResult { accepted, blocked, dropped };
        struct PacketProgress {
            bool repoll = false;
            bool blocked = false;
        };
        struct RelayPacket {
            wireguard::Key peer;
            std::vector<std::uint8_t> bytes;
            std::uint64_t revision;
        };
        struct UserspaceNetwork {
            std::optional<std::array<std::uint8_t,4>> ipv4;
            std::optional<std::array<std::uint8_t,16>> ipv6;
            std::uint64_t revision;
        };

    private:
        using Clock = std::chrono::steady_clock;
        using Bytes = std::span<const std::uint8_t>;
        using Peer = wireguard::routing::PeerHandle;
        struct Outer {
            Device* owner = nullptr;
            auto allows(net::UdpEndpoint const& ep) const noexcept -> bool;
            auto allows_peer(wireguard::routing::PeerHandle p, net::UdpEndpoint const& ep) const noexcept -> bool;
            auto allows_exit(Peer peer, std::uint8_t family) const noexcept -> bool;
            auto allows_exit_reply(Peer peer, Bytes wire, Clock::time_point now) const noexcept -> bool;
            auto receive_auxiliary(net::UdpEndpoint const& src, Bytes b, Clock::time_point now) const -> bool;
            auto send_relay(wireguard::routing::PeerHandle p, Bytes b) const -> std::expected<void, std::error_code>;
        };
        using Port = wireguard::UdpPort<64, 32, 2048, 64, wireguard::PortNoHooks, Outer>;
        struct ActivePeer { wireguard::routing::PeerHandle handle; wireguard_routes::Peer config; };
        using Flow = detail::Flow;
        mutable std::mutex mutex_;
        Options options_;
        std::string interface_owned_;
        std::vector<net::UdpEndpoint> protected_endpoints_owned_, optional_protected_endpoints_owned_;
        std::string exit_node_name_owned_;
        // Names borrow the immutable option strings for this device's lifetime.
        std::map<std::string_view, Peer, std::less<>> exits_;
        std::vector<control_messages::Prefix> advertise_routes_owned_, lan_bypass_routes_;
        std::shared_ptr<magic_dns::Resolver> magic_dns_;
        discovery::Paths paths_;
        std::expected<Port, wireguard::PortFailure> port_;
        mutable wireguard_tun_detail::NetlinkWorker netlink_;
        bool tun_ready_ = false;
        std::uint64_t netlink_sync_ver_ = 0, last_underlay_ver_ = 0;
        std::vector<std::uint8_t> tun_scratch_{std::vector<std::uint8_t>(65536)};
        std::vector<std::uint8_t> pending_tun_tx_, pending_tun_rx_;
        std::optional<packet::EndpointTunConfig> desired_tun_cfg_, applied_tun_cfg_;
        std::optional<wireguard_routes::RouteNetwork> userspace_network_, desired_network_, applied_network_;
        std::uint64_t userspace_revision_ = 0, relay_revision_ = 0, applied_tun_version_ = 0;
        containers::inplace_vector<ActivePeer, 64> peers_;
        std::array<std::uint8_t, 64> peer_positions_{};
        auto active_peer(wireguard::routing::PeerHandle handle) const noexcept -> ActivePeer const* {
            if (handle.slot >= peer_positions_.size()) return nullptr;
            auto pos = peer_positions_[handle.slot];
            return pos < peers_.size() && peers_[pos].handle == handle ? &peers_[pos] : nullptr;
        }
        map_session::State const* state_ = nullptr;
        std::optional<std::chrono::sys_seconds> expires_;
        mutable detail::ReplyTable replies_;
        bool failed_ = false, closed_ = false, relay_ready_ = false, relay_dirty_ = false, uses_exit_node_ = false, applied_uses_exit_node_ = false;
        std::deque<RelayPacket> relay_packets_;
        void (*relay_wake_fn_)(void*) noexcept = nullptr;
        void* relay_wake_ctx_ = nullptr;
        void (*packet_wake_fn_)(void*) noexcept = nullptr;
        void* packet_wake_ctx_ = nullptr;
        bool relay_input_pending_ = false;

        static auto tuple(Bytes wire) noexcept -> std::optional<Flow>;
        static auto same(wireguard_routes::Peer const& a, wireguard_routes::Peer const& b) noexcept -> bool;
        auto receive_auxiliary(net::UdpEndpoint source, Bytes bytes, Clock::time_point now) -> bool;
        auto outer_peer_allowed(wireguard::routing::PeerHandle peer, net::UdpEndpoint const& source) const noexcept -> bool;
        auto outer_allowed(net::UdpEndpoint const& endpoint) const noexcept -> bool;
        auto send_relay_node_locked(wireguard::Key const& peer, Bytes bytes) -> bool;
        auto send_relay(wireguard::routing::PeerHandle peer, Bytes bytes) -> std::expected<void, std::error_code>;
        auto local(packet_filter::Address const& address) const noexcept -> bool;
        auto longest_cidr_match(std::vector<control_messages::Prefix> const& cidrs, packet_filter::Address const& address) const noexcept -> std::optional<std::uint8_t>;
        auto in_advertised_route(packet_filter::Address const& address) const noexcept -> bool;
        auto has_more_specific_peer_route(packet_filter::Address const& address, std::uint8_t min_bits) const noexcept -> bool;
        auto permits(Flow const& flow, bool explicit_exit) const noexcept -> bool;
        auto tun_send(Bytes wire, std::optional<Peer> exit = {}) -> SendResult;
        auto tun_receive_packet() noexcept -> std::expected<std::optional<Port::Packet>, wireguard::PortFailure>;
        auto tun_valid_output(Port::Packet const& packet) const noexcept -> bool;
        auto fail_locked() noexcept -> bool;
        auto attach_locked(wireguard_routes::Plan const& plan, bool paths_only = false) -> bool;
        auto sync_netlink_locked() -> bool;
        auto pump_tun_locked(PacketProgress& progress) -> bool;
        auto install_locked(map_session::State const& state, bool paths_only = false) -> bool;
        auto revoke_locked() noexcept -> void;
        auto exit_node_relay_region_locked(map_session::State const* next_state) const noexcept -> std::uint16_t;

    public:
        Device(std::span<const std::uint8_t> key, Options options);
        ~Device();
        Device(Device const&) = delete;
        auto operator=(Device const&) -> Device& = delete;
        auto open() -> bool;
        auto local_endpoint() const -> std::optional<net::UdpEndpoint>;
        auto mapping() const noexcept -> std::optional<net::UdpEndpoint>;
        auto discovery_key() const noexcept -> std::optional<control_messages::DiscoKey>;
        auto healthy() const noexcept -> bool;
        [[nodiscard]] auto drained() const noexcept -> bool;
        auto shutdown_tun() noexcept -> bool;
        auto install(map_session::State const&, std::uint64_t installed_revision = 0) -> bool;
        auto revoke() noexcept -> void;
        auto poll(PacketProgress& progress) -> bool;
        auto poll() -> bool { PacketProgress progress; return poll(progress); }
        auto userspace_network() const noexcept -> std::optional<UserspaceNetwork>;
        auto submit_ip(std::span<const std::uint8_t>) -> SendResult;
        auto submit_ip(std::span<const std::uint8_t>, std::string_view exit, std::optional<std::uint64_t> revision = {}) -> SendResult;
        auto send_ip(std::span<const std::uint8_t> b) -> bool { return submit_ip(b) == SendResult::accepted; }
        auto receive_ip() -> std::optional<std::vector<std::uint8_t>>;
        auto select_relay(std::uint16_t region) noexcept -> void;
        auto relay_ready(bool) noexcept -> void;
        auto set_relay_wake(void(*fn)(void*) noexcept, void*) noexcept -> void;
        auto set_tun_wake(void(*fn)(void*) noexcept, void*) noexcept -> void;
        auto add_protected_endpoint(net::UdpEndpoint ep, bool optional = false, bool flush = true) -> bool;
        [[nodiscard]] auto flush_tun_sync(std::chrono::milliseconds timeout = std::chrono::seconds(2)) noexcept -> bool;
        [[nodiscard]] auto tun_sync_pending() const noexcept -> bool;
        [[nodiscard]] auto sync_tun_state() noexcept -> bool;
        [[nodiscard]] auto applied_tun_config() const -> std::optional<packet::EndpointTunConfig>;
        [[nodiscard]] auto applied_tun_snapshot() const -> std::pair<std::uint64_t, std::optional<packet::EndpointTunConfig>>;
        [[nodiscard]] auto applied_tun_excludes() const -> std::optional<std::vector<packet::TunCidr>>;
        [[nodiscard]] auto exit_node_relay_region(map_session::State const* next_state = nullptr) const noexcept -> std::uint16_t;
        [[nodiscard]] auto watch_fds_with_gen(bool blocked = false) const noexcept -> std::pair<std::array<int, 2>, std::uint64_t>;
        [[nodiscard]] auto device_name() const -> std::string;
        [[nodiscard]] auto has_active_peers() const noexcept -> bool;
        [[nodiscard]] auto lan_bypass_routes() const -> std::vector<control_messages::Prefix>;
        [[nodiscard]] auto magic_dns() const noexcept -> std::shared_ptr<magic_dns::Resolver>;
        auto next_relay_packet() -> std::optional<RelayPacket>;
        auto valid_relay_packet(RelayPacket const&) const noexcept -> bool;
        auto deliver_relay(wireguard::Key const&, std::span<const std::uint8_t>) -> bool;
    };
}
