export module plugin.wireguard.multi_peer_outbound;
import std;
import plugin.wireguard.packet;
import plugin.wireguard.crypto;
import plugin.wireguard.endpoint;
import plugin.wireguard.identity;
import plugin.wireguard.noise;
import plugin.wireguard.port_types;
import plugin.wireguard.registry;
import plugin.wireguard.routing;

export namespace wireguard {
    enum class PeerActivationState : std::uint8_t {
        asleep,
        waking,
        active,
    };

    enum class MultiPeerError {
        configuration,
        closed,
        full,
        duplicate_peer,
        peer_not_found,
        invalid_prefix,
        no_route,
        queue_full,
        clock,
        entropy,
        protocol,
    };

    struct OutboundPeerSpec {
        Key peer_public{};
        std::optional<SecretKey> psk;
        EndpointAddress endpoint{};
        std::vector<AllowedPrefix> allowed_ips;
        std::size_t mtu = 1420;
        std::chrono::seconds persistent_keepalive{0};
        ReservedProfile reserved{};
        bool on_demand = false;
        std::chrono::seconds idle_timeout{120};
    };

    struct OutboundDatagram {
        PeerHandle peer{};
        EndpointAddress destination{};
        std::vector<std::uint8_t> bytes;
        OutboundKind kind = OutboundKind::data;
        PeerHandle instance{};
        std::uint64_t serial = 0;
    };

    struct InboundPacket {
        PeerHandle peer{};
        std::vector<std::uint8_t> ip_packet;
    };

    struct MultiPeerStats {
        std::size_t peer_count = 0;
        std::size_t active_peers = 0;
        std::size_t waking_peers = 0;
        std::size_t asleep_peers = 0;
        std::uint64_t wakes = 0;
        std::uint64_t sleeps = 0;
        std::uint64_t tx_datagrams = 0;
        std::uint64_t tx_failed = 0;
        std::uint64_t rx_packets = 0;
        std::uint64_t route_misses = 0;
        std::uint64_t rpf_drops = 0;
    };

    // Multi-peer WireGuard outbound router with longest-prefix AllowedIPs dispatch,
    // reverse-path filtering, per-peer reserved-byte profiles (e.g. WARP), and
    // on-demand lazy handshake activation + automatic idle-sleep key cleansing.
    class MultiPeerOutbound {
    public:
        static constexpr std::size_t max_rx_queue = 512;

    private:
        struct Slot {
            bool occupied = false;
            PeerHandle handle{};
            PeerHandle internal_handle{};
            OutboundPeerSpec spec;
            std::optional<Endpoint> endpoint;
            Timestamp saved_timestamp{};
            PeerActivationState state = PeerActivationState::active;
            Clock::time_point last_activity{};
            Clock::time_point next_poll{};
        };

        std::optional<crypto::X25519Private> identity_;
        std::expected<IdentityIngress, identity::Failure> ingress_;
        PeerRegistry<0> registry_;
        routing::RouteTable<0, 0> routes_;
        PeerKeys<0> keys_;
        std::vector<std::unique_ptr<Slot>> slots_;
        std::deque<InboundPacket> rx_queue_;
        std::optional<Clock::time_point> observed_;
        std::size_t next_poll_slot_ = 0;
        bool closed_ = false;
        MultiPeerStats stats_{};

        auto find_by_public(PeerHandle handle) noexcept -> Slot*;
        auto find_by_public(PeerHandle handle) const noexcept -> Slot const*;
        auto find_by_internal(PeerHandle internal) noexcept -> Slot*;
        auto find_by_internal(PeerHandle internal) const noexcept -> Slot const*;
        auto rotate_internal_handle(Slot& slot) -> std::expected<void, MultiPeerError>;
        auto unbind_internal_handle(Slot& slot) noexcept -> void;

        auto observe(Clock::time_point now) noexcept -> std::expected<void, MultiPeerError>;
        auto create_endpoint_for(Slot& slot) -> std::expected<void, MultiPeerError>;
        auto sleep_slot(Slot& slot) noexcept -> void;
        auto wake_slot(Slot& slot, Clock::time_point now) -> std::expected<void, MultiPeerError>;
        auto prepare_handshake(Slot& slot, HandshakeRequest req, Clock::time_point now,
                               std::chrono::system_clock::time_point wall)
            -> std::expected<std::optional<EndpointDatagram>, MultiPeerError>;
        [[nodiscard]] auto sync_registry(Slot& slot) noexcept -> std::expected<void, MultiPeerError>;

        explicit MultiPeerOutbound(crypto::X25519Private identity) noexcept;

    public:
        ~MultiPeerOutbound();
        MultiPeerOutbound(MultiPeerOutbound const&) = delete;
        auto operator=(MultiPeerOutbound const&) -> MultiPeerOutbound& = delete;
        MultiPeerOutbound(MultiPeerOutbound&&) = delete;
        auto operator=(MultiPeerOutbound&&) -> MultiPeerOutbound& = delete;

        [[nodiscard]] static auto create(crypto::Services const& services, SecretKey private_key)
            -> std::expected<std::unique_ptr<MultiPeerOutbound>, MultiPeerError>;

        [[nodiscard]] auto add_peer(OutboundPeerSpec spec, Clock::time_point now)
            -> std::expected<PeerHandle, MultiPeerError>;
        [[nodiscard]] auto remove_peer(PeerHandle handle) noexcept
            -> std::expected<void, MultiPeerError>;
        [[nodiscard]] auto update_peer_endpoint(PeerHandle handle, EndpointAddress endpoint) noexcept
            -> std::expected<void, MultiPeerError>;
        [[nodiscard]] auto set_peer_address(PeerHandle handle, EndpointAddress endpoint, Clock::time_point now)
            -> std::expected<void, MultiPeerError>;

        // Route an inner IPv4/IPv6 packet by longest AllowedIPs prefix match.
        // If the matched peer is on-demand and asleep, transparently wakes it,
        // queues the packet, and schedules handshake initiation.
        [[nodiscard]] auto enqueue_ip(std::span<std::uint8_t const> ip_packet, Clock::time_point now,
                                      std::vector<std::uint8_t>&& storage = {})
            -> std::expected<PeerHandle, MultiPeerError>;

        // Feed an outer UDP datagram from any peer sharing this outbound port.
        // Validates authentication, updates peer state, and enforces strict RPF.
        [[nodiscard]] auto receive_udp(std::span<std::uint8_t const> wire, EndpointAddress source,
                                       Clock::time_point now)
            -> std::expected<bool, MultiPeerError>;

        // Reuse the caller's batch. Each peer has at most one outstanding output.
        // When empty, the returned deadline is the next required timer wake.
        [[nodiscard]] auto poll_tx(Clock::time_point now, std::chrono::system_clock::time_point wall,
                                   std::vector<OutboundDatagram>& out, std::size_t max_datagrams = 64)
            -> std::expected<Clock::time_point, MultiPeerError>;
        [[nodiscard]] auto output_valid(OutboundDatagram const& dg) const noexcept -> bool;
        [[nodiscard]] auto complete_send(OutboundDatagram const& dg, bool success, Clock::time_point now)
            -> bool;

        // Borrow ready plaintext in order, retaining any unaccepted suffix.
        [[nodiscard]] auto received(this MultiPeerOutbound const& self) noexcept -> std::deque<InboundPacket> const& {
            return self.rx_queue_;
        }
        auto consume_rx(this MultiPeerOutbound& self, std::size_t count) noexcept -> void {
            while (count--) self.rx_queue_.pop_front();
        }
        [[nodiscard]] auto peer_state(PeerHandle handle) const noexcept
            -> std::optional<PeerActivationState>;
        [[nodiscard]] auto stats() const noexcept -> MultiPeerStats;
        auto close() noexcept -> void;
    };
}
