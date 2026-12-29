// OpenVPN Server Endpoint Host interface (UDP & TCP, TLS 1.3 mTLS, tls-crypt-v2, live soft-reset).
export module relay.endpoints.openvpn_server_impl;
import relay.endpoints.openvpn_server;
import std;
import containers.flat_hash_map;
import config.endpoint_types;
import functional;
import openvpn.types;
import platform.socket_fast_io;
import tls.mtls;
import relay.endpoints.openvpn_server_pool;
import relay.endpoints.openvpn_server_session;
import capy;
import corosio;

export namespace relay::endpoints {
    class OpenVpnServerHost final : public OpenVpnServer, public std::enable_shared_from_this<OpenVpnServerHost> {
        static constexpr std::size_t kMaxPendingHandshakes = 64;
        static constexpr std::size_t kMaxPendingTunTx = 256;

        struct ArmedTimer {
            capy::async_event wake;
            std::optional<std::uint64_t> armed_ms;
            bool pending = false;
            auto begin_tick() noexcept -> void { wake.clear(); pending = false; armed_ms.reset(); }
            auto wake_unconditional() noexcept -> void { wake.set(); }
            auto maybe_wake(bool force, std::optional<std::uint64_t> dl) noexcept -> void {
                if (!pending && (force || (dl && (!armed_ms || *dl < *armed_ms)))) { pending = true; wake.set(); }
            }
        };

        struct UdpPeer {
            corosio::endpoint remote;
            ovpn_srv_detail::ServerEndpointKey ep_key;
            ovpn_srv_detail::ServerClientSession session;
            bool connected_notified = false, registered = false;
            UdpPeer(corosio::endpoint r, ovpn_srv_detail::ServerSharedConfig const& sh,
                    ovpn_srv_detail::IpLeasePool& pool, std::uint64_t sid, std::uint64_t ms);
        };

        struct TcpPeer : std::enable_shared_from_this<TcpPeer> {
            corosio::tcp_socket socket;
            ovpn_srv_detail::ServerClientSession session;
            std::deque<std::vector<std::uint8_t>> tx_queue;
            capy::async_event tx_event;
            ArmedTimer timer;
            std::vector<std::uint8_t> rx_buf;
            std::size_t rx_head = 0;
            std::optional<std::chrono::steady_clock::time_point> drain_deadline;
            bool closed = false, draining_tx = false, connected_notified = false, registered = false;
            TcpPeer(corosio::tcp_socket s, ovpn_srv_detail::ServerSharedConfig const& sh,
                    ovpn_srv_detail::IpLeasePool& pool, std::uint64_t sid, std::uint64_t ms);
            auto enqueue_framed(std::vector<std::uint8_t> f) -> bool;
            auto enqueue_wire(std::span<std::uint8_t const> w) -> bool;
            auto begin_tx_drain() noexcept -> void;
            auto stop() noexcept -> void;
        };

        corosio::io_context& context_;
        ovpn_srv_detail::ServerSharedConfig shared_;
        OpenVpnServerCallbacks callbacks_;
        ovpn_srv_detail::IpLeasePool pool_;
        std::optional<corosio::udp_socket> udp_;
        std::optional<corosio::tcp_acceptor> acceptor_;
        std::deque<std::pair<corosio::endpoint, std::vector<std::uint8_t>>> udp_tx_queue_;
        bool udp_tx_in_flight_ = false;
        capy::async_event udp_tx_event_, stop_event_;
        ArmedTimer udp_timer_;
        std::stop_source stop_src_;
        containers::FlatHashMap<ovpn_srv_detail::ServerEndpointKey, std::shared_ptr<UdpPeer>, ovpn_srv_detail::ServerEndpointKeyHash> udp_pending_by_ep_, udp_by_ep_;
        containers::FlatHashMap<std::uint32_t, std::shared_ptr<UdpPeer>> udp_by_pid_;
        std::vector<std::shared_ptr<TcpPeer>> tcp_pending_;
        containers::FlatHashMap<std::uint32_t, std::shared_ptr<TcpPeer>> tcp_by_pid_;
        mutable std::mutex stats_mutex_;
        OpenVpnServerStats stats_data_{};
        std::atomic<std::uint64_t> data_rx_packets_{0}, data_tx_packets_{0};
        std::atomic<std::uint16_t> bound_port_val_{0};
        std::atomic<bool> running_flag_{false}, stopped_flag_{false}, admitting_flag_{true};
        std::atomic<std::size_t> active_tasks_{0};
        std::mutex cross_tx_mu_;
        struct PendingTx {
            struct Entry { std::uint32_t peer; std::size_t offset, length; };
            std::vector<Entry> entries;
            std::vector<std::uint8_t> bytes;
            auto clear() noexcept -> void { entries.clear(); bytes.clear(); }
        };
        PendingTx cross_tx_q_, draining_tx_;
        auto enqueue_packets(std::span<OpenVpnPacket const>, std::span<std::uint32_t const>) -> bool;
        std::atomic_bool cross_tx_posted_{false};
        std::shared_ptr<OpenVpnServerHost> cross_tx_keepalive_;
        struct CrossTxResume { OpenVpnServerHost* host; auto operator()() const noexcept -> void; };
        struct CrossTxDestroy { OpenVpnServerHost* host; auto operator()() const noexcept -> void; };
        capy::IntrusiveWorkNode<CrossTxResume, CrossTxDestroy> cross_tx_node_;


        auto record_ctrl_stats(ovpn_srv_detail::ServerClientSession const& sess, bool est, bool rekey, bool tok, bool exit_n) -> void;
        auto record_outcome(ovpn_srv_detail::ServerClientSession const& sess, ovpn_srv_detail::SessionOutcome const& out, bool& notified) -> void;
        auto record_data_rx(ovpn_srv_detail::ServerClientSession const& sess, ovpn_srv_detail::DataRxResult const& dr) -> void;
        auto update_active_client_count() -> void;
        auto release_and_notify(ovpn_srv_detail::ServerClientSession& sess, bool was_notified) -> void;
        auto stop_all_tcp_peers() noexcept -> void;
        auto cancel_all_on_executor() noexcept -> void;
        auto endpoint_owned_by_other(ovpn_srv_detail::ServerEndpointKey const& k, std::shared_ptr<UdpPeer> const& peer) const noexcept -> bool;
        auto try_udp_fast_send(corosio::endpoint const& dst, std::span<std::uint8_t const> pkt) noexcept -> platform::FastIoStatus;
        auto enqueue_udp_tx(corosio::endpoint const& dst, std::vector<std::uint8_t> pkt) -> bool;
        auto promote_udp_peer(std::shared_ptr<UdpPeer> const& peer) -> void;
        auto remove_udp_peer(std::shared_ptr<UdpPeer> const& peer) -> void;
        auto remove_tcp_peer(std::shared_ptr<TcpPeer> const& peer) -> void;
        auto cleanup_udp_state() -> void;
        template<class Fn> auto post_on_executor(Fn&& fn) -> bool;
        auto route_client_ip(std::uint32_t peer_id, OpenVpnPacket packet) -> void;
        auto send_ip_to_peer_on_executor(std::uint32_t peer_id, std::span<std::uint8_t const> ip_packet) -> bool;
        auto trigger_rekey_on_executor(std::uint32_t peer_id) -> bool;
        auto handle_udp_datagram(corosio::endpoint const& src, std::span<std::uint8_t const> wire, std::uint64_t ms) -> void;

        static auto stop_watcher(OpenVpnServerHost* self) -> capy::task<capy::results<>>;
        static auto udp_rx_loop(OpenVpnServerHost* self) -> capy::task<capy::results<>>;
        static auto udp_tx_loop(OpenVpnServerHost* self) -> capy::task<capy::results<>>;
        static auto udp_timer_loop(OpenVpnServerHost* self) -> capy::task<capy::results<>>;
        static auto run_udp(std::shared_ptr<OpenVpnServerHost> self) -> capy::task<>;
        static auto tcp_client_rx(OpenVpnServerHost* self, TcpPeer* peer) -> capy::task<capy::results<>>;
        static auto tcp_client_tx(OpenVpnServerHost* self, TcpPeer* peer) -> capy::task<capy::results<>>;
        static auto tcp_client_timer(OpenVpnServerHost* self, TcpPeer* peer) -> capy::task<capy::results<>>;
        static auto run_tcp_client(std::shared_ptr<OpenVpnServerHost> self, std::shared_ptr<TcpPeer> peer) -> capy::task<>;
        static auto tcp_accept_loop(std::shared_ptr<OpenVpnServerHost> self) -> capy::task<capy::results<>>;
        static auto run_tcp_accept(std::shared_ptr<OpenVpnServerHost> self) -> capy::task<>;

    public:
        OpenVpnServerHost(corosio::io_context& ctx, ovpn_srv_detail::ServerSharedConfig sh,
                          OpenVpnServerCallbacks cb, ovpn_srv_detail::IpLeasePool p);
        ~OpenVpnServerHost() override;
        OpenVpnServerHost(OpenVpnServerHost const&) = delete;
        auto operator=(OpenVpnServerHost const&) -> OpenVpnServerHost& = delete;
        OpenVpnServerHost(OpenVpnServerHost&&) = delete;
        auto operator=(OpenVpnServerHost&&) -> OpenVpnServerHost& = delete;

        // Bind UDP or TCP listener and spawn event-driven Corosio server coroutines.
        // Returns the actual bound listening port (supports ephemeral port 0 in tests).
        [[nodiscard]] auto start() -> std::expected<std::uint16_t, std::string> override;

        auto submit_tun(std::span<OpenVpnPacket const> packets) -> void override;

        // Trigger a server-initiated live CONTROL_SOFT_RESET_V1 rekey on an active client session.
        auto trigger_rekey(std::uint32_t peer_id) -> bool override;

        // Cancel listeners and client sessions cleanly without blocking sleep.
        auto set_admitting(bool admitting) noexcept -> void override;
        auto stop() noexcept -> void override;

        [[nodiscard]] auto running() const noexcept -> bool override;
        [[nodiscard]] auto quiesced() const noexcept -> bool override;
        [[nodiscard]] auto bound_port() const noexcept -> std::uint16_t override;
        [[nodiscard]] auto stats() const -> OpenVpnServerStats override;
    };
}
