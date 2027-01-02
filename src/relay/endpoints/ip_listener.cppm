module;
#include "../../../include/nexus/protocol_ip_listener.h"
#include "../../../include/nexus/protocol_tls_memory.h"
export module relay.endpoints.ip_listener;
import std;
import platform.wall_clock;
import relay.plugin_keys;
import containers.flat_hash_map;
import config.endpoint_types;
import functional;
import platform.socket_fast_io;
import capy;
import corosio;

export namespace relay::endpoints {
    using ListenerPacket = std::span<std::uint8_t const>;
    using ListenerReply = functional::function_ref<bool(ListenerPacket)>;
    inline constexpr std::size_t ip_listener_batch = 32;

    struct IpListenerCallbacks {
        functional::move_only_function<bool(std::uint32_t, ListenerPacket, ListenerReply)> consume;
        functional::move_only_function<void(ListenerPacket, ListenerReply)> fallback;
        functional::move_only_function<void()> on_peer_routed;
        functional::move_only_function<void()> on_invalid;
        functional::move_only_function<void(std::uint32_t, std::string_view, std::optional<std::string_view>)> on_client_connected;
        functional::move_only_function<void(std::uint32_t)> on_client_disconnected;
        bool start_paused{};
    };

    struct IpListenerStats {
        std::size_t active_clients{};
        std::uint64_t handshakes_completed{}, rekeys_completed{}, auth_token_rekeys{};
        std::uint64_t mtls_verified_clients{}, exit_notifies_received{}, data_rx_packets{}, data_tx_packets{};
        std::optional<std::uint32_t> last_negotiated_cipher;
        std::uint32_t last_active_key_id{};
    };

    struct IpListenerBinding {
        corosio::endpoint local;
        bool stream;
        std::uint32_t flags;
        std::uint16_t mtu;
        nx_ip_port_v1 const& port;
        nx_ip_listener_v1 const& listener;
        std::unique_ptr<plugin::KeyClock> key_clock;
        std::unique_ptr<void, void(*)(void*)> configuration;
        std::shared_ptr<nx_tls_memory_v1 const> tls;
    };

    class IpListenerHost final : public std::enable_shared_from_this<IpListenerHost> {
        static constexpr std::size_t max_tun_pending = 256;
        struct Timer {
            capy::async_event wake;
            std::uint64_t next = UINT64_MAX;
            auto advance(this Timer& self, std::uint64_t when) noexcept -> void {
                if (when >= self.next) return;
                self.next = when;
                self.wake.set();
            }
        };

        struct TcpPeer {
            corosio::tcp_socket socket;
            std::uint64_t id;
            std::deque<std::vector<std::uint8_t>> tx_queue;
            capy::async_event tx_event, drain_event;
            std::optional<std::chrono::steady_clock::time_point> drain_deadline;
            bool closed{}, draining_tx{};
            TcpPeer(corosio::tcp_socket s, std::uint64_t stream) : socket(std::move(s)), id(stream) {}
            auto begin_tx_drain() noexcept -> void;
            auto stop() noexcept -> void;
        };

        corosio::io_context& context_;
        IpListenerBinding binding_;
        IpListenerCallbacks callbacks_;
        nx_ip_host_v1 host_{};
        void* worker_{};
        std::uint64_t generation_{}, next_stream_{};
        std::optional<corosio::udp_socket> udp_;
        std::optional<corosio::tcp_acceptor> acceptor_;
        std::deque<std::pair<corosio::endpoint, std::vector<std::uint8_t>>> udp_tx_queue_;
        bool udp_tx_in_flight_{};
        capy::async_event udp_tx_event_, stop_event_;
        Timer timer_;
        std::stop_source stop_src_;
        // The client task owns its socket. This executor-local index is
        // removed before the task destroys it.
        containers::FlatHashMap<std::uint64_t, TcpPeer*> streams_;
        mutable std::mutex stats_mutex_;
        IpListenerStats stats_data_{};
        std::atomic<std::uint64_t> data_rx_packets_{}, data_tx_packets_{};
        std::atomic<bool> running_flag_{false}, stopped_flag_{true}, admitting_flag_;
        std::atomic<std::size_t> active_tasks_{};
        bool cancelling_{};
        std::mutex cross_tx_mu_;
        struct PendingTx {
            struct Entry { std::uint64_t revision; std::size_t offset, length; };
            std::vector<Entry> entries;
            std::vector<std::uint8_t> bytes;
            auto clear() noexcept -> void { entries.clear(); bytes.clear(); }
        };
        PendingTx cross_tx_q_, draining_tx_;
        std::atomic_bool cross_tx_posted_{};
        std::shared_ptr<IpListenerHost> cross_tx_keepalive_;
        struct CrossTxResume { IpListenerHost* host; auto operator()() const noexcept -> void; };
        struct CrossTxDestroy { IpListenerHost* host; auto operator()() const noexcept -> void; };
        capy::IntrusiveWorkNode<CrossTxResume, CrossTxDestroy> cross_tx_node_;

        auto cancel_all_on_executor() noexcept -> void;
        auto try_udp_fast_send(corosio::endpoint const&, ListenerPacket) noexcept -> platform::FastIoStatus;
        auto transmit(nx_ip_link const&, ListenerPacket) -> int;
        auto observe(nx_ip_identity const&) -> void;
        auto receive(nx_ip_link const&, ListenerPacket) -> bool;
        auto bind_host() -> void;
        auto release_worker() noexcept -> void;
        template<class Fn> auto post_on_executor(Fn&& fn) -> bool;

        static auto stop_watcher(IpListenerHost*) -> capy::task<capy::results<>>;
        static auto udp_rx_loop(IpListenerHost*) -> capy::task<capy::results<>>;
        static auto udp_tx_loop(IpListenerHost*) -> capy::task<capy::results<>>;
        static auto poll_loop(IpListenerHost*) -> capy::task<capy::results<>>;
        static auto run_listener(std::shared_ptr<IpListenerHost>) -> capy::task<>;
        static auto tcp_client_rx(IpListenerHost*, TcpPeer*) -> capy::task<capy::results<>>;
        static auto tcp_client_tx(IpListenerHost*, TcpPeer*) -> capy::task<capy::results<>>;
        static auto tcp_client_drain(IpListenerHost*, TcpPeer*) -> capy::task<capy::results<>>;
        static auto run_tcp_client(std::shared_ptr<IpListenerHost>, std::unique_ptr<TcpPeer>) -> capy::task<>;
        static auto tcp_accept_loop(IpListenerHost*) -> capy::task<capy::results<>>;

    public:
        IpListenerHost(corosio::io_context& ctx, IpListenerBinding binding, IpListenerCallbacks callbacks)
            : context_(ctx), binding_(std::move(binding)), callbacks_(std::move(callbacks)),
              admitting_flag_(!callbacks_.start_paused), cross_tx_node_(CrossTxResume{this}, CrossTxDestroy{this}) {
            bind_host();
        }
        ~IpListenerHost();
        [[nodiscard]] auto start() -> std::expected<std::uint16_t, std::string>;
        auto submit_tun(std::span<ListenerPacket const> packets) -> void;
        auto trigger_rekey(std::uint32_t peer_id) -> bool;
        auto set_admitting(this IpListenerHost& self, bool value) noexcept -> void {
            self.admitting_flag_.store(value, std::memory_order_release);
        }
        auto stop() noexcept -> void;
        [[nodiscard]] auto running(this IpListenerHost const& self) noexcept -> bool {
            return self.running_flag_.load(std::memory_order_acquire);
        }
        [[nodiscard]] auto quiesced(this IpListenerHost const& self) noexcept -> bool {
            return !self.active_tasks_.load(std::memory_order_acquire);
        }
        [[nodiscard]] auto stats() const -> IpListenerStats;
        [[nodiscard]] auto addresses() const -> std::vector<nx_ip_prefix>;
    };

    struct IpListener {
        std::shared_ptr<IpListenerHost> state;
        explicit operator bool() const noexcept { return bool(state); }
        auto start() const -> std::expected<std::uint16_t, std::string> { return state->start(); }
        auto set_admitting(bool value) const noexcept -> void { state->set_admitting(value); }
        auto stop() const noexcept -> void { state->stop(); }
        auto running() const noexcept -> bool { return state->running(); }
        auto quiesced() const noexcept -> bool { return state->quiesced(); }
        auto stats() const -> IpListenerStats { return state->stats(); }
    };

    [[nodiscard]] auto validate_ip_listener(config::IpListenerEndpoint const& cfg)
        -> std::expected<void, std::string>;

    [[nodiscard]] auto make_ip_listener(config::IpListenerEndpoint const& cfg, corosio::io_context& context,
                                         IpListenerCallbacks callbacks = {}, std::shared_ptr<platform::WallClock> const& clock = {})
        -> std::expected<IpListener, std::string>;
}
