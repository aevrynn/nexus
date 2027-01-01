module;
#include <nexus/protocol_mesh.h>
#include <nexus/protocol_wireguard.h>
export module plugin.tailscale.device;
import std;
import plugin.tailscale.control;
import plugin.tailscale.control_messages;
import plugin.tailscale.discovery;
import plugin.tailscale.peer_relay;
import plugin.tailscale.map_session;
import plugin.tailscale.packet_filter;
import plugin.tailscale.replies;
import plugin.tailscale.services;
import plugin.tailscale.wireguard_routes;

export namespace tailscale {
    struct DeviceOptions {
        std::vector<SocketAddress> protected_endpoints;
        std::uint16_t mtu=1280;
        bool accept_routes=false, discover_paths=false, allow_lan=true, force_relay=false;
        std::optional<SocketAddress> stun_server;
        std::string exit_node;
        std::vector<std::string> exit_nodes;
        std::vector<control_messages::Prefix> advertised;
    };

    struct PathSnapshot {
        std::mutex mutex;
        nx_mesh_path_counts counts{};

        auto publish(nx_mesh_path_counts next) noexcept -> void {
            std::lock_guard lock(mutex);
            counts=next;
        }
        auto report() noexcept -> nx_mesh_path_counts {
            std::lock_guard lock(mutex);
            return counts;
        }
    };

    // The host serializes every operation on one executor. This object owns
    // policy and the borrowed peer table from the active Map stream.
    class Device {
    public:
        enum class SendResult { accepted, blocked, dropped };
        struct RelayPacket { Key peer; std::vector<std::uint8_t> bytes; };
    private:
        struct ActivePeer {
            Peer handle;
            wireguard_routes::Peer config;
            std::optional<peer_relay::Target> relay;
        };
        struct DropPort {
            PortApi const& api;
            auto operator()(nx_wg_port* port) const noexcept -> void { api.destroy(port); }
        };
        Services services_;
        nx_ip_host_v1 const& host_;
        nx_mesh_host_v1 const& mesh_;
        std::uint64_t generation_;
        DeviceOptions const& options_;
        PathSnapshot* path_snapshot_;
        std::uint32_t direct_paths_{}, relay_paths_{}, unavailable_paths_{};
        discovery::Paths paths_;
        std::unique_ptr<nx_wg_port,DropPort> port_;
        std::vector<SocketAddress> mandatory_,optional_;
        std::vector<control_messages::Prefix> bypass_;
        std::optional<wireguard_routes::RouteNetwork> network_;
        std::optional<std::chrono::sys_seconds> expires_;
        std::uint64_t revision_{},underlay_version_{};
        std::uint16_t region_{};
        bool uses_exit_{},relay_ready_{},relay_dirty_{},failed_{};
        inplace_vector<ActivePeer,control_messages::max_peers> peers_;
        std::array<std::uint8_t,control_messages::max_peers> positions_{};
        std::vector<Peer> exits_;
        // One paced head can coexist with the full outbound queue. Storage
        // belongs to the device so a map change retires both in one step.
        struct RelayQueue {
            static constexpr std::size_t capacity=64;
            std::array<RelayPacket,capacity+1> slots;
            std::size_t head{},queued{};
            bool pending{};

            auto full(this RelayQueue const& self) noexcept -> bool { return self.queued==capacity; }
            auto clear(this RelayQueue& self) noexcept -> void {
                self.head=self.queued=0;
                self.pending=false;
            }
        };
        std::unique_ptr<RelayQueue> relay_packets_;
        std::deque<RelayPacket> peer_relay_input_;
        mutable ReplyTable replies_;
        map_session::State const* state_{};
        // Keep only the unaccepted IP suffix. WireGuard fills each slot
        // in place and the platform borrows packet views during emit_ip.
        nx_wg_delivery head_;
        std::unique_ptr<nx_wg_delivery[]> tail_;
        auto pending(this Device& self,std::size_t i) noexcept -> nx_wg_delivery& {
            return i ? self.tail_[i-1] : self.head_;
        }
        std::size_t first_{},end_{};
        bool paused_{};

        auto active_peer(Peer) const noexcept -> ActivePeer const*;
        auto publish_paths() noexcept -> void;
        auto tuple(Bytes) const noexcept -> std::optional<Flow>;
        auto outer_peer_allowed(Peer,SocketAddress const&) const noexcept -> bool;
        auto outer_allowed(SocketAddress const&) const noexcept -> bool;
        auto send_auxiliary(SocketAddress,Bytes) -> bool;
        auto send_relay_node(Key const&,Bytes) -> bool;
        auto send_relay(Peer,Bytes) -> int;
        auto receive_auxiliary(SocketAddress,Bytes,Clock::time_point) -> bool;
        auto local(packet_filter::Address const&) const noexcept -> bool;
        auto longest_cidr_match(std::vector<control_messages::Prefix> const&,packet_filter::Address const&) const noexcept
            -> std::optional<std::uint8_t>;
        auto in_advertised_route(packet_filter::Address const&) const noexcept -> bool;
        auto has_more_specific_peer_route(packet_filter::Address const&,std::uint8_t) const noexcept -> bool;
        auto permits(Flow const&,bool) const noexcept -> bool;
        auto valid_output(nx_wg_delivery const&,Clock::time_point) const noexcept -> bool;
        auto attach(wireguard_routes::Plan const&,bool changed) -> bool;
        auto install_map(map_session::State const&,bool paths_only) -> bool;
        auto update_paths() -> bool;
        auto fail() noexcept -> bool { revoke(); failed_=true; return false; }
        auto emit(Clock::time_point now,bool& repoll) -> bool;

    public:
        Device(Services,nx_ip_host_v1 const&,nx_mesh_host_v1 const&,std::uint64_t,DeviceOptions const&,Bytes,PathSnapshot* = nullptr);
        Device(Device const&)=delete;
        auto operator=(Device const&) -> Device& = delete;
        ~Device() { revoke(); }
        [[nodiscard]] auto open() -> bool;
        [[nodiscard]] auto install(map_session::State const&,std::uint64_t installed) -> bool;
        auto revoke() noexcept -> void;
        [[nodiscard]] auto protect(std::span<nx_socket_address const>) -> bool;
        [[nodiscard]] auto send(Bytes,std::size_t exit,std::uint64_t revision,Clock::time_point now) -> SendResult;
        [[nodiscard]] auto poll(std::uint64_t now,std::uint64_t unix_ns,std::uint64_t& next) -> bool;
        [[nodiscard]] auto exit_region(map_session::State const* next=nullptr) const noexcept -> std::uint16_t;
        auto set_stun(SocketAddress server) noexcept -> void {
            paths_.set_stun(server);
            host_.wake(host_.context,generation_);
        }
        auto mapping() const noexcept -> std::optional<SocketAddress> { return paths_.mapped_endpoint(); }
        auto discovery_key() const noexcept -> std::optional<control_messages::DiscoKey> { return paths_.public_key(); }
        auto local_endpoint() const noexcept -> SocketAddress { return from_socket(mesh_.local); }
        auto select_relay(std::uint16_t) noexcept -> void;
        auto relay_ready(bool) noexcept -> void;
        // The writer borrows only during one synchronous WRITE callback.
        // A rate-limited head is looked up afresh on the next callback.
        auto next_relay_packet() noexcept -> RelayPacket const*;
        auto consume_relay_packet() noexcept -> void;
        [[nodiscard]] auto deliver_relay(std::span<std::uint8_t const,32>,Bytes,std::uint64_t now,bool& notified) -> bool;
        auto healthy() const noexcept -> bool { return !failed_; }
    };
}
