module;
#include <nexus/protocol_ip_listener.h>
#include <nexus/protocol_tls_memory.h>
export module plugin.openvpn.server;
import std;
export import plugin.openvpn.tunnel;

export namespace ovpn {
    class Server {
        struct Address {
            std::uint64_t stream;
            std::uint32_t scope;
            std::uint16_t port;
            std::uint8_t family;
            std::array<std::uint8_t, 16> ip;
            explicit Address(nx_ip_link const& link)
                : stream(link.stream), scope(link.remote.scope_id), port(link.remote.port),
                  family(link.remote.ip.family), ip(std::to_array(link.remote.ip.bytes)) {}
            auto operator<=>(Address const&) const = default;
        };

        struct Connection;
        using Schedule = std::multimap<std::uint64_t, Connection*>;

        struct Connection {
            nx_ip_link link;
            Tunnel tunnel;
            TcpFrames frames;
            Schedule::iterator alarm;
            bool announced{};

            Connection(nx_ip_link source, Server& owner, std::uint64_t sid, std::uint64_t now)
                : link(source),
                  tunnel(owner.cfg_, *owner.host_.tls, owner.cfg_.handshake.transport, owner.host_.mtu,
                         sid, now, now + 8000, &owner.pool_, nullptr) {}
        };

        static constexpr std::size_t pending_limit = 64;
        Profile const& cfg_;
        nx_ip_host_v1 const& host_;
        nx_ip_listener_host_v1 const& transport_;
        LeasePool pool_;
        Schedule schedule_;
        // Address indexing is for admission, TCP and authenticated migration.
        // Data packets use the lease rank directly. The peer ID must match
        // the full revision as well as the index before accepting a packet.
        std::map<Address, std::unique_ptr<Connection>> links_;
        std::vector<Connection*> leases_;
        std::size_t pending_{};
        Bytes plaintext_, ciphertext_;
        bool stopped_{};

        [[nodiscard]] auto rank(this Server const& self, std::uint32_t id) noexcept -> std::size_t {
            return (id - 1) % self.cfg_.server->pool.limit;
        }
        [[nodiscard]] auto by_peer(this Server& self, std::uint32_t id) noexcept -> Connection* {
            if (!id || id > 0xfffffe) return nullptr;
            auto index = self.rank(id);
            auto* peer = index < self.leases_.size() ? self.leases_[index] : nullptr;
            return peer && peer->tunnel.peer() == id ? peer : nullptr;
        }
        [[nodiscard]] auto lookup(this Server& self, std::uint64_t revision) noexcept -> Connection* {
            if (!revision) return nullptr;
            auto index = LeasePool::rank(revision);
            auto* peer = index < self.leases_.size() ? self.leases_[index] : nullptr;
            return peer && peer->tunnel.revision() == revision ? peer : nullptr;
        }
        [[nodiscard]] auto admit(nx_ip_link const& link, std::uint64_t now) -> Connection*;
        auto schedule(Connection& connection, std::uint64_t deadline) -> void;
        auto remove(Connection& connection) -> void;
        auto report(Connection const& connection, std::uint32_t events) -> void;
        [[nodiscard]] auto transmit(Connection& connection, Packet packet, std::uint64_t now, bool routed = false) -> bool;
        [[nodiscard]] auto handle(Connection& connection, Outcome out, std::uint64_t now) -> bool;
        auto route(Connection& connection, Packet packet, std::uint64_t now) -> void;
        [[nodiscard]] auto packet(Connection& connection, nx_ip_link const& link, Packet wire, std::uint64_t now) -> bool;
    public:
        Server(Profile const& config, nx_ip_host_v1 const& host, nx_ip_listener_host_v1 const& transport)
            : cfg_(config), host_(host), transport_(transport), pool_(config.server->pool) {}
        auto stop() -> void;
        auto accept(std::uint64_t id, std::uint64_t now) -> int;
        auto disconnected(std::uint64_t id) -> void;
        auto receive(nx_ip_link const& link, Packet data, std::uint64_t now, std::uint64_t& next_ns) -> int;
        auto send(std::uint64_t revision, std::span<nx_ip_packet const> packets, std::uint64_t now) -> int;
        auto resolve(this Server const& self, std::span<nx_ip_packet const> packets, std::uint64_t* revisions) -> void {
            self.pool_.resolve(packets, revisions);
        }
        auto rekey(std::uint32_t peer_id, std::uint64_t now) -> int;
        auto poll(std::uint64_t now, std::uint64_t& next_ns) -> int;
    };
}
