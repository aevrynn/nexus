module;
#include <nexus/protocol_mesh.h>
#include <nexus/protocol_wireguard.h>
export module plugin.netbird.worker;
import std;
import plugin.netbird.auth;
import plugin.netbird.config;
import plugin.netbird.dns;
import plugin.netbird.ice;
import plugin.netbird.login;
import plugin.netbird.management;
import plugin.netbird.network_map;
import plugin.netbird.protocol;
import plugin.netbird.relay;
import plugin.netbird.relay_quic;
import plugin.netbird.routes;
import plugin.netbird.signal;
import plugin.netbird.turn;
import plugin.sdk.stun;

export namespace netbird {
    inline constexpr auto second=std::uint64_t{1'000'000'000};
    inline constexpr auto never=std::numeric_limits<std::uint64_t>::max();
    inline constexpr std::size_t max_peers=64;
    inline constexpr std::size_t foreign_relay_limit=4;
    enum Slot : std::size_t {
        management_slot,signal_slot,relay_slot,stun_slot,turn_slot,login_slot,foreign_slot,
        channel_count=foreign_slot+foreign_relay_limit,
    };
    inline constexpr nx_option_text dial_roles[]{text("management"),text("signal"),text("relay")};
    inline auto same(nx_wg_handle a,nx_wg_handle b) noexcept -> bool {
        return a.slot==b.slot && a.generation==b.generation;
    }
    struct Channel {
        std::uint64_t id=0,retry=0;
        bool active=false;
    };
    struct Peer {
        Key key;
        relay::PeerId relay_id;
        nx_wg_handle handle{};
        PeerRoutes routes;
        std::optional<ice::Path> path;
        std::unique_ptr<ice::Peer> ice;
        std::uint64_t offer_at=0;
        std::optional<Address> relay_instance;
        std::size_t relay_slot_index=channel_count;
        bool controller=false;
    };

    class Worker {
        struct RelayedPacket {
            Key sender;
            Buffer wire;
        };
        struct ForeignRelay {
            std::optional<Address> address;
            std::optional<relay::Client> client;
        };
        Config& config_;
        nx_ip_host_v1 const& ip_;
        nx_mesh_host_v1 const& host_;
        std::uint64_t generation_;
        std::unique_ptr<nx_wg_port,decltype(nx_wireguard_port_v1::destroy)> port_;
        std::vector<Peer> peers_;
        std::array<std::uint8_t,max_peers> positions_{};
        std::optional<NetworkMap> network_;
        std::optional<Local> login_local_;
        std::optional<Servers> servers_;
        std::optional<std::chrono::system_clock::time_point> expires_;
        std::array<Channel,channel_count> channels_{};
        std::optional<management::Client> management_;
        std::optional<login::Flow> login_;
        std::optional<signal::Client> signal_;
        std::optional<relay::Client> relay_;
        std::optional<relay::Quic> relay_quic_;
        std::array<ForeignRelay,foreign_relay_limit> foreign_relays_;
        std::optional<Address> signal_address_,relay_address_;
        std::optional<Address> stun_address_;
        std::optional<Address> turn_address_;
        std::optional<turn::Client> turn_;
        std::optional<std::size_t> turn_index_;
        std::deque<RelayedPacket> turn_input_;
        std::uint64_t turn_now_=0;
        std::optional<nx_socket_address> stun_peer_,mapped_;
        ice::stun::Transaction stun_id_{};
        std::uint64_t stun_at_=0,stun_until_=0;
        std::size_t relay_index_=0;
        bool relay_resolving_=false,relay_ws_only_=false,relay_fallback_=false;
        std::vector<nx_wg_handle> exits_;
        std::optional<nx_wg_delivery> input_;
        std::unique_ptr<Replies> replies_;
        std::vector<nx_socket_address> protected_;
        OuterFilter outer_filter_;
        std::optional<RoutePlan> published_routes_;
        std::vector<DomainRoute> domain_routes_;
        std::vector<LearnedRoute> dns_routes_;
        std::uint64_t dns_expiry_=never;
        std::vector<nx_socket_address> stage_underlay_;
        std::uint64_t revision_=0,last_revision_=0;
        bool closed_=false;
        bool failed_=false;
        bool paused_=false;

        static auto owner(void* context) noexcept -> Worker& { return *static_cast<Worker*>(context); }
        auto notify(Slot slot) noexcept -> void { host_.signal(ip_.context,slot); }
        auto wake() noexcept -> void { ip_.wake(ip_.context,generation_); }
        auto get(nx_wg_handle handle) noexcept -> Peer* {
            if (!handle.generation || handle.slot>=positions_.size()) return nullptr;
            auto index=positions_[handle.slot];
            return index<peers_.size() && same(peers_[index].handle,handle) ? &peers_[index] : nullptr;
        }
        auto find(Key const& key) noexcept -> Peer* {
            auto it=std::ranges::find(peers_,key,&Peer::key);
            return it!=peers_.end() ? &*it : nullptr;
        }
        auto authorized() const noexcept -> bool {
            return network_.has_value() && (!expires_ || std::chrono::system_clock::now()<*expires_);
        }
        auto addresses() const noexcept -> std::span<Prefix const> { return network_ ? std::span(network_->local.addresses) : std::span<Prefix const>{}; }
        auto local(nx_ip_address const& address) const noexcept -> bool {
            return std::ranges::any_of(addresses(),[&](auto const& item){return same_address(to_address(item),address);});
        }
        auto allowed_outer(nx_socket_address const& address) const noexcept -> bool {
            return outer_filter_.permits(address);
        }
        auto relay_at(std::size_t index) const noexcept -> relay::Client const*;
        auto relay_ready(Peer const& peer) const noexcept -> bool;
        auto write_udp(nx_socket_address const& target,Bytes bytes) noexcept -> int;
        auto write_ice(ice::Path const& target,Bytes wire,std::uint64_t now) -> int;
        auto receive_ice(ice::Path const& source,Bytes wire,std::uint64_t now) -> bool;
        auto receive_auxiliary(nx_socket_address const& source,Bytes wire,std::uint64_t now) -> bool;
        auto write_relay(nx_wg_handle handle,Bytes bytes) -> int;
        auto read_relay(std::size_t index,relay::PeerId const& id,Bytes wire,std::uint64_t now) -> bool;
        auto source_allowed(nx_wg_handle handle,Flow const& flow,std::uint64_t now) const noexcept -> bool;
        auto make_port(std::uint64_t now) -> bool;
        auto teardown() noexcept -> void;
        auto update_paths() noexcept -> void;
        auto withdraw() noexcept -> void;
        auto forget_foreign(std::size_t index) noexcept -> void;
        auto assign_relays() -> void;
        auto publish(RoutePlan const& plan) -> bool;
        auto sync_peers(RoutePlan& plan,bool rebuild,std::uint64_t now) -> bool;
        auto install_routes(NetworkMap const& next,std::uint64_t now) -> bool;
        auto install(NetworkMap next,std::uint64_t now) -> bool;
        auto apply_dns_routes(std::uint64_t now) -> bool;
        auto install_servers(Servers update) -> bool;
        auto accept_update(Bytes bytes,bool login,std::uint64_t now) -> bool;
        auto login_required() -> void;
        auto set_login_url(std::string_view url) -> void;
        auto start_login(Bytes payload,std::uint64_t now) -> bool;
        auto ice_peer(Peer& peer) -> ice::Peer*;
        auto send_offer(Peer& peer,signal::Kind kind) -> bool;
        auto signal_message(Key const& from,signal::Message const& message,std::uint64_t now) -> bool;
        auto advertise(std::uint64_t now) -> void;
        auto retire(Slot slot,std::uint64_t now) noexcept -> void;
        auto fallback_relay(std::uint64_t now) -> void;
    public:
        Worker(Config& cfg,nx_ip_host_v1 const& ip,nx_mesh_host_v1 const& host,std::uint64_t generation) noexcept
            : config_(cfg),ip_(ip),host_(host),generation_(generation),port_(nullptr,cfg.wireguard.destroy) {}
        ~Worker() {
            stop();
            config_.in_use.clear(std::memory_order_release);
        }
        auto stop() noexcept -> void;
        auto channel(std::size_t index,std::uint64_t now,nx_mesh_channel& plan) -> int;
        auto event(nx_mesh_event& event) -> int;
        auto protect(std::span<nx_socket_address const> addresses) -> int;
        auto send(std::size_t exit,std::uint64_t revision,std::span<nx_ip_packet const> packets,std::uint64_t now) -> int;
        auto poll(std::uint64_t now,std::uint64_t wall,std::uint64_t& next) -> int;
    };
}
