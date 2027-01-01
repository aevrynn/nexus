export module relay.packet_listener;
import std;
import containers.flat_id_map;
import net.datagram_frame;
import net.packet_ports;
import net.packet_server;
import relay.plugin;
import relay;
import relay.session_quota;
import relay.principal_limits;
import net.udp_socket;
import platform.network_state;
import capy;
import corosio;

export namespace relay::packet_listener {
    class FlowAccounting {
        struct Flow {
            net::channel::ServerToken token;
            std::optional<SessionQuota::Lease> principal;
            std::optional<SessionQuota::Lease> quota;
            TrafficRegistration traffic;
        };
        Session& owner_;
        TrafficProtocol protocol_;
        TrafficCloseWake wake_;
        containers::FlatIdMap<std::uint64_t, Flow> flows_;
    public:
        FlowAccounting(Session& owner, TrafficProtocol protocol) : owner_(owner), protocol_(protocol) {}
        auto set_close_wake(void* ctx,void (*fn)(void*) noexcept) noexcept -> void { wake_={ctx,fn}; }
        auto opened(net::channel::ServerToken token,net::ProxyAddress const& target) -> bool {
            auto* parent=owner_.quota ? &owner_ : owner_.transport_owner;
            auto lease=parent && parent->quota ? parent->quota->try_acquire() : std::nullopt;
            if (parent && parent->quota && !lease) return false;
            auto principal=owner_.principal ? owner_.principal->acquire(PrincipalResource::stream) : std::nullopt;
            if (owner_.principal && !principal) return false;
            if (!lease && !principal) return true;
            auto traffic=owner_.track_child_traffic(protocol_,ConnectPath::datagrams,target.port,true,wake_);
            flows_.erase(token.id);
            flows_.try_emplace(token.id,Flow{token,std::move(principal),std::move(lease),std::move(traffic)});
            return true;
        }
        auto close_requested() const noexcept -> std::optional<net::channel::ServerToken> {
            for (auto const& [id, flow] : flows_) if (flow.traffic.close_requested()) return flow.token;
            return {};
        }
        [[nodiscard]] auto send_deadline() const noexcept -> std::chrono::steady_clock::time_point {
            return std::min(owner_.lifetime_deadline,std::chrono::steady_clock::now()+
                std::chrono::milliseconds(owner_.direct_connect_timeout_ms));
        }
        [[nodiscard]] auto network_version() const noexcept -> std::uint64_t {
            return owner_.network_monitor ? owner_.network_monitor->version() : 0;
        }
        [[nodiscard]] auto current(net::channel::ServerToken token,std::uint64_t version) const noexcept -> bool {
            if (owner_.closed || owner_.stop.stop_requested() || network_version()!=version) return false;
            auto it=flows_.find(token.id);
            return it==flows_.end() || (it->second.token==token && !it->second.traffic.close_requested());
        }
        auto retired(net::channel::ServerToken token) noexcept -> void {
            if (auto it=flows_.find(token.id); it!=flows_.end() && it->second.token==token) flows_.erase(it);
        }
        auto delivered(net::channel::ServerToken token,bool upstream,std::size_t size) noexcept -> void {
            if (auto it = flows_.find(token.id); it != flows_.end() && it->second.token == token)
                it->second.traffic.count(upstream, size, false);
            if (owner_.user_accounting) {
                owner_.user_accounting->record_datagram(upstream, size);
                if (!owner_.user_accounting->admits()) owner_.close();
            }
        }
        auto reserve(bool upstream,std::size_t size) {
            return owner_.reserve_principal_datagram(upstream,size);
        }
        auto close() noexcept -> void {flows_.clear();}
    };
    struct TaskStream {
        Session& session;
        plugin::Stream& stream;
        auto read(std::span<std::uint8_t> bytes) -> capy::task<std::expected<std::size_t, std::string>> {
            auto result = co_await stream.read(bytes);
            if (result && *result) session.touched = std::chrono::steady_clock::now();
            co_return result;
        }
        auto write(std::span<std::uint8_t const> bytes) -> capy::task<bool> {
            if (!co_await stream.send(bytes) || session.closed) co_return false;
            session.touched = std::chrono::steady_clock::now();
            co_return true;
        }
        auto cancel() noexcept -> void { session.close(); }
    };

    struct Resolver {
        Session& session;corosio::io_context& context;
        bool resolving=false,timed_out=false;std::chrono::steady_clock::time_point deadline{};
        capy::async_event wake;
        auto resolve(net::ProxyAddress const& address) -> capy::task<std::expected<std::vector<net::UdpEndpoint>,int>> {
            using namespace std::chrono_literals;using Clock=std::chrono::steady_clock;
            resolving=true;timed_out=false;deadline=Clock::now()+10s;wake.set();
            auto endpoints=co_await resolve_udp_domain(session,context,
                std::string(reinterpret_cast<char const*>(address.bytes.data()),address.length),address.port,deadline);
            resolving=false;wake.set();
            if (!endpoints || timed_out || session.closed) co_return std::unexpected(1);
            std::vector<net::UdpEndpoint> peers;peers.reserve(endpoints->size());
            for (auto const& endpoint:*endpoints) {
                if (endpoint.address().is_v6() && endpoint.address().to_v6().scope_id()) continue;
                net::UdpEndpoint peer{endpoint.address().is_v4() ? std::uint8_t{4} : std::uint8_t{6},{},endpoint.port()};
                if (peer.family==4) {auto bytes=endpoint.address().to_v4().to_bytes();std::ranges::copy(bytes,peer.address.begin());}
                else {auto bytes=endpoint.address().to_v6().to_bytes();std::ranges::copy(bytes,peer.address.begin());}
                peers.push_back(peer);
            }
            co_return peers;
        }
        auto cancel() noexcept -> void {if (session.cancel_dns) session.cancel_dns(session.dns_operation);}
    };
    using Server = net::channel::ServerIo<TaskStream, Resolver, net::channel::ServerDirect, FlowAccounting>;

    auto read(Session& session,Server& mux) -> capy::task<capy::results<>> {
        try {(void)co_await mux.read_until_closed(session.closed);}
        catch (...) {mux.cancel();throw;}
        mux.cancel();co_return capy::results<>{};
    }
    auto poll(Session& session,Server& mux) -> capy::task<capy::results<>> {
        using namespace std::chrono_literals;using Clock=std::chrono::steady_clock;
        try {
            while (!session.closed) {
                // Bound each pass so a wave of expired sessions cannot starve replies.
                for (unsigned i=0;i<16;++i) {
                    auto const now=Clock::now();
                    if (mux.next_expiry(300s)>now) break;
                    auto expired=co_await mux.expire_one(now,300s);
                    if (!expired) {mux.cancel();co_return capy::results<>{};}
                    if (!*expired) break;
                }
                auto result=co_await mux.poll_ready(300s,session.closed);if (!result) break;
                if (*result) continue;
                auto until=mux.next_expiry(300s);
                if (until<=Clock::now()) continue;
                if (!co_await mux.wait_activity(until)) break;
            }
        } catch (...) {mux.cancel();throw;}
        mux.cancel();co_return capy::results<>{};
    }
    auto timeout(Session& session,Server& mux,Resolver& resolver) -> capy::task<capy::results<>> {
        using Clock=std::chrono::steady_clock;
        std::stop_callback stop_cb(session.stop.get_token(),[&]() noexcept {resolver.wake.set();mux.cancel();});
        while (!session.closed) {
            resolver.wake.clear();
            if (session.closed) break;
            if (resolver.resolving && !resolver.timed_out) {
                auto now=Clock::now();
                if (now>=resolver.deadline) {resolver.timed_out=true;resolver.cancel();continue;}
                (void)co_await corosio::timeout(resolver.wake.wait(),resolver.deadline);
            } else {
                auto [error]=co_await resolver.wake.wait();
                if (error) break;
            }
        }
        mux.cancel();co_return capy::results<>{};
    }
}
