module relay:http3_datagram_pool;
import std;
import containers.flat_hash_map;
import relay.http3_datagrams.client;
import quic.ech_config;
import net.unified_datagram;
import platform.ip_address;
import platform.socket_options;
import capy;
import corosio;
import :types;
import :relay_pool;
import :tunnel_facade;
import :session_interface;
import :lower_packet_stream;
import :quic_ech;

namespace relay::h3_tunnel {
    namespace io = ::corosio;

    struct IpHost;
    struct Connection;
    struct AssociationPool;

    struct Outbound {
        std::string host;
        std::uint16_t port = 0;
        std::optional<std::size_t> bootstrap;
        std::uint32_t timeout = 10000;
        std::shared_ptr<http3_datagrams::ClientProfile> client;
        TcpSocketOptions options;
        std::uint16_t mtu;
        quic_ech::Profile ech;
        std::chrono::seconds idle_timeout;
        WorkerEpoch workers_epoch{};
        mutable std::mutex mutex;
        containers::FlatHashMap<io::io_context*, std::vector<std::shared_ptr<IpHost>>> physical_hosts;
        containers::FlatHashMap<io::io_context*, std::vector<std::shared_ptr<IpHost>>> packet_hosts;
        containers::FlatHashMap<io::io_context*, std::shared_ptr<AssociationPool>> udp_pools;
        mutable containers::FlatHashMap<io::io_context*, std::shared_ptr<std::atomic<std::size_t>>> active_drivers;

        auto hosts(bool layered) noexcept -> auto& {
            return layered ? packet_hosts : physical_hosts;
        }
        auto driver_counter(io::io_context& ctx) const -> std::shared_ptr<std::atomic<std::size_t>> {
            std::lock_guard lock(mutex);
            auto& entry = active_drivers[&ctx];
            if (!entry) entry = std::make_shared<std::atomic<std::size_t>>(0);
            return entry;
        }
        [[nodiscard]] auto drivers_quiesced_locked(io::io_context& ctx) const noexcept -> bool {
            auto it = active_drivers.find(&ctx);
            return it == active_drivers.end() || !it->second || it->second->load(std::memory_order_acquire) == 0;
        }

        auto get_host(io::io_context&, platform::SocketBinding const&, TunnelFactory const* = nullptr)
            -> std::shared_ptr<IpHost>;
        auto get_udp_pool(io::io_context& ctx) -> std::shared_ptr<AssociationPool>;
    };

    struct Connection {
        using Client = http3_datagrams::Client<net::UnifiedDatagramSocket>;
        std::shared_ptr<http3_datagrams::ClientProfile const> profile;
        std::optional<LowerPacketStream> lower;
        Client client;
        bool driver_active = false;

        Connection(Session const& session, io::io_context& ctx, std::shared_ptr<http3_datagrams::ClientProfile const> p, bool layered)
            : profile(std::move(p)), client(ctx, *profile) {
            if (layered) lower.emplace(session, ctx);
        }
        ~Connection() { client.finish(); }

        auto stop() noexcept -> void {
            client.request_stop();
            if (lower) lower->cancel();
        }
    };

    struct AssociationPool {
        struct Entry {
            std::shared_ptr<Connection> conn;
            io::endpoint key_peer{};
            std::vector<std::uint8_t> key_ech;
            platform::SocketBinding key_binding{};
            std::size_t active_streams = 0;
            Clock::time_point last_used{};
            bool ready = false, failed = false, retired = false;

            auto matches(io::endpoint const& peer, quic::EchConfig const* ech, platform::SocketBinding const& binding) const noexcept -> bool {
                if (key_peer != peer || key_binding != binding) return false;
                return ech ? std::ranges::equal(key_ech, ech->wire) : key_ech.empty();
            }
            auto alive() const noexcept -> bool {
                return !retired && !failed && conn && conn->client.reusable_udp();
            }
        };

        std::vector<std::shared_ptr<Entry>> entries;
        bool stopped = false;

        ~AssociationPool() { stop_all(); }

        auto collect(std::chrono::milliseconds idle_limit) noexcept -> void {
            auto now = Clock::now();
            for (auto& e : entries) {
                if (!e || e->active_streams) continue;
                bool expired = e->ready && now - e->last_used >= idle_limit;
                if (stopped || e->retired || e->failed || !e->alive() || expired) {
                    e->retired = true;
                    if (e->conn) e->conn->stop();
                }
            }
            std::erase_if(entries, [](auto const& e) { return !e || (e->retired && !e->active_streams); });
        }
        auto find_reusable(io::endpoint const& peer, quic::EchConfig const* ech, platform::SocketBinding const& binding,
            std::chrono::milliseconds idle_limit) noexcept -> std::shared_ptr<Entry> {
            collect(idle_limit);
            if (stopped) return {};
            for (auto const& e : entries) {
                if (!e || !e->ready || e->retired || e->failed || !e->conn || e->active_streams >= e->conn->profile->binding.settings.max_streams) continue;
                if (!e->matches(peer, ech, binding)) continue;
                if (e->conn->client.can_open_udp_stream()) return e;
            }
            return {};
        }
        auto release_entry(std::shared_ptr<Entry>& e, std::chrono::milliseconds idle_limit) noexcept -> void {
            if (!e) return;
            if (e->active_streams) --e->active_streams;
            e->last_used = Clock::now();
            if (e->retired && !e->active_streams && e->conn) e->conn->stop();
            e.reset();
            collect(idle_limit);
        }
        auto stop_all() noexcept -> void {
            stopped = true;
            for (auto& e : entries) if (e) {
                e->retired = true; e->failed = true;
                if (e->conn) e->conn->stop();
            }
            std::erase_if(entries, [](auto const& e) {
                return !e || (!e->active_streams && (!e->conn || !e->conn->driver_active));
            });
        }
        auto reap(bool force = false) noexcept -> void {
            for (auto& e : entries) {
                if (!e) continue;
                if (force && e->active_streams && e->ready && !e->retired && !e->failed &&
                    e->conn && !e->conn->lower && e->conn->client.can_active_migrate()) {
                    auto physical = e->key_binding;
                    if (physical.network) {
                        auto paths = (*physical.network)(e->key_peer.is_v6());
                        physical.network = {};
                        if (!paths.indices.empty()) physical.interface_index = paths.indices.front();
                    }
                    if (e->conn->client.migrate(&physical).has_value()) continue;
                }
                e->retired = true;
                if (force) e->failed = true;
                if ((force || !e->active_streams) && e->conn) e->conn->stop();
            }
            std::erase_if(entries, [](auto const& e) { return !e || !e->active_streams; });
        }
        [[nodiscard]] auto quiesced() const noexcept -> bool {
            return std::ranges::all_of(entries, [](auto const& e) {
                return !e || (!e->active_streams && (!e->conn || !e->conn->driver_active));
            });
        }
    };

    inline auto Outbound::get_udp_pool(io::io_context& ctx) -> std::shared_ptr<AssociationPool> {
        return cached_worker_weak<AssociationPool>(workers_epoch, mutex, &ctx, 0, [&]() {
            if (auto it = udp_pools.find(&ctx); it != udp_pools.end())
                return std::pair{it->second, workers_epoch.load_locked()};
            auto p = std::make_shared<AssociationPool>();
            udp_pools.emplace(&ctx, p);
            return std::pair{std::move(p), workers_epoch.bump()};
        }, [](AssociationPool const& p) noexcept { return !p.stopped; });
    }

    auto dial_peer(Session& session, io::io_context& context, Outbound const& profile,
        platform::SocketBinding binding, TunnelFactory const* lower, io::endpoint peer, quic::EchConfig const* ech,
        Clock::time_point deadline, bool const& stopped, std::shared_ptr<Connection>& current)
        -> capy::task<TunnelConnectResult>;

    inline auto start_connection(Session& session, io::io_context& context, Outbound const& profile,
        platform::SocketBinding const& binding, TunnelFactory const* lower, std::span<io::endpoint const> peers,
        quic::EchConfig const* ech, Clock::time_point deadline, bool const& stopped,
        std::shared_ptr<Connection>& current, io::endpoint* selected = nullptr)
        -> capy::task<TunnelConnectResult> {
        using Result = TunnelConnectResult;
        auto canceled = [&] { return stopped || session.closed || session.stop.stop_requested(); };
        while (!peers.empty() && !canceled()) {
            auto now = Clock::now();
            if (now >= deadline) co_return Result::timeout;
            // Share the remaining time. Fast failures leave their unused time for later addresses.
            auto until = peers.size() == 1 ? deadline :
                now + (deadline - now) / static_cast<Clock::duration::rep>(peers.size());
            auto result = co_await dial_peer(session, context, profile, binding, lower,
                peers.front(), ech, until, stopped, current);
            if (result == Result::connected) {
                if (selected) *selected = peers.front();
                co_return result;
            }
            if (canceled() || result == Result::failed) co_return Result::failed;
            if (peers.size() == 1) co_return result;
            peers = peers.subspan(1);
        }
        co_return Result::failed;
    }
}
