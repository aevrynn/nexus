module relay:masque_common;
import std;
import containers.flat_hash_map;
import proxy.v4;
import masque.client_profile;
import masque.client_session;
import masque.connect_ip;
import masque.ip_control;
import quic.ech_config;
import net.datagram_frame;
import net.packet_stream_socket;
import net.unified_datagram;
import platform.ip_address;
import platform.socket_options;
import capy;
import corosio;
import :types;
import :relay_pool;
import :tunnel_facade;
import :session_interface;
import :quic_ech;

namespace relay::masque_detail {
    namespace io = ::corosio;

    struct LowerPacketStream {
        Session session;
        pro::proxy<TunnelFacade> tunnel;
        explicit LowerPacketStream(Session const& parent, io::io_context& ctx) : session(ctx) {
            session.dns = parent.dns;
            session.local_dns = parent.local_dns;
            session.tunnel_factories = parent.tunnel_factories;
            session.direct_tcp_options = parent.direct_tcp_options;
            session.started = parent.started;
            session.handshake_deadline = parent.handshake_deadline;
        }
        ~LowerPacketStream() { cancel(); }
        auto send(std::span<std::uint8_t const> bytes) { return tunnel->send(bytes); }
        auto read(std::span<std::uint8_t> bytes) { return tunnel->read(bytes); }
        auto cancel() noexcept -> void { if (tunnel) tunnel->cancel(); session.close(); }
        auto connect(TunnelFactory const& factory, io::io_context& ctx, net::UnifiedDatagramSocket& socket,
                     io::endpoint peer, Clock::time_point deadline) -> capy::task<TunnelConnectResult> {
            if (session.closed || tunnel) co_return TunnelConnectResult::failed;
            if (Clock::now() >= deadline) co_return TunnelConnectResult::timeout;
            auto stop = co_await capy::this_coro::stop_token;
            std::stop_callback canceled(stop, [this]() noexcept { cancel(); });
            if (session.closed) co_return TunnelConnectResult::failed;
            tunnel = factory(session, ctx, false);
            if (!tunnel) co_return TunnelConnectResult::failed;
            auto transport = tunnel->packet_transport();
            if (transport.kind == net::PacketTransportKind::none) co_return TunnelConnectResult::failed;
            auto connected = co_await tunnel->connect_packets(net::packet_peer_address(peer), deadline);
            if (connected != TunnelConnectResult::connected) co_return connected;
            if (session.closed || !socket.attach_detour(*this, transport, peer)) co_return TunnelConnectResult::failed;
            if (co_await socket.prepare_detour(deadline) && !session.closed) co_return TunnelConnectResult::connected;
            co_return Clock::now() >= deadline ? TunnelConnectResult::timeout : TunnelConnectResult::failed;
        }
    };

    struct MasqueIpHost;
    struct MasqueConnection;
    struct MasqueUdpPool;

    struct MasqueEndpointMeta {
        std::vector<masque::RouteEntry> advertise_routes;
        bool on_demand = false;
        std::chrono::seconds idle_timeout{0};
        std::uint8_t http_version = 3;
        bool disable_version_fallback = false;
    };

    inline auto parse_masque_route_cidr(std::string_view text) -> std::optional<masque::RouteEntry> {
        auto slash = text.find('/');
        if (slash == std::string_view::npos) return std::nullopt;
        auto ip = platform::parse_ip_address(text.substr(0, slash));
        unsigned bits = 0;
        auto ps = text.substr(slash + 1);
        auto [end, ec] = std::from_chars(ps.data(), ps.data() + ps.size(), bits);
        if (!ip || ec != std::errc{} || end != ps.data() + ps.size() || bits > ip->size * 8u) return std::nullopt;
        std::size_t full = bits / 8u, rem = bits % 8u;
        if (rem != 0 && (ip->bytes[full] & static_cast<std::uint8_t>((1u << (8u - rem)) - 1u)) != 0)
            return std::nullopt;
        for (std::size_t i = full + (rem != 0 ? 1u : 0u); i < ip->size; ++i)
            if (ip->bytes[i] != 0) return std::nullopt;
        auto last = ip->bytes;
        for (unsigned b = bits; b < ip->size * 8u; ++b)
            last[b / 8u] |= static_cast<std::uint8_t>(0x80u >> (b % 8u));
        return masque::RouteEntry{static_cast<std::uint8_t>(ip->size == 4 ? 4 : 6), 0, ip->bytes, last};
    }

    inline auto extract_endpoint_meta(std::vector<std::pair<std::string, std::string>>& headers)
        -> std::expected<MasqueEndpointMeta, std::string> {
        constexpr std::string_view kPrefix = "\x1fnexus-ep:";
        MasqueEndpointMeta meta{};
        std::vector<std::pair<std::string, std::string>> clean;
        clean.reserve(headers.size());
        for (auto& [k, v] : headers) {
            if (!k.starts_with(kPrefix)) {
                clean.emplace_back(std::move(k), std::move(v));
                continue;
            }
            auto key = std::string_view(k).substr(kPrefix.size());
            if (key == "on-demand") {
                meta.on_demand = (v == "1");
            } else if (key == "no-fallback") {
                meta.disable_version_fallback = (v == "1");
            } else if (key == "version") {
                unsigned ver = 0;
                auto [end, ec] = std::from_chars(v.data(), v.data() + v.size(), ver);
                if (ec != std::errc{} || end != v.data() + v.size() || (ver != 1 && ver != 2 && ver != 3))
                    return std::unexpected("invalid MASQUE HTTP version");
                meta.http_version = static_cast<std::uint8_t>(ver);
            } else if (key == "idle-s") {
                std::uint32_t sec = 0;
                auto [end, ec] = std::from_chars(v.data(), v.data() + v.size(), sec);
                if (ec != std::errc{} || end != v.data() + v.size())
                    return std::unexpected("invalid MASQUE on-demand idle timeout");
                meta.idle_timeout = std::chrono::seconds(sec);
            } else if (key == "adv-route") {
                auto route = parse_masque_route_cidr(v);
                if (!route) return std::unexpected("invalid MASQUE advertise-routes CIDR: " + v);
                meta.advertise_routes.push_back(*route);
            }
        }
        headers = std::move(clean);
        if (meta.http_version != 3 && meta.disable_version_fallback) {
            return std::unexpected("MASQUE HTTP/" + std::to_string(meta.http_version) +
                " is unsupported when disable-version-fallback is enabled");
        }
        return meta;
    }

    struct MasqueOutProfile {
        std::string host;
        std::uint16_t port = 0;
        std::optional<std::size_t> bootstrap;
        std::uint32_t timeout = 10000;
        std::shared_ptr<masque::ClientProfile> client;
        TcpSocketOptions options;
        MasqueIpOptions ip;
        masque::ConnectIpScope scope;
        quic_ech::Profile ech;
        MasqueEndpointMeta endpoint_meta;
        WorkerEpoch workers_epoch{};
        mutable std::mutex mutex;
        containers::FlatHashMap<io::io_context*, std::vector<std::shared_ptr<MasqueIpHost>>> physical_hosts;
        containers::FlatHashMap<io::io_context*, std::vector<std::shared_ptr<MasqueIpHost>>> packet_hosts;
        containers::FlatHashMap<io::io_context*, std::shared_ptr<MasqueUdpPool>> udp_pools;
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
            -> std::shared_ptr<MasqueIpHost>;
        auto get_udp_pool(io::io_context& ctx) -> std::shared_ptr<MasqueUdpPool>;
    };

    struct MasqueConnection {
        using Client = masque::Client<net::UnifiedDatagramSocket>;
        std::shared_ptr<masque::ClientProfile const> profile;
        std::optional<LowerPacketStream> lower;
        Client client;
        bool driver_active = false;

        MasqueConnection(Session const& session, io::io_context& ctx, std::shared_ptr<masque::ClientProfile const> p, bool layered)
            : profile(std::move(p)), client(ctx, *profile) {
            if (layered) lower.emplace(session, ctx);
        }
        ~MasqueConnection() { client.finish(); }

        auto stop() noexcept -> void {
            client.request_stop();
            if (lower) lower->cancel();
        }
    };

    struct MasqueUdpPool {
        static constexpr std::size_t max_streams_per_conn = 4;
        struct Entry {
            std::shared_ptr<MasqueConnection> conn;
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

        ~MasqueUdpPool() { stop_all(); }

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
                if (!e || !e->ready || e->retired || e->failed || e->active_streams >= max_streams_per_conn) continue;
                if (!e->matches(peer, ech, binding)) continue;
                if (e->conn && e->conn->client.can_open_udp_stream()) return e;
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

    inline auto MasqueOutProfile::get_udp_pool(io::io_context& ctx) -> std::shared_ptr<MasqueUdpPool> {
        return cached_worker_weak<MasqueUdpPool>(workers_epoch, mutex, &ctx, 0, [&]() {
            if (auto it = udp_pools.find(&ctx); it != udp_pools.end())
                return std::pair{it->second, workers_epoch.load_locked()};
            auto p = std::make_shared<MasqueUdpPool>();
            udp_pools.emplace(&ctx, p);
            return std::pair{std::move(p), workers_epoch.bump()};
        }, [](MasqueUdpPool const& p) noexcept { return !p.stopped; });
    }

    auto dial_masque_peer(Session& session, io::io_context& context, MasqueOutProfile const& profile,
        platform::SocketBinding binding, TunnelFactory const* lower, io::endpoint peer, quic::EchConfig const* ech,
        Clock::time_point deadline, bool const& stopped, std::shared_ptr<MasqueConnection>& current)
        -> capy::task<TunnelConnectResult>;

    inline auto start_masque_connection(Session& session, io::io_context& context, MasqueOutProfile const& profile,
        platform::SocketBinding const& binding, TunnelFactory const* lower, std::span<io::endpoint const> peers,
        quic::EchConfig const* ech, Clock::time_point deadline, bool const& stopped,
        std::shared_ptr<MasqueConnection>& current, io::endpoint* selected = nullptr)
        -> capy::task<TunnelConnectResult> {
        using Result = TunnelConnectResult;
        auto canceled = [&] { return stopped || session.closed || session.stop.stop_requested(); };
        while (!peers.empty() && !canceled()) {
            auto now = Clock::now();
            if (now >= deadline) co_return Result::timeout;
            // Share the remaining time. Fast failures leave their unused time for later addresses.
            auto until = peers.size() == 1 ? deadline :
                now + (deadline - now) / static_cast<Clock::duration::rep>(peers.size());
            auto result = co_await dial_masque_peer(session, context, profile, binding, lower,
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
