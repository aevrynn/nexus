// Private MASQUE CONNECT-IP outbound L3 adapter.
module relay:masque_ip_tunnel;
import std;
import relay.l3_mux;
import relay.masque_ip_addresses;
import masque.client_session;
import masque.connect_ip;
import masque.ip_control;
import masque.ip_packet;
import platform.socket_options;
import capy;
import corosio;
import :types;
import :tunnel_facade;
import :session_interface;
import :internal_decls;
import :quic_ech;
import :masque_common;

namespace relay::masque_detail {
    namespace io = ::corosio;

    struct MasqueIpHost : std::enable_shared_from_this<MasqueIpHost> {
        using Connection = MasqueConnection;
        io::io_context& context;
        MasqueOutProfile const& profile;
        platform::SocketBinding binding;
        TunnelFactory const* lower;
        std::shared_ptr<Connection> connection;

        auto client() noexcept -> Connection::Client* {
            return connection ? &connection->client : nullptr;
        }
        L3Mux mux;
        std::uint64_t addr_epoch = 0, route_epoch = 0;
        bool started = false, connecting = false, stopped = false, loop_active = false;
        Clock::time_point retry_at{};
        std::chrono::milliseconds retry_delay{100};
        capy::async_event ready_event;

        static auto now_ms() noexcept -> std::uint64_t {
            return static_cast<std::uint64_t>(
                std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now().time_since_epoch()).count());
        }

        auto scope() const noexcept -> masque::IpRequestScope {
            if (profile.scope.kind == masque::IpTargetKind::any) return {{}, true, profile.scope.protocol};
            return {std::span(&profile.scope.prefix, 1), false, profile.scope.protocol};
        }

        static auto send_ip(void* ctx, std::span<std::uint8_t const> pkt) -> bool {
            auto* h = static_cast<MasqueIpHost*>(ctx);
            if (!h->connection || h->stopped || pkt.size() > h->profile.ip.mtu ||
                h->client()->address_epoch() != h->addr_epoch || h->client()->route_epoch() != h->route_epoch) return false;
            auto ip = masque::inspect_ip_packet(pkt);
            if (!ip || ip->routed || ip->source_override || ip->noninitial_fragment) return false;
            if (!masque::ip_matches_scope(*ip, h->scope(), masque::IpScopeSide::destination)) return false;
            if (h->route_epoch && !masque::ip_destination_advertised(*ip, h->client()->advertised_routes()))
                return false;
            if (!h->profile.endpoint_meta.advertise_routes.empty() &&
                !masque::ip_destination_advertised(*ip, h->profile.endpoint_meta.advertise_routes))
                return false;
            return h->client()->send(pkt);
        }

        static auto initial_l3(MasqueIpOptions const& ip) noexcept -> L3Endpoint {
            L3Endpoint l3{};
            l3.mtu = ip.mtu;
            l3.has_v4 = ip.local_v4.has_value();
            if (ip.local_v4) l3.local_v4 = *ip.local_v4;
            l3.has_v6 = ip.local_v6.has_value();
            if (ip.local_v6) l3.local_v6 = *ip.local_v6;
            return l3;
        }

        MasqueIpHost(io::io_context& ctx, MasqueOutProfile const& p, platform::SocketBinding const& selected_binding,
                     TunnelFactory const* via)
            : context(ctx), profile(p), binding(selected_binding), lower(via), mux(initial_l3(p.ip), &MasqueIpHost::send_ip, this) {}

        auto apply_ip_control() -> void {
            if (!connection) return;
            auto address_update = client()->address_epoch();
            auto route_update = client()->route_epoch();
            if (address_update == addr_epoch && route_update == route_epoch) return;
            // A skipped snapshot may have withdrawn an address and restored it
            // before the pump ran. Existing flows cannot cross that gap.
            bool skipped = address_update - addr_epoch > 1;
            bool routes_changed = route_epoch != route_update;
            bool changed = profile.ip.protocol == "connect-ip" && address_update != addr_epoch &&
                apply_masque_assigned_addresses(mux, client()->assigned_addresses());
            addr_epoch = address_update;
            route_epoch = route_update;
            if ((skipped || routes_changed) && !changed) mux.reset_flows();
            if (skipped || changed || routes_changed)
                client()->discard_ip_datagrams();
        }

        static auto pump_loop(std::shared_ptr<MasqueIpHost> h) -> capy::task<> {
            struct Guard { std::shared_ptr<MasqueIpHost> h; ~Guard() { h->loop_active = false; } } g{h};
            auto last_activity = Clock::now();
            bool idle_teardown = false;
            while (!h->stopped && h->connection && h->client()->ready()) {
                auto& ev = h->client()->rx_event();
                ev.clear();
                h->apply_ip_control();
                auto ms = now_ms();
                bool moved = false;
                while (auto pkt = h->client()->try_receive()) {
                    auto ip = masque::inspect_ip_packet(*pkt);
                    if (!ip || ip->noninitial_fragment || pkt->size() > h->profile.ip.mtu ||
                        !masque::ip_matches_scope(*ip, h->scope(), masque::IpScopeSide::source)) continue;
                    auto const& endpoint = h->mux.endpoint();
                    bool assigned = ip->version == 4
                        ? endpoint.has_v4 && std::ranges::equal(std::span(ip->destination).first(4), endpoint.local_v4)
                        : endpoint.has_v6 && ip->destination == endpoint.local_v6;
                    if (!assigned) continue;
                    h->mux.on_ip_packet(ip->packet, ms);
                    moved = true;
                }
                h->mux.tick(ms);
                auto now = Clock::now();
                bool active = h->mux.active();
                if (moved || active) last_activity = now;
                auto const idle_limit = h->profile.endpoint_meta.on_demand ? h->profile.endpoint_meta.idle_timeout : std::chrono::seconds{0};
                if (idle_limit.count() > 0 && !active && now - last_activity >= idle_limit) {
                    idle_teardown = true;
                    break;
                }
                if (moved || ev.is_set()) continue;
                auto wake_at = now + (active ? std::chrono::milliseconds(10) : std::chrono::milliseconds(200));
                if (idle_limit.count() > 0 && !active) wake_at = std::min(wake_at, last_activity + idle_limit);
                auto [ec] = co_await io::timeout(ev.wait(), wake_at);
                if (ec && ec != capy::cond::timeout) break;
            }
            h->disconnect(idle_teardown);
        }

        auto disconnect(bool idle_teardown = false) noexcept -> void {
            mux.reset_flows();
            mux.set_endpoint(initial_l3(profile.ip));
            addr_epoch = route_epoch = 0;
            started = false;
            if (auto active = std::exchange(connection, {})) active->stop();
            if (idle_teardown) {
                retry_at = {};
                retry_delay = std::chrono::milliseconds(100);
            } else {
                retry_at = Clock::now() + retry_delay;
                retry_delay = std::min(retry_delay * 2, std::chrono::milliseconds(2000));
            }
            ready_event.set();
        }

        auto ensure_started(Session& s, DnsSlot& dns, Clock::time_point deadline) -> capy::task<bool> {
            if (stopped || s.closed || Clock::now() >= deadline) co_return false;
            if (started) co_return client()->ready();
            while (connecting) {
                ready_event.clear();
                auto [ec] = co_await io::timeout(ready_event.wait(), deadline);
                if (ec || stopped || s.closed || Clock::now() >= deadline) co_return false;
                if (started) co_return client()->ready();
            }
            if (stopped) co_return false;
            connecting = true;
            struct Fin { MasqueIpHost& h; ~Fin() { h.connecting = false; h.ready_event.set(); } } fin{*this};
            auto now = Clock::now();
            if (retry_at > now) {
                if (retry_at >= deadline) co_return false;
                auto [ec] = co_await io::delay(retry_at - now);
                if (ec || stopped || s.closed || Clock::now() >= deadline) co_return false;
            }
            auto eps = profile.bootstrap
                ? co_await resolve_bootstrap_owned(s, context, dns, *profile.bootstrap, profile.host, profile.port, deadline)
                : co_await resolve_local_owned(s, context, dns, profile.host, profile.port, deadline);
            if (stopped || s.closed || !eps || eps->empty()) co_return false;
            auto ech = co_await profile.ech.resolve(s, context, dns, profile.bootstrap, profile.port, deadline);
            if (stopped || s.closed || !ech || Clock::now() >= deadline) co_return false;
            auto start = co_await start_masque_connection(s, context, profile, binding, lower, eps->front(),
                *ech ? &**ech : nullptr, deadline, stopped, connection);
            if (start != TunnelConnectResult::connected) { disconnect(); co_return false; }
            auto active = connection;
            auto& client = active->client;
            std::stop_callback canceled(s.stop.get_token(), [active]() noexcept { active->stop(); });
            auto connected = co_await client.connect_ip(profile.ip.path, deadline, static_cast<std::size_t>(profile.ip.mtu) + 16, profile.ip.protocol, profile.ip.headers);
            if (connected && client.ready() && !profile.ip.local_v4 && !profile.ip.local_v6 && !client.address_epoch())
                (void)client.request_addresses(true, true);
            while (connected && client.ready() && !profile.ip.local_v4 && !profile.ip.local_v6 && !client.address_epoch()) {
                auto& changed = client.rx_event();
                changed.clear();
                auto [ec] = co_await io::timeout(changed.wait(), deadline);
                if (ec) connected = false;
            }
            if (!connected || !client.ready() || stopped || s.closed || Clock::now() >= deadline) {
                if (connection) disconnect();
                co_return false;
            }
            addr_epoch = route_epoch = 0;
            apply_ip_control();
            loop_active = true;
            try {
                auto keep = this->shared_from_this();
                capy::run_async(context.get_executor(), []() noexcept {},
                    [keep](std::exception_ptr) noexcept { keep->disconnect(); })(pump_loop(keep));
            } catch (...) {
                loop_active = false;
                disconnect();
                co_return false;
            }
            started = !stopped && connection && client.ready();
            if (started) retry_delay = std::chrono::milliseconds(100);
            co_return started;
        }

        auto try_active_migrate() noexcept -> bool {
            if (lower || stopped || connecting || !started || !connection || !connection->client.can_active_migrate())
                return false;
            auto physical = binding;
            if (physical.network) {
                auto paths = (*physical.network)(connection->client.peer_endpoint().is_v6());
                physical.network = {};
                if (!paths.indices.empty()) physical.interface_index = paths.indices.front();
            }
            return connection->client.migrate(&physical).has_value();
        }

        auto stop() noexcept -> void {
            if (stopped) return;
            stopped = true;
            disconnect();
        }
    };
}
