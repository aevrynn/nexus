module relay:http3_datagram_ip_tunnel;
import std;
import relay.l3_mux;
import relay.http3_datagrams.client;
import platform.socket_options;
import capy;
import corosio;
import :types;
import :tunnel_facade;
import :session_interface;
import :internal_decls;
import :quic_ech;
import :http3_datagram_pool;

namespace relay::h3_tunnel {
    namespace io = ::corosio;

    struct IpHost : std::enable_shared_from_this<IpHost> {
        io::io_context& context;
        Outbound const& profile;
        platform::SocketBinding binding;
        TunnelFactory const* lower;
        std::shared_ptr<Connection> connection;

        auto client() noexcept -> Connection::Client* {
            return connection ? &connection->client : nullptr;
        }
        L3Mux mux;
        std::uint64_t revision = 0;
        bool started = false, connecting = false, stopped = false, loop_active = false;
        Clock::time_point retry_at{};
        std::chrono::milliseconds retry_delay{100};
        capy::async_event ready_event;

        static auto now_ms() noexcept -> std::uint64_t {
            return static_cast<std::uint64_t>(
                std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now().time_since_epoch()).count());
        }

        static auto send_ip(void* ctx, std::span<std::uint8_t const> pkt) -> bool {
            auto* host = static_cast<IpHost*>(ctx);
            if (!host->connection || host->stopped) return false;
            auto* network = host->client()->network();
            return network && network->revision == host->revision && !network->withdrawn &&
                   host->client()->send(pkt);
        }
        static auto send_many(void* ctx, std::span<L3Mux::PacketView const> packets) -> std::size_t {
            auto& host = *static_cast<IpHost*>(ctx);
            if (!host.connection || host.stopped) return 0;
            auto* network = host.client()->network();
            if (!network || network->withdrawn || network->revision != host.revision) return 0;
            return host.client()->send_many<L3Mux::send_batch_limit>(packets);
        }

        IpHost(io::io_context& ctx, Outbound const& p, platform::SocketBinding const& selected_binding,
               TunnelFactory const* via)
            : context(ctx), profile(p), binding(selected_binding), lower(via),
              mux(L3Endpoint{.has_v4 = false, .mtu = p.mtu}, &IpHost::send_ip, this) {
            mux.set_batch_sender(&IpHost::send_many);
        }

        auto apply_ip_control(this IpHost& self) -> void {
            if (!self.connection) return;
            auto* network = self.client()->network();
            if (network) network->apply(self.mux, self.revision);
        }

        static auto pump_loop(std::shared_ptr<IpHost> h) -> capy::task<> {
            struct Guard { std::shared_ptr<IpHost> h; ~Guard() { h->loop_active = false; } } g{h};
            auto last_activity = Clock::now();
            bool idle_teardown = false;
            while (!h->stopped && h->connection && h->client()->ready()) {
                auto& ev = h->client()->rx_event();
                ev.clear();
                h->apply_ip_control();
                auto ms = now_ms();
                bool moved = false;
                while (auto pkt = h->client()->try_receive()) {
                    h->mux.on_ip_packet(*pkt, ms, L3Mux::ReceiveMode::batched);
                    moved = true;
                }
                h->mux.tick(ms);
                auto now = Clock::now();
                bool active = h->mux.active();
                if (moved || active) last_activity = now;
                auto const idle_limit = h->profile.idle_timeout;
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
            mux.set_endpoint(L3Endpoint{.has_v4 = false, .mtu = profile.mtu});
            revision = 0;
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
            struct Fin { IpHost& h; ~Fin() { h.connecting = false; h.ready_event.set(); } } fin{*this};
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
            auto start = co_await start_connection(s, context, profile, binding, lower, *eps,
                *ech ? &**ech : nullptr, deadline, stopped, connection);
            if (start != TunnelConnectResult::connected) { disconnect(); co_return false; }
            auto active = connection;
            auto& client = active->client;
            std::stop_callback canceled(s.stop.get_token(), [active]() noexcept { active->stop(); });
            auto connected = co_await client.connect_ip(deadline);
            while (connected && client.ready()) {
                auto* network = client.network();
                if (network && !network->withdrawn && !network->addresses.empty()) break;
                auto& changed = client.rx_event();
                changed.clear();
                auto [ec] = co_await io::timeout(changed.wait(), deadline);
                if (ec) connected = false;
            }
            if (!connected || !client.ready() || stopped || s.closed || Clock::now() >= deadline) {
                if (connection) disconnect();
                co_return false;
            }
            revision = 0;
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
