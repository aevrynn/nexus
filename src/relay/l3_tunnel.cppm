module relay:l3_tunnel;
import std;
import relay.l3_mux;
import net.datagram_frame;
import net.stream_relay;
import platform.linux_random;
import capy;
import corosio;
import :types;
import :relay_pool;
import :tunnel_facade;
import :route_interface;
import :session_interface;

namespace relay {
    [[nodiscard]] auto network_change_reap_active() noexcept -> bool;
}

namespace relay::l3_detail {
    namespace io = ::corosio;

    inline auto l3_now_ms() noexcept -> std::uint64_t {
        return static_cast<std::uint64_t>(
            std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now().time_since_epoch()).count());
    }

    template<class Host>
    inline auto record_host_physical_peer(Session& session, Host const& host) noexcept -> void {
        if constexpr (requires { host.resolved_peers; }) {
            for (auto const& ep : host.resolved_peers) {
                if (ep.port == 0) continue;
                if (session.physical_peer && session.physical_peer->port == 0) *session.physical_peer = ep;
                if (session.physical_peers) { try { session.physical_peers->push_back(ep); } catch (...) {} }
            }
        } else if constexpr (requires { host.connected_peer; }) {
            if (host.connected_peer.port != 0) {
                if (session.physical_peer) *session.physical_peer = host.connected_peer;
                if (session.physical_peers) { try { session.physical_peers->push_back(host.connected_peer); } catch (...) {} }
            }
        } else if constexpr (requires { host.udp_target; host.tcp; }) {
            if (host.tcp && host.tcp->is_open()) {
                session.record_physical_peer(host.tcp->remote_endpoint());
            } else if (host.udp_target.port() != 0) {
                session.record_physical_peer(host.udp_target);
            }
        }
    }

    template<class Host>
    class L3Tunnel {
        Session& session_;
        std::shared_ptr<void> owner_;
        std::shared_ptr<Host> host_;
        DnsSlot dns_;
        std::shared_ptr<L3Mux::TcpFlow> tcp_;
        std::shared_ptr<L3Mux::UdpFlow> udp_;
        std::vector<std::uint8_t> rx_buf_;
        std::size_t rx_off_ = 0;
        bool relay_local_ = true;
        bool canceled_ = false;

        auto sync_host_control() -> void {
            if constexpr (requires { host_->apply_ip_control(); }) host_->apply_ip_control();
        }

    public:
        L3Tunnel(Session& session, std::shared_ptr<Host> host, std::uint32_t, bool relay_local,
                 std::shared_ptr<void> owner = {})
            : session_(session), owner_(std::move(owner)), host_(std::move(host)), relay_local_(relay_local) {}

        ~L3Tunnel() { cancel(); }

        auto cancel() noexcept -> void {
            canceled_ = true;
            dns_.cancel();
            if (tcp_) { host_->mux.close_tcp(*tcp_); tcp_.reset(); }
            if (udp_) { host_->mux.close_udp(*udp_); udp_.reset(); }
        }

        auto connect_until(io::endpoint dst, Clock::time_point deadline) -> capy::task<TunnelConnectResult> {
            if (!co_await host_->ensure_started(session_, dns_, deadline))
                co_return Clock::now() >= deadline ? TunnelConnectResult::timeout : TunnelConnectResult::failed;
            sync_host_control();
            record_host_physical_peer(session_, *host_);
            std::uint32_t iss = 0;
            if (!platform::secure_random(std::as_writable_bytes(std::span(&iss, 1)))) co_return TunnelConnectResult::failed;
            auto flow = host_->mux.open_tcp(dst, iss, l3_now_ms());
            if (!flow) co_return TunnelConnectResult::failed;
            tcp_ = flow;
            while (flow->state == L3Mux::TcpFlow::State::syn_sent) {
                if (canceled_ || session_.closed) co_return TunnelConnectResult::failed;
                if (Clock::now() >= deadline) co_return TunnelConnectResult::timeout;
                flow->changed.clear();
                auto [ec] = co_await io::timeout(flow->changed.wait(), deadline);
                if (ec == capy::cond::timeout || Clock::now() >= deadline) co_return TunnelConnectResult::timeout;
                if (ec) co_return TunnelConnectResult::failed;
            }
            if (flow->state != L3Mux::TcpFlow::State::established) co_return TunnelConnectResult::failed;
            co_return TunnelConnectResult::connected;
        }

        auto send(std::span<std::uint8_t const> bytes) -> capy::task<bool> {
            if (canceled_ || session_.closed) co_return false;
            sync_host_control();
            if (udp_) {
                if (udp_->closed) co_return false;
                auto f = net::parse_datagram({}, {}, bytes);
                if (f.status != net::DatagramStatus::accepted || f.consumed != bytes.size()) co_return false;
                if (f.destination.family != net::ProxyAddressFamily::ipv4 &&
                    f.destination.family != net::ProxyAddressFamily::ipv6) co_return false;
                bool ok = host_->mux.send_udp(*udp_, f.destination.family == net::ProxyAddressFamily::ipv6,
                                              f.destination.bytes, f.destination.port, f.payload);
                if (ok) session_.touched = Clock::now();
                co_return ok;
            }
            auto flow = tcp_;
            if (!flow || flow->state != L3Mux::TcpFlow::State::established) co_return false;
            while (!bytes.empty()) {
                if (canceled_ || session_.closed || flow->state != L3Mux::TcpFlow::State::established) co_return false;
                auto avail = flow->send->available();
                if (avail > 0) {
                    auto chunk = bytes.first(std::min(bytes.size(), avail));
                    if (!flow->send->enqueue(chunk)) co_return false;
                    host_->mux.flush_tx(*flow, l3_now_ms());
                    bytes = bytes.subspan(chunk.size());
                    session_.touched = Clock::now();
                    continue;
                }
                flow->changed.clear();
                auto [ec] = co_await flow->changed.wait();
                if (ec) co_return false;
            }
            co_return true;
        }

        auto read(std::span<std::uint8_t> out) -> capy::task<std::expected<std::size_t, std::string>> {
            if (canceled_ || session_.closed) co_return std::unexpected("IP tunnel closed");
            if (auto flow = udp_) {
                for (;;) {
                    if (canceled_ || session_.closed || flow->closed || host_->stopped)
                        co_return std::unexpected("IP tunnel UDP closed");
                    if (rx_off_ < rx_buf_.size()) {
                        auto n = std::min(out.size(), rx_buf_.size() - rx_off_);
                        std::copy_n(rx_buf_.begin() + static_cast<std::ptrdiff_t>(rx_off_), n, out.begin());
                        rx_off_ += n;
                        if (rx_off_ == rx_buf_.size()) { rx_buf_.clear(); rx_off_ = 0; }
                        session_.touched = Clock::now();
                        co_return n;
                    }
                    if (!flow->rx_queue.empty()) {
                        auto dg = std::move(flow->rx_queue.front());
                        flow->rx_queue.pop_front();
                        net::ProxyAddress pa{};
                        pa.family = dg.is_v6 ? net::ProxyAddressFamily::ipv6 : net::ProxyAddressFamily::ipv4;
                        pa.length = dg.is_v6 ? 16 : 4;
                        pa.port = dg.source_port;
                        std::copy_n(dg.source.begin(), pa.length, pa.bytes.begin());
                        if (net::encode_datagram_into(rx_buf_, {}, pa, dg.payload)) {
                            rx_off_ = 0;
                        } else {
                            rx_buf_.clear(); rx_off_ = 0;
                        }
                        continue;
                    }
                    flow->rx_event.clear();
                    auto [ec] = co_await flow->rx_event.wait();
                    if (ec) co_return std::unexpected("IP tunnel UDP interrupted");
                }
            }
            auto flow = tcp_;
            if (!flow) co_return std::unexpected("IP tunnel TCP closed");
            for (;;) {
                if (canceled_ || session_.closed) co_return std::unexpected("IP tunnel closed");
                if (flow->recv) {
                    if (auto n = flow->recv->read(out); n > 0) {
                        host_->mux.on_rx_read(*flow, l3_now_ms(), n);
                        session_.touched = Clock::now();
                        co_return n;
                    }
                    if (flow->recv->finished()) co_return std::size_t{0};
                }
                if (flow->state == L3Mux::TcpFlow::State::closed || host_->stopped)
                    co_return std::unexpected("IP tunnel TCP reset");
                flow->changed.clear();
                auto [ec] = co_await flow->changed.wait();
                if (ec) co_return std::unexpected("IP tunnel TCP interrupted");
            }
        }

        auto close_output() -> capy::task<bool> {
            if (tcp_) host_->mux.request_fin(*tcp_, l3_now_ms());
            co_return true;
        }
        auto upload() -> capy::task<bool> {
            if (!tcp_ || canceled_ || session_.closed) co_return false;
            co_return co_await net::stream_relay::upload(
                net::ByteRelayAdapter{session_.client, *this, [this] { session_.touched = Clock::now(); }, relay_local_, session_.traffic_delivery()});
        }
        auto download() -> capy::task<bool> {
            if (!tcp_ || canceled_ || session_.closed) co_return false;
            co_return co_await net::stream_relay::download(
                net::ByteRelayAdapter{session_.client, *this, [this] { session_.touched = Clock::now(); }, relay_local_, session_.traffic_delivery()});
        }
        auto packet_transport() const noexcept -> net::PacketTransport {
            return {net::PacketTransportKind::framed, {}, false};
        }
        auto connect_packets(Clock::time_point deadline) -> capy::task<TunnelConnectResult> {
            if (!co_await host_->ensure_started(session_, dns_, deadline))
                co_return Clock::now() >= deadline ? TunnelConnectResult::timeout : TunnelConnectResult::failed;
            sync_host_control();
            record_host_physical_peer(session_, *host_);
            udp_ = host_->mux.open_udp();
            co_return udp_ ? TunnelConnectResult::connected : TunnelConnectResult::failed;
        }
    };

    template<class Host, class Profile, class MakeHost>
    inline auto get_or_create_l3_host(Profile& profile, io::io_context& ctx, MakeHost&& make_host) -> std::shared_ptr<Host> {
        return cached_worker_weak<Host>(profile.hosts_epoch, profile.mutex, &ctx, 0, [&]() {
            std::erase_if(profile.retired, [&](auto const& e) {
                return e.first == &ctx && (!e.second || (!e.second->loop_active && !e.second->connecting));
            });
            auto is_stopping = [&]() noexcept {
                if constexpr (requires { profile.stopping; }) return profile.stopping.contains(&ctx);
                else return profile.stopped_contexts.contains(&ctx);
            };
            if (auto it = profile.hosts.find(&ctx); it != profile.hosts.end() && it->second) {
                if (!it->second->stopped) return std::pair{it->second, profile.hosts_epoch.load_locked()};
                if (it->second->loop_active || it->second->connecting) profile.retired.emplace_back(&ctx, std::move(it->second));
                profile.hosts.erase(it);
                profile.hosts_epoch.bump();
            }
            if (is_stopping()) return std::pair{std::shared_ptr<Host>{}, profile.hosts_epoch.load_locked()};
            auto h = make_host();
            profile.hosts.insert_or_assign(&ctx, h);
            return std::pair{std::move(h), profile.hosts_epoch.bump()};
        }, [](Host const& h) noexcept { return !h.stopped; });
    }

    template<class Profile>
    inline auto attach_l3_factory_lifecycle(TunnelFactory& factory, std::shared_ptr<Profile> const& profile) -> void {
        if constexpr (requires { profile->options.binding; })
            factory.pinned_egress = PinnedEgress::from(profile->options.binding);
        else if constexpr (requires { profile->cfg.tcp_options.binding; })
            factory.pinned_egress = PinnedEgress::from(profile->cfg.tcp_options.binding);
        factory.stop_context = [profile](io::io_context& ctx) noexcept {
            std::lock_guard lock(profile->mutex);
            try {
                if constexpr (requires { profile->stopping; }) profile->stopping.try_emplace(&ctx, std::uint8_t{});
                else profile->stopped_contexts.insert(&ctx);
            } catch (...) {}
            if (auto it = profile->hosts.find(&ctx); it != profile->hosts.end() && it->second) it->second->stop();
            for (auto const& [c, h] : profile->retired) if (c == &ctx && h) h->stop();
            if constexpr (requires { profile->hosts_epoch; }) profile->hosts_epoch.bump();
        };
        factory.reap_context = [profile](io::io_context& ctx) noexcept {
            if (!relay::network_change_reap_active()) return;
            std::lock_guard lock(profile->mutex);
            std::erase_if(profile->retired, [&](auto const& e) {
                return e.first == &ctx && (!e.second || (!e.second->loop_active && !e.second->connecting));
            });
            if (auto it = profile->hosts.find(&ctx); it != profile->hosts.end()) {
                auto active = std::move(it->second);
                profile->hosts.erase(it);
                if (active) {
                    active->stop();
                    if (active->loop_active || active->connecting) {
                        try { profile->retired.emplace_back(&ctx, std::move(active)); } catch (...) {}
                    }
                }
                if constexpr (requires { profile->hosts_epoch; }) profile->hosts_epoch.bump();
            }
        };
        factory.quiesced_context = [profile](io::io_context& ctx) noexcept -> bool {
            std::lock_guard lock(profile->mutex);
            auto it = profile->hosts.find(&ctx);
            bool ok = it == profile->hosts.end() || !it->second || (!it->second->loop_active && !it->second->connecting);
            for (auto const& [c, h] : profile->retired) if (c == &ctx && h && (h->loop_active || h->connecting)) ok = false;
            return ok;
        };
        factory.finish_context = [profile](io::io_context& ctx) noexcept {
            std::lock_guard lock(profile->mutex);
            if constexpr (requires { profile->stopping; }) profile->stopping.erase(&ctx);
            else profile->stopped_contexts.erase(&ctx);
            profile->hosts.erase(&ctx);
            std::erase_if(profile->retired, [&](auto const& e) { return e.first == &ctx; });
            if constexpr (requires { profile->hosts_epoch; }) profile->hosts_epoch.bump();
        };
    }
}
