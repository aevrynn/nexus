module relay:l3_tunnel;
import std;
import relay.l3_mux;
import net.datagram_frame;
import platform.linux_random;
import capy;
import corosio;
import :types;
import :relay_pool;
import :tunnel_facade;
import :route_interface;
import :session_interface;

namespace relay::l3_detail {
    namespace io = ::corosio;

    inline auto l3_now_ms() noexcept -> std::uint64_t {
        return static_cast<std::uint64_t>(
            std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now().time_since_epoch()).count());
    }

    // Start and control differ between standalone ports, mesh and HTTP/3.
    // All three share one set of TCP/UDP flow coroutines and a direct mux.
    class L3Tunnel {
        struct Control {
            capy::task<bool> (*start)(void*, Session&, DnsSlot&, Clock::time_point);
            void (*record)(void*, Session&) noexcept;
            void (*sync)(void*) = nullptr;
            void (*activity)(void*, bool) noexcept = nullptr;
        };
        template<class Host>
        static consteval auto control() -> Control {
            Control ops{
                [](void* p, Session& session, DnsSlot& dns, Clock::time_point until) {
                    return static_cast<Host*>(p)->ensure_started(session, dns, until);
                },
                [](void* p, Session& session) noexcept {
                    if constexpr (requires(Host const& host) { host.resolved_peers; }) {
                        for (auto const& ep : static_cast<Host*>(p)->resolved_peers) {
                            if (!ep.port) continue;
                            if (session.physical_peer && !session.physical_peer->port) *session.physical_peer = ep;
                            if (session.physical_peers) { try { session.physical_peers->push_back(ep); } catch (...) {} }
                        }
                    }
                }
            };
            if constexpr (requires(Host& host) { host.apply_ip_control(); })
                ops.sync = [](void* p) { static_cast<Host*>(p)->apply_ip_control(); };
            if constexpr (requires(Host& host) { host.activity(true); })
                ops.activity = [](void* p, bool acquire) noexcept { static_cast<Host*>(p)->activity(acquire); };
            return ops;
        }
        template<class Host>
        inline static constexpr Control operations = control<Host>();

        Session& session_;
        std::shared_ptr<void> owner_;
        L3Mux& mux_;
        bool const& stopped_;
        Control const& control_;
        std::shared_ptr<void> host_;
        DnsSlot dns_;
        std::shared_ptr<L3Mux::TcpFlow> tcp_;
        std::shared_ptr<L3Mux::UdpFlow> udp_;
        net::DatagramOutputFrame datagram_;
        bool relay_local_ = true;
        bool canceled_ = false;

        auto sync_host_control() -> void {
            if (control_.sync) control_.sync(host_.get());
        }

    public:
        template<class Host>
        L3Tunnel(Session& session, std::shared_ptr<Host> host, std::uint32_t, bool relay_local,
                 std::shared_ptr<void> owner = {})
            : session_(session), owner_(std::move(owner)), mux_(host->mux), stopped_(host->stopped),
              control_(operations<Host>), host_(std::move(host)), relay_local_(relay_local) {
            if (control_.activity) control_.activity(host_.get(), true);
        }

        ~L3Tunnel() { cancel(); }

        auto cancel() noexcept -> void {
            auto first = !std::exchange(canceled_, true);
            dns_.cancel();
            if (tcp_) { mux_.close_tcp(*tcp_); tcp_.reset(); }
            if (udp_) { mux_.close_udp(*udp_); udp_.reset(); }
            if (first && control_.activity) control_.activity(host_.get(), false);
        }

        auto connect_until(io::endpoint dst, Clock::time_point deadline) -> capy::task<TunnelConnectResult> {
            if (!co_await control_.start(host_.get(), session_, dns_, deadline))
                co_return Clock::now() >= deadline ? TunnelConnectResult::timeout : TunnelConnectResult::failed;
            sync_host_control();
            control_.record(host_.get(), session_);
            std::uint32_t iss = 0;
            if (!platform::secure_random(std::as_writable_bytes(std::span(&iss, 1)))) co_return TunnelConnectResult::failed;
            auto flow = mux_.open_tcp(dst, iss, l3_now_ms());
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
                auto f = net::parse_uot(bytes);
                if (!f) co_return false;
                if (f->destination.family != net::ProxyAddressFamily::ipv4 &&
                    f->destination.family != net::ProxyAddressFamily::ipv6) co_return false;
                bool ok = mux_.send_udp(*udp_, f->destination.family == net::ProxyAddressFamily::ipv6,
                                        f->destination.bytes, f->destination.port, f->payload);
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
                    mux_.flush_tx(*flow, l3_now_ms());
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
                    if (canceled_ || session_.closed || flow->closed || stopped_)
                        co_return std::unexpected("IP tunnel UDP closed");
                    if (out.empty()) co_return std::size_t{};
                    if (datagram_.pending()) {
                        session_.touched = Clock::now();
                        co_return datagram_.drain(out);
                    }
                    if (!flow->rx_queue.empty()) {
                        auto dg = std::move(flow->rx_queue.front());
                        flow->rx_queue.pop_front();
                        net::AddressView source{
                            dg.is_v6 ? net::ProxyAddressFamily::ipv6 : net::ProxyAddressFamily::ipv4,
                            {dg.source.data(), dg.is_v6 ? 16u : 4u}, dg.source_port};
                        if (auto written = datagram_.deliver({source, dg.payload}, out)) {
                            session_.touched = Clock::now();
                            co_return written;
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
                        mux_.on_rx_read(*flow, l3_now_ms(), n);
                        session_.touched = Clock::now();
                        co_return n;
                    }
                    if (flow->recv->finished()) co_return std::size_t{0};
                }
                if (flow->state == L3Mux::TcpFlow::State::closed || stopped_)
                    co_return std::unexpected("IP tunnel TCP reset");
                flow->changed.clear();
                auto [ec] = co_await flow->changed.wait();
                if (ec) co_return std::unexpected("IP tunnel TCP interrupted");
            }
        }

        auto close_output() -> capy::task<bool> {
            if (tcp_) mux_.request_fin(*tcp_, l3_now_ms());
            co_return true;
        }
        auto upload() -> capy::task<bool> {
            if (!tcp_ || canceled_ || session_.closed) return Session::unavailable_transfer();
            return session_.upload_stream(*this, relay_local_);
        }
        auto download() -> capy::task<bool> {
            if (!tcp_ || canceled_ || session_.closed) return Session::unavailable_transfer();
            return session_.download_stream(*this, relay_local_);
        }
        auto packet_transport() const noexcept -> net::PacketTransport {
            return {net::PacketTransportKind::framed, {}, false};
        }
        auto connect_packets(Clock::time_point deadline) -> capy::task<TunnelConnectResult> {
            if (!co_await control_.start(host_.get(), session_, dns_, deadline))
                co_return Clock::now() >= deadline ? TunnelConnectResult::timeout : TunnelConnectResult::failed;
            sync_host_control();
            control_.record(host_.get(), session_);
            udp_ = mux_.open_udp();
            co_return udp_ ? TunnelConnectResult::connected : TunnelConnectResult::failed;
        }
    };

    template<class Host, class Profile, class MakeHost>
    inline auto get_or_create_l3_host(Profile& profile, io::io_context& ctx, MakeHost&& make_host) -> std::shared_ptr<Host> {
        return cached_worker_weak<Host>(profile.hosts_epoch, profile.mutex, &ctx, 0, [&]() {
            std::erase_if(profile.retired, [&](auto const& e) {
                return e.first == &ctx && (!e.second || !e.second->loop_active);
            });
            if (profile.stopped_contexts.contains(&ctx))
                return std::pair{std::shared_ptr<Host>{}, profile.hosts_epoch.load_locked()};
            if (auto it = profile.hosts.find(&ctx); it != profile.hosts.end() && it->second) {
                if (!it->second->stopped) return std::pair{it->second, profile.hosts_epoch.load_locked()};
                if (it->second->loop_active) profile.retired.emplace_back(&ctx, std::move(it->second));
                profile.hosts.erase(it);
                profile.hosts_epoch.bump();
            }
            auto h = make_host();
            profile.hosts.insert_or_assign(&ctx, h);
            return std::pair{std::move(h), profile.hosts_epoch.bump()};
        }, [](Host const& h) noexcept { return !h.stopped; });
    }

    template<class Profile>
    inline auto attach_l3_factory_lifecycle(TunnelFactory& factory, std::shared_ptr<Profile> const& profile) -> void {
        using Owner = std::remove_cvref_t<decltype(profile->hosts.begin()->second)>;
        factory.stop_context = [profile](io::io_context& ctx) noexcept {
            Owner active;
            {
                std::lock_guard lock(profile->mutex);
                try { profile->stopped_contexts.insert(&ctx); } catch (...) {}
                if (auto it = profile->hosts.find(&ctx); it != profile->hosts.end()) active = it->second;
                profile->hosts_epoch.bump();
            }
            // The retired list contains only stopped hosts. Release the lock
            // before calling DNS hooks, cancelling I/O or unbinding a worker.
            if (active) active->stop();
        };
        factory.reap_context = [profile](io::io_context& ctx, ReclaimReason reason) noexcept {
            if (reason != ReclaimReason::network) return;
            Owner active;
            {
                std::lock_guard lock(profile->mutex);
                std::erase_if(profile->retired, [&](auto const& e) {
                    if (e.first != &ctx) return false;
                    if (!e.second || !e.second->loop_active) return true;
                    // A graceful UDP close cannot continue on a new path.
                    if constexpr (requires { e.second->quiesce(true); }) e.second->quiesce(true);
                    return false;
                });
                auto it = profile->hosts.find(&ctx);
                if (it == profile->hosts.end()) return;
                active = it->second;
                try {
                    if (active && active->loop_active) profile->retired.emplace_back(&ctx, active);
                    profile->hosts.erase(it);
                } catch (...) {} // Allocation failure leaves the stopped host in the map.
                profile->hosts_epoch.bump();
            }
            if (active) {
                if constexpr (requires { active->stop(true); }) active->stop(true);
                else active->stop();
            }
        };
        factory.quiesced_context = [profile](io::io_context& ctx) noexcept -> bool {
            std::lock_guard lock(profile->mutex);
            auto it = profile->hosts.find(&ctx);
            if (it != profile->hosts.end() && it->second && it->second->loop_active) return false;
            for (auto const& [c, h] : profile->retired) if (c == &ctx && h && h->loop_active) return false;
            return true;
        };
        factory.finish_context = [profile](io::io_context& ctx) noexcept {
            std::lock_guard lock(profile->mutex);
            profile->stopped_contexts.erase(&ctx);
            profile->hosts.erase(&ctx);
            if constexpr (requires { profile->environments; }) profile->environments.erase(&ctx);
            std::erase_if(profile->retired, [&](auto const& e) { return e.first == &ctx; });
            profile->hosts_epoch.bump();
        };
    }
}
