module;
#include "../../../include/nexus/protocol_ip.h"
module relay:plugin_ip_driver;
import std;
import utility;
import capy;
import corosio;
import :types;
import :route_interface;
import :session_interface;
import :tunnel_facade;
import :server_interface;
import :raw_l3_host;
import :relay_pool;
import net.udp_socket;
import platform.socket_options;
import relay.l3_mux;
import relay.endpoints.vpn_dns_registry;
import :plugin_ip;
import :plugin_ip_channel;
import :plugin_ip_io;
import :plugin_ip_network;
import :ip_datagrams;
import :l3_tunnel;

namespace relay::endpoints::ip_detail {
    using namespace std::chrono_literals;
    auto now_ns() noexcept -> std::uint64_t {
        return static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::nanoseconds>(
            Clock::now().time_since_epoch()).count());
    }

    // Shared identities can wake an idle worker from a lifecycle task or
    // another thread. Stop callbacks and plugin notifications coalesce into
    // one executor post. Other ports keep their ordinary local event.
    struct IdentityWake : capy::BoundWake<io::io_context> {
        struct Signal {
            std::weak_ptr<IdentityWake> wake;
            auto operator()() const noexcept -> void {
                if (auto active = wake.lock()) (void)active->notify();
            }
        };
        std::optional<std::stop_callback<Signal>> cancellation;
    };

    // All callbacks on a worker use the same Io subobject as their public
    // context. Only the host recovers this type. The plugin owns worker.
    struct Host : Io, std::enable_shared_from_this<Host> {
        IpPortHandle config;
        std::span<TunnelFactory const> network_factories;
        L3Mux mux{{false, {}, false, {}, 0}, send_ip, this};
        std::vector<net::UdpEndpoint> resolved_peers;
        std::vector<net::UdpEndpoint> datagram_hints;
        std::unique_ptr<RawIpNetworkSpec> datagram_routes;
        RawL3Callbacks raw_l3;
        std::stop_source stop_source;
        capy::async_event ready, local_wake, finished;
        std::shared_ptr<IdentityWake> remote;
        capy::async_event& wake;
        capy::async_event* raw_wake = nullptr;
        std::unique_ptr<IpDatagrams> datagrams;
        std::unique_ptr<Session> initial;
        DnsSlot dns;
        nx_ip_host_v1 callbacks{};
        void* worker = nullptr;
        std::uint64_t last_revision = 0, revision = 0, dns_lease = 0;
        std::uint64_t tun_retry_ns = 0;
        unsigned tun_backoff = 0;
        std::atomic<std::uint64_t> raw_revision{0};
        // Only the control thread reads this copy. Packets and flow setup
        // use the worker-local mux and revision without synchronization.
        utility::atomic_shared_ptr<MeshNetwork const> snapshot;
        bool stopped = false, loop_active = false;
        bool driving = false, submitting = false, failure = false;
        std::size_t waiters = 0;

        Host(io::io_context& ctx, IpPortHandle cfg, TcpSocketOptions selected,
             TunnelFactory const* via, std::uint64_t epoch)
            : Io(ctx, cfg->binding, std::move(selected), via, epoch), config(std::move(cfg)),
              remote(config->identity ? std::make_shared<IdentityWake>() : nullptr),
              wake(remote ? remote->event() : local_wake) {
            mux.set_batch_sender(send_batch);
            if (auto const& identity = config->identity) {
                mux.set_port_range(L3PortPool::kBegin, L3PortPool::kEnd);
                mux.set_port_pool(std::shared_ptr<L3PortPool>(identity, &identity->ports));
            }
            failure_event = &wake;
        }

        auto system() const noexcept -> bool { return config->system(); }
        static auto owner(void* ctx) noexcept -> Host& { return *static_cast<Host*>(static_cast<Io*>(ctx)); }
        auto live(std::uint64_t epoch, bool = false) const noexcept -> bool {
            return generation == epoch && !stopped && !failure && !closing();
        }
        auto notify() noexcept -> void { wake.set(); }
        auto fail() noexcept -> void {
            failure = true;
            if (remote) config->identity->failure.request_stop();
            wake.set();
            ready.set();
        }
        auto clear_dns() noexcept -> void {
            if (auto old = std::exchange(dns_lease, 0)) {
                try { clear_vpn_dns_if_generation(binding.dns_kind, binding.dns_tag, old, config->dns_generation); }
                catch (...) {}
            }
        }
        auto merge_datagram_routes() -> void {
            resolved_peers = observed;
            for (auto const& peer:datagram_hints)
                if (!std::ranges::contains(resolved_peers,peer)) resolved_peers.push_back(peer);
        }
        auto withdraw(bool release_addresses = false) noexcept -> void {
            if (!revision) return;
            revision = 0;
            datagram_routes.reset();
            tun_retry_ns = tun_backoff = 0;
            if (system()) raw_revision.store(0, std::memory_order_release);
            else if (binding.monitor) snapshot.store({}, std::memory_order_release);
            mux.reset_flows();
            mux.set_endpoint({false, {}, false, {}, 0});
            clear_dns();
            if (system() && raw_l3.on_health) {
                try { raw_l3.on_health(false, release_addresses ? "withdrawn" : "reconnecting"); } catch (...) {}
            }
            ready.set();
        }

        auto publish(nx_ip_network const& update) -> int {
            if (update.flags & NX_IP_WITHDRAWN) {
                withdraw(true);
                wake.set();
                return 0;
            }
            Lease next;
            bool const direct = datagrams && datagrams->direct();
            if (!next.assign(update, system(), binding.mtu, direct ? std::span<net::UdpEndpoint const>{} : observed))
                return -1;
            if (direct) {
                datagram_hints=std::move(next.network.outer_peers);
                merge_datagram_routes();
                next.network.outer_peers=resolved_peers;
            }
            std::shared_ptr<MeshNetwork> status;
            if (binding.monitor && !system()) status = std::make_shared<MeshNetwork>(next.snapshot());
            if (system()) {
                raw_revision.store(0, std::memory_order_release);
                if (!raw_l3.on_network_update || !raw_l3.on_network_update(next.network)) {
                    withdraw();
                    fail();
                    return -1;
                }
            }
            std::uint64_t published = 0;
            if (!binding.dns_tag.empty() && (!next.servers.empty() || !next.domains.empty())) {
                published = publish_vpn_dns(binding.dns_kind, binding.dns_tag, std::move(next.servers),
                    std::move(next.domains), (update.flags & NX_IP_DEFAULT_DNS) != 0, config->dns_generation, &context);
            }
            clear_dns();
            dns_lease = published;
            mux.reset_flows();
            mux.set_endpoint(next.local);
            if (system() && direct) {
                datagram_routes = std::make_unique<RawIpNetworkSpec>(std::move(next.network));
            } else if (!direct) {
                resolved_peers = std::move(next.network.outer_peers);
            }
            revision = update.revision;
            tun_retry_ns = tun_backoff = 0;
            if (system()) {
                raw_revision.store(revision, std::memory_order_release);
                if (raw_l3.on_health) raw_l3.on_health(true, "connected");
            } else if (status) snapshot.store(std::move(status), std::memory_order_release);
            ready.set();
            wake.set();
            return 0;
        }

        auto receive(std::span<nx_ip_packet const> packets) -> int {
            auto now = now_ns();
            if (tun_retry_ns) {
                if (now < tun_retry_ns) return 0;
                tun_retry_ns = 0;
            }
            int accepted = 0;
            for (auto const& packet : packets) {
                if (!packet.data || packet.length > PTRDIFF_MAX) {
                    fail();
                    return accepted ? accepted : -1;
                }
                // Packets from an authenticated peer can still be malformed
                // or addressed to another host. Discard only that packet.
                auto const& local = mux.endpoint();
                if (!valid_packet(packet, local.mtu, system() ? nullptr : &local)) { ++accepted; continue; }
                auto data = std::span(packet.data, packet.length);
                if (system()) {
                    auto status = raw_l3.on_rx_ip ? raw_l3.on_rx_ip(data) : RawDelivery::failed;
                    if (status == RawDelivery::blocked) {
                        // Keep the uncommitted suffix in the module. Only
                        // active device pressure needs a retry deadline.
                        tun_retry_ns = now + (std::uint64_t{1'000'000} << tun_backoff);
                        tun_backoff = std::min(tun_backoff + 1, 5u);
                        if (!driving) wake.set();
                        return accepted;
                    }
                    if (status == RawDelivery::failed) {
                        fail();
                        return accepted ? accepted : -1;
                    }
                    tun_backoff = 0;
                } else mux.on_ip_packet(data, now / 1'000'000, L3Mux::ReceiveMode::deferred);
                ++accepted;
            }
            if (!system() && !packets.empty() && !driving) wake.set();
            return accepted;
        }

        static auto send_ip(void* ctx, L3Mux::PacketView packet) -> bool {
            return send_batch(ctx, {&packet, 1}) == 1;
        }
        static auto send_batch(void* ctx, std::span<L3Mux::PacketView const> packets) -> std::size_t {
            auto& self = *static_cast<Host*>(ctx);
            if (!self.revision || self.stopped || self.failure || self.submitting || !self.worker) return 0;
            std::array<nx_ip_packet, L3Mux::send_batch_limit> batch;
            auto n = std::min(batch.size(), packets.size());
            if (!n) return 0;
            for (std::size_t i = 0; i < n; ++i) {
                auto p = packets[i];
                if (p.empty() || p.size() > self.mux.endpoint().mtu) return 0;
                batch[i] = {p.data(), p.size(), static_cast<std::uint8_t>(p.front() >> 4)};
            }
            int result = -1;
            self.submitting = true;
            try { result = self.config->port.send_ip(self.worker, self.revision, batch.data(), n, now_ns()); }
            catch (...) {}
            self.submitting = false;
            if (result < 0 || static_cast<std::size_t>(result) > n) {
                self.fail();
                return 0;
            }
            // The mux arms retransmission and admission retries after return.
            if (!self.driving) self.wake.set();
            return static_cast<std::size_t>(result);
        }

        auto make_callbacks(Time until) noexcept -> nx_ip_host_v1 {
            auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(until.time_since_epoch()).count();
            auto flags = (config->flags & ~NX_IP_DETOUR) | (lower ? NX_IP_DETOUR : 0u);
            auto table = Callbacks<Host>::bind({
                .flags = flags, .context = static_cast<Io*>(this),
                .deadline_ms = until == Time::max() ? UINT64_MAX : static_cast<std::uint64_t>(ms),
                .io = remote ? nullptr : &Io::api, .tls = binding.memory_tls.get(), .mtu = binding.mtu,
                .client_cert_sha256 = config->certificate ? config->certificate->data() : nullptr,
            });
            if (remote) table.wake = [](void* ctx, std::uint64_t epoch) noexcept {
                // Only read immutable fields off-executor. A stale post is
                // confined to this generation's event, never its replacement.
                auto& host = owner(ctx);
                if (host.generation == epoch) (void)host.remote->notify();
            };
            return table;
        }

        auto stop(bool stale = false) noexcept -> void {
            quiesce(stale);
            if (std::exchange(stopped, true)) return;
            if (remote) {
                remote->close();
                remote->cancellation.reset();
            }
            stop_source.request_stop();
            dns.cancel();
            if (datagrams) datagrams->close();
            withdraw(stale);
            ready.set();
            wake.set();
            if (raw_wake) raw_wake->set();
        }

        auto join() -> capy::task<> {
            if (loop_active) (void)co_await finished.wait();
        }

        auto start(Time until) -> capy::task<bool> {
            auto const& port = config->port;
            if (port.udp) {
                auto& udp = *(datagrams = std::make_unique<IpDatagrams>(context, options.binding, lower, stop_source, wake));
                if (!co_await udp.connect(*initial, dns, until, binding.bootstrap, config->peers) ||
                    stopped || Clock::now() >= until) co_return false;
            } else if (remote) {
                auto token = config->identity->failure.get_token();
                if (token.stop_requested()) co_return false;
                remote->attach(context);
                remote->cancellation.emplace(token, IdentityWake::Signal{remote});
            } else {
                attach(std::move(initial));
            }
            if (!datagrams || !datagrams->direct()) initial.reset();
            callbacks = make_callbacks(until);
            worker = port.create(config->configuration(), &callbacks, generation);
            if (!worker || failure || stopped) co_return false;
            if (port.udp && !publish_datagram_peers()) co_return false;
            co_return !failure && !stopped;
        }

        auto publish_datagram_peers() -> bool {
            auto physical = datagrams->resolved_peers();
            observed.assign(physical.begin(), physical.end());
            if (revision && datagrams->direct()) merge_datagram_routes();
            if (datagram_routes && datagram_routes->outer_peers!=resolved_peers) {
                datagram_routes->outer_peers=resolved_peers;
                // Only outer bypasses changed. Retain the IP lease and
                // userspace flows for peers already using this generation.
                if (!raw_l3.on_network_update(*datagram_routes)) return false;
            }
            auto peers = datagrams->resolved();
            if (config->port.udp->peers_changed(worker, peers.data(), peers.size(), now_ns())) return false;
            datagrams->activate_sockets();
            return true;
        }

        auto read_datagrams() -> capy::task<capy::results<>> {
            try { (void)co_await datagrams->run_rx(config->port, worker); } catch (...) {}
            stop();
            co_return capy::results<>{};
        }

        auto retry_datagram_peers() -> capy::task<capy::results<>> {
            try {
                using namespace std::chrono;
                auto delay = 0ms;
                while (!stopped) {
                    auto deadline=datagrams->needs_retry() ? Clock::now()+delay : Time::max();
                    if (!co_await datagrams->await_retry(deadline)) break;
                    if (datagrams->lost_paths()) {
                        if (!publish_datagram_peers()) { stop(); break; }
                        wake.set();
                    }
                    auto changed = co_await datagrams->retry(*initial, dns, Time::max(), binding.bootstrap, config->peers);
                    if (stopped) break;
                    if (changed) {
                        if (!publish_datagram_peers()) {
                            stop();
                            break;
                        }
                        wake.set();
                    }
                    delay = changed ? 0ms : std::clamp(delay * 2, 250ms, 8000ms);
                }
            } catch (...) { stop(); }
            initial.reset();
            co_return capy::results<>{};
        }

        auto drive() -> capy::task<capy::results<>> {
            try {
                using namespace std::chrono;
                unsigned spins = 0;
                while (!stopped && !failure && !closing()) {
                    wake.clear();
                    if (remote && config->identity->failure.stop_requested()) break;
                    auto now = now_ns();
                    auto wall = static_cast<std::uint64_t>(duration_cast<nanoseconds>(system_clock::now().time_since_epoch()).count());
                    std::uint64_t next = UINT64_MAX;
                    if (tun_retry_ns <= now) tun_retry_ns = 0;
                    driving = true;
                    if (config->port.poll(worker, now, wall, &next)) {
                        if (remote && !stopped) fail();
                        break;
                    }
                    if (failure || stopped) break;
                    if (revision && !system()) {
                        // poll may synchronously deliver TCP acknowledgements.
                        // Their timestamps must never be later than this tick.
                        now = now_ns();
                        mux.tick(now / 1'000'000);
                    }
                    driving = false;
                    if (failure || stopped) break;
                    if (datagrams && !co_await datagrams->flush_tx(config->port, worker)) break;
                    if (tun_retry_ns) next = std::min(next, tun_retry_ns);
                    if (revision && !system()) {
                        if (auto tick = mux.next_tick_ms(now / 1'000'000))
                            next = std::min(next, *tick * std::uint64_t{1'000'000});
                    }
                    if (wake.is_set() || next <= now) {
                        if (++spins == 32) { co_await capy::yield_to_executor(); spins = 0; }
                        continue;
                    }
                    spins = 0;
                    if (next >= static_cast<std::uint64_t>(INT64_MAX)) {
                        auto [ec] = co_await wake.wait();
                        if (ec) break;
                    } else {
                        auto at = Time(ceil<Clock::duration>(nanoseconds(next)));
                        auto [ec] = co_await io::timeout(wake.wait(), at);
                        if (ec && !capy::is_timeout(ec)) break;
                    }
                }
            } catch (...) {}
            stop();
            co_return capy::results<>{};
        }

        static auto run(std::shared_ptr<Host> self, Time until) -> capy::task<> {
            try {
                if (!self->stopped && co_await self->start(until)) {
                    if (self->datagrams && self->datagrams->direct())
                        (void)co_await capy::when_all(self->read_datagrams(), self->drive(), self->retry_datagram_peers());
                    else if (self->datagrams)
                        (void)co_await capy::when_all(self->read_datagrams(), self->drive());
                    else (void)co_await self->drive();
                }
            } catch (...) {}
            self->stop();
            self->begin_close();
            if (self->worker) {
                try { self->config->port.stop(self->worker); } catch (...) { self->quiesce(true); }
            }
            co_await self->drain();
            if (auto worker = std::exchange(self->worker, nullptr)) {
                try { self->config->port.destroy(worker); } catch (...) {}
            }
            self->datagrams.reset();
            self->initial.reset();
            self->loop_active = false;
            self->finished.set();
        }

        auto ensure_started(Session& parent, DnsSlot& slot, Time until) -> capy::task<bool> {
            if (stopped || failure || parent.closed || slot.canceled || Clock::now() >= until) co_return false;
            if (revision) co_return true;
            if (!loop_active) {
                if (parent.tunnel_factories) network_factories = *parent.tunnel_factories;
                if (!remote) {
                    initial = std::make_unique<Session>(context);
                    inherit(*initial, parent);
                    initial->handshake_deadline = until;
                }
                loop_active = true;
                try {
                    auto self = shared_from_this();
                    capy::run_async(context.get_executor(), []() noexcept {},
                        [self](std::exception_ptr) noexcept {
                            self->stop();
                            self->loop_active = false;
                            self->finished.set();
                        })(run(self, until));
                } catch (...) { loop_active = false; stop(); co_return false; }
            }
            // Cancelling a single connecting flow must not close another
            // flow's pending handshake. Wake waiters and retire the attempt
            // only if the last waiter leaves before a first publication.
            struct Waiter {
                Host& host;
                DnsSlot& slot;
                ~Waiter() {
                    slot.operation = nullptr;
                    slot.cancel_operation = nullptr;
                    if (!--host.waiters && !host.revision) host.stop();
                }
            } guard{*this, slot};
            ++waiters;
            slot.operation = &ready;
            slot.cancel_operation = [](void* p) noexcept { static_cast<capy::async_event*>(p)->set(); };
            for (;;) {
                if (stopped || failure || parent.closed || slot.canceled || Clock::now() >= until) co_return false;
                if (revision) co_return true;
                ready.clear();
                auto [ec] = co_await io::timeout(ready.wait(), until);
                if (ec) co_return false;
            }
        }
    };
}
