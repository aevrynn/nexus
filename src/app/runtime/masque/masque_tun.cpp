// Cross-platform CONNECT-IP client system TUN host powered by EndpointSystemTunDevice.
module cli.masque_tun;
import std;
import config;
import cli.masque_tun_policy;
import quic.transport_options;
import relay.http3_datagrams.client;
import cli.routed_packet_socket;
import net.udp_socket;
import relay;
import quic.ech_config;
import packet.endpoint_tun;
import packet.tun_network_plan;
import platform.ip_address;
import platform.socket_options;
import tls.fingerprint;
import capy;
import corosio;

namespace cli::tun_enabled {
    namespace h3 = relay::http3_datagrams;
    namespace {
        namespace io = ::corosio;
        namespace capy = ::capy;
        using Clock = std::chrono::steady_clock;

    }

    struct MasqueTunBridgeOps {
        template<class Client>
        static auto bridge(MasqueTunHost& self, io::io_context& context, Client& client,
            relay::Server& server, Clock::time_point deadline) -> capy::task<capy::results<>> {
            packet::EndpointTunPort tun_port;
            masque_tun::TunWatcher watcher;
            relay::TrafficRegistration traffic;
            std::optional<masque_tun::SnapshotResult> snap;
            std::vector<std::uint8_t> scratch(self.options_.mtu + 1), pending_tun_rx;
            std::size_t pending_size = 0;

            struct Cleanup {
                MasqueTunHost& owner; Client& client; masque_tun::TunWatcher& watcher; packet::EndpointTunPort& tun;
                ~Cleanup() {
                    watcher.stop();
                    if (tun) {
                        bool ok = tun->healthy(); tun->close(); ok = ok && tun->drained();
                        if (!ok) owner.fail("CONNECT-IP TUN removal could not be verified");
                    }
                    { std::lock_guard lk(owner.mutex_); owner.live_device_name_.clear(); }
                    client.request_stop();
                }
            } cleanup{self, client, watcher, tun_port};

            if (!co_await client.connect_ip(deadline)) co_return capy::results<>{};
            traffic = server.track_traffic(relay::TrafficProtocol::masque_ip,
                relay::ConnectPath::tunnel, {}, self.outbound_.port, true);
            auto is_again = [](std::error_code ec) noexcept {
                return ec == std::errc::operation_would_block || ec == std::errc::resource_unavailable_try_again ||
                       ec == std::errc::no_buffer_space || ec == std::errc::not_enough_memory ||
                       ec == std::errc::interrupted;
            };
            std::uint64_t epoch = 0;
            unsigned burst = 0;
            while (!self.stopped_.load(std::memory_order_acquire) && client.ready() && !traffic.close_requested()) {
                auto* network = client.network();
                if (!network) break;
                if (network->revision != epoch) {
                    epoch = network->revision;
                    pending_tun_rx.clear();
                    pending_size = 0;
                    if (network->withdrawn || network->addresses.empty()) {
                        watcher.stop();
                        if (tun_port) {
                            bool ok = tun_port->healthy(); tun_port->close(); ok = ok && tun_port->drained();
                            tun_port.reset();
                            if (!ok) { self.fail("CONNECT-IP TUN removal could not be verified"); break; }
                        }
                        { std::lock_guard lk(self.mutex_); self.live_device_name_.clear(); }
                        snap.reset();
                    } else {
                        auto next = masque_tun::snapshot(self.options_.interface_name, *network,
                            std::span(self.outer_hosts_).first(self.outer_count_));
                        if (!next || std::ranges::any_of(next->addresses, [&](auto const& a) {
                                return std::ranges::any_of(std::span(self.outer_hosts_).first(self.outer_count_),
                                    [&](auto const& h) { return a.family == h.family && a.address == h.address; });
                            })) {
                            self.fail("CONNECT-IP TUN control snapshot is invalid or exceeds capacity"); break;
                        }
                        if (!tun_port && !next->addresses.empty()) {
                            auto opened = packet::EndpointSystemTunDevice::open(next->config);
                            if (!opened) { self.fail(opened.error()); break; }
                            tun_port = std::move(*opened);
                            { std::lock_guard lk(self.mutex_); self.live_device_name_ = std::string(tun_port->device_name()); }
                            watcher.start(context, tun_port); snap = std::move(*next);
                        } else if (tun_port && (!snap || next->config != snap->config)) {
                            watcher.stop();
                            auto updated = tun_port->reconfigure(next->config);
                            if (!updated) { self.fail(updated.error()); break; }
                            { std::lock_guard lk(self.mutex_); self.live_device_name_ = std::string(tun_port->device_name()); }
                            watcher.start(context, tun_port); snap = std::move(*next);
                        }
                    }
                }
                if (!tun_port && Clock::now() >= deadline) break;

                bool moved = false;
                if (tun_port) {
                    for (unsigned i = 0; i < 16; ++i) {
                        if (!pending_size) {
                            auto rd = tun_port->read_packet(scratch);
                            if (!rd) { if (is_again(rd.error())) break; self.fail("CONNECT-IP TUN read failed: " + rd.error().message()); co_return capy::results<>{}; }
                            if (!*rd) break;
                            if (!**rd || **rd > self.options_.mtu) continue;
                            pending_size = **rd;
                        }
                        auto state = client.try_send(std::span(scratch).first(pending_size));
                        if (state == h3::IpWrite::blocked) break;
                        if (state == h3::IpWrite::failed) co_return capy::results<>{};
                        if (state == h3::IpWrite::sent) traffic.count(true, pending_size, true);
                        pending_size = 0;
                        moved = true;
                    }
                    if (!pending_tun_rx.empty()) {
                        auto wr = tun_port->write_packet(pending_tun_rx);
                        if (wr) { traffic.count(false, pending_tun_rx.size(), true); pending_tun_rx.clear(); moved = true; }
                        else if (!is_again(wr.error())) { self.fail("CONNECT-IP TUN write failed: " + wr.error().message()); co_return capy::results<>{}; }
                    }
                    if (pending_tun_rx.empty()) {
                        for (unsigned i = 0; i < 16; ++i) {
                            auto pkt = client.try_receive(); if (!pkt) break;
                            moved = true;
                            auto wr = tun_port->write_packet(*pkt);
                            if (wr) traffic.count(false, pkt->size(), true);
                            else if (is_again(wr.error())) { pending_tun_rx = std::move(*pkt); break; }
                            else { self.fail("HTTP/3 TUN write failed: " + wr.error().message()); co_return capy::results<>{}; }
                        }
                    }
                }
                watcher.wake->set_paused(pending_size != 0);
                if (moved && ++burst < 4) continue;
                burst = 0;
                if (moved) {
                    co_await capy::yield_to_executor();
                    continue;
                }
                client.rx_event().clear(); watcher.wake->event().clear();
                if ((!pending_size && watcher.wake->pending.exchange(false, std::memory_order_acq_rel)) ||
                    !client.network() || client.network()->revision != epoch) continue;
                auto next_dl = !tun_port ? deadline : Clock::now() +
                    std::chrono::milliseconds(!pending_tun_rx.empty() || pending_size ? 5 : 250);
                co_await masque_tun::await_bridge_events(client.rx_event(), (tun_port && !pending_size) ? &watcher : nullptr, next_dl);
                if (self.stopped_.load(std::memory_order_acquire)) break;
            }
            co_return capy::results<>{};
        }

        template<class Client>
        static auto drive(MasqueTunHost& self, io::io_context& context, Client& client,
            relay::Server& server, Clock::time_point deadline) -> capy::task<> {
            struct Finish { Client& client; ~Finish() { client.finish(); } } finish{client};
            (void)co_await capy::when_all(client.run(), bridge(self, context, client, server, deadline));
        }
    };

    auto MasqueTunHost::use_detour() const noexcept -> bool {
        return outbound_.detour_index && *outbound_.detour_index >= 2;
    }

    auto MasqueTunHost::fail(std::string reason) -> void {
        {
            std::lock_guard lock(mutex_);
            if (!error_) error_ = std::move(reason);
            failed_.store(true, std::memory_order_release);
        }
        stop_cv_.notify_all();
    }

    auto MasqueTunHost::prepare() -> std::expected<void, std::string> {
        if (config_error_) return std::unexpected(*config_error_);
        if (outbound_.detour_index && *outbound_.detour_index == 1)
            return std::unexpected("CONNECT-IP TUN cannot detour via block");
        if (outbound_.detour && !outbound_.detour->empty() && *outbound_.detour != "direct" && !use_detour())
            return std::unexpected("CONNECT-IP TUN detour '" + *outbound_.detour + "' could not be resolved");
        if (use_detour() && !lower_host_)
            return std::unexpected("CONNECT-IP TUN detour requires lower-hop host resolution");
        auto outer = platform::parse_ip_address(outbound_.host);
        if (!outer) return std::unexpected("CONNECT-IP TUN requires a numeric server host");
        outer_hosts_[0] = packet::TunCidr{static_cast<std::uint8_t>(outer->size == 4 ? 4 : 6), outer->bytes, static_cast<std::uint8_t>(outer->size == 4 ? 32 : 128)};
        outer_count_ = 1;
        if (use_detour()) {
            auto lower = platform::parse_ip_address(*lower_host_);
            if (!lower) return std::unexpected("CONNECT-IP TUN lower-hop detour requires a numeric server host");
            outer_hosts_[1] = packet::TunCidr{static_cast<std::uint8_t>(lower->size == 4 ? 4 : 6), lower->bytes, static_cast<std::uint8_t>(lower->size == 4 ? 32 : 128)};
            outer_count_ = 2;
        }
        if (options_.mtu < 1280 || options_.mtu > 1500) return std::unexpected("CONNECT-IP TUN MTU must be 1280..1500");
        if (outbound_.ech.dns) return std::unexpected("CONNECT-IP TUN ECH DNS discovery is unsupported");
        if (!outbound_.ech.config_file.empty()) {
            auto parsed_ech = quic::read_ech_config(outbound_.ech.config_file);
            if (!parsed_ech) return std::unexpected("CONNECT-IP TUN ECH config: " + parsed_ech.error());
            auto origin = std::string_view(outbound_.server_name);
            if (!origin.empty() && parsed_ech->public_name == origin) return std::unexpected("CONNECT-IP TUN ECH public name matches the origin");
            ech_.emplace(std::move(*parsed_ech));
        }
        auto parsed_static = masque_tun::parse_static_addresses(static_local_addresses_, std::span(outer_hosts_).first(outer_count_));
        if (!parsed_static) return std::unexpected(parsed_static.error());
        for (auto const& text : options_.route_includes) {
            auto route = masque_tun::parse_route(text);
            if (!route || std::ranges::any_of(std::span(outer_hosts_).first(outer_count_), [&](auto const& h) { return masque_tun::route_contains(*route, h); }))
                return std::unexpected("CONNECT-IP TUN route is invalid or includes an outer server");
            routes_.push_back(*route);
        }
        if (outer->size == 4) { io::ipv4_address::bytes_type b{}; std::ranges::copy(outer->view(), b.begin()); peer_ = {io::ipv4_address(b), outbound_.port}; }
        else peer_ = {io::ipv6_address(outer->bytes), outbound_.port};
        if (options_.socket_mark) outbound_.tcp_options.binding.routing_mark = options_.socket_mark;
        quic::TransportOptions transport{std::chrono::milliseconds(outbound_.handshake_timeout_ms), std::chrono::milliseconds(outbound_.idle_timeout_ms), outbound_.native_bytes, true};
        transport.max_udp_payload_size = std::min<std::size_t>(1452, options_.mtu + 64);
        auto group = outbound_.key_exchange == config::TlsKeyExchange::x25519 ? 0x001d : 0x11ec;
        auto binding = h3::Binding::load(outbound_.application, h3::Role::client);
        if (!binding) return std::unexpected(std::move(binding.error()));
        auto loaded = h3::ClientProfile::load(std::move(*binding), outbound_.server_name, outbound_.ca_file, outbound_.server_name,
            group, outbound_.key_exchange == config::TlsKeyExchange::x25519_mlkem768_only, transport, outbound_.fingerprint,
            outbound_.certificate_sha256, outbound_.remote_public_key_spki);
        if (!loaded) return std::unexpected(loaded.error());
        profile_ = std::move(*loaded);
        return {};
    }

    auto MasqueTunHost::drive_direct(io::io_context& context, relay::Server& server, Clock::time_point deadline) -> capy::task<> {
        auto binding = outbound_.tcp_options.binding;
        if (!binding.network) {
            h3::Client<> client(context, *profile_);
            std::error_code error;
            auto started = binding.protect_path.empty()
                ? client.start(peer_, &binding, ech_ ? &*ech_ : nullptr, std::chrono::seconds(10), deadline)
                : co_await client.start_protected(peer_, binding, ech_ ? &*ech_ : nullptr, deadline, error, std::chrono::seconds(10));
            if (started)
                co_await MasqueTunBridgeOps::drive(*this, context, client, server, deadline);
            co_return;
        }
        auto paths = (*binding.network)(peer_.is_v6());
        binding.network.reset();
        auto stop = co_await capy::this_coro::stop_token;
        for (std::size_t idx = 0; idx < paths.indices.size(); ++idx) {
            auto now = Clock::now();
            if (stop.stop_requested() || now >= deadline) co_return;
            auto attempt = idx + 1 < paths.indices.size() ? std::min(deadline, now + paths.fallback_delay) : deadline;
            binding.interface_index = paths.indices[idx];
            h3::Client<> client(context, *profile_);
            std::error_code error;
            auto started = binding.protect_path.empty()
                ? client.start(peer_, &binding, ech_ ? &*ech_ : nullptr, std::chrono::seconds(10), attempt, &error)
                : co_await client.start_protected(peer_, binding, ech_ ? &*ech_ : nullptr, attempt, error, std::chrono::seconds(10));
            if (!started) {
                if (platform::network::retry_interface_error(error)) continue;
                co_return;
            }
            struct Finish { h3::Client<>& client; ~Finish() { client.finish(); } } finish{client};
            bool retry = false;
            auto authorize = [&]() -> capy::task<capy::results<>> {
                auto ready = co_await client.wait_http_ready(attempt, stop);
                if (ready) co_return co_await MasqueTunBridgeOps::bridge(*this, context, client, server, deadline);
                retry = !stop.stop_requested() && client.retryable_http_handshake(attempt);
                client.request_stop();
                co_return capy::results<>{};
            };
            (void)co_await capy::when_all(client.run(), authorize());
            if (!retry) co_return;
        }
    }

    auto MasqueTunHost::drive_detour(relay::Server& server, Clock::time_point deadline) -> capy::task<> {
        auto quota = server.acquire_session();
        if (!quota) co_return;
        auto& context = server.executor_context();
        net::UdpEndpoint transport_peer;
        relay::Session session(context);
        session.physical_peer = &transport_peer;
        server.attach_session(session, std::move(*quota));
        auto tunnel = server.open_packet_tunnel(session, *outbound_.detour_index);
        if (!tunnel) co_return;
        struct Cancel { relay::PacketTunnel& tunnel; ~Cancel() { tunnel.cancel(); } } cancel{*tunnel};
        auto stop = co_await capy::this_coro::stop_token;
        std::stop_callback canceled(stop, [&]() noexcept { tunnel->cancel(); });
        if (stop.stop_requested()) co_return;
        auto connected = co_await tunnel->connect_until(net::packet_peer_address(peer_), deadline);
        if (connected != relay::PacketConnectResult::connected || stop.stop_requested()) co_return;
        if (!transport_peer.port) { fail("CONNECT-IP TUN could not identify physical detour peer"); co_return; }
        auto address = transport_peer.address;
        auto family = transport_peer.family;
        if (family == 6 && address[10] == 255 && address[11] == 255 &&
            std::ranges::all_of(std::span(address).first<10>(), [](auto b) { return b == 0; })) {
            address = {address[12], address[13], address[14], address[15]};
            family = 4;
        }
        packet::TunCidr outer{family, address, static_cast<std::uint8_t>(family == 4 ? 32 : 128)};
        if (std::ranges::any_of(routes_, [&](auto const& r) { return masque_tun::route_contains(r, outer); })) {
            fail("CONNECT-IP TUN route includes the connected physical detour peer");
            co_return;
        }
        outer_hosts_[1] = outer;
        outer_count_ = 2;
        h3::Client<RoutedPacketSocket> client(context, *profile_);
        if (!client.socket().attach(*tunnel, tunnel->transport(), peer_)) co_return;
        auto prepared = co_await client.socket().prepare(deadline);
        if (!prepared || stop.stop_requested()) co_return;
        if (client.start(peer_, nullptr, ech_ ? &*ech_ : nullptr, std::chrono::seconds(10)))
            co_await MasqueTunBridgeOps::drive(*this, context, client, server, deadline);
    }

    auto MasqueTunHost::run(relay::Server& server) -> void {
        bool const detoured = use_detour();
        std::optional<io::io_context> direct;
        if (!detoured) direct.emplace();
        auto& context = detoured ? server.executor_context() : *direct;
        struct ClearContext {
            MasqueTunHost& owner;
            ~ClearContext() { std::lock_guard lk(owner.mutex_); owner.active_context_ = nullptr; }
        } clear_ctx{*this};
        { std::lock_guard lk(mutex_); active_context_ = &context; }
        auto backoff = std::chrono::milliseconds(100);
        while (!stopped_.load(std::memory_order_acquire) && !failed_.load(std::memory_order_acquire)) {
            bool done = false;
            std::stop_source cancel;
            auto deadline = Clock::now() + std::chrono::milliseconds(outbound_.connect_timeout_ms);
            capy::run_async(context.get_executor(), cancel.get_token(),
                [&]() noexcept { done = true; context.stop(); },
                [&](std::exception_ptr) noexcept { done = true; context.stop(); })
                (detoured ? drive_detour(server, deadline) : drive_direct(context, server, deadline));
            while (!done) {
                context.restart();
                bool stop_now = false;
                { std::lock_guard lk(mutex_); stop_now = stopped_.load(std::memory_order_relaxed); }
                if (stop_now) cancel.request_stop();
                context.run();
            }
            if (stopped_.load(std::memory_order_acquire) || failed_.load(std::memory_order_acquire)) break;
            auto retry_at = Clock::now() + backoff;
            {
                std::unique_lock lk(mutex_);
                stop_cv_.wait_until(lk, retry_at, [this] {
                    return stopped_.load(std::memory_order_acquire) || failed_.load(std::memory_order_acquire);
                });
            }
            backoff = std::min(backoff * 2, std::chrono::milliseconds(2000));
        }
    }

    MasqueTunHost::MasqueTunHost(config::Http3ClientEndpoint const& ep, std::optional<std::string> lower_host)
        : outbound_(ep), lower_host_(std::move(lower_host)), static_local_addresses_(ep.local_addresses) {
        options_.interface_name = ep.l3.interface_name;
        options_.mtu = ep.l3.mtu;
        options_.route_includes = ep.advertise_routes;
        options_.socket_mark = ep.tcp_options.binding.routing_mark;
        if (ep.l3.on_demand) config_error_ = "HTTP/3 system TUN does not support on-demand mode";
    }

    MasqueTunHost::~MasqueTunHost() { stop(); }

    auto MasqueTunHost::start(relay::Server& server) -> std::expected<std::string, std::string> {
        auto ready = prepare();
        if (!ready) return std::unexpected(ready.error());
        if (use_detour()) {
            auto prepared = server.prepare_routing(1);
            if (!prepared) return std::unexpected("cannot prepare CONNECT-IP TUN outbound: " + prepared.error().message());
            auto active = server.activate_context();
            if (!active) return std::unexpected("cannot activate CONNECT-IP TUN outbound: " + active.error().message());
        }
        worker_ = std::jthread([this, &server] {
            try { run(server); } catch (...) { fail("CONNECT-IP TUN worker failed"); }
        });
        return options_.interface_name;
    }

    auto MasqueTunHost::start(std::shared_ptr<relay::Server> accounting) -> std::expected<std::string, std::string> {
        auto ready = prepare();
        if (!ready) return std::unexpected(ready.error());
        if (!accounting) {
            auto created = relay::Server::create_routing_only();
            if (!created) return std::unexpected("cannot create CONNECT-IP TUN accounting context");
            accounting = std::shared_ptr<relay::Server>(std::move(*created));
        }
        accounting_owner_ = std::move(accounting);
        relay::Server* target = accounting_owner_.get();
        if (use_detour()) {
            auto created = relay::Server::create_routing_only();
            if (!created) return std::unexpected("cannot create CONNECT-IP TUN routing context");
            (*created)->inherit_routing(*accounting_owner_, 0, 1, std::nullopt, true);
            auto prepared = (*created)->prepare_routing(1);
            if (!prepared) return std::unexpected("cannot prepare CONNECT-IP TUN outbound: " + prepared.error().message());
            auto active = (*created)->activate_context();
            if (!active) return std::unexpected("cannot activate CONNECT-IP TUN outbound: " + active.error().message());
            routing_ = std::move(*created);
            target = routing_.get();
        }
        worker_ = std::jthread([this, target] {
            try { run(*target); } catch (...) { fail("CONNECT-IP TUN worker failed"); }
        });
        return options_.interface_name;
    }

    auto MasqueTunHost::healthy() const noexcept -> bool { return !failed_.load(std::memory_order_acquire); }
    auto MasqueTunHost::device_name() const -> std::string { std::lock_guard lk(mutex_); return live_device_name_; }
    auto MasqueTunHost::failure() const -> std::optional<std::string> { std::lock_guard lk(mutex_); return error_; }

    auto MasqueTunHost::stop() noexcept -> void {
        { std::lock_guard lk(mutex_); stopped_.store(true, std::memory_order_release); if (active_context_) active_context_->stop(); }
        stop_cv_.notify_all();
        if (worker_.joinable()) worker_.join();
        if (routing_) { routing_->stop(); routing_.reset(); }
        accounting_owner_.reset();
    }
}
