module relay;
import std;
import containers.flat_hash_map;
import proxy.v4;
import config;
import rulefile;
import platform.ip_address;
import tuic.wire;
import tuic.application;
import tuic.client;
import quic.ech_config;
import tls.fingerprint;
import net.datagram_frame;
import net.packet_stream_socket;
import net.unified_datagram;
import net.stream_relay;
import platform.socket_options;
import capy;
import corosio;
import :quic_ech;

namespace relay {
    namespace {
        struct LowerPacketStream {
            Session session;
            pro::proxy<TunnelFacade> tunnel;
            net::UdpEndpoint physical_peer{};
            explicit LowerPacketStream(Session const& parent, io::io_context& ctx) : session(ctx) {
                session.dns = parent.dns; session.local_dns = parent.local_dns;
                session.tunnel_factories = parent.tunnel_factories; session.direct_tcp_options = parent.direct_tcp_options;
                session.started = parent.started; session.handshake_deadline = parent.handshake_deadline;
                session.physical_peer = &physical_peer;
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

        struct TuicWorker {
            using Client=tuic::Client<net::UnifiedDatagramSocket>;
            struct Attempt {
                std::optional<LowerPacketStream> lower;
                Client client;
                io::endpoint key_peer{}; net::UdpEndpoint recorded_peer{}; std::vector<std::uint8_t> key_ech;
                std::shared_ptr<std::atomic<std::size_t>> active_drivers;
                Attempt(Session& session, io::io_context& context, tuic::ClientProfile const& profile, bool layered,
                        std::shared_ptr<std::atomic<std::size_t>> drivers = {})
                    : client(context, profile), active_drivers(std::move(drivers)) { if (layered) lower.emplace(session, context); }
                ~Attempt() { client.finish(); }
                auto stop() noexcept -> void { client.begin_shutdown(); if (lower) lower->cancel(); }
                auto matches(io::endpoint const& peer, quic::EchConfig const* ech) const noexcept -> bool {
                    return key_peer == peer && (ech ? std::ranges::equal(key_ech, ech->wire) : key_ech.empty());
                }
            };
            io::io_context& context; tuic::ClientProfile const& profile; platform::SocketBinding binding;
            TunnelFactory const* lower; std::shared_ptr<std::atomic<std::size_t>> active_drivers;
            std::shared_ptr<Attempt> current; capy::async_event changed;
            std::size_t active_tunnels = 0; bool starting=false,started=false,stopping=false,retire_when_idle=false;
            TuicWorker(io::io_context& ctx, tuic::ClientProfile const& config, platform::SocketBinding selected,
                       TunnelFactory const* via = nullptr, std::shared_ptr<std::atomic<std::size_t>> drivers = {})
                : context(ctx), profile(config), binding(std::move(selected)), lower(via), active_drivers(std::move(drivers)) {}
            auto client() noexcept -> Client& { return current->client; }
            auto retired() const noexcept -> bool { return stopping || retire_when_idle || (!starting && current && current->client.retired()); }
            auto add_ref() noexcept -> void { ++active_tunnels; }
            auto release_ref() noexcept -> void { if (active_tunnels && --active_tunnels == 0 && retire_when_idle && !starting) stop(); }

            auto authenticate(Session& session,io::endpoint peer,Clock::time_point deadline,quic::EchConfig const* ech,
                quic_ech::Profile const& ech_profile,std::uint16_t ech_port,bool const& canceled) -> capy::task<TunnelConnectResult> {
                if (!valid_destination(peer)) co_return TunnelConnectResult::failed;
                auto physical=binding;
                platform::network::InterfaceCandidates paths;
                if (!lower && physical.network) paths=(*physical.network)(peer.is_v6());
                else paths.indices.push_back(physical.interface_index);
                physical.network.reset();
                quic::EchConfig const* active_ech=ech;
                std::optional<quic::EchConfig> retry_ech;
                bool ech_retried=false;
                for (std::size_t index=0;index<paths.indices.size();++index) {
                    for (int attempt=0;attempt<2;++attempt) {
                        auto now=Clock::now();
                        if (stopping || canceled || session.closed) co_return TunnelConnectResult::failed;
                        if (now>=deadline) co_return TunnelConnectResult::timeout;
                        auto until=index+1<paths.indices.size() ? std::min(deadline,now+paths.fallback_delay) : deadline;
                        physical.interface_index=paths.indices[index];
                        auto candidate=std::make_shared<Attempt>(session,context,profile,lower!=nullptr,active_drivers);
                        current=candidate;
                        std::stop_callback cancel(session.stop.get_token(),[candidate]() noexcept {candidate->stop();});
                        auto discard=[&] { candidate->stop(); if (current==candidate) current.reset(); };
                        auto& client=candidate->client;
                        if (lower) {
                            auto prepared=co_await candidate->lower->connect(*lower,context,client.socket(),peer,until);
                            if (prepared!=TunnelConnectResult::connected) {discard();co_return prepared;}
                            candidate->recorded_peer = candidate->lower->physical_peer;
                        }
                        if (stopping || canceled || session.closed) {discard();co_return TunnelConnectResult::failed;}
                        std::error_code socket_error;
                        if (!client.start(peer,lower ? nullptr : &physical,active_ech,until,&socket_error)) {
                            discard();
                            if (platform::network::retry_interface_error(socket_error)) break;
                            co_return Clock::now()>=until ? TunnelConnectResult::timeout : TunnelConnectResult::failed;
                        }
                        if (!lower) candidate->recorded_peer = traffic_endpoint(peer);
                        if (session.physical_peer && candidate->recorded_peer.port != 0)
                            *session.physical_peer = candidate->recorded_peer;
                        if (candidate->active_drivers) candidate->active_drivers->fetch_add(1, std::memory_order_acq_rel);
                        auto done_driver = [candidate]() noexcept {
                            if (candidate->active_drivers) candidate->active_drivers->fetch_sub(1, std::memory_order_acq_rel);
                        };
                        try {
                            capy::run_async(context.get_executor(), [done_driver](auto) noexcept { done_driver(); },
                                [candidate, done_driver](std::exception_ptr) noexcept { candidate->stop(); done_driver(); })(client.run());
                        } catch (...) { done_driver(); discard(); co_return TunnelConnectResult::failed; }
                        auto accepted=co_await client.ready(until);
                        if (accepted && !stopping && !canceled && !session.closed && Clock::now()<until) {
                            candidate->key_peer=peer;
                            if (active_ech) candidate->key_ech.assign(active_ech->wire.begin(),active_ech->wire.end());
                            started=true;
                            co_return TunnelConnectResult::connected;
                        }
                        std::vector<std::uint8_t> retry_wire;
                        if (auto rc=client.ech_retry_configs(); !rc.empty()) retry_wire.assign(rc.begin(),rc.end());
                        auto retry=client.retryable_handshake(until);
                        discard();
                        if (!ech_retried && active_ech && !retry_wire.empty() && !stopping && !canceled && !session.closed && Clock::now()<until) {
                            ech_retried=true;
                            if (auto next=ech_profile.record_retry_configs(ech_port,retry_wire,quic_ech::Transport::quic)) {
                                retry_ech=std::move(next); active_ech=&*retry_ech; continue;
                            }
                        }
                        if (!retry || stopping || canceled || session.closed) co_return TunnelConnectResult::failed;
                        break;
                    }
                }
                co_return Clock::now()>=deadline ? TunnelConnectResult::timeout : TunnelConnectResult::retryable;
            }

            auto stop() noexcept -> void { if (std::exchange(stopping, true)) return; if (current) current->stop(); changed.set(); }
            auto drained() const noexcept -> bool { return !starting && (!current || current->client.retired()) && (!active_drivers || active_drivers->load(std::memory_order_acquire) == 0); }
        };

        struct TuicProfile {
            std::string host; std::uint16_t port = 0; std::optional<std::size_t> bootstrap; std::uint32_t timeout = 10000;
            std::unique_ptr<tuic::ClientProfile> client; TcpSocketOptions options; quic_ech::Profile ech;
            std::mutex mutex; WorkerEpoch workers_epoch; std::vector<std::shared_ptr<TuicWorker>> workers;
            containers::FlatHashMap<io::io_context*, std::shared_ptr<std::atomic<std::size_t>>> context_drivers;
            auto drivers_for(io::io_context& ctx) -> std::shared_ptr<std::atomic<std::size_t>> {
                auto& slot = context_drivers[&ctx];
                if (!slot) slot = std::make_shared<std::atomic<std::size_t>>(0);
                return slot;
            }
            ~TuicProfile() { for (auto& w : workers) w.reset(); }
        };

        auto worker_slot(TuicProfile& profile, io::io_context& ctx) noexcept -> std::shared_ptr<TuicWorker> {
            for (auto const& w : profile.workers) if (w && &w->context == &ctx) return w;
            return {};
        }

        auto acquire_worker(TuicProfile& profile, io::io_context& context) -> std::shared_ptr<TuicWorker> {
            std::shared_ptr<TuicWorker> retired;
            auto current = cached_worker_weak<TuicWorker>(profile.workers_epoch, profile.mutex, &context, 0, [&]() {
                auto slot = std::ranges::find_if(profile.workers, [&](auto const& w) { return w && &w->context == &context; });
                if (slot == profile.workers.end()) return std::pair<std::shared_ptr<TuicWorker>, std::uint64_t>{{}, profile.workers_epoch.load_locked()};
                std::uint64_t ep = profile.workers_epoch.load_locked();
                if ((*slot)->retired()) {
                    retired = std::exchange(*slot, std::make_shared<TuicWorker>(context, *profile.client, (*slot)->binding, nullptr, profile.drivers_for(context)));
                    ep = profile.workers_epoch.bump();
                }
                return std::pair<std::shared_ptr<TuicWorker>, std::uint64_t>{*slot, ep};
            }, [](TuicWorker const& w) noexcept { return !w.retired(); });
            if (retired) {
                retired->retire_when_idle = true;
                if (!retired->active_tunnels && !retired->starting) retired->stop();
            }
            return current;
        }

        auto target_from_endpoint(io::endpoint ep) noexcept -> tuic::TargetAddress {
            tuic::TargetAddress t{.type = ep.is_v4() ? tuic::AddressType::ipv4 : tuic::AddressType::ipv6, .port = ep.port()};
            if (ep.is_v4()) std::ranges::copy(ep.address().to_v4().to_bytes(), t.address.begin());
            else std::ranges::copy(ep.address().to_v6().to_bytes(), t.address.begin());
            return t;
        }

        auto to_proxy_address(tuic::TargetAddress const& dst, net::ProxyAddress& addr) noexcept -> bool {
            addr.port = dst.port;
            if (dst.type == tuic::AddressType::ipv4) { addr.family = net::ProxyAddressFamily::ipv4; addr.length = 4; std::memcpy(addr.bytes.data(), dst.address.data(), 4); return true; }
            if (dst.type == tuic::AddressType::ipv6) { addr.family = net::ProxyAddressFamily::ipv6; addr.length = 16; std::memcpy(addr.bytes.data(), dst.address.data(), 16); return true; }
            if (dst.type == tuic::AddressType::domain && !dst.domain.empty() && dst.domain.size() <= addr.bytes.size()) {
                addr.family = net::ProxyAddressFamily::domain; addr.length = static_cast<std::uint8_t>(dst.domain.size()); std::memcpy(addr.bytes.data(), dst.domain.data(), addr.length); return true;
            }
            return false;
        }
        auto uot_frame_size(net::ProxyAddress const& addr, std::size_t payload_size) noexcept -> std::optional<std::size_t> {
            if (!net::valid_proxy_address(addr) || payload_size > 65535) return {};
            return ((addr.family == net::ProxyAddressFamily::domain ? std::size_t{4} : std::size_t{3}) + addr.length) + 2 + payload_size;
        }
        auto write_uot_frame(std::uint8_t* out, net::ProxyAddress const& addr, std::span<std::uint8_t const> payload) noexcept -> std::size_t {
            auto pos = net::write_proxy_address(out, addr, net::AddressWire::uot);
            out[pos++] = static_cast<std::uint8_t>(payload.size() >> 8); out[pos++] = static_cast<std::uint8_t>(payload.size());
            if (!payload.empty()) std::memcpy(out + pos, payload.data(), payload.size());
            return pos + payload.size();
        }

        class TuicTunnel {
            using Worker = TuicWorker;
            Session& session_; std::shared_ptr<Worker> worker_; TuicProfile& profile_; bool relay_local_;
            DnsSlot dns_; std::unique_ptr<Worker::Client::Channel> channel_; std::optional<std::uint16_t> assoc_;
            tuic::TargetAddress udp_tx_target_{}; std::vector<std::uint8_t> udp_reply_; std::size_t udp_reply_off_ = 0;
            bool ready_ = false, canceled_ = false, pooled_ = true, counted_ = false;
            auto release_worker() noexcept -> void { if (std::exchange(counted_, false) && worker_) worker_->release_ref(); }
            auto ensure_connected(Clock::time_point deadline) -> capy::task<TunnelConnectResult> {
                auto endpoints = profile_.bootstrap ?
                    co_await resolve_bootstrap_owned(session_, worker_->context, dns_, *profile_.bootstrap, profile_.host, profile_.port, deadline) :
                    co_await resolve_local_owned(session_, worker_->context, dns_, profile_.host, profile_.port, deadline);
                if (canceled_ || session_.closed) co_return TunnelConnectResult::failed;
                if (!endpoints || endpoints->empty())
                    co_return Clock::now() >= deadline ? TunnelConnectResult::timeout : TunnelConnectResult::retryable;
                auto ech = co_await profile_.ech.resolve(session_, worker_->context, dns_, profile_.bootstrap, profile_.port, deadline);
                if (canceled_ || session_.closed || !ech) co_return TunnelConnectResult::failed;
                auto const* ech_ptr = *ech ? &**ech : nullptr;
                while (worker_->starting && !canceled_ && !session_.closed && !worker_->stopping) {
                    worker_->changed.clear();
                    auto [error] = co_await io::timeout(worker_->changed.wait(), deadline);
                    if (error) co_return Clock::now() >= deadline ? TunnelConnectResult::timeout : TunnelConnectResult::failed;
                }
                if (canceled_ || session_.closed || worker_->stopping) co_return TunnelConnectResult::failed;
                if (Clock::now() >= deadline) co_return TunnelConnectResult::timeout;
                if (worker_->started || worker_->retire_when_idle) {
                    if (!worker_->retire_when_idle && worker_->current && worker_->client().active() &&
                        std::ranges::any_of(*endpoints, [&](auto const& ep) { return worker_->current->matches(ep, ech_ptr); })) {
                        if (session_.physical_peer && worker_->current->recorded_peer.port != 0)
                            *session_.physical_peer = worker_->current->recorded_peer;
                        co_return TunnelConnectResult::connected;
                    }
                    if (!pooled_) co_return TunnelConnectResult::retryable;
                    auto& ctx = worker_->context;
                    auto binding = worker_->binding;
                    worker_->retire_when_idle = true;
                    release_worker();
                    worker_ = std::make_shared<Worker>(ctx, *profile_.client, std::move(binding));
                    pooled_ = false;
                }
                worker_->starting = true;
                struct Gate {
                    Worker& worker;
                    ~Gate() {
                        worker.starting = false;
                        if (worker.retire_when_idle && !worker.active_tunnels) worker.stop();
                        worker.changed.set();
                    }
                } gate{*worker_};
                TunnelConnectResult last = TunnelConnectResult::failed;
                for (auto const& peer : *endpoints) {
                    if (canceled_ || session_.closed || worker_->stopping) co_return TunnelConnectResult::failed;
                    if (Clock::now() >= deadline) co_return TunnelConnectResult::timeout;
                    last = co_await worker_->authenticate(session_, peer, deadline, ech_ptr, profile_.ech, profile_.port, canceled_);
                    if (last == TunnelConnectResult::connected) co_return last;
                }
                co_return last;
            }

        public:
            TuicTunnel(Session& s, std::shared_ptr<Worker> worker, TuicProfile& p, bool local, bool pooled) noexcept
                : session_(s), worker_(std::move(worker)), profile_(p), relay_local_(local), pooled_(pooled), counted_(pooled) {
                if (counted_ && worker_) worker_->add_ref();
            }
            ~TuicTunnel() {
                if (!pooled_) cancel();
                else if (assoc_ && worker_ && worker_->current) (void)worker_->client().dissociate(*assoc_);
                channel_.reset();
                release_worker();
            }

            auto cancel() noexcept -> void {
                if (std::exchange(canceled_, true)) return;
                dns_.cancel(); if (channel_) channel_->cancel();
                if (assoc_ && worker_ && worker_->current) { (void)worker_->client().dissociate(*assoc_); assoc_.reset(); }
                if (worker_ && worker_->current) worker_->client().driver().changed().set();
                if (!pooled_ && worker_) worker_->stop();
            }

            auto connect_until(io::endpoint ep, Clock::time_point deadline) -> capy::task<TunnelConnectResult> {
                if (!valid_destination(ep)) co_return TunnelConnectResult::failed;
                co_return co_await connect_tcp(target_from_endpoint(ep), deadline);
            }
            auto connect_domain(std::string_view domain, std::uint16_t port, Clock::time_point deadline) {
                return connect_tcp({.type = tuic::AddressType::domain, .domain = std::string(domain), .port = port}, deadline);
            }
            auto connect_tcp(tuic::TargetAddress target, Clock::time_point deadline) -> capy::task<TunnelConnectResult> {
                if (canceled_ || session_.closed || Clock::now() >= deadline)
                    co_return Clock::now() >= deadline ? TunnelConnectResult::timeout : TunnelConnectResult::failed;
                if (auto st = co_await ensure_connected(deadline); st != TunnelConnectResult::connected) co_return st;
                auto ch = co_await worker_->client().open_channel_wait(target, deadline, &canceled_);
                if (!ch || canceled_ || session_.closed) co_return Clock::now() >= deadline ? TunnelConnectResult::timeout : TunnelConnectResult::failed;
                channel_ = std::move(*ch); ready_ = true; co_return TunnelConnectResult::connected;
            }
            auto packet_transport() const noexcept -> net::PacketTransport { return {net::PacketTransportKind::framed, {}, false}; }
            auto connect_packets(Clock::time_point deadline) -> capy::task<TunnelConnectResult> {
                if (canceled_ || session_.closed || Clock::now() >= deadline)
                    co_return Clock::now() >= deadline ? TunnelConnectResult::timeout : TunnelConnectResult::failed;
                if (auto st = co_await ensure_connected(deadline); st != TunnelConnectResult::connected) co_return st;
                assoc_ = worker_->client().open_udp();
                if (!assoc_) co_return TunnelConnectResult::failed;
                ready_ = true; co_return TunnelConnectResult::connected;
            }

            auto send(std::span<std::uint8_t const> bytes) -> capy::task<bool> {
                if (!ready_ || canceled_) co_return false;
                if (assoc_) {
                    auto frame = net::parse_datagram({}, {}, bytes);
                    if (frame.status != net::DatagramStatus::accepted || frame.consumed != bytes.size()) co_return false;
                    udp_tx_target_.port = frame.destination.port;
                    if (frame.destination.family == net::ProxyAddressFamily::ipv4) {
                        udp_tx_target_.type = tuic::AddressType::ipv4; std::memcpy(udp_tx_target_.address.data(), frame.destination.bytes.data(), 4);
                    } else if (frame.destination.family == net::ProxyAddressFamily::ipv6) {
                        udp_tx_target_.type = tuic::AddressType::ipv6; std::memcpy(udp_tx_target_.address.data(), frame.destination.bytes.data(), 16);
                    } else {
                        udp_tx_target_.type = tuic::AddressType::domain;
                        udp_tx_target_.domain.assign(reinterpret_cast<char const*>(frame.destination.bytes.data()), frame.destination.length);
                    }
                    bool ok = worker_->client().send_udp(*assoc_, udp_tx_target_, frame.payload);
                    if (ok) session_.touched = Clock::now();
                    co_return ok;
                }
                auto ok = co_await channel_->send(bytes);
                if (ok) session_.touched = Clock::now();
                co_return ok;
            }

            auto read(std::span<std::uint8_t> bytes) -> capy::task<std::expected<std::size_t, std::string>> {
                if (!ready_ || canceled_) co_return std::unexpected("TUIC tunnel closed");
                if (assoc_) {
                    for (;;) {
                        if (udp_reply_off_ < udp_reply_.size()) {
                            auto n = std::min(bytes.size(), udp_reply_.size() - udp_reply_off_);
                            std::memcpy(bytes.data(), udp_reply_.data() + udp_reply_off_, n);
                            udp_reply_off_ += n;
                            if (udp_reply_off_ == udp_reply_.size()) { udp_reply_.clear(); udp_reply_off_ = 0; }
                            session_.touched = Clock::now(); co_return n;
                        }
                        auto pkt = co_await worker_->client().wait_udp(Clock::now() + std::chrono::seconds(300), assoc_);
                        if (!pkt || canceled_ || !assoc_) co_return std::unexpected("TUIC UDP session closed");
                        net::ProxyAddress addr{};
                        if (!to_proxy_address(pkt->destination, addr)) continue;
                        auto total = uot_frame_size(addr, pkt->payload.size());
                        if (!total) continue;
                        if (*total <= bytes.size()) {
                            std::size_t written = write_uot_frame(bytes.data(), addr, pkt->payload);
                            while (auto const* peek = worker_->client().peek_udp(assoc_)) {
                                net::ProxyAddress next_addr{};
                                if (!to_proxy_address(peek->destination, next_addr)) { (void)worker_->client().take_udp(assoc_); continue; }
                                auto next_total = uot_frame_size(next_addr, peek->payload.size());
                                if (!next_total) { (void)worker_->client().take_udp(assoc_); continue; }
                                if (*next_total > bytes.size() - written) break;
                                auto next_pkt = worker_->client().take_udp(assoc_);
                                if (!next_pkt) break;
                                written += write_uot_frame(bytes.data() + written, next_addr, next_pkt->payload);
                            }
                            session_.touched = Clock::now(); co_return written;
                        }
                        udp_reply_.resize(*total);
                        (void)write_uot_frame(udp_reply_.data(), addr, pkt->payload);
                        udp_reply_off_ = 0;
                    }
                }
                auto n = co_await channel_->read(bytes);
                if (n && *n) session_.touched = Clock::now();
                co_return n;
            }
            auto close_output() -> capy::task<bool> { co_return ready_ && channel_ && co_await channel_->close_output(); }
            auto upload() -> capy::task<bool> { co_return ready_ && !canceled_ && channel_ && co_await net::stream_relay::upload(net::ByteRelayAdapter{session_.client, *channel_, [this] { session_.touched = Clock::now(); }, relay_local_, session_.traffic_delivery()}); }
            auto download() -> capy::task<bool> { co_return ready_ && !canceled_ && channel_ && co_await net::stream_relay::download(net::ByteRelayAdapter{session_.client, *channel_, [this] { session_.touched = Clock::now(); }, relay_local_, session_.traffic_delivery()}); }
        };
    }

    auto make_tuic_factory(std::string_view host, std::uint16_t port, std::string_view uuid_file,
        std::string_view password_file, std::string_view server_name, std::string_view ca_file,
        TlsKeyExchange exchange, TlsFingerprint fingerprint, std::string_view cc, bool udp_over_stream,
        std::uint32_t heartbeat_ms, std::uint32_t handshake_ms, std::uint32_t idle_ms, std::size_t native_bytes,
        std::optional<std::size_t> bootstrap, std::uint32_t timeout_ms, TcpSocketOptions options,
        QuicEchOptions const& ech, bool dns_available, std::span<std::array<std::uint8_t,32> const> pins, bool zero_rtt_handshake, std::optional<net::finalmask::Config> finalmask) -> std::expected<TunnelFactory, std::string> {
        if (host.empty() || !port || !timeout_ms || timeout_ms > 3600000 || !options.valid())
            return std::unexpected("invalid TUIC dial options");
        auto fp = tls::parse_fingerprint(config::tls_fingerprint_name(fingerprint));
        if (!fp) return std::unexpected("invalid TUIC TLS fingerprint");
        tuic::ClientTransportOptions topts{std::chrono::milliseconds(handshake_ms), std::chrono::milliseconds(idle_ms),
            std::chrono::milliseconds(heartbeat_ms), native_bytes,
            cc == "bbr" ? tuic::CongestionControl::bbr : cc == "reno" ? tuic::CongestionControl::reno : tuic::CongestionControl::cubic,
            udp_over_stream, zero_rtt_handshake};
        if (finalmask && finalmask->has_udp()) {
            topts.finalmask_udp = std::move(finalmask->udp);
            for (auto& entry : topts.finalmask_udp) {
                if (entry.kind == net::finalmask::UdpMaskKind::salamander && !entry.salamander.password_file.empty()) {
                    auto pw = rulefile::read_password_file(entry.salamander.password_file);
                    if (!pw) return std::unexpected("TUIC finalmask salamander password: " + pw.error());
                    entry.salamander.password = std::move(*pw);
                }
            }
        }
        auto ech_profile = quic_ech::Profile::load(ech, server_name, dns_available);
        if (!ech_profile) return std::unexpected(ech_profile.error());
        auto client = tuic::ClientProfile::load(server_name, ca_file, uuid_file, password_file,
            exchange == TlsKeyExchange::x25519 ? 0x001d : 0x11ec, exchange == TlsKeyExchange::x25519_mlkem768_only, topts, *fp, pins);
        if (!client) return std::unexpected(client.error());
        auto profile = std::make_unique<TuicProfile>();
        profile->host = std::string(host); profile->port = port; profile->bootstrap = bootstrap;
        profile->timeout = timeout_ms; profile->client = std::move(*client);
        profile->options = options; profile->ech = std::move(*ech_profile);
        auto* borrowed = profile.get();

        TunnelFactory factory{
            [profile = std::move(profile)](Session& s, io::io_context& ctx, bool local, TcpSocketOptions const* inherited) -> pro::proxy<TunnelFacade> {
                auto worker = acquire_worker(*profile, ctx);
                if (!worker) return {};
                bool pooled = true;
                if (inherited && inherited->binding != worker->binding) {
                    std::shared_ptr<std::atomic<std::size_t>> drv; { std::lock_guard lk(profile->mutex); drv = profile->drivers_for(ctx); }
                    worker = std::make_shared<TuicWorker>(ctx, *profile->client, inherited->binding, nullptr, std::move(drv)); pooled = false;
                }
                return pro::make_proxy<TunnelFacade, TuicTunnel>(s, std::move(worker), *profile, local, pooled);
            }, timeout_ms, {}, std::nullopt, options.configured()};
        factory.pinned_egress = PinnedEgress::from(options.binding);
        factory.through = [borrowed](Session& session, io::io_context& context, TunnelFactory const& lower, bool relay_local) -> pro::proxy<TunnelFacade> {
            std::shared_ptr<std::atomic<std::size_t>> drv; { std::lock_guard lk(borrowed->mutex); drv = borrowed->drivers_for(context); }
            return pro::make_proxy<TunnelFacade, TuicTunnel>(session,
                std::make_shared<TuicWorker>(context, *borrowed->client, platform::SocketBinding{}, &lower, std::move(drv)), *borrowed, relay_local, false);
        };
        factory.start_context = [borrowed](OutboundContext const& env, TunnelFactory const* lower, bool direct) -> bool {
            if (lower) return true;
            auto binding = direct ? env.direct_options->binding : borrowed->options.binding;
            std::lock_guard lock(borrowed->mutex);
            for (auto const& slot : borrowed->workers) if (slot && &slot->context == &env.context) return false;
            auto slot = std::ranges::find_if(borrowed->workers, [](auto const& w) { return !w; });
            auto w = std::make_shared<TuicWorker>(env.context, *borrowed->client, binding, nullptr, borrowed->drivers_for(env.context));
            if (slot != borrowed->workers.end()) *slot = std::move(w); else borrowed->workers.push_back(std::move(w));
            borrowed->workers_epoch.bump();
            return true;
        };
        factory.stop_context = [borrowed](io::io_context& ctx) noexcept {
            std::shared_ptr<TuicWorker> w;
            { std::lock_guard lock(borrowed->mutex); w = worker_slot(*borrowed, ctx); if (w) borrowed->workers_epoch.bump(); }
            if (w) w->stop();
        };
        factory.reap_context = [borrowed](io::io_context& ctx) noexcept {
            bool const force = network_change_reap_active();
            std::shared_ptr<TuicWorker> w;
            { std::lock_guard lock(borrowed->mutex); w = worker_slot(*borrowed, ctx); if (w) borrowed->workers_epoch.bump(); }
            if (!w || (!force && !w->current)) return;
            if (force && !w->lower && w->current && w->active_tunnels > 0 && !w->starting && !w->stopping && w->current->client.can_active_migrate()) {
                auto physical = w->binding;
                if (physical.network) {
                    auto paths = (*physical.network)(w->current->key_peer.is_v6());
                    if (!paths.indices.empty()) physical.interface_index = paths.indices.front();
                    physical.network.reset();
                }
                if (w->current->client.migrate(&physical).has_value()) return;
            }
            w->retire_when_idle = true;
            if (force || (!w->active_tunnels && !w->starting)) w->stop();
        };
        factory.quiesced_context = [borrowed](io::io_context& ctx) noexcept {
            std::lock_guard lock(borrowed->mutex);
            for (auto const& slot : borrowed->workers) if (slot && &slot->context == &ctx && !slot->drained()) return false;
            if (auto it = borrowed->context_drivers.find(&ctx); it != borrowed->context_drivers.end() && it->second &&
                it->second->load(std::memory_order_acquire) != 0) return false;
            return true;
        };
        factory.finish_context = [borrowed](io::io_context& ctx) noexcept {
            std::shared_ptr<TuicWorker> removed;
            std::lock_guard lock(borrowed->mutex);
            for (auto& slot : borrowed->workers)
                if (slot && &slot->context == &ctx) { removed = std::move(slot); borrowed->workers_epoch.bump(); break; }
            borrowed->context_drivers.erase(&ctx);
        };
        return factory;
    }
}
