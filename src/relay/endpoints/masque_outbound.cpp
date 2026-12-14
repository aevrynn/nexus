module relay;
import std;
import proxy.v4;
import config;
import masque.client_session;
import quic.ech_config;
import masque.connect_ip;
import masque.ip_control;
import masque.ip_packet;
import tls.fingerprint;
import quic.transport_options;
import net.datagram_frame;
import net.packet_stream_socket;
import net.unified_datagram;
import capy;
import corosio;
import relay.l3_mux;
import :quic_ech;
import :l3_tunnel;
import :masque_common;
import :masque_ip_tunnel;

namespace relay {
    namespace masque_detail {
        auto start_masque_connection(Session& session,io::io_context& context,MasqueOutProfile const& profile,
            platform::SocketBinding binding,TunnelFactory const* lower,io::endpoint peer,quic::EchConfig const* ech,
            Clock::time_point deadline,bool const& stopped,std::shared_ptr<MasqueConnection>& current)
            -> capy::task<TunnelConnectResult> {
            if (!valid_destination(peer)) co_return TunnelConnectResult::failed;
            bool layered = lower != nullptr;
            platform::network::InterfaceCandidates paths;
            if (!layered && binding.network) paths=(*binding.network)(peer.is_v6());
            else paths.indices.push_back(binding.interface_index);
            binding.network.reset();
            for (std::size_t index=0;index<paths.indices.size();++index) {
                if (stopped || session.closed) co_return TunnelConnectResult::failed;
                auto now=Clock::now();
                if (now>=deadline) co_return TunnelConnectResult::timeout;
                auto attempt=index+1<paths.indices.size() ? std::min(deadline,now+paths.fallback_delay) : deadline;
                binding.interface_index=paths.indices[index];
                auto candidate=std::make_shared<MasqueConnection>(session,context,profile.client,layered);
                current=candidate;
                std::stop_callback cancel(session.stop.get_token(),[candidate]() noexcept {candidate->stop();});
                auto& client=candidate->client;
                auto release=[&] {
                    candidate->stop();
                    if (current==candidate) current.reset();
                };
                if (lower) {
                    auto prepared=co_await candidate->lower->connect(*lower,context,client.socket(),peer,attempt);
                    if (prepared!=TunnelConnectResult::connected) {release();co_return prepared;}
                }
                if (stopped || session.closed) {release();co_return TunnelConnectResult::failed;}
                std::error_code socket_error;
                if (!client.start(peer,layered ? nullptr : &binding,ech,{},attempt,&socket_error)) {
                    release();
                    if (platform::network::retry_interface_error(socket_error)) continue;
                    co_return Clock::now()>=attempt ? TunnelConnectResult::timeout : TunnelConnectResult::failed;
                }
                auto counter = profile.driver_counter(context);
                candidate->driver_active = true;
                counter->fetch_add(1, std::memory_order_relaxed);
                try {
                    capy::run_async(context.get_executor(),
                        [candidate, counter](auto) noexcept { candidate->driver_active = false; counter->fetch_sub(1, std::memory_order_release); },
                        [candidate, counter](std::exception_ptr) noexcept { candidate->stop(); candidate->driver_active = false; counter->fetch_sub(1, std::memory_order_release); })(client.run());
                } catch (...) { candidate->driver_active = false; counter->fetch_sub(1, std::memory_order_release); release(); co_return TunnelConnectResult::failed; }
                if (co_await client.wait_http_ready(attempt)) {
                    if (!stopped && !session.closed) co_return TunnelConnectResult::connected;
                    release();
                    co_return TunnelConnectResult::failed;
                }
                auto retry=client.retryable_http_handshake(attempt);
                release();
                if (!retry || stopped || session.closed) co_return TunnelConnectResult::failed;
            }
            co_return Clock::now()>=deadline ? TunnelConnectResult::timeout : TunnelConnectResult::retryable;
        }

        auto MasqueOutProfile::get_host(io::io_context& ctx, platform::SocketBinding const& binding, TunnelFactory const* lower)
            -> std::shared_ptr<MasqueIpHost> {
            return cached_worker_weak<MasqueIpHost, bool>(workers_epoch, mutex, &ctx, lower != nullptr, [&]() {
                auto& list = hosts(lower != nullptr)[&ctx];
                std::erase_if(list, [](auto const& h) { return !h || (h->stopped && !h->loop_active && !h->connecting); });
                for (auto const& h : list) if (h && !h->stopped && h->binding == binding && h->lower == lower)
                    return std::pair{h, workers_epoch.load_locked()};
                auto h = std::make_shared<MasqueIpHost>(ctx, *this, binding, lower);
                list.push_back(h);
                return std::pair{std::move(h), workers_epoch.bump()};
            }, [&](MasqueIpHost const& h) noexcept { return !h.stopped && h.binding == binding && h.lower == lower; });
        }
    }

    namespace {
        using namespace masque_detail;
        class MasqueTunnel {
            using Connection = MasqueConnection;

            Session& session_;
            io::io_context& context_;
            MasqueOutProfile& profile_;
            DnsSlot dns_;
            std::shared_ptr<Connection> connection_;
            std::shared_ptr<Connection> dialing_;
            std::shared_ptr<MasqueUdpPool> pool_;
            std::shared_ptr<MasqueUdpPool::Entry> pooled_entry_;
            std::optional<std::int64_t> udp_stream_id_;
            io::endpoint resolved_peer_{};
            std::optional<quic::EchConfig> resolved_ech_;
            TunnelFactory const* lower_;
            platform::SocketBinding binding_;
            bool starting_=false;
            bool launched_ = false;
            bool opened_ = false;
            bool canceled_ = false;
            bool pooled_fresh_ = false;
            capy::async_event opened_event_;
            std::stop_source cancel_stop_;
            std::vector<std::uint8_t> rx_buf_;
            std::size_t rx_off_ = 0;
            net::ProxyAddress remote_addr_{};
            std::string remote_host_;

            auto idle_limit() const noexcept -> std::chrono::milliseconds {
                return std::min(profile_.client->transport().idle_timeout, std::chrono::milliseconds(60000));
            }
            auto release_pooled() noexcept -> void {
                if (udp_stream_id_ && connection_) {
                    connection_->client.close_udp_stream(*udp_stream_id_);
                    udp_stream_id_.reset();
                }
                if (pool_) pool_->release_entry(pooled_entry_, idle_limit());
                else pooled_entry_.reset();
                connection_.reset();
            }
            auto dial_pooled(Clock::time_point deadline) -> capy::task<TunnelConnectResult> {
                if (!pool_ || pool_->stopped || canceled_ || session_.closed) co_return TunnelConnectResult::failed;
                struct DialGuard {
                    std::shared_ptr<Connection>& conn; bool committed = false;
                    ~DialGuard() { if (!committed && conn) conn->stop(); conn.reset(); }
                } guard{dialing_};
                auto const* ech_ptr = resolved_ech_ ? &*resolved_ech_ : nullptr;
                auto res = co_await start_masque_connection(session_, context_, profile_, binding_, nullptr,
                    resolved_peer_, ech_ptr, deadline, canceled_, dialing_);
                if (res != TunnelConnectResult::connected || !dialing_ || canceled_ || session_.closed || pool_->stopped)
                    co_return res == TunnelConnectResult::timeout ? TunnelConnectResult::timeout : TunnelConnectResult::failed;
                if (!co_await dialing_->client.wait_udp_ready(deadline) || canceled_ || session_.closed || pool_->stopped)
                    co_return Clock::now() >= deadline ? TunnelConnectResult::timeout : TunnelConnectResult::failed;
                auto entry = std::make_shared<MasqueUdpPool::Entry>();
                entry->key_peer = resolved_peer_;
                if (resolved_ech_) entry->key_ech = resolved_ech_->wire;
                entry->key_binding = binding_;
                entry->active_streams = 1;
                entry->last_used = Clock::now();
                entry->ready = true;
                pool_->entries.reserve(pool_->entries.size() + 1);
                entry->conn = dialing_;
                pool_->entries.push_back(entry);
                guard.committed = true;
                pooled_entry_ = std::move(entry);
                connection_ = std::move(dialing_);
                pooled_fresh_ = true;
                co_return TunnelConnectResult::connected;
            }

        public:
            MasqueTunnel(Session& s, io::io_context& ctx, MasqueOutProfile& p,
                         platform::SocketBinding binding, TunnelFactory const* lower = nullptr)
                : session_(s),context_(ctx),profile_(p),lower_(lower),binding_(std::move(binding)) {}
            ~MasqueTunnel() { cancel(); release_pooled(); }

            auto cancel() noexcept -> void {
                if (std::exchange(canceled_, true)) return;
                cancel_stop_.request_stop();
                opened_event_.set();
                dns_.cancel();
                if (dialing_) dialing_->stop();
                if (pooled_entry_) {
                    if (udp_stream_id_ && connection_) connection_->client.cancel_udp_stream(*udp_stream_id_);
                } else if (connection_) {
                    connection_->stop();
                }
            }
            auto connect_until(io::endpoint, Clock::time_point) -> capy::task<TunnelConnectResult> { co_return TunnelConnectResult::failed; }
            auto packet_transport() const noexcept -> net::PacketTransport {
                return {net::PacketTransportKind::framed, {}, false};
            }
            auto connect_packets(Clock::time_point deadline) -> capy::task<TunnelConnectResult> {
                if (starting_ || launched_ || canceled_ || session_.closed || Clock::now()>=deadline)
                    co_return Clock::now()>=deadline ? TunnelConnectResult::timeout : TunnelConnectResult::failed;
                starting_=true;
                struct Started {
                    bool& pending;
                    ~Started() {pending=false;}
                } started{starting_};
                auto eps = profile_.bootstrap
                    ? co_await resolve_bootstrap_owned(session_, context_, dns_, *profile_.bootstrap, profile_.host, profile_.port, deadline)
                    : co_await resolve_local_owned(session_, context_, dns_, profile_.host, profile_.port, deadline);
                if (canceled_ || session_.closed || !eps || eps->empty())
                    co_return Clock::now() >= deadline ? TunnelConnectResult::timeout : TunnelConnectResult::failed;
                auto ech = co_await profile_.ech.resolve(session_, context_, dns_, profile_.bootstrap, profile_.port, deadline);
                if (canceled_ || session_.closed || !ech || Clock::now() >= deadline)
                    co_return Clock::now() >= deadline ? TunnelConnectResult::timeout : TunnelConnectResult::failed;
                if (!lower_ && !binding_.network) {
                    resolved_ech_ = *ech;
                    pool_ = profile_.get_udp_pool(context_);
                    auto const* ech_ptr = resolved_ech_ ? &*resolved_ech_ : nullptr;
                    for (auto const& ep : *eps) {
                        if (auto entry = pool_->find_reusable(ep, ech_ptr, binding_, idle_limit())) {
                            resolved_peer_ = ep;
                            ++entry->active_streams; pooled_entry_ = std::move(entry);
                            connection_ = pooled_entry_->conn; pooled_fresh_ = false; launched_ = true;
                            co_return TunnelConnectResult::connected;
                        }
                    }
                    TunnelConnectResult last = TunnelConnectResult::failed;
                    for (auto const& ep : *eps) {
                        if (canceled_ || session_.closed || Clock::now() >= deadline)
                            co_return Clock::now() >= deadline ? TunnelConnectResult::timeout : TunnelConnectResult::failed;
                        resolved_peer_ = ep;
                        last = co_await dial_pooled(deadline);
                        if (last == TunnelConnectResult::connected) { launched_ = true; co_return last; }
                    }
                    co_return last;
                }
                TunnelConnectResult last = TunnelConnectResult::failed;
                for (auto const& ep : *eps) {
                    if (canceled_ || session_.closed || Clock::now() >= deadline)
                        co_return Clock::now() >= deadline ? TunnelConnectResult::timeout : TunnelConnectResult::failed;
                    last = co_await start_masque_connection(session_, context_, profile_, binding_, lower_, ep,
                        *ech ? &**ech : nullptr, deadline, canceled_, connection_);
                    if (last == TunnelConnectResult::connected) { launched_ = true; co_return last; }
                }
                co_return last;
            }

            auto send(std::span<std::uint8_t const> bytes) -> capy::task<bool> {
                if (canceled_ || !launched_) co_return false;
                auto frame = net::parse_datagram({}, {}, bytes);
                if (frame.status != net::DatagramStatus::accepted || frame.consumed != bytes.size()) co_return false;
                if (!opened_) {
                    remote_addr_ = frame.destination;
                    if (remote_addr_.family == net::ProxyAddressFamily::ipv4) {
                        io::ipv4_address::bytes_type raw{};
                        std::copy_n(remote_addr_.bytes.begin(), 4, raw.begin());
                        remote_host_ = io::ipv4_address(raw).to_string();
                    } else if (remote_addr_.family == net::ProxyAddressFamily::ipv6) {
                        io::ipv6_address::bytes_type raw{};
                        std::copy_n(remote_addr_.bytes.begin(), 16, raw.begin());
                        remote_host_ = io::ipv6_address(raw).to_string();
                    } else {
                        remote_host_.assign(reinterpret_cast<char const*>(remote_addr_.bytes.data()), remote_addr_.length);
                    }
                    auto open_deadline = Clock::now() + std::chrono::milliseconds(profile_.timeout);
                    if (pooled_entry_) {
                        auto parent_stop = co_await capy::this_coro::stop_token;
                        std::stop_callback link_parent(parent_stop, [this]() noexcept { cancel_stop_.request_stop(); });
                        std::stop_callback link_session(session_.stop.get_token(), [this]() noexcept { cancel_stop_.request_stop(); });
                        auto opened = co_await capy::run(cancel_stop_.get_token())(
                            connection_->client.open_udp_stream(remote_host_, remote_addr_.port, open_deadline));
                        if (opened) {
                            udp_stream_id_ = *opened;
                            if (canceled_ || session_.closed || cancel_stop_.stop_requested()) {
                                connection_->client.close_udp_stream(*udp_stream_id_);
                                udp_stream_id_.reset();
                                co_return false;
                            }
                        } else {
                            if (opened.error() == masque::UdpOpenError::refused || canceled_ || session_.closed ||
                                cancel_stop_.stop_requested() || Clock::now() >= open_deadline || pooled_fresh_) co_return false;
                            pooled_entry_->retired = true;
                            release_pooled();
                            if (co_await dial_pooled(open_deadline) != TunnelConnectResult::connected) co_return false;
                            auto retry = co_await capy::run(cancel_stop_.get_token())(
                                connection_->client.open_udp_stream(remote_host_, remote_addr_.port, open_deadline));
                            if (!retry) co_return false;
                            udp_stream_id_ = *retry;
                            if (canceled_ || session_.closed || cancel_stop_.stop_requested()) {
                                connection_->client.close_udp_stream(*udp_stream_id_);
                                udp_stream_id_.reset();
                                co_return false;
                            }
                        }
                    } else {
                        auto connected = co_await connection_->client.connect_udp(remote_host_, remote_addr_.port, open_deadline);
                        if (!connected || canceled_ || session_.closed) co_return false;
                    }
                    opened_ = true;
                    opened_event_.set();
                }
                if (frame.destination != remote_addr_) co_return false;
                bool ok = pooled_entry_
                    ? connection_->client.send_udp_stream(*udp_stream_id_, frame.payload)
                    : connection_->client.send(frame.payload);
                if (ok) session_.touched = Clock::now();
                co_return ok;
            }

            auto read(std::span<std::uint8_t> bytes) -> capy::task<std::expected<std::size_t, std::string>> {
                if (canceled_ || !launched_) co_return std::unexpected("MASQUE closed");
                while (!opened_) {
                    opened_event_.clear();
                    if (opened_) break;
                    if (canceled_ || session_.closed) co_return std::unexpected("MASQUE closed");
                    auto [ec] = co_await opened_event_.wait();
                    if (ec) co_return std::unexpected("MASQUE interrupted");
                }
                for (;;) {
                    if (rx_off_ < rx_buf_.size()) {
                        auto n = std::min(bytes.size(), rx_buf_.size() - rx_off_);
                        std::copy_n(rx_buf_.begin() + static_cast<std::ptrdiff_t>(rx_off_), n, bytes.begin());
                        rx_off_ += n;
                        if (rx_off_ == rx_buf_.size()) { rx_buf_.clear(); rx_off_ = 0; }
                        session_.touched = Clock::now();
                        co_return n;
                    }
                    auto deadline = Clock::now() + std::chrono::seconds(300);
                    auto pkt = pooled_entry_
                        ? co_await connection_->client.receive_udp_stream(*udp_stream_id_, deadline)
                        : co_await connection_->client.receive(deadline);
                    if (!pkt) co_return std::unexpected("MASQUE datagram stream closed");
                    if (net::encode_datagram_into(rx_buf_, {}, remote_addr_, *pkt)) rx_off_ = 0;
                    else { rx_buf_.clear(); rx_off_ = 0; }
                }
            }
            auto close_output() -> capy::task<bool> { co_return true; }
            auto upload() -> capy::task<bool> { co_return false; }
            auto download() -> capy::task<bool> { co_return false; }
        };
    }

    auto make_masque_factory(std::string_view host, std::uint16_t port, std::string_view authority,
        std::string_view bearer_file, std::string_view server_name, std::string_view ca_file,
        TlsKeyExchange exchange, TlsFingerprint fingerprint, std::uint32_t handshake_ms,
        std::uint32_t idle_ms, std::size_t native_bytes, std::optional<std::size_t> bootstrap,
        std::uint32_t timeout_ms, TcpSocketOptions options, MasqueIpOptions ip,
        QuicEchOptions const& ech, bool dns_available, std::span<std::array<std::uint8_t,32> const> pins,
        std::span<std::uint8_t const> remote_public_key_spki) -> std::expected<TunnelFactory, std::string> {
        using namespace masque_detail;
        if (host.empty() || !port || !timeout_ms || timeout_ms > 3600000 || !options.valid())
            return std::unexpected("invalid MASQUE outbound options");
        if (ip.enabled && (ip.mtu < 68 || ip.mtu > 1500))
            return std::unexpected("invalid MASQUE CONNECT-IP MTU");
        masque::ConnectIpScope scope;
        if (ip.enabled && ip.path.starts_with("/.well-known/masque/ip/")) {
            auto parsed = masque::parse_default_ip_path(ip.path);
            if (!parsed || parsed->kind == masque::IpTargetKind::hostname)
                return std::unexpected("MASQUE CONNECT-IP requires a wildcard or numeric prefix target");
            scope = std::move(*parsed);
        }
        auto fp = tls::parse_fingerprint(config::tls_fingerprint_name(fingerprint));
        if (!fp) return std::unexpected("invalid MASQUE TLS fingerprint");
        quic::TransportOptions opts{
            std::chrono::milliseconds(handshake_ms), std::chrono::milliseconds(idle_ms), native_bytes, true};
        if (ip.enabled) opts.max_udp_payload_size = std::clamp<std::size_t>(static_cast<std::size_t>(ip.mtu) + 64, 1200, 1452);
        if (!remote_public_key_spki.empty() && (ech.dns || !ech.config_file.empty() || !ech.query_server_name.empty()))
            return std::unexpected("MASQUE remote-public-key cannot be combined with ECH");
        auto ech_profile = quic_ech::Profile::load(ech, server_name, dns_available);
        if (!ech_profile) return std::unexpected(ech_profile.error());
        auto meta = extract_endpoint_meta(ip.headers);
        if (!meta) return std::unexpected(meta.error());
        auto client = masque::ClientProfile::load(
            server_name, ca_file, authority, bearer_file,
            exchange == TlsKeyExchange::x25519 ? 0x001d : 0x11ec,
            exchange == TlsKeyExchange::x25519_mlkem768_only, opts, *fp, pins, remote_public_key_spki);
        if (!client) return std::unexpected(client.error());
        auto profile = std::make_shared<MasqueOutProfile>(
            std::string(host), port, bootstrap, timeout_ms, std::move(*client), options, std::move(ip), std::move(scope), std::move(*ech_profile), std::move(*meta));
        TunnelFactory factory{
            [profile](Session& s, io::io_context& ctx, bool relay_local, TcpSocketOptions const* direct) -> pro::proxy<TunnelFacade> {
                auto const& binding = direct ? direct->binding : profile->options.binding;
                if (profile->ip.enabled)
                    return pro::make_proxy<TunnelFacade, l3_detail::L3Tunnel<MasqueIpHost>>(
                        s, profile->get_host(ctx, binding), profile->timeout, relay_local, profile);
                return pro::make_proxy<TunnelFacade, MasqueTunnel>(s, ctx, *profile, binding);
            },
            timeout_ms, {}, std::nullopt, options.configured()};
        factory.packet_fixed_peer=!profile->ip.enabled;
        factory.pinned_egress = PinnedEgress::from(options.binding);
        if (!profile->ip.enabled) {
            factory.probe_outbound = [profile](Session& s, io::io_context& ctx, OutboundProbe const& probe,
                TunnelFactory const* lower) -> capy::task<std::optional<std::uint16_t>> {
                DnsSlot dns;
                bool stopped = false;
                std::shared_ptr<MasqueConnection> connection;
                struct Cleanup {
                    std::shared_ptr<MasqueConnection>& conn;
                    ~Cleanup() { if (conn) conn->stop(); }
                } cleanup{connection};
                std::stop_callback stop_cb(s.stop.get_token(), [&]() noexcept {
                    stopped = true;
                    dns.cancel();
                    if (connection) connection->stop();
                });
                auto eps = profile->bootstrap
                    ? co_await resolve_bootstrap_owned(s, ctx, dns, *profile->bootstrap, profile->host, profile->port, probe.deadline)
                    : co_await resolve_local_owned(s, ctx, dns, profile->host, profile->port, probe.deadline);
                if (stopped || s.closed || !eps || eps->empty()) co_return std::nullopt;
                auto ech = co_await profile->ech.resolve(s, ctx, dns, profile->bootstrap, profile->port, probe.deadline);
                if (stopped || s.closed || !ech || Clock::now() >= probe.deadline) co_return std::nullopt;
                auto binding = lower ? platform::SocketBinding{} :
                    (s.direct_tcp_options && !profile->options.configured() ? s.direct_tcp_options->binding : profile->options.binding);
                auto connected = co_await start_masque_connection(s, ctx, *profile, std::move(binding), lower,
                    eps->front(), *ech ? &**ech : nullptr, probe.deadline, stopped, connection);
                if (connected != TunnelConnectResult::connected || !connection || stopped || s.closed)
                    co_return std::nullopt;
                std::string target_host;
                if (probe.target.address_type == 3 && probe.target.address_length > 0) {
                    target_host.assign(reinterpret_cast<char const*>(probe.target.address.data()), probe.target.address_length);
                } else if (probe.target.address_type == 1 && probe.target.address_length == 4) {
                    io::ipv4_address::bytes_type raw{}; std::copy_n(probe.target.address.begin(), 4, raw.begin());
                    target_host = io::ipv4_address(raw).to_string();
                } else if (probe.target.address_type == 4 && probe.target.address_length == 16) {
                    io::ipv6_address::bytes_type raw{}; std::copy_n(probe.target.address.begin(), 16, raw.begin());
                    target_host = io::ipv6_address(raw).to_string();
                } else target_host = probe.tls_server_name;
                if (target_host.empty() || !probe.target.port) co_return std::nullopt;
                auto ok = co_await connection->client.connect_udp(target_host, probe.target.port, probe.deadline);
                auto status = connection->client.connect_status();
                if (ok && status == 0) status = 200;
                co_return status ? std::optional<std::uint16_t>{status} : std::nullopt;
            };
        }
        factory.through = [profile](Session& session, io::io_context& context, TunnelFactory const& lower,
                                    bool relay_local) -> pro::proxy<TunnelFacade> {
            if (profile->ip.enabled)
                return pro::make_proxy<TunnelFacade, l3_detail::L3Tunnel<MasqueIpHost>>(
                    session, profile->get_host(context, {}, &lower), profile->timeout, relay_local, profile);
            return pro::make_proxy<TunnelFacade, MasqueTunnel>(session, context, *profile, platform::SocketBinding{}, &lower);
        };
        auto visit_hosts = [](MasqueOutProfile& owner, io::io_context& ctx, auto&& visit) {
            auto apply = [&](auto& hosts) {
                if (auto it = hosts.find(&ctx); it != hosts.end()) {
                    for (auto const& h : it->second) if (h && !visit(h)) return false;
                }
                return true;
            };
            return apply(owner.physical_hosts) && apply(owner.packet_hosts);
        };
        factory.stop_context = [profile,visit_hosts](io::io_context& ctx) noexcept {
            std::shared_ptr<MasqueUdpPool> pool;
            {
                std::lock_guard lock(profile->mutex);
                (void)visit_hosts(*profile,ctx,[](auto const& host) {host->stop();return true;});
                if (auto it = profile->udp_pools.find(&ctx); it != profile->udp_pools.end()) pool = it->second;
                profile->workers_epoch.bump();
            }
            if (pool) pool->stop_all();
        };
        factory.reap_context = [profile](io::io_context& ctx) noexcept {
            bool const force = network_change_reap_active();
            std::vector<std::shared_ptr<MasqueIpHost>> hosts;
            std::shared_ptr<MasqueUdpPool> pool;
            {
                std::lock_guard lock(profile->mutex);
                if (force) {
                    auto collect = [&](auto const& map) {
                        if (auto it = map.find(&ctx); it != map.end())
                            for (auto const& h : it->second) if (h) hosts.push_back(h);
                    };
                    collect(profile->physical_hosts);
                    collect(profile->packet_hosts);
                }
                if (auto it = profile->udp_pools.find(&ctx); it != profile->udp_pools.end()) pool = it->second;
            }
            if (force) {
                bool stopped_any = false;
                for (auto const& h : hosts) if (!h->try_active_migrate()) { h->stop(); stopped_any = true; }
                if (stopped_any) { std::lock_guard lock(profile->mutex); profile->workers_epoch.bump(); }
            }
            if (pool) pool->reap(force);
        };
        factory.quiesced_context = [profile,visit_hosts](io::io_context& ctx) noexcept -> bool {
            std::lock_guard lock(profile->mutex);
            bool ok = visit_hosts(*profile,ctx,[](auto const& host) {return !host->loop_active && !host->connecting && (!host->connection || !host->connection->driver_active);});
            if (auto it = profile->udp_pools.find(&ctx); it != profile->udp_pools.end() && it->second) ok = ok && it->second->quiesced();
            return ok && profile->drivers_quiesced_locked(ctx);
        };
        factory.finish_context = [profile](io::io_context& ctx) noexcept {
            std::shared_ptr<MasqueUdpPool> pool;
            {
                std::lock_guard lock(profile->mutex);
                profile->physical_hosts.erase(&ctx);
                profile->packet_hosts.erase(&ctx);
                profile->active_drivers.erase(&ctx);
                if (auto it = profile->udp_pools.find(&ctx); it != profile->udp_pools.end()) {
                    pool = std::move(it->second); profile->udp_pools.erase(it);
                }
                profile->workers_epoch.bump();
            }
            if (pool) pool->stop_all();
        };
        return factory;
    }
}
