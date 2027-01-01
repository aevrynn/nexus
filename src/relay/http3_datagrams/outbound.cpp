module;
#include "../../../include/nexus/protocol_quic_tunnel.h"
module relay;
import std;
import proxy.v5;
import config;
import relay.http3_datagrams.client;
import platform.ip_address;
import quic.ech_config;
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
import :http3_datagram_pool;
import :http3_datagram_ip_tunnel;

namespace relay {
    namespace h3_tunnel {
        auto dial_peer(Session& session,io::io_context& context,Outbound const& profile,
            platform::SocketBinding binding,TunnelFactory const* lower,io::endpoint peer,quic::EchConfig const* ech,
            Clock::time_point deadline,bool const& stopped,std::shared_ptr<Connection>& current)
            -> capy::task<TunnelConnectResult> {
            if (!valid_destination(peer)) co_return TunnelConnectResult::failed;
            bool layered = lower != nullptr;
            platform::network::InterfaceCandidates paths;
            if (!layered && binding.network) paths=(*binding.network)(peer.is_v6());
            else paths.indices.push_back(binding.interface_index);
            binding.network.reset();
            for (std::size_t index=0;index<paths.indices.size();++index) {
                if (stopped || session.closed || session.stop.stop_requested()) co_return TunnelConnectResult::failed;
                auto now=Clock::now();
                if (now>=deadline) co_return TunnelConnectResult::timeout;
                auto attempt=index+1<paths.indices.size() ? std::min(deadline,now+paths.fallback_delay) : deadline;
                binding.interface_index=paths.indices[index];
                auto candidate=std::make_shared<Connection>(session,context,profile.client,layered);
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
                if (stopped || session.closed || session.stop.stop_requested()) {release();co_return TunnelConnectResult::failed;}
                std::error_code socket_error;
                auto started = !layered && !binding.protect_path.empty()
                    ? co_await client.start_protected(peer, binding, ech, attempt, socket_error, {})
                    : client.start(peer,layered ? nullptr : &binding,ech,{},attempt,&socket_error);
                if (stopped || session.closed || session.stop.stop_requested()) {release();co_return TunnelConnectResult::failed;}
                if (!started) {
                    release();
                    if (platform::network::retry_interface_error(socket_error) &&
                        (socket_error != std::errc::operation_not_permitted || index+1 < paths.indices.size())) continue;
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
                    if (!stopped && !session.closed && !session.stop.stop_requested()) co_return TunnelConnectResult::connected;
                    release();
                    co_return TunnelConnectResult::failed;
                }
                auto retry=client.retryable_http_handshake(attempt);
                release();
                if (!retry || stopped || session.closed || session.stop.stop_requested()) co_return TunnelConnectResult::failed;
            }
            co_return Clock::now()>=deadline ? TunnelConnectResult::timeout : TunnelConnectResult::retryable;
        }

        auto Outbound::get_host(io::io_context& ctx, platform::SocketBinding const& binding, TunnelFactory const* lower)
            -> std::shared_ptr<IpHost> {
            return cached_worker_weak<IpHost, bool>(workers_epoch, mutex, &ctx, lower != nullptr, [&]() {
                auto& list = hosts(lower != nullptr)[&ctx];
                std::erase_if(list, [](auto const& h) { return !h || (h->stopped && !h->loop_active && !h->connecting); });
                for (auto const& h : list) if (h && !h->stopped && h->binding == binding && h->lower == lower)
                    return std::pair{h, workers_epoch.load_locked()};
                auto h = std::make_shared<IpHost>(ctx, *this, binding, lower);
                list.push_back(h);
                return std::pair{std::move(h), workers_epoch.bump()};
            }, [&](IpHost const& h) noexcept { return !h.stopped && h.binding == binding && h.lower == lower; });
        }
    }

    namespace {
        using namespace h3_tunnel;
        class DatagramTunnel {
            using Connection = h3_tunnel::Connection;

            Session& session_;
            io::io_context& context_;
            Outbound& profile_;
            DnsSlot dns_;
            std::shared_ptr<Connection> connection_;
            std::shared_ptr<Connection> dialing_;
            std::shared_ptr<AssociationPool> pool_;
            std::shared_ptr<AssociationPool::Entry> pooled_entry_;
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
            net::DatagramOutputFrame datagram_;
            net::ProxyAddress remote_addr_{};

            auto idle_limit() const noexcept -> std::chrono::milliseconds {
                return std::min(profile_.client->transport().idle_timeout,
                    std::chrono::milliseconds(profile_.client->binding.settings.pool_idle_ms));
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
            auto dial_pooled(std::span<io::endpoint const> peers, Clock::time_point deadline) -> capy::task<TunnelConnectResult> {
                if (!pool_ || pool_->stopped || canceled_ || session_.closed) co_return TunnelConnectResult::failed;
                struct DialGuard {
                    std::shared_ptr<Connection>& conn; bool committed = false;
                    ~DialGuard() { if (!committed && conn) conn->stop(); conn.reset(); }
                } guard{dialing_};
                auto const* ech_ptr = resolved_ech_ ? &*resolved_ech_ : nullptr;
                auto res = co_await start_connection(session_, context_, profile_, binding_, nullptr,
                    peers, ech_ptr, deadline, canceled_, dialing_, &resolved_peer_);
                if (res != TunnelConnectResult::connected) co_return res;
                if (!dialing_ || canceled_ || session_.closed || pool_->stopped) co_return TunnelConnectResult::failed;
                if (!co_await dialing_->client.wait_can_open(deadline) || canceled_ || session_.closed || pool_->stopped)
                    co_return Clock::now() >= deadline ? TunnelConnectResult::timeout : TunnelConnectResult::failed;
                auto entry = std::make_shared<AssociationPool::Entry>();
                entry->key_peer = resolved_peer_;
                if (resolved_ech_) entry->key_ech = resolved_ech_->wire;
                entry->key_binding = binding_;
                entry->active_streams = 1;
                entry->last_used = Clock::now();
                entry->ready = true;
                entry->conn = dialing_;
                pool_->entries.push_back(entry);
                guard.committed = true;
                pooled_entry_ = std::move(entry);
                connection_ = std::move(dialing_);
                pooled_fresh_ = true;
                co_return TunnelConnectResult::connected;
            }

        public:
            DatagramTunnel(Session& s, io::io_context& ctx, Outbound& p,
                         platform::SocketBinding binding, TunnelFactory const* lower = nullptr)
                : session_(s),context_(ctx),profile_(p),lower_(lower),binding_(std::move(binding)) {}
            ~DatagramTunnel() { cancel(); release_pooled(); }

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
                TunnelConnectResult last;
                if (!lower_ && !binding_.network && (profile_.client->binding.settings.flags & NX_QUIC_POOL_UDP)) {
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
                    last = co_await dial_pooled(*eps, deadline);
                } else {
                    last = co_await start_connection(session_, context_, profile_, binding_, lower_, *eps,
                        *ech ? &**ech : nullptr, deadline, canceled_, connection_);
                }
                launched_ = last == TunnelConnectResult::connected;
                co_return last;
            }

            auto send(std::span<std::uint8_t const> bytes) -> capy::task<bool> {
                if (canceled_ || !launched_) co_return false;
                auto frame = net::parse_uot(bytes);
                if (!frame) co_return false;
                if (!opened_) {
                    if (!frame->destination.store(remote_addr_)) co_return false;
                    auto target = frame->wire();
                    auto open_deadline = Clock::now() + std::chrono::milliseconds(profile_.timeout);
                    auto parent_stop = co_await capy::this_coro::stop_token;
                    std::stop_callback link_parent(parent_stop, [this]() noexcept { cancel_stop_.request_stop(); });
                    std::stop_callback link_session(session_.stop.get_token(), [this]() noexcept { cancel_stop_.request_stop(); });
                    for (;;) {
                        auto opened = co_await capy::run(cancel_stop_.get_token())(
                            connection_->client.open_udp_stream(target.family, frame->destination.bytes,
                                remote_addr_.port, open_deadline));
                        if (opened) {
                            udp_stream_id_ = *opened;
                            if (canceled_ || session_.closed || cancel_stop_.stop_requested()) {
                                connection_->client.close_udp_stream(*udp_stream_id_);
                                udp_stream_id_.reset();
                                co_return false;
                            }
                            break;
                        }
                        if (!pooled_entry_ || pooled_fresh_ || opened.error() == http3_datagrams::UdpOpenError::refused ||
                            canceled_ || session_.closed || cancel_stop_.stop_requested() || Clock::now() >= open_deadline)
                            co_return false;
                        pooled_entry_->retired = true;
                        release_pooled();
                        if (co_await dial_pooled({&resolved_peer_, 1}, open_deadline) != TunnelConnectResult::connected)
                            co_return false;
                    }
                    opened_ = true;
                    opened_event_.set();
                } else if (!frame->destination.matches(remote_addr_)) co_return false;
                auto& client = connection_->client;
                auto state = client.send_udp_stream(*udp_stream_id_, frame->payload);
                if (state == http3_datagrams::UdpWrite::blocked) {
                    auto deadline = Clock::now() + profile_.client->transport().idle_timeout;
                    while (state == http3_datagrams::UdpWrite::blocked) {
                        if (!co_await client.wait_udp_writable(*udp_stream_id_, deadline) || canceled_ || session_.closed)
                            co_return false;
                        state = client.send_udp_stream(*udp_stream_id_, frame->payload);
                    }
                }
                if (state != http3_datagrams::UdpWrite::sent) co_return false;
                session_.touched = Clock::now();
                co_return true;
            }

            auto read(std::span<std::uint8_t> bytes) -> capy::task<std::expected<std::size_t, std::string>> {
                if (canceled_ || !launched_) co_return std::unexpected("HTTP/3 closed");
                while (!opened_) {
                    opened_event_.clear();
                    if (opened_) break;
                    if (canceled_ || session_.closed) co_return std::unexpected("HTTP/3 closed");
                    auto [ec] = co_await opened_event_.wait();
                    if (ec) co_return std::unexpected("HTTP/3 interrupted");
                }
                for (;;) {
                    if (bytes.empty()) co_return std::size_t{};
                    if (datagram_.pending()) {
                        session_.touched = Clock::now();
                        co_return datagram_.drain(bytes);
                    }
                    auto deadline = Clock::now() + std::chrono::seconds(300);
                    auto pkt = co_await connection_->client.receive_udp_stream(*udp_stream_id_, deadline);
                    if (!pkt) co_return std::unexpected("HTTP/3 datagram stream closed");
                    if (auto written = datagram_.deliver({net::address_view(remote_addr_), *pkt}, bytes)) {
                        session_.touched = Clock::now();
                        co_return written;
                    }
                }
            }
            auto close_output() -> capy::task<bool> { co_return true; }
            auto upload() -> capy::task<bool> { co_return false; }
            auto download() -> capy::task<bool> { co_return false; }
        };
    }

    auto make_quic_tunnel_factory(config::Http3TunnelPlan const& plan, config::EndpointL3Options const* endpoint,
                                  bool dns_available) -> std::expected<TunnelFactory, std::string> {
        using namespace h3_tunnel;
        auto const& options = plan.tcp_options;
        auto timeout_ms = plan.connect_timeout_ms;
        if (plan.host.empty() || !plan.port || !timeout_ms || timeout_ms > 3600000 || !options.valid())
            return std::unexpected("invalid HTTP/3 outbound options");
        auto role = endpoint ? http3_datagrams::Role::client : http3_datagrams::Role::outbound;
        auto binding = http3_datagrams::Binding::load(plan.application, role);
        if (!binding) return std::unexpected(std::move(binding.error()));
        auto const& ech = plan.ech;
        if (!plan.remote_public_key_spki.empty() && (ech.dns || !ech.config_file.empty() || !ech.query_server_name.empty()))
            return std::unexpected("HTTP/3 remote-public-key cannot be combined with ECH");
        auto ech_profile = quic_ech::Profile::load(ech, plan.server_name, dns_available);
        if (!ech_profile) return std::unexpected(ech_profile.error());
        quic::TransportOptions opts{std::chrono::milliseconds(plan.handshake_timeout_ms),
            std::chrono::milliseconds(plan.idle_timeout_ms), plan.native_bytes, true};
        auto client = http3_datagrams::ClientProfile::load(std::move(*binding), plan.server_name, plan.ca_file,
            plan.server_name, plan.key_exchange == config::TlsKeyExchange::x25519 ? 0x001d : 0x11ec,
            plan.key_exchange == config::TlsKeyExchange::x25519_mlkem768_only, opts, plan.fingerprint,
            plan.certificate_sha256, plan.remote_public_key_spki);
        if (!client) return std::unexpected(std::move(client.error()));
        auto profile = std::make_shared<Outbound>(plan.host, plan.port, plan.bootstrap_index,
            timeout_ms, std::move(*client), options, endpoint ? endpoint->mtu : std::uint16_t{},
            std::move(*ech_profile), std::chrono::seconds(endpoint && endpoint->on_demand ? endpoint->idle_timeout_s : 0));
        TunnelFactory factory{
            [profile](Session& s, io::io_context& ctx, bool relay_local, TcpSocketOptions const* direct) -> pro::proxy<TunnelFacade> {
                auto const& binding = direct ? direct->binding : profile->options.binding;
                if (profile->client->binding.has_link())
                    return pro::make_proxy<TunnelFacade, l3_detail::L3Tunnel>(
                        s, profile->get_host(ctx, binding), profile->timeout, relay_local, profile);
                return pro::make_proxy<TunnelFacade, DatagramTunnel>(s, ctx, *profile, binding);
            },
            timeout_ms, {}, std::nullopt, options.configured()};
        factory.packet_fixed_peer=!profile->client->binding.has_link();
        factory.pinned_egress = PinnedEgress::from(options.binding);
        if (!profile->client->binding.has_link()) {
            factory.probe_outbound = [profile](Session& s, io::io_context& ctx, OutboundProbe const& probe,
                TunnelFactory const* lower) -> capy::task<std::optional<std::uint16_t>> {
                DnsSlot dns;
                bool stopped = false;
                std::shared_ptr<Connection> connection;
                struct Cleanup {
                    std::shared_ptr<Connection>& conn;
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
                auto connected = co_await start_connection(s, ctx, *profile, binding, lower,
                    *eps, *ech ? &**ech : nullptr, probe.deadline, stopped, connection);
                if (connected != TunnelConnectResult::connected || !connection || stopped || s.closed)
                    co_return std::nullopt;
                auto const& target = probe.plan->target;
                auto const& name = probe.plan->tls_server_name;
                auto family = target.address_type == 1 ? 4 : target.address_type == 4 ? 6 : 0;
                if (target.address_length > target.address.size()) co_return std::nullopt;
                auto host = std::span<std::uint8_t const>(target.address).first(target.address_length);
                if (host.empty() || (!family && target.address_type != 3) ||
                    (family && host.size() != (family == 4 ? 4 : 16))) {
                    family = 0;
                    host = {reinterpret_cast<std::uint8_t const*>(name.data()), name.size()};
                }
                if (host.empty() || !target.port) co_return std::nullopt;
                auto ok = co_await connection->client.open_udp_stream(static_cast<std::uint8_t>(family),
                    host, target.port, probe.deadline);
                auto status = connection->client.connect_status();
                if (ok && status == 0) status = 200;
                co_return status ? std::optional<std::uint16_t>{status} : std::nullopt;
            };
        }
        factory.through = [profile](Session& session, io::io_context& context, TunnelFactory const& lower,
                                    bool relay_local) -> pro::proxy<TunnelFacade> {
            if (profile->client->binding.has_link())
                return pro::make_proxy<TunnelFacade, l3_detail::L3Tunnel>(
                    session, profile->get_host(context, {}, &lower), profile->timeout, relay_local, profile);
            return pro::make_proxy<TunnelFacade, DatagramTunnel>(session, context, *profile, platform::SocketBinding{}, &lower);
        };
        auto visit_hosts = [](Outbound& owner, io::io_context& ctx, auto&& visit) {
            auto apply = [&](auto& hosts) {
                if (auto it = hosts.find(&ctx); it != hosts.end()) {
                    for (auto const& h : it->second) if (h && !visit(h)) return false;
                }
                return true;
            };
            return apply(owner.physical_hosts) && apply(owner.packet_hosts);
        };
        factory.stop_context = [profile,visit_hosts](io::io_context& ctx) noexcept {
            std::shared_ptr<AssociationPool> pool;
            {
                std::lock_guard lock(profile->mutex);
                (void)visit_hosts(*profile,ctx,[](auto const& host) {host->stop();return true;});
                if (auto it = profile->udp_pools.find(&ctx); it != profile->udp_pools.end()) pool = it->second;
                profile->workers_epoch.bump();
            }
            if (pool) pool->stop_all();
        };
        factory.reap_context = [profile](io::io_context& ctx, ReclaimReason reason) noexcept {
            bool const force = reason == ReclaimReason::network;
            std::vector<std::shared_ptr<IpHost>> hosts;
            std::shared_ptr<AssociationPool> pool;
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
            std::shared_ptr<AssociationPool> pool;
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
