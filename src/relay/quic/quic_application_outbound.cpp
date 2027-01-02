module;
#include "../../../include/nexus/protocol_quic_profile.h"
module relay;
import std;
import platform.wall_clock;
import proxy.v5;
import relay.quic_application_client;
import relay.quic_application_client_profile;
import relay.quic_application_gateway;
import relay.quic_application_channel;
import quic.ech_config;
import quic.transport_options;
import config;
import net.datagram_frame;
import platform.socket_options;
import :transport_workers;
import net.unified_datagram;
import capy;
import corosio;
import :quic_ech;
import :quic_application_pool;

namespace relay {
    namespace {
        using namespace quic_pool;
        using quic_app::Destination;

        auto packet_destination(net::AddressView address) noexcept -> Destination {
            Destination dst{.network = NX_UDP, .port = address.port};
            dst.family = address.family == net::ProxyAddressFamily::ipv4 ? 4 :
                         address.family == net::ProxyAddressFamily::ipv6 ? 6 : 0;
            dst.length = static_cast<std::uint8_t>(address.bytes.size());
            std::ranges::copy(address.bytes, dst.host);
            return dst;
        }

        class Tunnel {
            Session& session_;
            std::shared_ptr<Worker> worker_;
            Profile const& profile_;
            DnsSlot dns_;
            Node* node_=nullptr;
            std::optional<Node::Client::Channel> channel_;
            std::optional<quic_app::Flow> udp_;
            net::DatagramOutputFrame reply_;
            std::optional<platform::SocketBinding> binding_;
            bool relay_local_,ready_=false,canceled_=false,pooled_node_=false;
            auto release() noexcept -> void {
                channel_.reset();
                if (node_ && udp_) (void)node_->client.close_udp(*udp_);
                udp_.reset();
                if (auto* node=std::exchange(node_,nullptr)) {
                    bool const was_pooled=std::exchange(pooled_node_,false);
                    --node->active_streams;
                    if (was_pooled) {
                        node->last_used=Clock::now();
                        if (!node->pooled || !node->alive() || worker_->stopped) {
                            node->pooled=false;
                            if (node->active_streams==0) {
                                if (!node->auth_ready) node->abort();
                                node->release();
                            }
                        }
                    } else {
                        // Failed candidates must release a configured UDP source
                        // port before the next candidate attempts to bind it.
                        if (!ready_) node->abort();
                        node->release();
                    }
                }
            }
            auto authenticate(corosio::endpoint peer,Clock::time_point deadline,quic::EchConfig const* ech,bool pool=false)
                -> capy::task<TunnelConnectResult> {
                auto binding=binding_.value_or(worker_->options.binding);
                auto selecting=!worker_->detour && binding.network;
                platform::network::InterfaceCandidates candidates;
                if (selecting) candidates=(*binding.network)(peer.is_v6());
                else candidates.indices.push_back(binding.interface_index);
                binding.network.reset();
                quic::EchConfig const* active_ech=ech;
                std::optional<quic::EchConfig> retry_ech;
                bool ech_retried=false;
                for (std::size_t path=0;path<candidates.indices.size();++path) {
                    for (int attempt=0;attempt<2;++attempt) {
                        auto now=Clock::now();
                        if (canceled_ || session_.closed) co_return TunnelConnectResult::failed;
                        if (now>=deadline) co_return TunnelConnectResult::timeout;
                        auto until=path+1<candidates.indices.size() ?
                            std::min(deadline,now+candidates.fallback_delay) : deadline;
                        binding.interface_index=candidates.indices[path];
                        node_=worker_->create();
                        if (!node_) co_return TunnelConnectResult::failed;
                        pooled_node_ = pool;
                        node_->key_peer = peer;
                        if (pool) {
                            node_->pooled = true;
                            node_->connecting = true;
                            if (active_ech) node_->key_ech=active_ech->wire;
                        }
                        struct DialGuard {
                            Node* n;bool finished=false;
                            ~DialGuard() {
                                if (n && !finished) {n->failed=true;n->pooled=false;n->connecting=false;n->ready_event.set();}
                            }
                        } dial_guard{pool ? node_ : nullptr};
                        auto started=co_await node_->start(peer,until,active_ech,binding);
                        bool retry_configured=false;
                        if (started==TunnelConnectResult::connected) {
                            auto authenticated=co_await node_->client.ready(until);
                            if (authenticated && node_->alive()) {
                                node_->auth_ready = true;
                                if (pool) {
                                    node_->connecting = false;
                                    node_->last_used = Clock::now();
                                    dial_guard.finished = true;
                                    node_->ready_event.set();
                                }
                                if (!canceled_ && !session_.closed && Clock::now()<until) {
                                    if (session_.physical_peer && node_->recorded_peer.port != 0)
                                        *session_.physical_peer = node_->recorded_peer;
                                    co_return TunnelConnectResult::connected;
                                }
                                release();co_return canceled_ || session_.closed ? TunnelConnectResult::failed : TunnelConnectResult::timeout;
                            }
                            if (!ech_retried && active_ech && !canceled_ && !session_.closed && Clock::now()<until) {
                                auto rc=node_->client.ech_retry_configs();
                                if (!rc.empty()) {
                                    ech_retried=true;
                                    retry_ech=profile_.ech.record_retry_configs(profile_.target.port,rc,quic_ech::Transport::quic);
                                    retry_configured=retry_ech.has_value();
                                }
                            }
                            started=node_->client.retryable_handshake(until) ? TunnelConnectResult::retryable : TunnelConnectResult::failed;
                        }
                        if (pool) {node_->failed=true;node_->pooled=false;node_->connecting=false;dial_guard.finished=true;node_->ready_event.set();}
                        release();
                        if (retry_configured) {active_ech=&*retry_ech;continue;}
                        if (started==TunnelConnectResult::failed || !selecting) co_return started;
                        break;
                    }
                }
                co_return Clock::now()>=deadline ? TunnelConnectResult::timeout : TunnelConnectResult::retryable;
            }
            enum class Admission { connected, busy, failed, denied };
            auto open_stream(Destination const& target, Clock::time_point deadline) -> capy::task<Admission> {
                auto& client = node_->client;
                auto opened = client.open(target);
                while (!opened && opened.error() == NX_QUIC_BLOCKED && node_->alive() && !canceled_ &&
                       !session_.closed && Clock::now() < deadline) {
                    auto& event = client.driver().changed();
                    event.clear();
                    auto [error] = co_await corosio::timeout(event.wait(), deadline);
                    if (error) break;
                    opened = client.open(target);
                }
                if (!opened) {
                    if (opened.error() == NX_QUIC_BLOCKED || opened.error() == NX_QUIC_RETRY) co_return Admission::busy;
                    co_return opened.error() == NX_QUIC_DENIED ? Admission::denied : Admission::failed;
                }
                if (opened->retire) node_->pooled = false;
                if (!opened->channel) {
                    udp_ = opened->flow;
                    co_return Admission::connected;
                }
                auto response_limit = opened->early_write ? quic_app::StreamDeadline{deadline} : std::nullopt;
                channel_.emplace(client.application(), client.driver().changed(), *opened->channel, std::nullopt, response_limit);
                if (!response_limit && !co_await channel_->ready(deadline)) {
                    // A peer can reject or reset an individual stream on a
                    // healthy session shared by unrelated tunnels.
                    co_return node_->alive() ? Admission::denied : Admission::failed;
                }
                if (canceled_ || session_.closed || Clock::now() >= deadline) co_return Admission::denied;
                co_return Admission::connected;
            }
        public:
            Tunnel(Session& session, std::shared_ptr<Worker> worker, Profile const& profile, bool local,
                   TcpSocketOptions const* inherited = nullptr)
                : session_(session), worker_(std::move(worker)), profile_(profile), relay_local_(local) {
                if (inherited && inherited->binding != worker_->options.binding) binding_ = inherited->binding;
            }
            ~Tunnel() { release(); }
            auto cancel() noexcept -> void {
                if (std::exchange(canceled_, true)) return;
                dns_.cancel();
                if (channel_) channel_->cancel();
                if (node_) {
                    node_->ready_event.set();
                    node_->client.driver().notify();
                    if (!pooled_node_) node_->stop();
                }
                if (ready_ && relay_local_) session_.client.cancel();
            }
            auto connect_domain(std::string_view name, std::uint16_t port, Clock::time_point deadline)
                -> capy::task<TunnelConnectResult> {
                Destination target{.network = NX_TCP, .port = port};
                if (!name.empty() && name.size() <= sizeof(target.host)) {
                    target.length = static_cast<std::uint8_t>(name.size());
                    std::ranges::copy(name, target.host);
                }
                return connect(target, deadline);
            }
            auto connect_until(corosio::endpoint endpoint, Clock::time_point deadline) -> capy::task<TunnelConnectResult> {
                Destination target{.network = NX_TCP, .port = endpoint.port()};
                target.family = endpoint.is_v4() ? 4 : 6;
                target.length = endpoint.is_v4() ? 4 : 16;
                if (endpoint.is_v4()) std::ranges::copy(endpoint.address().to_v4().to_bytes(), target.host);
                else std::ranges::copy(endpoint.address().to_v6().to_bytes(), target.host);
                return connect(target, deadline);
            }
            auto packet_transport() const noexcept -> net::PacketTransport {
                return profile_.udp ? net::PacketTransport{net::PacketTransportKind::framed, {}} : net::PacketTransport{};
            }
            auto connect_packets(Clock::time_point deadline) -> capy::task<TunnelConnectResult> {
                return connect({.network = NX_UDP}, deadline);
            }
            auto connect(Destination target, Clock::time_point deadline) -> capy::task<TunnelConnectResult> {
                bool packets = target.network == NX_UDP;
                if ((!packets && (!target.port || !target.length)) || (packets && !profile_.udp) ||
                    ready_ || node_ || canceled_ || session_.closed)
                    co_return TunnelConnectResult::failed;
                if (Clock::now()>=deadline) co_return TunnelConnectResult::timeout;
                auto const& dial = profile_.target;
                auto& ctx = worker_->env.context;
                std::optional<std::vector<corosio::endpoint>> resolved;
                std::span<corosio::endpoint const> endpoints;
                if (auto* fixed = dial.address()) {
                    if (!valid_bootstrap_endpoint(session_, *fixed)) co_return TunnelConnectResult::retryable;
                    endpoints = {fixed, 1};
                } else {
                    resolved = dial.bootstrap
                        ? co_await resolve_bootstrap_owned(session_, ctx, dns_, *dial.bootstrap, dial.host, dial.port, deadline)
                        : co_await resolve_local_owned(session_, ctx, dns_, dial.host, dial.port, deadline);
                    if (!resolved || resolved->empty() || canceled_ || session_.closed)
                        co_return Clock::now()>=deadline ? TunnelConnectResult::timeout : TunnelConnectResult::failed;
                    endpoints = *resolved;
                }
                std::optional<quic::EchConfig> ech;
                if (!profile_.ech.server_name.empty()) {
                    auto loaded = co_await profile_.ech.resolve(session_, ctx, dns_, dial.bootstrap, dial.port, deadline);
                    if (!loaded || canceled_ || session_.closed)
                        co_return Clock::now()>=deadline ? TunnelConnectResult::timeout : TunnelConnectResult::failed;
                    ech = std::move(*loaded);
                }
                bool const can_pool = !binding_ && (packets ? profile_.pool_udp : profile_.pool_tcp) &&
                    (worker_->detour || !worker_->options.binding.network);
                auto const* ech_ptr = ech ? &*ech : nullptr;
                for (auto const& peer : endpoints) {
                    if (canceled_ || session_.closed) co_return TunnelConnectResult::failed;
                    if (!valid_destination(peer)) continue;
                    if (Clock::now()>=deadline) co_return TunnelConnectResult::timeout;
                    if (can_pool) {
                        Node* skip=nullptr;
                        bool rejected=false;
                        for (int attempt=0;attempt<2;++attempt) {
                            auto* pooled=worker_->find_pooled(peer,ech_ptr,skip);
                            if (!pooled) break;
                            node_=pooled;pooled_node_=true;++node_->active_streams;
                            while (node_->connecting && !canceled_ && !session_.closed && Clock::now()<deadline) {
                                node_->ready_event.clear();
                                auto [err] = co_await corosio::timeout(node_->ready_event.wait(), deadline);
                                if (err) break;
                            }
                            if (canceled_ || session_.closed || Clock::now()>=deadline) {
                                release();co_return Clock::now()>=deadline ? TunnelConnectResult::timeout : TunnelConnectResult::failed;
                            }
                            if (node_->auth_ready && node_->alive()) {
                                auto rc=co_await open_stream(target,deadline);
                                if (rc == Admission::connected) {
                                    if (session_.physical_peer && node_->recorded_peer.port != 0)
                                        *session_.physical_peer = node_->recorded_peer;
                                    ready_=true;co_return TunnelConnectResult::connected;
                                }
                                if (rc == Admission::denied) {release();rejected=true;break;}
                                if (rc == Admission::failed) {node_->failed=true;node_->pooled=false;}
                                skip=node_;release();continue;
                            }
                            skip=node_;release();
                        }
                        if (rejected) continue;
                    }
                    auto started=co_await authenticate(peer,deadline,ech_ptr,can_pool);
                    if (started!=TunnelConnectResult::connected) {
                        if (started==TunnelConnectResult::timeout) co_return started;
                        continue;
                    }
                    auto rc=co_await open_stream(target,deadline);
                    if (rc == Admission::connected) {ready_=true;co_return TunnelConnectResult::connected;}
                    if (rc == Admission::failed && pooled_node_) {node_->failed=true;node_->pooled=false;}
                    release();
                }
                co_return Clock::now()>=deadline ? TunnelConnectResult::timeout : TunnelConnectResult::failed;
            }
            auto send(std::span<std::uint8_t const> bytes) -> capy::task<bool> {
                if (!ready_ || canceled_) co_return false;
                if (udp_) {
                    auto frame = net::parse_uot(bytes);
                    if (!frame) co_return false;
                    auto dst = packet_destination(frame->destination);
                    auto& client = node_->client;
                    auto& app = client.application();
                    auto deadline = Clock::now() + std::chrono::seconds(10);
                    quic_app::Gateway::PacketLease lease(app, *udp_);
                    while (!canceled_ && !session_.closed && client.active(*udp_) && Clock::now() < deadline) {
                        auto& changed = client.driver().changed();
                        auto status = lease.send(dst, frame->payload);
                        if (status == NX_QUIC_OK) {
                            session_.touched = Clock::now();
                            co_return true;
                        }
                        if (status != NX_QUIC_PENDING && status != NX_QUIC_BLOCKED) co_return false;
                        changed.clear();
                        auto [error] = co_await corosio::timeout(changed.wait(), deadline);
                        if (error) co_return false;
                    }
                    co_return false;
                }
                auto result=co_await channel_->send(bytes);if (result) session_.touched=Clock::now();else cancel();co_return result;
            }
            auto read(std::span<std::uint8_t> bytes) -> capy::task<std::expected<std::size_t,std::string>> {
                if (!ready_ || canceled_) co_return std::unexpected("QUIC stream closed");
                if (udp_) {
                    while (!canceled_ && !session_.closed) {
                        auto& changed=node_->client.driver().changed();changed.clear();
                        if (bytes.empty()) co_return std::size_t{};
                        if (reply_.pending()) co_return reply_.drain(bytes);
                        std::size_t written = 0;
                        while (auto* packet = node_->client.packet(*udp_)) {
                            auto frame = quic_app::datagram(packet->peer, packet->bytes);
                            auto n = written ? frame.write(bytes.subspan(written)) : reply_.deliver(frame, bytes);
                            if (!n && written && frame.size()) break;
                            written += n;
                            node_->client.consume(*udp_);
                            if (written == bytes.size()) break;
                        }
                        if (written) {
                            session_.touched = Clock::now();
                            co_return written;
                        }
                        if (!node_->client.active(*udp_)) break;
                        Node::Client::Reader reader(node_->client, *udp_, bytes);
                        auto [error] = co_await changed.wait();
                        if (auto n = reader.written()) {
                            session_.touched = Clock::now();
                            co_return n;
                        }
                        if (error) break;
                    }
                    co_return std::unexpected("QUIC datagram connection closed");
                }
                auto result=co_await channel_->read(bytes);if (!result) {cancel();co_return std::unexpected("QUIC stream read failed");}
                if (*result) session_.touched=Clock::now();co_return *result;
            }
            auto close_output() -> capy::task<bool> {co_return ready_ && channel_ && co_await channel_->close_output();}
            auto upload() -> capy::task<bool> {
                if (!ready_ || canceled_ || !channel_) return Session::unavailable_transfer();
                return session_.upload_stream(*channel_, relay_local_);
            }
            auto download() -> capy::task<bool> {
                if (!ready_ || canceled_ || !channel_) return Session::unavailable_transfer();
                return session_.download_stream(*channel_, relay_local_);
            }
        };
    }
    auto make_quic_application_factory(config::QuicAppOutbound const& cfg, bool dns_available,
                                       std::shared_ptr<platform::WallClock> const& clock)
        -> std::expected<TunnelFactory, std::string> {
        auto const& options = cfg.tcp_options;
        if (cfg.host.empty() || !cfg.port || !cfg.connect_timeout_ms || cfg.connect_timeout_ms > 3600000 ||
            !options.valid() || options.keepalive_configured() || options.bind_address_no_port || options.multipath_tcp)
            return std::unexpected("invalid QUIC application dial options");
        auto ech = quic_ech::Profile::load(cfg.ech, cfg.server_name, dns_available);
        if (!ech) return std::unexpected(ech.error());
        auto client = quic_app::ClientProfile::load(cfg, clock);
        if (!client) return std::unexpected(client.error());
        auto const& binding = (*client)->binding();
        auto const& settings = binding.settings;
        auto idle = settings.pool_idle_ms ? settings.pool_idle_ms : settings.idle_ms;
        auto profile = std::make_unique<Profile>(DialTarget{cfg.host, cfg.port, cfg.bootstrap_index},
            std::move(*client), cfg.udp && binding.has(NX_QUIC_DATAGRAMS), binding.has(NX_QUIC_POOL_TCP),
            binding.has(NX_QUIC_POOL_UDP), settings.max_streams, std::chrono::milliseconds(idle), options, std::move(*ech));
        auto timeout = cfg.connect_timeout_ms;
        auto* borrowed=profile.get();
        TunnelFactory factory{[profile=std::move(profile)](Session& session,corosio::io_context& context,bool local,TcpSocketOptions const* inherited) -> pro::proxy<TunnelFacade> {
            auto worker=acquire(*profile,transport_workers::Mode::physical,context);
            return worker ? pro::make_proxy<TunnelFacade,Tunnel>(session,std::move(worker),*profile,local,inherited) : pro::proxy<TunnelFacade>{};
        },timeout,[borrowed](Session& session,corosio::io_context& context,TunnelFactory const&,bool local) -> pro::proxy<TunnelFacade> {
            auto worker=acquire(*borrowed,transport_workers::Mode::layered,context);
            return worker ? pro::make_proxy<TunnelFacade,Tunnel>(session,std::move(worker),*borrowed,local) : pro::proxy<TunnelFacade>{};
        },std::nullopt,borrowed->options.configured()};
        factory.pinned_egress = PinnedEgress::from(borrowed->options.binding);
        factory.start_context=[borrowed](OutboundContext const& env,TunnelFactory const* detour,bool direct) {
            auto mode = detour ? transport_workers::Mode::layered : transport_workers::Mode::physical;
            return transport_workers::install_worker(*borrowed, mode, env, direct, [&](TcpSocketOptions const& selected) {
                return std::make_shared<Worker>(env, *borrowed, selected, detour);
            });
        };
        transport_workers::bind_lifecycle(factory, borrowed);
        return factory;
    }
}
