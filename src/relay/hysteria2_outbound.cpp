module relay;
import std;
import proxy.v4;
import hysteria2.client;
import quic.ech_config;
import hysteria2.sessions;
import hysteria2.udp_transmitter;
import hysteria2.client_profile;
import hysteria2.stream_state;
import hysteria2.tcp_channel;
import hysteria2.transport_options;
import config;
import tls.fingerprint;
import net.stream_relay;
import net.datagram_frame;
import platform.socket_options;
import net.packet_stream_socket;
import net.unified_datagram;
import http.connect;
import capy;
import corosio;
import :quic_ech;
import :hysteria2_outbound_pool;

namespace relay {
    namespace {
        namespace h=hysteria2;
        using namespace hy2_pool;
        auto append_u8_dec(char* p,std::uint8_t v) noexcept -> char* {
            if (v>=100) { *p++=static_cast<char>('0'+v/100); v%=100; *p++=static_cast<char>('0'+v/10); *p++=static_cast<char>('0'+v%10); return p; }
            if (v>=10) { *p++=static_cast<char>('0'+v/10); *p++=static_cast<char>('0'+v%10); return p; }
            *p++=static_cast<char>('0'+v); return p;
        }
        auto format_v4_or_domain_authority(net::ProxyAddress const& address,std::array<char,272>& buf) noexcept -> std::string_view {
            char* p=buf.data();
            if (address.family==net::ProxyAddressFamily::ipv4) {
                p=append_u8_dec(p,address.bytes[0]); *p++='.';
                p=append_u8_dec(p,address.bytes[1]); *p++='.';
                p=append_u8_dec(p,address.bytes[2]); *p++='.';
                p=append_u8_dec(p,address.bytes[3]);
            } else {
                std::memcpy(p,address.bytes.data(),address.length);
                p+=address.length;
            }
            *p++=':';
            auto [end,ec]=std::to_chars(p,buf.data()+buf.size(),address.port);
            return {buf.data(),static_cast<std::size_t>(end-buf.data())};
        }
        auto parse_hy2_udp_address(std::string_view authority,net::ProxyAddress& address) noexcept -> bool {
            auto parsed=http::parse_destination_authority(authority);
            if (parsed.status!=http::ConnectStatus::accepted || !parsed.port) return false;
            address.port=parsed.port;
            if (parsed.kind==http::HostKind::domain) {
                if (parsed.host.empty() || parsed.host.size()>address.bytes.size()) return false;
                address.family=net::ProxyAddressFamily::domain;
                address.length=static_cast<std::uint8_t>(parsed.host.size());
                std::memcpy(address.bytes.data(),parsed.host.data(),address.length);
                return true;
            }
            address.family=parsed.kind==http::HostKind::ipv4 ? net::ProxyAddressFamily::ipv4 : net::ProxyAddressFamily::ipv6;
            address.length=address.family==net::ProxyAddressFamily::ipv4 ? 4 : 16;
            std::memcpy(address.bytes.data(),parsed.address.data(),address.length);
            return true;
        }
        auto hy2_uot_frame_size(net::ProxyAddress const& addr,std::size_t payload_size) noexcept -> std::optional<std::size_t> {
            if (!net::valid_proxy_address(addr) || payload_size>65535) return {};
            return ((addr.family==net::ProxyAddressFamily::domain ? std::size_t{4} : std::size_t{3})+addr.length)+2+payload_size;
        }
        auto write_hy2_uot_frame(std::uint8_t* out,net::ProxyAddress const& addr,std::span<std::uint8_t const> payload) noexcept -> std::size_t {
            auto pos=net::write_proxy_address(out,addr,net::AddressWire::uot);
            out[pos++]=static_cast<std::uint8_t>(payload.size()>>8);
            out[pos++]=static_cast<std::uint8_t>(payload.size());
            if (!payload.empty()) std::memcpy(out+pos,payload.data(),payload.size());
            return pos+payload.size();
        }
        class Tunnel {
            Session& session_;
            std::shared_ptr<Worker> worker_owner_;
            Worker& worker_;
            Profile const& profile_;
            DnsSlot dns_;
            Node* node_=nullptr;
            std::optional<Node::Client::Channel> channel_;
            std::optional<h::UdpSessionHandle> udp_;
            std::uint16_t packet_id_=0;
            std::vector<std::uint8_t> reply_;
            std::size_t reply_offset_=0;
            net::ProxyAddress last_v6_addr_{};
            std::string last_v6_host_;
            bool has_last_v6_=false;
            bool relay_local_,ready_=false,canceled_=false,pooled_node_=false;
            auto release() noexcept -> void {
                channel_.reset();
                if (node_ && udp_) (void)node_->client.close_udp(*udp_);
                udp_.reset();
                if (auto* node=std::exchange(node_,nullptr)) {
                    bool const was_pooled=std::exchange(pooled_node_,false);
                    if (was_pooled) {
                        if (node->active_streams) --node->active_streams;
                        node->last_used=Clock::now();
                        if (!node->pooled || !node->alive() || worker_.stopped) {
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
                auto binding=worker_.options.binding;
                auto selecting=!worker_.detour && binding.network;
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
                        node_=worker_.create();
                        if (!node_) co_return TunnelConnectResult::failed;
                        pooled_node_=pool;
                        if (pool) {
                            node_->pooled=true;node_->connecting=true;node_->active_streams=1;
                            node_->key_peer=peer;
                            if (active_ech) node_->key_ech=active_ech->wire;
                        }
                        struct DialGuard {
                            Node* n;bool finished=false;
                            ~DialGuard() {
                                if (n && !finished) {n->failed=true;n->pooled=false;n->connecting=false;n->ready_event.set();}
                            }
                        } dial_guard{pool ? node_ : nullptr};
                        auto started=co_await node_->start(peer,until,active_ech,binding,&worker_.tickets);
                        std::vector<std::uint8_t> retry_wire;
                        if (started==TunnelConnectResult::connected) {
                            auto authenticated=co_await node_->client.ready(until);
                            if (authenticated && node_->alive()) {
                                if (pool) {
                                    node_->auth_ready=true;node_->connecting=false;node_->last_used=Clock::now();
                                    dial_guard.finished=true;node_->ready_event.set();
                                }
                                if (!canceled_ && !session_.closed && Clock::now()<until) {
                                    if (session_.physical_peer && node_->recorded_peer.port != 0)
                                        *session_.physical_peer = node_->recorded_peer;
                                    co_return TunnelConnectResult::connected;
                                }
                                release();co_return canceled_ || session_.closed ? TunnelConnectResult::failed : TunnelConnectResult::timeout;
                            }
                            auto rc=node_->client.ech_retry_configs();
                            if (!rc.empty()) retry_wire.assign(rc.begin(),rc.end());
                            started=node_->client.retryable_handshake(until) ? TunnelConnectResult::retryable : TunnelConnectResult::failed;
                        }
                        if (pool) {node_->failed=true;node_->pooled=false;node_->connecting=false;dial_guard.finished=true;node_->ready_event.set();}
                        release();
                        if (!ech_retried && active_ech && !retry_wire.empty() && !canceled_ && !session_.closed && Clock::now()<until) {
                            ech_retried=true;
                            if (auto next=profile_.ech.record_retry_configs(profile_.port,retry_wire,quic_ech::Transport::quic)) {
                                retry_ech=std::move(next);
                                active_ech=&*retry_ech;
                                continue;
                            }
                        }
                        if (started==TunnelConnectResult::failed || !selecting) co_return started;
                        break;
                    }
                }
                co_return Clock::now()>=deadline ? TunnelConnectResult::timeout : TunnelConnectResult::retryable;
            }
            auto open_stream(std::string const& target,Clock::time_point deadline) -> capy::task<int> {
                auto opened=node_->client.open_tcp(target);
                if (!opened) co_return opened.error()==h::ApplicationError::capacity ? 1 : 2;
                auto response_deadline=profile_.lazy_tcp_response ? h::StreamDeadline{deadline} : h::StreamDeadline{};
                channel_.emplace(node_->client.application(),node_->client.driver(),*opened,std::nullopt,response_deadline);
                if (!response_deadline) {
                    auto accepted=co_await channel_->ready(deadline);
                    if (!accepted) {
                        auto f=channel_->failure();
                        co_return (f && f->error==h::StreamError::rejected) ? 3 : 2;
                    }
                }
                if (canceled_ || session_.closed || Clock::now()>=deadline) co_return 3;
                co_return 0;
            }
            static auto text(corosio::endpoint endpoint) -> std::string {
                return endpoint.address().is_v6() ? "["+endpoint.address().to_v6().to_string()+"]:"+std::to_string(endpoint.port()) :
                    endpoint.address().to_v4().to_string()+":"+std::to_string(endpoint.port());
            }
        public:
            Tunnel(Session& session,std::shared_ptr<Worker> worker,Profile const& profile,bool local)
                :session_(session),worker_owner_(std::move(worker)),worker_(*worker_owner_),profile_(profile),relay_local_(local) {}
            ~Tunnel(){release();}
            auto cancel() noexcept -> void {
                if (std::exchange(canceled_,true)) return;
                dns_.cancel();if (channel_) channel_->cancel();if (node_ && !pooled_node_) node_->stop();
                if (ready_ && relay_local_) session_.client.cancel();
            }
            auto connect_domain(std::string_view domain,std::uint16_t port,Clock::time_point deadline) -> capy::task<TunnelConnectResult> {
                return connect_tcp(std::string(domain)+":"+std::to_string(port),deadline);
            }
            auto connect_until(corosio::endpoint destination,Clock::time_point deadline) -> capy::task<TunnelConnectResult> {
                return connect_tcp(text(destination),deadline);
            }
            auto connect_tcp(std::string target,Clock::time_point deadline) -> capy::task<TunnelConnectResult> {
                if (ready_ || node_ || canceled_ || session_.closed) co_return TunnelConnectResult::failed;
                auto endpoints=profile_.bootstrap ? co_await resolve_bootstrap_owned(session_,worker_.env.context,dns_,*profile_.bootstrap,profile_.host,profile_.port,deadline) :
                    co_await resolve_local_owned(session_,worker_.env.context,dns_,profile_.host,profile_.port,deadline);
                if (!endpoints || canceled_ || session_.closed) co_return Clock::now()>=deadline ? TunnelConnectResult::timeout : TunnelConnectResult::failed;
                auto ech = co_await profile_.ech.resolve(session_, worker_.env.context, dns_, profile_.bootstrap, profile_.port, deadline);
                if (!ech || canceled_ || session_.closed) co_return Clock::now()>=deadline ? TunnelConnectResult::timeout : TunnelConnectResult::failed;
                bool const can_pool=profile_.connection_reuse && !(!worker_.detour && worker_.options.binding.network);
                auto const* ech_ptr=*ech ? &**ech : nullptr;
                for (auto const& peer:*endpoints) {
                    if (canceled_ || session_.closed) co_return TunnelConnectResult::failed;
                    if (!valid_destination(peer)) continue;
                    if (Clock::now()>=deadline) co_return TunnelConnectResult::timeout;
                    if (can_pool) {
                        Node* skip=nullptr;
                        bool rejected=false;
                        for (int attempt=0;attempt<2;++attempt) {
                            auto* pooled=worker_.find_pooled(peer,ech_ptr,skip);
                            if (!pooled) break;
                            node_=pooled;pooled_node_=true;++node_->active_streams;
                            while (node_->connecting && !canceled_ && !session_.closed && Clock::now()<deadline) {
                                auto [err]=co_await corosio::timeout(node_->ready_event.wait(),deadline);
                                if (err) break;
                            }
                            if (canceled_ || session_.closed || Clock::now()>=deadline) {
                                release();co_return Clock::now()>=deadline ? TunnelConnectResult::timeout : TunnelConnectResult::failed;
                            }
                            if (node_->auth_ready && node_->alive()) {
                                auto rc=co_await open_stream(target,deadline);
                                if (rc==0) {
                                    if (session_.physical_peer && node_->recorded_peer.port != 0)
                                        *session_.physical_peer = node_->recorded_peer;
                                    ready_=true;co_return TunnelConnectResult::connected;
                                }
                                if (rc==3) {release();rejected=true;break;}
                                if (rc==2) {node_->failed=true;node_->pooled=false;}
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
                    if (rc==0) {ready_=true;co_return TunnelConnectResult::connected;}
                    if (rc==2 && pooled_node_) {node_->failed=true;node_->pooled=false;}
                    release();
                }
                co_return Clock::now()>=deadline ? TunnelConnectResult::timeout : TunnelConnectResult::failed;
            }
            auto packet_transport() const noexcept -> net::PacketTransport {return profile_.udp ? net::PacketTransport{net::PacketTransportKind::framed,{},false} : net::PacketTransport{};}
            auto connect_packets(Clock::time_point deadline) -> capy::task<TunnelConnectResult> {
                if (!profile_.udp || ready_ || node_ || canceled_ || session_.closed) co_return TunnelConnectResult::failed;
                auto endpoints=profile_.bootstrap ? co_await resolve_bootstrap_owned(session_,worker_.env.context,dns_,*profile_.bootstrap,profile_.host,profile_.port,deadline) :
                    co_await resolve_local_owned(session_,worker_.env.context,dns_,profile_.host,profile_.port,deadline);
                if (!endpoints || canceled_ || session_.closed) co_return Clock::now()>=deadline ? TunnelConnectResult::timeout : TunnelConnectResult::failed;
                auto ech = co_await profile_.ech.resolve(session_, worker_.env.context, dns_, profile_.bootstrap, profile_.port, deadline);
                if (!ech || canceled_ || session_.closed) co_return Clock::now()>=deadline ? TunnelConnectResult::timeout : TunnelConnectResult::failed;
                for (auto const& peer:*endpoints) {
                    if (canceled_ || session_.closed) co_return TunnelConnectResult::failed;
                    if (!valid_destination(peer)) continue;
                    if (Clock::now()>=deadline) co_return TunnelConnectResult::timeout;
                    auto started=co_await authenticate(peer,deadline,*ech ? &**ech : nullptr);
                    if (started!=TunnelConnectResult::connected) {
                        if (started==TunnelConnectResult::timeout) co_return started;
                        continue;
                    }
                    auto opened=node_->client.open_udp(1);
                    if (!opened) {release();continue;}
                    udp_=*opened;ready_=true;co_return TunnelConnectResult::connected;
                }
                co_return Clock::now()>=deadline ? TunnelConnectResult::timeout : TunnelConnectResult::failed;
            }
            auto send(std::span<std::uint8_t const> bytes) -> capy::task<bool> {
                if (!ready_ || canceled_) co_return false;
                if (udp_) {
                    auto frame=net::parse_datagram({}, {},bytes);
                    if (frame.status!=net::DatagramStatus::accepted || frame.consumed!=bytes.size()) co_return false;
                    auto const& address=frame.destination;
                    std::array<char,272> host_buf{};
                    std::string_view host_view;
                    if (address.family==net::ProxyAddressFamily::ipv6) {
                        if (!has_last_v6_ || last_v6_addr_!=address) {
                            corosio::ipv6_address::bytes_type raw{};std::memcpy(raw.data(),address.bytes.data(),16);
                            last_v6_host_.clear();
                            last_v6_host_.push_back('[');
                            last_v6_host_.append(corosio::ipv6_address(raw).to_string());
                            last_v6_host_.append("]:");
                            char pbuf[8]; auto [end,ec]=std::to_chars(pbuf,pbuf+sizeof(pbuf),address.port);
                            last_v6_host_.append(pbuf,static_cast<std::size_t>(end-pbuf));
                            last_v6_addr_=address; has_last_v6_=true;
                        }
                        host_view=last_v6_host_;
                    } else {
                        host_view=format_v4_or_domain_authority(address,host_buf);
                    }
                    auto ticket=node_->client.submit_udp(*udp_,++packet_id_,host_view,frame.payload);
                    if (!ticket && ticket.error()==h::UdpSendError::state) {
                        // This dedicated UDP carrier reopens the same wire ID
                        // only after its old local generation has expired.
                        auto reopened=node_->client.open_udp(1);
                        if (!reopened) co_return false;
                        udp_=*reopened;
                        ticket=node_->client.submit_udp(*udp_,packet_id_,host_view,frame.payload);
                    }
                    if (!ticket) co_return false;
                    struct Pending {Node::Client& client;bool done=false;~Pending(){if (!done) client.cancel_udp_send();}} pending{node_->client};
                    auto deadline=Clock::now()+std::chrono::seconds(10);
                    while (!canceled_ && !session_.closed && Clock::now()<deadline) {
                        auto& changed=node_->client.driver().changed();changed.clear();
                        auto done=node_->client.udp_sent(*ticket);
                        if (!done) co_return false;
                        if (*done) {pending.done=true;session_.touched=Clock::now();co_return true;}
                        auto [error]=co_await corosio::timeout(changed.wait(),deadline);if (error) co_return false;
                    }
                    co_return false;
                }
                auto result=co_await channel_->send(bytes);if (result) session_.touched=Clock::now();else cancel();co_return result;
            }
            auto read(std::span<std::uint8_t> bytes) -> capy::task<std::expected<std::size_t,std::string>> {
                if (!ready_ || canceled_) co_return std::unexpected("Hysteria2 stream closed");
                if (udp_) {
                    while (!canceled_ && !session_.closed) {
                        auto& changed=node_->client.driver().changed();changed.clear();
                        if (reply_offset_<reply_.size()) {
                            auto count=std::min(bytes.size(),reply_.size()-reply_offset_);
                            std::memcpy(bytes.data(),reply_.data()+reply_offset_,count);reply_offset_+=count;
                            if (reply_offset_==reply_.size()) {reply_.clear();reply_offset_=0;}
                            co_return count;
                        }
                        auto packet=node_->client.udp_packet();
                        if (packet) {
                            net::ProxyAddress address{};
                            if (packet->owner==*udp_ && parse_hy2_udp_address(packet->address,address)) {
                                if (auto total=hy2_uot_frame_size(address,packet->payload.size())) {
                                    if (*total<=bytes.size()) {
                                        std::size_t written=write_hy2_uot_frame(bytes.data(),address,packet->payload);
                                        (void)node_->client.consume_udp();
                                        while (auto next=node_->client.udp_packet()) {
                                            net::ProxyAddress next_addr{};
                                            if (next->owner!=*udp_ || !parse_hy2_udp_address(next->address,next_addr)) {
                                                (void)node_->client.consume_udp(); continue;
                                            }
                                            auto next_total=hy2_uot_frame_size(next_addr,next->payload.size());
                                            if (!next_total) { (void)node_->client.consume_udp(); continue; }
                                            if (*next_total>bytes.size()-written) break;
                                            written+=write_hy2_uot_frame(bytes.data()+written,next_addr,next->payload);
                                            (void)node_->client.consume_udp();
                                        }
                                        session_.touched=Clock::now();
                                        co_return written;
                                    }
                                    reply_.resize(*total);
                                    (void)write_hy2_uot_frame(reply_.data(),address,packet->payload);
                                    reply_offset_=0;
                                    (void)node_->client.consume_udp();
                                    session_.touched=Clock::now();
                                    continue;
                                }
                            }
                            (void)node_->client.consume_udp();
                            // A discarded packet may have more packets queued behind it.
                            continue;
                        }
                        if (!node_->client.driver().running()) break;
                        node_->client.maintain_udp();
                        auto [error]=co_await changed.wait();if (error) break;
                    }
                    co_return std::unexpected("Hysteria2 datagram connection closed");
                }
                auto result=co_await channel_->read(bytes);if (!result) {cancel();co_return std::unexpected("Hysteria2 stream read failed");}
                if (*result) session_.touched=Clock::now();co_return *result;
            }
            auto close_output() -> capy::task<bool> {co_return ready_ && channel_ && co_await channel_->close_output();}
            auto upload() -> capy::task<bool> {
                if (!ready_ || canceled_ || !channel_) return Session::unavailable_transfer();
                return net::stream_relay::upload(session_.byte_relay(*channel_, relay_local_));
            }
            auto download() -> capy::task<bool> {
                if (!ready_ || canceled_ || !channel_) return Session::unavailable_transfer();
                return net::stream_relay::download(session_.byte_relay(*channel_, relay_local_));
            }
        };
    }
    auto make_hysteria2_factory(std::string_view host,std::uint16_t port,std::string_view password_file,std::string_view server_name,
        std::string_view ca_file,TlsKeyExchange exchange,std::optional<std::size_t> bootstrap,std::uint32_t timeout,TcpSocketOptions options,
        std::uint32_t handshake_ms,std::uint32_t idle_ms,std::size_t native_bytes,bool udp,
        std::optional<std::string_view> salamander_file,std::optional<std::size_t> max_udp_payload_size,bool disable_path_mtu_discovery,std::uint64_t send_bps,std::uint64_t receive_bps,bool disable_compensation,TlsFingerprint fingerprint,bool lazy_tcp_response,
        QuicEchOptions const& ech, bool dns_available,quic::ReceiveWindows windows,std::span<std::array<std::uint8_t,32> const> pins,
        std::span<config::PortRange const> port_ranges,std::uint32_t hop_interval_ms,std::uint32_t hop_interval_max_ms,Hysteria2DialTuning tuning) -> std::expected<TunnelFactory,std::string> {
        if (host.empty() || !port || !timeout || timeout>3600000 || !options.valid() || options.keepalive_configured() || options.bind_address_no_port.has_value() || options.multipath_tcp.has_value() ||
            tuning.pool_idle_timeout_ms<1000 || tuning.pool_idle_timeout_ms>86400000)
            return std::unexpected("invalid or unsupported Hysteria2 dial options");
        auto shape=tls::parse_fingerprint(config::tls_fingerprint_name(fingerprint));
        if (!shape) return std::unexpected("invalid TLS fingerprint configuration");
        auto group=exchange==TlsKeyExchange::x25519 ? std::uint16_t{0x001d} : std::uint16_t{0x11ec};
        h::TransportOptions transport{std::chrono::milliseconds(handshake_ms),std::chrono::milliseconds(idle_ms),native_bytes,udp};
        transport.receive_windows=windows;transport.max_udp_payload_size=max_udp_payload_size;transport.disable_path_mtu_discovery=disable_path_mtu_discovery;
        transport.congestion={send_bps,receive_bps,false,disable_compensation};
        transport.cc=tuning.congestion_control=="bbr" ? h::CongestionControl::bbr :
                     tuning.congestion_control=="reno" ? h::CongestionControl::reno :
                     h::CongestionControl::cubic;
        for (auto const& r : port_ranges) transport.port_ranges.push_back({r.first,r.last});
        transport.hop_interval=std::chrono::milliseconds(hop_interval_ms);
        transport.hop_interval_max=std::chrono::milliseconds(hop_interval_max_ms);
        auto ech_profile = quic_ech::Profile::load(ech, server_name, dns_available);
        if (!ech_profile) return std::unexpected(ech_profile.error());
        auto client=h::ClientProfile::load(server_name,ca_file,password_file,group,exchange==TlsKeyExchange::x25519_mlkem768_only,transport,salamander_file,*shape,pins);
        if (!client) return std::unexpected(client.error());
        auto profile=std::make_unique<Profile>(std::string(host),port,bootstrap,timeout,std::move(*client),udp,lazy_tcp_response,tuning.connection_reuse,tuning.max_streams_per_connection,std::chrono::milliseconds(tuning.pool_idle_timeout_ms),options,std::move(*ech_profile));auto* borrowed=profile.get();
        TunnelFactory factory{[profile=std::move(profile)](Session& session,corosio::io_context& context,bool local,TcpSocketOptions const*) -> pro::proxy<TunnelFacade> {
            auto worker=find_cached(*profile,false,context);
            return worker ? pro::make_proxy<TunnelFacade,Tunnel>(session,std::move(worker),*profile,local) : pro::proxy<TunnelFacade>{};
        },timeout,[borrowed](Session& session,corosio::io_context& context,TunnelFactory const&,bool local) -> pro::proxy<TunnelFacade> {
            auto worker=find_cached(*borrowed,true,context);
            return worker ? pro::make_proxy<TunnelFacade,Tunnel>(session,std::move(worker),*borrowed,local) : pro::proxy<TunnelFacade>{};
        },std::nullopt,options.configured()};
        factory.pinned_egress = PinnedEgress::from(options.binding);
        factory.start_context=[borrowed](OutboundContext const& env,TunnelFactory const* detour,bool direct) {
            return detour ? initialize(*borrowed,true,env,detour,direct) : initialize(*borrowed,false,env,nullptr,direct);
        };
        factory.stop_context=[borrowed](corosio::io_context& context) noexcept {stop(*borrowed,false,context);stop(*borrowed,true,context);};
        factory.reap_context=[borrowed](corosio::io_context& context) noexcept {
            bool const force=network_change_reap_active();
            auto reap_worker=[&](bool is_layered) noexcept {
                std::shared_ptr<Worker> worker;
                {std::lock_guard lock(borrowed->mutex);worker=find_shared(*borrowed,is_layered,context);}
                if (!worker) return;
                for (auto& node : worker->nodes) {
                    if (!node || node->released) continue;
                    if (node->pooled && node->active_streams==0) {
                        node->pooled=false;
                        if (force || !node->auth_ready) node->abort();
                        node->release();
                    } else if (force) {
                        bool migrated = false;
                        if (!is_layered && node->auth_ready && node->active_streams > 0 && node->client.can_active_migrate()) {
                            auto physical = worker->options.binding;
                            if (physical.network) {
                                auto paths = (*physical.network)(node->key_peer.is_v6());
                                if (!paths.indices.empty()) physical.interface_index = paths.indices.front();
                                physical.network.reset();
                            }
                            migrated = node->client.migrate(&physical).has_value();
                        }
                        if (!migrated) node->abort();
                    }
                }
                worker->collect();
            };
            reap_worker(false);
            reap_worker(true);
        };
        factory.quiesced_context=[borrowed](corosio::io_context& context) noexcept {
            std::lock_guard lock(borrowed->mutex);
            auto* phys=find(*borrowed,false,context);
            auto* lay=find(*borrowed,true,context);
            return (!phys || phys->quiesced()) && (!lay || lay->quiesced());
        };
        factory.finish_context=[borrowed](corosio::io_context& context) noexcept {finish(*borrowed,false,context);finish(*borrowed,true,context);};
        return factory;
    }
}
