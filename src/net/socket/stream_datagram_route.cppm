export module net.stream_datagrams:route;
import std;
import net.datagram_frame;
import net.udp_domain_cache;
export import net.ordered_datagram;
import net.udp_direct;
import net.lazy_readers;
import rules;
import uot;
import xudp;
import xudp.client_sessions;
import xudp.client_io;
import capy;
import corosio;
import sniff.udp_quic;
export import net.stream_datagram_quic;
export import net.stream_datagram_reply;

export namespace net::stream_datagrams {
    using Clock=std::chrono::steady_clock;
    namespace capy = ::capy;
    namespace io = ::corosio;

    inline auto peer_address(UdpEndpoint const& peer) -> ProxyAddress {
        ProxyAddress address; address.family=peer.family==4 ? ProxyAddressFamily::ipv4 : ProxyAddressFamily::ipv6;
        address.length=peer.family==4 ? 4 : 16; address.port=peer.port;
        std::copy_n(peer.address.begin(),address.length,address.bytes.begin()); return address;
    }
    template<class Tunnel>
    struct MultiplexStream {
        Tunnel* tunnel=nullptr;
        std::optional<Clock::time_point>* deadline=nullptr;
        bool const* closed=nullptr;
        auto write(std::span<std::uint8_t const> bytes) -> capy::task<bool> {
            // ClientIo commits its authorization immediately after write returns.
            // Report a late successful transport write as failure before that commit.
            auto until=deadline && *deadline ? **deadline : Clock::time_point::max();
            if ((closed && *closed) || Clock::now()>=until) { cancel(); co_return false; }
            auto sent=co_await (*tunnel)->send(bytes);
            if (!sent || (closed && *closed) || Clock::now()>=until) { cancel(); co_return false; }
            co_return true;
        }
        auto read(std::span<std::uint8_t> bytes) { return (*tunnel)->read(bytes); }
        auto cancel() noexcept -> void { if (tunnel && *tunnel) (*tunnel)->cancel(); }
    };
    // Slots, authorization and deadlines depend on the session only. Keep
    // their coroutine state machines independent of the inbound stream type.
    template<class Session>
    struct Association {
        using Tunnel=std::remove_cvref_t<decltype(std::declval<Session&>().tunnel)>;
        struct Packet {
            ProxyAddress destination; std::vector<std::uint8_t> payload;
            static constexpr auto budget=std::chrono::seconds(10);
            Clock::time_point received,deadline;
            std::optional<sniff::QuicProbeResult> quic;
            rules::IngressMetadata ingress;
            Packet(ProxyAddress target,std::vector<std::uint8_t> bytes,Clock::time_point at,
                rules::IngressMetadata metadata={})
                :destination(target),payload(std::move(bytes)),received(at),deadline(at+budget),ingress(metadata) {}
        };
        struct Slot {
            std::size_t outbound = 1;
            Tunnel tunnel; UdpAuthorization authorization; DatagramFraming framing;
            MultiplexStream<Tunnel> stream;
            std::unique_ptr<xudp::ClientIo<MultiplexStream<Tunnel>>> client;
            std::uint16_t id=0;
            bool ready=false,rotating=false,reader_active=false;
            capy::async_event readiness,reader_done,auth_wake;
            std::optional<Clock::time_point> active_deadline;
        };
        Session& session; io::io_context& context;
        rules::RouteProgram const& policy; OrderedRouter ordered;
        UdpDirect direct; DirectSocketWait direct_wake; UdpDomainCache domain_cache;
        std::optional<UdpEndpoint> source; DatagramFraming framing; ProxyAddress destination;
        static constexpr std::size_t ordinary_slots=4096, fixed_slots=512;
        RoutedDatagramSlots<Slot,ordinary_slots> routed;
        FixedDatagramSlots<Slot,UdpEndpoint,fixed_slots> fixed;
        LazyReaders readers;
        std::deque<Packet> pending; std::size_t pending_bytes=0;
        // process_packets awaits each forward before dequeuing the next packet.
        // Only this serialized writer borrows the frame, never a reply reader.
        std::vector<std::uint8_t> tx_frame;
        bool resolving=false,sending=false,canceled=false; Clock::time_point deadline{}; Slot* forwarding=nullptr;
        capy::async_event pending_wake,space_wake,timeout_wake;
        Association(Session& owner,io::io_context& executor,rules::RouteProgram const& rules,
            DatagramFraming format,ProxyAddress target,std::optional<UdpEndpoint> peer,OrderedRouter router,
            std::size_t routed_cap,std::size_t fixed_cap)
            : session(owner),context(executor),policy(rules),ordered(std::move(router)),
              direct(rules,owner.direct_tcp_options ? &owner.direct_tcp_options->binding : nullptr),
              direct_wake(executor),source(peer),framing(format),destination(target),
              routed(routed_cap),fixed(fixed_cap),readers(routed_cap+fixed_cap) {}
        auto association() noexcept -> Association& { return *this; }
        auto slot_at(std::size_t index) -> Slot& { return index<routed.soft_cap() ? routed.slot(index) : fixed.slot(index-routed.soft_cap()); }
        auto notify_pending() noexcept -> void { pending_wake.set(); timeout_wake.set(); }
        auto wake_all() noexcept -> void {
            pending_wake.set(); space_wake.set(); timeout_wake.set();
            auto w=[](Slot& s) noexcept { s.readiness.set(); s.reader_done.set(); s.auth_wake.set(); };
            routed.for_each(w); fixed.for_each(w);
        }
        auto cancel() noexcept -> void {
            readers.stop(); direct_wake.stop(); wake_all();
            auto close=[](Slot& slot) noexcept { if (slot.client) slot.client->cancel(); else if (slot.tunnel) slot.tunnel->cancel(); slot.readiness.set(); };
            routed.for_each(close); fixed.for_each(close);
        }
        ~Association() { cancel(); direct.close(); }
    };

    template<class Session>
    auto forward(Association<Session>& state,std::size_t outbound,UdpEndpoint target,std::span<std::uint8_t const> payload,
                 Clock::time_point deadline) -> capy::task<bool> {
        using State=Association<Session>;
        if (!state.session.tunnel_factories || outbound>=state.session.tunnel_factories->size()) co_return false;
        auto const& factory=(*state.session.tunnel_factories)[outbound];
        if (state.session.closed || Clock::now()>=deadline) co_return false;
        auto cancel_victim=[](typename State::Slot& v) noexcept {
            v.rotating=true; v.ready=false; v.readiness.clear();
            if (v.client) v.client->cancel(); else if (v.tunnel) v.tunnel->cancel();
            v.auth_wake.set();
        };
        std::size_t index=0; bool evicted=false;
        if (factory.packet_fixed_peer) {
            auto sel=state.fixed.select_or_evict(outbound,target,cancel_victim);
            if (!sel) co_return false;
            index=state.routed.soft_cap()+sel->index; evicted=sel->evicted;
        } else {
            auto key=(static_cast<std::uint64_t>(outbound) << 1) | (!factory.packet_dual_family && target.family==6 ? 1u : 0u);
            auto sel=state.routed.select_or_evict(key,cancel_victim);
            if (!sel) co_return false;
            index=sel->index; evicted=sel->evicted;
        }
        auto& slot=state.slot_at(index);
        slot.active_deadline=deadline;state.forwarding=&slot;state.timeout_wake.set();
        slot.stream.tunnel=&slot.tunnel;slot.stream.deadline=&slot.active_deadline;slot.stream.closed=&state.session.closed;
        struct Guard {
            State& state; typename State::Slot& slot;
            ~Guard() {slot.active_deadline.reset();state.forwarding=nullptr;}
        } guard{state,slot};
        auto expired=[&] {return Clock::now()>=*slot.active_deadline;};
        auto drain_reader=[&]() -> capy::task<bool> {
            while (!state.session.closed && !expired() && slot.reader_active) {
                slot.reader_done.clear();
                if (!slot.reader_active) break;
                auto [error]=co_await io::timeout(slot.reader_done.wait(),*slot.active_deadline);
                if (error && state.session.closed) break;
            }
            if (state.session.closed || expired()) { state.session.close(); state.cancel(); co_return false; }
            co_return true;
        };
        if (evicted) {
            if (!co_await drain_reader()) co_return false;
            slot.client.reset(); slot.tunnel={}; slot.id=0; slot.authorization={}; slot.rotating=false;
        }
        for (;;) {
            if(state.session.closed)co_return false;
            if(expired()) {state.session.close();state.cancel();co_return false;}
            if (!slot.tunnel) {
                slot.active_deadline=std::min(*slot.active_deadline,Clock::now()+std::chrono::milliseconds(factory.timeout_ms));
                state.timeout_wake.set();
                slot.outbound=outbound+2;
                slot.tunnel=factory(state.session,state.context);
                if (!slot.tunnel) co_return false;
                auto transport=slot.tunnel->packet_transport();
                if (transport.kind==PacketTransportKind::none) { slot.tunnel={}; co_return false; }
                if(expired()) {state.session.close();state.cancel();co_return false;}
                auto connected=co_await slot.tunnel->connect_packets(peer_address(target),*slot.active_deadline);
                if (state.session.closed) co_return false;
                if (expired()) {state.session.close();state.cancel();co_return false;}
                if (connected!=decltype(connected)::connected) { state.session.close(); co_return false; }
                if (transport.kind==PacketTransportKind::xudp) {
                    slot.client=std::make_unique<xudp::ClientIo<std::remove_reference_t<decltype(slot.stream)>>>(slot.stream,1);
                } else {
                    slot.framing=transport.framing;
                    if (transport.needs_uot_request) {
                        auto request=uot::encode_request({false,peer_address(target)});
                        if (!request || !co_await slot.stream.write(*request) || expired()) { state.session.close(); state.cancel(); co_return false; }
                    }
                }
                slot.rotating=false; slot.ready=true;
                if(!state.readers.request(index)) {state.session.close();state.cancel();co_return false;}
                slot.readiness.set();
            }
            if (slot.client) {
                xudp::Address address; address.family=target.family==4 ? xudp::Family::ipv4 : xudp::Family::ipv6;
                address.length=target.family==4 ? 4 : 16; address.port=target.port;
                std::copy_n(target.address.begin(),address.length,address.bytes.begin());
                bool sent=false;
                if (slot.id) {
                    auto result=co_await slot.client->send(slot.id,address,payload);
                    if(expired()) {state.session.close();state.cancel();co_return false;}
                    if (result) sent=true;
                    else if (result.error()!=xudp::ClientIoError::session || slot.id) { state.session.close(); co_return false; }
                }
                if (!sent) {
                    auto opened=co_await slot.client->open(address,payload);
                    if(expired()) {state.session.close();state.cancel();co_return false;}
                    if (!opened && opened.error()==xudp::ClientIoError::exhausted) {
                        slot.rotating=true; slot.ready=false; slot.readiness.clear(); slot.client->cancel();
                        if (!co_await drain_reader()) co_return false;
                        slot.client.reset(); slot.tunnel={}; continue;
                    }
                    if (!opened) { state.session.close(); co_return false; }
                    slot.id=*opened;
                }
                co_return !state.session.closed;
            }
            if (!encode_datagram_into(state.tx_frame,slot.framing,peer_address(target),payload)) co_return false;
            auto token=slot.authorization.begin(target);
            if (!token) co_return false;
            auto sent=co_await slot.stream.write(state.tx_frame);
            sent=sent && !state.session.closed && !expired();
            (void)slot.authorization.finish(*token,sent);
            slot.auth_wake.set();
            if (!sent) {state.session.close();state.cancel();}
            co_return sent && !state.session.closed;
        }
    }

    enum class PacketAction { done, reply };

    // Only DNS replies need the incoming stream. Keep transport-specific writes
    // in process() so all other datagrams share the same routing coroutine.
    template<class Session,class Resolver,class Filter>
    auto route_packet(Association<Session>& state, typename Association<Session>::Packet& packet,
        Resolver& resolve, Filter filter) -> capy::task<PacketAction> {
        using namespace std::chrono_literals;
        auto deadline=packet.deadline;
        if (state.session.closed || Clock::now()>=deadline) co_return PacketAction::done;
        auto const& address=packet.destination;
        auto const payload=std::span<std::uint8_t const>(packet.payload);
        auto kind=address.family==ProxyAddressFamily::ipv4 ? UdpTargetKind::ipv4 :
            address.family==ProxyAddressFamily::ipv6 ? UdpTargetKind::ipv6 : UdpTargetKind::domain;
        UdpTarget target{kind,std::span(address.bytes).first(address.length),address.port};
        auto source=state.source ? &*state.source : nullptr;
        std::span<UdpEndpoint const> candidates;
        std::optional<OrderedSelection> choice;
        std::string_view cached_host;
        UdpEndpoint peer{};
        if (state.ordered) {
            state.resolving=true; state.canceled=false; state.deadline=deadline; state.timeout_wake.set();
            OrderedSniffer inspect=[&](Clock::time_point until,std::uint32_t max_pkts,std::uint32_t max_bytes) {
                return inspect_quic(state,packet,until,max_pkts,max_bytes);
            };
            choice=co_await state.ordered(address,payload,packet.received,state.deadline,inspect);
            deadline=state.deadline;
            state.resolving=false;
            if (!choice || state.canceled || state.session.closed || Clock::now()>=deadline || choice->outbound==1)
                co_return PacketAction::done;
            if (choice->dns_reply) {
                if constexpr (requires { filter->routed(state.session,choice->idle_timeout_ms); })
                    filter->routed(state.session,choice->idle_timeout_ms);
                packet.payload=std::move(*choice->dns_reply);
                packet.deadline=deadline;
                co_return PacketAction::reply;
            }
            if (choice->resolved_port) target.port=choice->resolved_port;
            candidates=choice->candidates;
        } else {
            if (!udp_select_preflight(state.policy,target,source,state.session.auth_user,state.session.source_interface,packet.ingress))
                co_return PacketAction::done;
            if (kind==UdpTargetKind::domain) {
                cached_host={reinterpret_cast<char const*>(target.address.data()),target.address.size()};
                sync_udp_domain_cache(state.domain_cache,state.session);
                candidates=state.domain_cache.lookup(cached_host,target.port);
                if (candidates.empty()) {
                    state.resolving=true; state.canceled=false; state.deadline=deadline; state.timeout_wake.set();
                    auto endpoints=co_await resolve(std::string(cached_host),target.port,deadline);
                    state.resolving=false;
                    if (!endpoints || state.canceled || state.session.closed || Clock::now()>=deadline)
                        co_return PacketAction::done;
                    candidates=state.domain_cache.store(cached_host,target.port,to_udp_endpoints(*endpoints));
                }
            } else {
                peer.family=kind==UdpTargetKind::ipv4 ? 4 : 6; peer.port=target.port;
                std::ranges::copy(target.address,peer.address.begin());
                candidates={&peer,1};
            }
        }
        auto select=[&](UdpEndpoint const& candidate) -> std::expected<UdpSelection,UdpRouteError> {
            if (!choice)
                return udp_select(state.policy,target,candidate,source,state.session.auth_user,state.session.source_interface,packet.ingress);
            if (choice->replaced_address) {
                if (candidate.family!=4 && candidate.family!=6) return std::unexpected(UdpRouteError::invalid_target);
                target.kind=candidate.family==4 ? UdpTargetKind::ipv4 : UdpTargetKind::ipv6;
                target.address=std::span(candidate.address).first(candidate.family==4 ? 4 : 16);
            }
            auto checked=udp_validate_candidate(target,candidate);
            if (!checked) return std::unexpected(checked.error());
            return UdpSelection{*checked,choice->outbound,choice->rule};
        };
        bool send_failed=false;
        for (auto candidate:candidates) while (!state.session.closed && Clock::now()<deadline) {
            auto selected=select(candidate);
            if (!selected) break;
            if constexpr (!std::same_as<Filter,std::nullptr_t>)
                if (!filter->allows_target(selected->target)) break;
            auto credit=reserve_datagram_bytes(state.session,true,payload.size());
            if (!credit) co_return PacketAction::done;
            bool const proxy=selected->outbound>=2;
            if (proxy) {
                credit->submit();
                if (!co_await forward(state,selected->outbound-2,selected->target,payload,deadline)) {
                    if (!cached_host.empty()) state.domain_cache.invalidate(cached_host,target.port);
                    co_return PacketAction::done;
                }
            } else {
                auto sent=state.direct.send_selected(target,selected->target,payload,deadline);
                state.direct_wake.watch(state.direct.native_handles());
                if (!sent) {
                    auto error=std::get_if<std::error_code>(&sent.error());
                    if (!error || (*error!=std::errc::resource_unavailable_try_again && *error!=std::errc::interrupted)) {
                        send_failed=true; break;
                    }
                    auto [delay_error]=co_await io::delay(5ms);
                    if (delay_error) { state.session.close(); co_return PacketAction::done; }
                    continue;
                }
            }
            credit->complete(payload.size());
            // Only a single-destination inbound may change the owner's idle
            // budget. Failed candidates leave the last successful route intact.
            if constexpr (requires { filter->routed(state.session,choice->idle_timeout_ms); }) {
                if (choice) filter->routed(state.session,choice->idle_timeout_ms);
            }
            state.session.record_datagram_route(choice.has_value(),*selected);
            state.session.count_traffic(true,payload.size(),proxy,selected->outbound);
            state.session.touched=Clock::now();
            co_return PacketAction::done;
        }
        if (send_failed && !cached_host.empty()) state.domain_cache.invalidate(cached_host,target.port);
        co_return PacketAction::done;
    }
}
