// TUIC inbound session hooks and per-association UDP state.
export module relay.tuic_host:hooks;
import std;
import containers.flat_id_map;
import relay;
import relay.session_quota;
import relay.principal_limits;
import net.principal_bytes;
import tuic.wire;
import tuic.application;
import tuic.transport_options;
import tuic.server;
import quic.cid_registry;
import platform.ip_address;
import platform.socket_fast_io;
import platform.socket_options;
import platform.udp_batch;
import socks5;
import rules;
import net.udp_route;
import net.udp_connect;
import net.udp_authorization;
import capy;
import corosio;

export namespace relay::tuic_detail {
    using Clock = std::chrono::steady_clock;
    inline constexpr std::size_t kTuicMaxSessions = 0, kTuicMaxStreams = 0, kTuicDefaultWindow = 262144, kTuicUdpBatch = 16;

    inline auto udp_peer(corosio::endpoint const& ep) noexcept -> net::UdpEndpoint {
        auto a = ep.address();
        net::UdpEndpoint p{a.is_v4() ? std::uint8_t{4} : std::uint8_t{6}, {}, ep.port()};
        if (a.is_v4()) { auto b = a.to_v4().to_bytes(); std::ranges::copy(b, p.address.begin()); } else p.address = a.to_v6().to_bytes();
        return p;
    }

    inline auto udp_to_corosio(net::UdpEndpoint const& ep) noexcept -> corosio::endpoint {
        if (ep.family == 6) return {corosio::ipv6_address(ep.address), ep.port};
        corosio::ipv4_address::bytes_type b{};
        std::copy_n(ep.address.begin(), 4, b.begin());
        return {corosio::ipv4_address(b), ep.port};
    }

    inline auto to_socket_peer(net::UdpEndpoint const& ep) noexcept -> platform::SocketPeer {
        return {ep.family, ep.address, ep.port};
    }

    inline auto from_socket_peer(platform::SocketPeer const& p) noexcept -> net::UdpEndpoint {
        return {p.family, p.address, p.port};
    }

    inline auto to_socks5_request(tuic::TargetAddress const& t) -> socks5::Request {
        socks5::Request req{}; req.status = socks5::Status::accepted; req.port = t.port;
        if (t.type == tuic::AddressType::ipv4) { req.address_type = 1; req.address_length = 4; std::copy_n(t.address.begin(), 4, req.address.begin()); }
        else if (t.type == tuic::AddressType::ipv6) { req.address_type = 4; req.address_length = 16; std::copy_n(t.address.begin(), 16, req.address.begin()); }
        else if (t.type == tuic::AddressType::domain && t.domain.size() <= req.address.size()) {
            req.address_type = 3; req.address_length = static_cast<std::uint8_t>(t.domain.size()); std::ranges::copy(t.domain, req.address.begin());
        } else req.status = socks5::Status::invalid_address;
        return req;
    }

    struct TuicHooks {
        using Listener = tuic::Listener<TuicHooks, kTuicMaxSessions, kTuicMaxStreams, kTuicDefaultWindow>;
        Server& routing;
        Listener* listener = nullptr;
        capy::async_event* wake_ev = nullptr;
        std::vector<tuic::UserCredential> const& users;

        struct PendingStream { quic::SessionHandle session; tuic::StreamHandle stream; tuic::TargetAddress target; };
        std::deque<PendingStream> pending_streams;

        struct UdpEntry {
            quic::SessionHandle session; std::uint16_t assoc_id = 0;
            SessionQuota::Lease quota; std::optional<SessionQuota::Lease> principal_lease;
            PrincipalBudget const* principal = nullptr;
            std::array<std::optional<corosio::udp_socket>, 2> sockets; std::array<bool, 2> reader_started{};
            net::UdpAuthorization sources; TrafficRegistration traffic;
            std::shared_ptr<RouteSnapshot const> route; Clock::time_point touched = Clock::now();
            bool over_stream = false, closed = false;
            static constexpr std::size_t kMaxPendingUplinks = 64;
            struct PendingUplink { std::size_t fam = 0; net::UdpEndpoint dst{}; std::vector<std::uint8_t> payload; bool over_stream = false; };
            std::deque<PendingUplink> tx_queue;
            capy::async_event tx_wake, auth_wake;
            bool writer_started = false, sent_any = false;
            UdpEntry(quic::SessionHandle s, std::uint16_t assoc, SessionQuota::Lease lease,
                TrafficRegistration reg, std::shared_ptr<RouteSnapshot const> snap,
                std::optional<SessionQuota::Lease> pquota, PrincipalBudget const* budget)
                : session(s), assoc_id(assoc), quota(std::move(lease)), principal_lease(std::move(pquota)),
                  principal(budget), traffic(std::move(reg)), route(std::move(snap)) {}
            auto key() const noexcept -> std::uint64_t { return (std::uint64_t{session.slot} << 16) | assoc_id; }
            auto reserve(bool up, std::size_t size, Clock::time_point now) const -> std::optional<PrincipalBytes::Reservation> {
                return principal ? principal->bytes().reserve_datagram(up, size, now) : std::optional<PrincipalBytes::Reservation>(std::in_place);
            }
            auto ensure_socket(corosio::io_context& ctx, std::size_t fam, net::UdpEndpoint const& dst,
                platform::SocketBinding const* binding) noexcept -> corosio::udp_socket* {
                if (closed) return nullptr;
                auto& slot = sockets[fam];
                if (slot) return &*slot;
                try {
                    slot.emplace(ctx);
                    if (net::prepare_udp_socket(*slot, udp_to_corosio(dst), binding)) { slot.reset(); return nullptr; }
                    return &*slot;
                } catch (...) { slot.reset(); return nullptr; }
            }
            auto close() noexcept -> void {
                if (!std::exchange(closed, true)) {
                    tx_queue.clear(); tx_wake.set(); auth_wake.set();
                    for (auto& s : sockets) if (s) s->close();
                }
            }
            ~UdpEntry() { close(); }
        };

        struct PendingUdpReader { std::shared_ptr<UdpEntry> entry; std::size_t fam = 0; };
        std::deque<PendingUdpReader> pending_udp_readers;
        std::deque<std::shared_ptr<UdpEntry>> pending_udp_writers;
        containers::FlatIdMap<std::uint64_t, std::shared_ptr<UdpEntry>> udp_sockets;
        std::vector<std::size_t> active_tasks;
        std::vector<std::optional<SessionQuota::Lease>> principals;
        std::vector<std::stop_source> session_stops;
        std::size_t total_active_tasks = 0;
        bool stopping = false;

        auto ensure_slot(std::size_t slot) noexcept -> bool {
            if (slot < active_tasks.size() && slot < principals.size() && slot < session_stops.size()) return true;
            try {
                auto const new_n = slot + 1;
                active_tasks.reserve(new_n);
                principals.reserve(new_n);
                session_stops.reserve(new_n);
                if (active_tasks.size() < new_n) active_tasks.resize(new_n, 0);
                if (principals.size() < new_n) principals.resize(new_n);
                while (session_stops.size() < new_n) session_stops.emplace_back(std::nostopstate);
                return true;
            } catch (...) {
                return false;
            }
        }

        auto finish_task(quic::SessionHandle h) noexcept -> void {
            if (h.slot < active_tasks.size() && active_tasks[h.slot] > 0) --active_tasks[h.slot];
            if (total_active_tasks > 0) --total_active_tasks;
        }
        auto admit_authenticated(quic::SessionHandle h, std::size_t user) noexcept -> bool {
            if (!ensure_slot(h.slot)) return false;
            auto const* policy = routing.principal_policy(); if (!policy || user >= users.size()) return true;
            auto const* budget = policy->find(users[user].name); if (!budget) return true;
            principals[h.slot] = budget->acquire(PrincipalResource::connection); return principals[h.slot].has_value();
        }
        auto authenticated(quic::SessionHandle, std::size_t) noexcept -> void {}
        auto connect_stream(quic::SessionHandle h, tuic::StreamHandle s, tuic::TargetAddress const& t) noexcept -> void {
            if (stopping || !ensure_slot(h.slot)) { if (auto* app = listener ? listener->app(h) : nullptr) app->release_stream(s); return; }
            try {
                if (!session_stops[h.slot].stop_possible()) session_stops[h.slot] = std::stop_source{};
                pending_streams.push_back({h, s, t}); ++active_tasks[h.slot]; ++total_active_tasks; if (wake_ev) wake_ev->set();
            } catch (...) { if (auto* app = listener ? listener->app(h) : nullptr) app->release_stream(s); }
        }
        auto udp_packet_view(quic::SessionHandle h, tuic::PacketView const& packet, bool over_stream) noexcept -> void {
            forward_udp(h, packet.header.assoc_id, packet.header.destination, packet.payload, over_stream, nullptr);
        }
        auto udp_packet(quic::SessionHandle h, tuic::IncomingUdpPacket pkt) noexcept -> void {
            forward_udp(h, pkt.assoc_id, pkt.destination, pkt.payload, pkt.over_stream, &pkt.payload);
        }
        auto forward_udp(quic::SessionHandle h, std::uint16_t assoc_id, tuic::TargetAddress const& destination,
                         std::span<std::uint8_t const> payload, bool over_stream, std::vector<std::uint8_t>* owned) noexcept -> void {
            if (stopping || !listener || !ensure_slot(h.slot)) return;
            if (destination.type != tuic::AddressType::ipv4 && destination.type != tuic::AddressType::ipv6) return;
            auto peer = listener->initial_peer(h); auto* app = listener->app(h);
            if (!peer || !app || app->stopping()) return;
            try {
                auto user = app->auth_user(); std::optional<std::string_view> name;
                if (user && *user < users.size() && !users[*user].name.empty()) name = users[*user].name;
                auto source = udp_peer(*peer);
                net::UdpEndpoint dst{destination.type == tuic::AddressType::ipv4 ? std::uint8_t{4} : std::uint8_t{6},
                                     destination.address, destination.port};
                std::uint64_t const key = (std::uint64_t{h.slot} << 16) | assoc_id;
                auto it = udp_sockets.find(key);
                std::shared_ptr<RouteSnapshot const> owned_snapshot;
                RouteSnapshot const* snap_ptr = nullptr;
                if (it == udp_sockets.end()) {
                    owned_snapshot = routing.current_route_snapshot();
                    snap_ptr = owned_snapshot.get();
                } else {
                    snap_ptr = it->second->route.get();
                }
                auto const& policy = snap_ptr ? snap_ptr->matcher : routing.routing_policy();
                bool const v4 = dst.family == 4;
                auto selected = net::udp_select(policy,
                    {v4 ? net::UdpTargetKind::ipv4 : net::UdpTargetKind::ipv6, std::span(dst.address).first(v4 ? 4 : 16), dst.port},
                    dst, &source, name);
                if (!selected || selected->outbound != 0) return;
                dst = selected->target;
                auto const now = Clock::now();
                std::shared_ptr<UdpEntry> created_entry;
                UdpEntry* entry_raw = nullptr;
                bool created = false;
                if (it == udp_sockets.end()) {
                    auto lease = routing.acquire_session(); if (!lease) return;
                    auto const* limits = routing.principal_policy();
                    auto const* budget = limits && name ? limits->find(*name) : nullptr;
                    auto principal = budget ? budget->acquire(PrincipalResource::stream) : std::nullopt;
                    if (budget && !principal) return;
                    auto traffic = routing.track_traffic(TrafficProtocol::tuic_udp, ConnectPath::datagrams, source, dst.port, true);
                    created_entry = std::make_shared<UdpEntry>(h, assoc_id, std::move(*lease),
                        std::move(traffic), std::move(owned_snapshot), std::move(principal), budget);
                    entry_raw = created_entry.get();
                    created = true;
                } else {
                    entry_raw = it->second.get();
                }
                auto& entry = *entry_raw;
                std::size_t const fam = dst.family == 4 ? 0u : 1u;
                auto const& direct_opts = routing.direct_socket_options();
                auto const* binding = direct_opts.configured() ? &direct_opts.binding : nullptr;
                auto* sock = entry.ensure_socket(routing.executor_context(), fam, dst, binding); if (!sock) return;
                if (platform::has_nonblock_udp_sendto()) {
                    auto credit = entry.reserve(true, payload.size(), now); if (!credit) return;
                    auto authorization = entry.sources.begin(dst); if (!authorization) return;
                    auto const res = platform::try_sendto_nonblock(
                        platform::to_socket_handle(sock->native_handle()),
                        to_socket_peer(dst), std::as_bytes(payload));
                    bool const ok = res.status == platform::FastIoStatus::ok && res.bytes == payload.size();
                    (void)entry.sources.finish(*authorization, ok);
                    if (created) { if (!ok) { entry.close(); return; } udp_sockets.emplace(key, created_entry); }
                    if (ok) {
                        credit->complete(payload.size()); entry.touched = now;
                        entry.over_stream = over_stream; entry.traffic.count(true, payload.size(), false);
                        if (!entry.reader_started[fam]) {
                            try {
                                pending_udp_readers.push_back({created ? created_entry : it->second, fam});
                                entry.reader_started[fam] = true; ++active_tasks[h.slot]; ++total_active_tasks;
                                if (wake_ev) wake_ev->set();
                            } catch (...) {
                                if (created) { udp_sockets.erase(key); entry.close(); }
                                throw;
                            }
                        }
                    }
                } else {
                    if (entry.tx_queue.size() >= UdpEntry::kMaxPendingUplinks) { if (created) entry.close(); return; }
                    auto entry_ptr = created ? created_entry : it->second;
                    bool inserted = false;
                    try {
                        // A queued send outlives the QUIC callback. Reuse a
                        // reassembled vector or copy a borrowed packet once.
                        auto bytes = owned ? std::move(*owned) : std::vector<std::uint8_t>(payload.begin(), payload.end());
                        entry.tx_queue.push_back({fam, dst, std::move(bytes), over_stream});
                        if (created) { udp_sockets.emplace(key, entry_ptr); inserted = true; }
                        entry.tx_wake.set();
                        if (!entry.writer_started) {
                            pending_udp_writers.push_back(entry_ptr);
                            entry.writer_started = true; ++active_tasks[h.slot]; ++total_active_tasks;
                            if (wake_ev) wake_ev->set();
                        }
                        if (!entry.reader_started[fam]) {
                            pending_udp_readers.push_back({entry_ptr, fam});
                            entry.reader_started[fam] = true; ++active_tasks[h.slot]; ++total_active_tasks;
                            if (wake_ev) wake_ev->set();
                        }
                    } catch (...) {
                        if (inserted) udp_sockets.erase(key);
                        if (created) entry.close();
                        throw;
                    }
                }
            } catch (...) {}
        }
        auto udp_dissociate(quic::SessionHandle h, std::uint16_t assoc_id) noexcept -> void {
            if (auto it = udp_sockets.find((std::uint64_t{h.slot} << 16) | assoc_id); it != udp_sockets.end()) { it->second->close(); udp_sockets.erase(it); }
        }
        auto transport_closed(quic::SessionHandle h) noexcept -> void {
            if (h.slot < session_stops.size()) session_stops[h.slot].request_stop();
            for (auto it = udp_sockets.begin(); it != udp_sockets.end(); )
                if (it->second->session == h) { it->second->close(); it = udp_sockets.erase(it); } else ++it;
            if (wake_ev) wake_ev->set();
        }
        auto session_drained(quic::SessionHandle h) const noexcept -> bool { return h.slot >= active_tasks.size() || active_tasks[h.slot] == 0; }
        auto session_destroyed(quic::SessionHandle h) noexcept -> void {
            if (h.slot < principals.size()) principals[h.slot].reset();
            if (h.slot < session_stops.size()) session_stops[h.slot] = std::stop_source{std::nostopstate};
        }
        auto close_all_udp() noexcept -> void { for (auto& [k, e] : udp_sockets) e->close(); udp_sockets.clear(); }
        auto clear_pending() noexcept -> void {
            while (!pending_streams.empty()) {
                auto st = std::move(pending_streams.front()); pending_streams.pop_front();
                if (auto* app = listener ? listener->app(st.session) : nullptr) app->release_stream(st.stream);
                finish_task(st.session);
            }
            while (!pending_udp_readers.empty()) { auto r = std::move(pending_udp_readers.front()); pending_udp_readers.pop_front(); r.entry->close(); finish_task(r.entry->session); }
            while (!pending_udp_writers.empty()) { auto e = std::move(pending_udp_writers.front()); pending_udp_writers.pop_front(); e->close(); finish_task(e->session); }
        }
        auto expire_udp(Clock::time_point now) noexcept -> void {
            for (auto it = udp_sockets.begin(); it != udp_sockets.end(); )
                if (it->second->traffic.close_requested() || now - it->second->touched >= std::chrono::minutes(5)) { it->second->close(); it = udp_sockets.erase(it); } else ++it;
        }
        auto pending_empty() const noexcept -> bool {
            return pending_streams.empty() && pending_udp_readers.empty() && pending_udp_writers.empty();
        }
    };
}
