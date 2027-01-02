module;
#include "../../../include/nexus/protocol_quic_profile.h"
module relay.quic_application_routes;
import std;
import capy;
import corosio;
import containers.flat_id_map;
import relay;
import relay.session_quota;
import relay.principal_limits;
import relay.dns_state;
import relay.stream_relay;
import relay.quic_application_gateway;
import relay.quic_application_channel;
import relay.quic_application_document;
import net.udp_socket;
import net.udp_direct;
import net.udp_route;
import net.stream_datagrams;
import net.datagram_frame;

namespace relay::quic_app {
    struct Peer::Datagrams {
        struct Slot {
            Datagrams& owner;
            Flow flow;
            Session session;
            bool launched{}, done{}, detached{};
            struct Incoming {
                Slot& slot;
                static constexpr bool native_packets = true, accounts_download = true;
                auto send_packet(net::ProxyAddress const& address, Bytes payload, bool is_proxy, std::size_t outbound)
                    -> capy::task<bool> {
                    auto& peer = slot.owner.peer;
                    auto& app = *peer.gateway_;
                    auto& session = slot.session;
                    auto deadline = Clock::now() + std::chrono::seconds(10);
                    auto operation = slot.owner.writer.scoped_lock();
                    auto [error, lock] = co_await corosio::timeout(std::move(operation), deadline);
                    if (error) co_return error == capy::cond::timeout && !session.closed;
                    if (session.closed || peer.stopping_ || app.stopping()) co_return false;
                    Destination dst{.network = NX_UDP, .length = address.length, .port = address.port};
                    dst.family = address.family == net::ProxyAddressFamily::ipv4 ? 4 :
                                 address.family == net::ProxyAddressFamily::ipv6 ? 6 : 0;
                    std::copy_n(address.bytes.begin(), address.length, dst.host);
                    auto credit = session.reserve_principal_datagram(false, payload.size());
                    if (!credit) co_return true;
                    Gateway::PacketLease lease(app, slot.flow);
                    bool submitted = false;
                    while (!session.closed && !app.stopping() && Clock::now() < deadline) {
                        auto status = lease.send(dst, payload);
                        if (status == NX_QUIC_OK) {
                            credit->complete(payload.size());
                            session.count_datagram(false, payload.size(), is_proxy, outbound);
                            co_return true;
                        }
                        if (status == NX_QUIC_PENDING) {
                            if (!std::exchange(submitted, true)) credit->submit();
                        } else if (status != NX_QUIC_BLOCKED) co_return !session.closed;
                        auto& event = peer.driver_.changed();
                        event.clear();
                        auto [wait] = co_await corosio::timeout(event.wait(), deadline);
                        if (wait) break;
                    }
                    co_return !session.closed && !app.stopping();
                }
            } incoming{*this};
            using State = net::stream_datagrams::Server<Session, Incoming, UdpDomainResolver>;
            std::unique_ptr<State> state;
            Slot(Datagrams& owner, Flow flow, SessionQuota::Lease lease)
                : owner(owner), flow(flow), session(owner.peer.server_.executor_context()) {
                auto& peer = owner.peer;
                peer.server_.attach_session(session, std::move(lease));
                session.datagram_source = peer.source_;
                auto const& policy = session.route_snapshot ? session.route_snapshot->matcher : peer.server_.routing_policy();
                auto& context = peer.server_.executor_context();
                auto router = session.ordered_tcp ? ordered_datagram_router(session, context, peer.source_)
                                                  : net::stream_datagrams::OrderedRouter{};
                UdpDomainResolver resolver{session, context, &peer.source_};
                state = std::make_unique<State>(session, context, incoming, policy, resolver,
                                                net::DatagramFraming{}, net::ProxyAddress{}, peer.source_, std::move(router));
            }
            auto stop() noexcept -> void {
                session.close();
                state->cancel();
                owner.peer.driver_.changed().set();
                if (!launched) done = true;
            }
            ~Slot() { stop(); }
        };
        Peer& peer;
        containers::FlatIdMap<std::uint64_t, std::unique_ptr<Slot>> slots;
        capy::async_mutex writer;
        std::size_t running{};
        bool pending{};
        explicit Datagrams(Peer& peer) : peer(peer) {}

        auto get(Flow flow) noexcept -> Slot* {
            auto it = slots.find(flow.generation);
            return it != slots.end() && it->second->flow.id == flow.id ? it->second.get() : nullptr;
        }
        auto complete(Slot& slot) noexcept -> void {
            --running;
            slot.done = pending = true;
            peer.driver_.notify(true);
        }
        static auto run(Slot& slot) -> capy::task<> {
            auto [error] = co_await net::stream_datagrams::run(*slot.state);
            if (error && !slot.session.closed) slot.stop();
        }
        auto dispatch() -> void {
            if (!std::exchange(pending, false)) return;
            for (auto it = slots.begin(); it != slots.end();) {
                auto& slot = *it->second;
                if (slot.done) {
                    if (!slot.detached && !peer.stopping_) peer.gateway_->close_flow(slot.flow);
                    it = slots.erase(it);
                    continue;
                }
                if (!slot.launched) {
                    slot.launched = true;
                    ++running;
                    try {
                        capy::run_async(peer.server_.executor_context().get_executor(),
                            [this, ptr = &slot]() noexcept { complete(*ptr); },
                            [this, ptr = &slot](std::exception_ptr) noexcept { ptr->stop(); complete(*ptr); })(run(slot));
                    } catch (...) { slot.stop(); complete(slot); throw; }
                }
                ++it;
            }
        }
        auto forward(Flow flow, Destination const& dst, Bytes payload) -> int {
            auto* slot = get(flow);
            if (!slot || slot->session.closed || slot->done) return NX_QUIC_DENIED;
            net::ProxyAddress target;
            if (!datagram(dst, payload).destination.store(target)) return NX_QUIC_DENIED;
            auto& state = *slot->state;
            auto now = Clock::now();
            if (state.pending.empty() && !state.sending && !state.resolving && !state.forwarding && !state.ordered &&
                target.family != net::ProxyAddressFamily::domain) {
                auto kind = dst.family == 4 ? net::UdpTargetKind::ipv4 : net::UdpTargetKind::ipv6;
                net::UdpTarget request{kind, std::span(target.bytes).first(target.length), target.port};
                net::UdpEndpoint address{dst.family, {}, target.port};
                std::memcpy(address.address.data(), target.bytes.data(), target.length);
                auto* source = state.source ? &*state.source : nullptr;
                auto selected = net::udp_select(state.policy, request, address, source, state.session.auth_user,
                                                state.session.source_interface, {});
                if (!selected) return NX_QUIC_DENIED;
                if (selected->outbound == 0 && !state.direct.needs_protection(selected->target)) {
                    auto credit = slot->session.reserve_principal_datagram(true, payload.size());
                    if (!credit) return NX_QUIC_DENIED;
                    auto sent = state.direct.send_selected(request, selected->target, payload, now + std::chrono::seconds(10));
                    state.direct_wake.watch(state.direct.native_handles());
                    if (sent) {
                        credit->complete(payload.size());
                        slot->session.record_datagram_route(false, *selected);
                        slot->session.count_datagram(true, payload.size(), false, 0);
                        slot->session.touched = now;
                        return NX_QUIC_OK;
                    }
                    auto* err = std::get_if<std::error_code>(&sent.error());
                    if (!err || (*err != std::errc::resource_unavailable_try_again && *err != std::errc::interrupted))
                        return NX_QUIC_DENIED;
                }
            }
            if (state.pending.size() >= 64 || state.pending_bytes + payload.size() > 256 * 1024)
                return NX_QUIC_BLOCKED;
            state.pending.push_back({target, {payload.begin(), payload.end()}, now});
            state.pending_bytes += payload.size();
            state.notify_pending();
            return NX_QUIC_OK;
        }
    };
    Peer::Peer(Server& server, Binding const& binding, TrafficLabels labels, SessionQuota::Lease quota, corosio::endpoint source,
               DriverRef driver, std::size_t& count)
        : server_(server), binding_(binding), labels_(labels), quota_(std::move(quota)), driver_(driver), unauthenticated_(count) {
        source_.port = source.port();
        source_.family = source.is_v4() ? 4 : 6;
        if (source.is_v4()) std::ranges::copy(source.address().to_v4().to_bytes(), source_.address.begin());
        else std::ranges::copy(source.address().to_v6().to_bytes(), source_.address.begin());
    }
    Peer::~Peer() {
        stop();
        if (!drained()) std::terminate();
        release_admission();
    }
    auto Peer::release_admission() noexcept -> void {
        if (std::exchange(counted_, false)) --unauthenticated_;
    }
    auto Peer::admit(std::string_view name) noexcept -> bool {
        if (!name_.empty()) return name == name_;
        if (auto* policy = server_.principal_policy()) {
            if (auto* budget = policy->find(name)) {
                principal_ = budget->acquire(PrincipalResource::connection);
                if (!principal_) return false;
            }
        }
        name_.assign(name);
        return true;
    }
    auto Peer::routes() noexcept -> Routes {
        return {
            .context = this,
            .admit = [](void* p, std::string_view name) noexcept { return static_cast<Peer*>(p)->admit(name); },
            .published = [](void* p) noexcept { static_cast<Peer*>(p)->release_admission(); },
            .open = [](void* p, Flow flow) noexcept { return static_cast<Peer*>(p)->open(flow); },
            .deliver = [](void* p, Flow flow, Destination const& dst, Bytes payload) noexcept {
                return static_cast<Peer*>(p)->deliver(flow, dst, payload);
            },
            .close = [](void* p, Flow flow) noexcept { static_cast<Peer*>(p)->close(flow); },
            .changed = [](void* p, bool dispatch) noexcept { static_cast<Peer*>(p)->driver_.notify(dispatch); },
            .stopping = [](void* p) noexcept {
                auto& peer = *static_cast<Peer*>(p);
                peer.stopping_ = true;
                peer.driver_.notify(true);
            }
        };
    }
    auto Peer::open(Flow flow) -> bool {
        if (stopping_ || name_.empty()) return false;
        if (!udp_) udp_ = std::make_unique<Datagrams>(*this);
        if (udp_->slots.contains(flow.generation)) return false;
        auto lease = quota_.try_acquire();
        if (!lease) return false;
        auto slot = std::make_unique<Datagrams::Slot>(*udp_, flow, std::move(*lease));
        if (!slot->session.admit_principal(name_, PrincipalResource::stream)) return false;
        slot->session.begin_traffic(labels_.udp, 0);
        slot->session.select_traffic_path(ConnectPath::datagrams);
        udp_->slots.emplace(flow.generation, std::move(slot));
        udp_->pending = true;
        driver_.notify(true);
        return true;
    }
    auto Peer::deliver(Flow flow, Destination const& dst, Bytes data) -> int {
        if (!udp_ || stopping_) return NX_QUIC_ERROR;
        return udp_->forward(flow, dst, data);
    }
    auto Peer::close(Flow flow) noexcept -> void {
        if (!udp_) return;
        if (auto* slot = udp_->get(flow)) {
            slot->detached = true;
            slot->stop();
            udp_->pending = true;
            driver_.notify(true);
        }
    }
    auto Peer::stop() noexcept -> void {
        stopping_ = true;
        if (!stop_.request_stop()) return;
        if (udp_) for (auto& [id, slot] : udp_->slots) slot->stop();
    }
    auto Peer::drained() const noexcept -> bool {
        return !children_ && (!udp_ || !udp_->running);
    }
    auto Peer::maintain(Clock::time_point now) noexcept -> void {
        if (!udp_ || stopping_) return;
        for (auto& [id, slot] : udp_->slots)
            if (!slot->session.closed && now - slot->session.touched >= std::chrono::minutes(5)) slot->stop();
    }
    auto Peer::complete(Handle h, bool failed) noexcept -> void {
        if (failed) (void)gateway_->reset(h);
        --children_;
        driver_.notify(true);
    }
    auto Peer::dispatch() -> void {
        if (stopping_ || gateway_->stopping()) { stop(); return; }
        if (udp_) udp_->dispatch();
        while (auto next = gateway_->claim()) {
            auto h = *next;
            ++children_;
            try {
                capy::run_async(server_.executor_context().get_executor(), stop_.get_token(),
                    [this, h]() noexcept { complete(h, false); },
                    [this, h](std::exception_ptr) noexcept { complete(h, true); })(serve(h));
            } catch (...) {
                --children_;
                gateway_->abandon(h);
                throw;
            }
        }
    }
    auto Peer::serve(Handle h) -> capy::task<> {
        auto* stream = gateway_->request(h);
        if (!stream) co_return;
        auto& context = server_.executor_context();
        if (stream->request == RequestKind::document) {
            struct Guard {
                Gateway& app;
                Handle handle;
                ~Guard() { app.abandon(handle); }
            } guard{*gateway_, h};
            auto const& doc = *stream->http->document;
            auto root = binding_.settings.document_root;
            stream->connecting = std::stop_source{};
            std::stop_callback cancel(stop_.get_token(), [&]() noexcept { stream->connecting.request_stop(); });
            auto response = doc.host.empty()
                ? document::read_file({root.data, root.size}, doc)
                : co_await document::serve_proxy(context, doc, stream->connecting.get_token());
            if (!gateway_->document(h, response.status, response.metadata, std::move(response.body)))
                (void)gateway_->reset(h);
            co_return;
        }
        TcpChannel channel(*gateway_, driver_.changed(), h);
        if (!stream->target || name_.empty()) { (void)gateway_->respond(h, NX_QUIC_ERROR); co_return; }
        auto lease = quota_.try_acquire();
        if (!lease) { (void)gateway_->respond(h, NX_QUIC_DENIED); co_return; }
        auto const& dst = *stream->target;
        net::ProxyAddress target;
        target.port = dst.port;
        target.family = dst.family == 4 ? net::ProxyAddressFamily::ipv4 : dst.family == 6 ? net::ProxyAddressFamily::ipv6 : net::ProxyAddressFamily::domain;
        target.length = dst.length;
        std::copy_n(dst.host, dst.length, target.bytes.begin());
        stream->target.reset();
        Session session(context);
        server_.attach_session(session, std::move(*lease));
        auto const& policy = session.route_snapshot ? session.route_snapshot->matcher : server_.routing_policy();
        if (!session.admit_principal(name_, PrincipalResource::stream)) {
            (void)gateway_->respond(h, NX_QUIC_DENIED);
            session.close();
            co_return;
        }
        session.datagram_source = source_;
        session.begin_traffic(labels_.tcp, target.port);
        std::stop_callback cancel(stop_.get_token(), [&]() noexcept { session.close(); });
        std::uint8_t code;
        {
            stream->connecting = std::stop_source{};
            std::stop_callback remote_cancel(stream->connecting.get_token(), [&]() noexcept { session.close(); });
            code = co_await dial_destination(session, context, policy, target, source_, session.handshake_deadline);
        }
        stream->connecting = std::stop_source{std::nostopstate};
        if (code || session.closed) {
            (void)gateway_->respond(h, NX_QUIC_ERROR);
            session.close();
            co_return;
        }
        if (!gateway_->respond(h, NX_QUIC_OK)) { session.close(); co_return; }
        session.relaying = true;
        session.touched = Clock::now();
        try {
            std::stop_callback stop(session.stop.get_token(), [&]() noexcept { channel.cancel(); });
            (void)co_await capy::when_all(stream_relay::direction(session, stream_relay::upload(session, channel)),
                stream_relay::direction(session, stream_relay::download(session, channel)));
        } catch (...) { session.close(); throw; }
        session.close();
    }
}
