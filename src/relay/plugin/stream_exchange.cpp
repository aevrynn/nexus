module;
#include "../../../include/nexus/protocol_secure_stream.h"
module relay;
import std;
import capy;
import corosio;
import net.socket_stream;
import platform.socket_options;
import relay.plugin;
import relay.stream_relay;
import :internal_decls;
import :session_internal;

namespace relay {
    namespace {
        using RawStream = net::SocketByteStream<io::tcp_socket>;
        using Input = plugin::Input;

        auto dial_exchange_peer(Session& session, io::io_context& context, io::tcp_socket& socket,
                                nx_exchange_peer const& peer, Clock::time_point deadline,
                                decltype(nx_exchange_v1::allow) allow = nullptr, void const* state = nullptr)
            -> capy::task<bool> {
            if (!peer.length || peer.length > sizeof(peer.host) || !peer.port ||
                std::memchr(peer.host, 0, peer.length)) co_return false;
            DnsSlot slot;
            auto addresses = co_await resolve_local_owned(
                session, context, slot, std::string(peer.host, peer.length), peer.port, deadline);
            if (!addresses || addresses->empty() || session.closed) co_return false;
            auto permitted = [=](std::error_code const&, io::endpoint const& address) noexcept {
                if (!address.port() || address.address().is_unspecified()) return false;
                if (!allow) return true;
                nx_ip_address candidate{};
                if (address.address().is_v4()) {
                    candidate.family = 4;
                    std::ranges::copy(address.address().to_v4().to_bytes(), candidate.bytes);
                } else {
                    candidate.family = 6;
                    std::ranges::copy(address.address().to_v6().to_bytes(), candidate.bytes);
                }
                return allow(state, &candidate) == 1;
            };
            auto [error, connected] = co_await io::timeout(io::connect(socket, std::move(*addresses), permitted), deadline);
            (void)connected;
            if (error || session.closed) co_return false;
            platform::tune_tcp_low_latency(socket.native_handle());
            co_return true;
        }

        // The intermediate peer can request another client flight while a
        // server read is outstanding. Keep both directions live until the
        // client requests handoff, then cancel and drain the backend only.
        struct Exchange {
            nx_exchange_v1 const& api;
            void* state;
            RawStream& client;
            RawStream& backend;
            Clock::time_point deadline;
            bool failed = false, complete = false;

            auto fail(this Exchange& self) noexcept -> void {
                if (self.complete || std::exchange(self.failed, true)) return;
                self.backend.cancel();
                self.client.cancel();
            }

            auto pump(this Exchange& self, std::uint32_t sender, Input remaining = {})
                -> capy::task<capy::results<>> {
                auto from_client = sender == NX_EXCHANGE_CLIENT;
                auto& source = from_client ? self.client : self.backend;
                auto& destination = from_client ? self.backend : self.client;
                std::array<std::uint8_t, 16640> input;
                while (!self.failed && !self.complete) {
                    if (remaining.empty()) {
                        auto n = co_await source.read(input, self.deadline);
                        if (self.complete || self.failed) break;
                        if (!n || *n > input.size()) {
                            self.fail();
                            break;
                        }
                        remaining = Input(input).first(*n);
                    }
                    nx_exchange_frame frame{};
                    std::size_t used = 0;
                    auto rc = self.api.transfer(self.state, sender, remaining.data(), remaining.size(), &used, &frame);
                    if (rc == NX_WAIT && !from_client && remaining.empty()) break;
                    if (rc == NX_FINISH && from_client && used == remaining.size() && !remaining.empty()) {
                        self.complete = true;
                        self.backend.cancel();
                        break;
                    }
                    if (rc != NX_READY || !used || used > remaining.size() ||
                        (frame.size && !frame.data) || frame.size > PTRDIFF_MAX) {
                        self.fail();
                        break;
                    }
                    remaining = remaining.subspan(used);
                    if (frame.size && !(co_await destination.send({frame.data, frame.size}, self.deadline))) {
                        // Handoff cancels a backend read. A failed client
                        // write still invalidates the original carrier.
                        if (self.complete && !from_client) self.failed = true;
                        else self.fail();
                        break;
                    }
                }
                co_return capy::results<>{};
            }
        };
    }

    auto serve_exchange(Session& session, io::io_context& context, plugin::Profile const& profile)
        -> capy::task<> {
        struct Finish {
            Session& session;
            ~Finish() {
                if (!session.closed) session.close();
                session.done = true;
            }
        } finish{session};
        auto const& api = *profile.exchange;
        auto deadline = session.started + std::chrono::milliseconds(api.inbound_timeout_ms);
        RawStream client(session.client);
        plugin::Stream stream(profile, client);
        std::unique_ptr<void, decltype(profile.api->close)> state{
            profile.api->open(profile.configuration), profile.api->close};
        if (!state) co_return;
        auto prefix = std::make_unique_for_overwrite<std::uint8_t[]>(profile.handshake_capacity);
        std::size_t size = 0;
        nx_exchange_plan plan{};
        int op = NX_READ_PREFIX;
        while (op == NX_READ_PREFIX && size < profile.handshake_capacity && !session.closed) {
            auto space = std::span(prefix.get(), profile.handshake_capacity).subspan(size);
            auto count = co_await client.read(space, deadline);
            if (!count || !*count || *count > space.size()) co_return;
            size += *count;
            op = api.probe(state.get(), prefix.get(), size, &plan);
        }
        if (session.closed || (op != NX_EXCHANGE_RELAY && op != NX_EXCHANGE_HANDOFF)) co_return;
        auto backend_deadline = plan.dial_timeout_ms
            ? std::min(deadline, Clock::now() + std::chrono::milliseconds(plan.dial_timeout_ms)) : deadline;
        Input buffered(prefix.get(), size);
        if (op == NX_EXCHANGE_RELAY) {
            if (!(co_await dial_exchange_peer(session, context, session.target, plan.backend,
                                               backend_deadline, api.allow, state.get()))) co_return;
            RawStream backend(session.target);
            if (!(co_await backend.send(buffered, deadline))) co_return;
            prefix.reset();
            state.reset();
            session.relaying = true;
            session.touched = Clock::now();
            co_await session_detail::relay_pair(session);
            co_return;
        }

        if (plan.prefix > size) co_return;
        auto* active = state.release();
        stream.adopt_exchange(active);
        auto user = stream.principal();
        if (!user || (!user->empty() && !session.admit_principal(*user))) co_return;
        {
            io::tcp_socket socket(context);
            std::stop_callback stop(session.stop.get_token(), [&]() noexcept { socket.close(); });
            if (session.closed || !(co_await dial_exchange_peer(session, context, socket, plan.backend,
                                                               backend_deadline, api.allow, active))) co_return;
            RawStream backend(socket);
            if (!(co_await backend.send(buffered.first(plan.prefix), deadline))) co_return;
            Exchange exchange{api, active, client, backend, deadline};
            (void)co_await capy::when_all(exchange.pump(NX_EXCHANGE_SERVER),
                                         exchange.pump(NX_EXCHANGE_CLIENT, buffered.subspan(plan.prefix)));
            if (!exchange.complete || exchange.failed || session.closed || Clock::now() >= deadline) co_return;
        }
        prefix.reset();
        session.begin_traffic(TrafficProtocol::plugin, plan.target.port);
        if (!(co_await dial_exchange_peer(session, context, session.target, plan.target, deadline))) co_return;
        session.select_traffic_path(ConnectPath::direct);
        session.relaying = true;
        session.touched = Clock::now();
        (void)co_await capy::when_all(
            stream_relay::direction(session, stream_relay::upload(session, stream)),
            stream_relay::direction(session, stream_relay::download(session, stream)));
    }
}
