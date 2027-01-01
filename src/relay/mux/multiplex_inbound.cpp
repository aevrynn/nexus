module;
#include "../../../include/nexus/protocol_multiplex.h"

module relay;
import std;
import capy;
import corosio;
import rules;
import relay.plugin;
import relay.stream_relay;
import relay.session_quota;
import net.datagram_frame;
import net.stream_datagrams;
import platform.stream_peer;
import socks5;
import uot;
import :multiplex_session;
import :stream_admission;
import :stream_datagrams;
import :mux_inbound;

namespace relay::admission {
    namespace {
        using multiplex::Channel;
        using multiplex::Connection;
        using multiplex::Time;

        struct Incoming {
            Session& parent;
            Channel& stream;
            auto read(this Incoming& self, plugin::Bytes bytes, plugin::Deadline deadline = {}) -> multiplex::Read {
                self.parent.touched = Clock::now();
                return self.stream.read(bytes, deadline);
            }
            auto send(this Incoming& self, plugin::Input bytes, plugin::Deadline deadline = {}) -> capy::task<bool> {
                self.parent.touched = Clock::now();
                return self.stream.send(bytes, deadline);
            }
            auto close_output(this Incoming& self) -> capy::task<bool> { return self.stream.close_output(); }
            auto cancel(this Incoming& self) noexcept -> void { self.stream.cancel(); }
            auto peer_closed(this Incoming const& self) noexcept -> bool {
                return self.parent.closed || self.stream.closed() ||
                    platform::stream_peer_closed(self.parent.client.native_handle());
            }
        };

        struct Children {
            Session& parent;
            corosio::io_context& context;
            rules::RouteProgram const& policy;
            Profile const& profile;
            Connection& connection;
            StreamTasks tasks{};

            auto datagrams(this Children& self, Session& child, Incoming& in, Time deadline) -> capy::task<> {
                auto const& p = *self.profile.policy.multiplex;
                if (!(p.api->capabilities & NX_DATAGRAMS) || (child.ordered_tcp && !child.ordered_tcp->udp)) {
                    (void)co_await in.stream.result(false, deadline);
                    co_return;
                }
                std::array<std::uint8_t, 4096> data;
                plugin::Input prefix;
                net::ProxyAddress target;
                auto framing = p.framing();
                if (p.multiplex->requirements & NX_MULTIPLEX_UOT) {
                    uot::RequestDecoder request;
                    while (!child.closed && !request.request()) {
                        auto n = co_await in.read(data, deadline);
                        if (!n || !*n || *n > data.size()) co_return;
                        auto input = plugin::Input(data).first(*n);
                        auto fed = request.feed(input);
                        if (fed.status != uot::Status::incomplete && fed.status != uot::Status::accepted) co_return;
                        prefix = input.subspan(fed.consumed);
                    }
                    auto cfg = request.request();
                    if (!cfg) co_return;
                    target = cfg->destination;
                    framing.connected = cfg->connected;
                }
                if (child.closed || !co_await in.stream.result(true, deadline)) co_return;
                child.begin_traffic(self.profile.udp, framing.connected ? target.port : 0);
                child.select_traffic_path(ConnectPath::datagrams);
                child.relaying = true;
                child.touched = Clock::now();
                UdpDomainResolver resolver{child, self.context};
                auto source = source_endpoint(child, child.ordered_tcp || self.policy.needs_source() ||
                                              child.dns_requirements().source);
                auto router = child.ordered_tcp ? ordered_datagram_router(child, self.context, source)
                                                : net::stream_datagrams::OrderedRouter{};
                net::stream_datagrams::Server state(child, self.context, in, self.policy, resolver,
                                                    framing, target, source, std::move(router));
                try {
                    (void)co_await net::stream_datagrams::run(state, prefix);
                } catch (...) {
                    child.close();
                    state.cancel();
                    throw;
                }
            }

            static auto watch(Session& child, Channel& stream) -> capy::task<capy::results<>> {
                if (co_await stream.wait_closed()) child.close();
                co_return capy::results<>{};
            }

            auto dial(this Children& self, Session& child, socks5::Request const& target, Incoming& in)
                -> capy::task<capy::results<std::uint8_t>> {
                std::uint8_t code = 1;
                if (child.ordered_tcp) {
                    if (co_await route_ordered_stream_tcp(child, self.context, target, &in,
                                                           &mux_in::sniff_mux_stream<Incoming>)) code = 0;
                } else code = co_await dial_destination(child, self.context, self.policy, target);
                co_return capy::results<std::uint8_t>{std::make_error_code(std::errc::operation_canceled), code};
            }

            auto serve(this Children& self, Channel stream) -> capy::task<> {
                auto& parent = self.parent;
                auto deadline = Clock::now() + std::chrono::milliseconds(self.profile.policy.multiplex->limits.open_timeout_ms);
                auto quota = parent.quota ? parent.quota->try_acquire() : std::nullopt;
                if (parent.quota && !quota) {
                    (void)co_await stream.result(false, deadline);
                    co_return;
                }
                Session child(self.context);
                child.quota = std::move(quota);
                init_multiplexed_child(child, parent, deadline);
                utility::scope_exit close{[&]() noexcept { child.close(); }};
                if (!child.admit_principal_child(parent)) {
                    (void)co_await stream.result(false, deadline);
                    co_return;
                }
                Incoming in{parent, stream};
                std::stop_callback stop(child.stop.get_token(), [&]() noexcept { in.cancel(); });
                std::stop_callback cancel(parent.stop.get_token(), [&]() noexcept { child.close(); });
                if (child.closed) co_return;
                auto address = co_await stream.target(deadline);
                if (!address || child.closed) co_return;
                if (address->network == NX_UDP) {
                    co_await self.datagrams(child, in, deadline);
                    co_return;
                }
                auto const& d = *address;
                if (d.network != NX_TCP || !d.port ||
                    !(d.family == 4 ? d.length == 4 : d.family == 6 ? d.length == 16 : !d.family && d.length))
                    co_return;
                socks5::Request target;
                target.status = socks5::Status::accepted;
                target.address_type = d.family == 4 ? 1 : d.family == 6 ? 4 : 3;
                target.address_length = d.length;
                target.port = d.port;
                std::copy_n(d.host, d.length, target.address.begin());
                child.begin_traffic(self.profile.tcp, target.port);
                auto [signal, code, watched] = co_await capy::when_all(
                    self.dial(child, target, in), watch(child, stream));
                (void)signal;
                (void)watched;
                if (child.closed || !co_await stream.result(!code, deadline) || code) co_return;
                child.relaying = true;
                child.touched = Clock::now();
                (void)co_await capy::when_all(
                    stream_relay::direction(child, stream_relay::upload(child, in)),
                    stream_relay::direction(child, stream_relay::download(child, in)));
            }

            auto accept(this Children& self) -> capy::task<capy::results<>> {
                while (!self.parent.closed) {
                    auto id = co_await self.connection.accept();
                    if (!id) break;
                    self.tasks.start(self.context, self.serve(Channel(self.connection, *id)));
                }
                self.connection.cancel();
                co_return capy::results<>{};
            }
        };
    }

    auto serve_multiplex(Session& parent, corosio::io_context& context, rules::RouteProgram const& policy,
                         Profile const& profile, plugin::StreamIo carrier, Clock::time_point deadline)
        -> capy::task<> {
        auto const& handle = *profile.policy.multiplex;
        auto const& api = *handle.multiplex;
        multiplex::State worker(api.worker(handle.configuration), api.destroy_worker);
        if (!worker) co_return;
        auto* buffers = parent.resources ? &parent.resources->direct_buffers : nullptr;
        Connection connection(handle, worker.get(), carrier, buffers);
        std::stop_callback cancel(parent.stop.get_token(), [&]() noexcept { connection.cancel(); });
        if (!co_await connection.start(deadline) || parent.closed) co_return;
        auto user = connection.principal();
        if (user >= profile.names.size() || !parent.admit_principal(profile.names[user])) co_return;
        parent.relaying = true;
        parent.touched = Clock::now();
        Children children{parent, context, policy, profile, connection};
        std::exception_ptr error;
        try {
            (void)co_await capy::when_all(connection.run(), children.accept());
        } catch (...) {
            error = std::current_exception();
        }
        connection.cancel();
        parent.close();
        if (children.tasks.active()) co_await children.tasks.drain();
        if (error) std::rethrow_exception(error);
    }
}
