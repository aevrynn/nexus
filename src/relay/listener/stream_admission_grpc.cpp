module;
#include "../../../include/nexus/protocol_http_record.h"
module relay;
import std;
import net.unified_stream;
import relay.session_quota;
import capy;
import corosio;
import rules;
import http2.client_types;
import http2.server_streams;
import grpc.headers;
import :http_record_io;
import tls.byte_stream;
import tls.corosio_application;
import relay.plugin;
import :http_h2_stream_io;
import :transport_helpers;
import :stream_admission;

namespace relay::admission {
    namespace {
        using GrpcLower = tls::detail::ByteStream<net::UnifiedStreamSocket>;
        using Driver = http_stream::H2ServerDriver<GrpcLower>;
        using Deadline = http_stream::H2Deadline;

        class Rpc {
            http_stream::H2ServerStreamIo<GrpcLower> wire_;
            transport_detail::GrpcSettings const& config_;
            Deadline peer_deadline_;
            http_record::Stream<Rpc> records_;

            auto limit(Clock::time_point requested) const noexcept -> Clock::time_point {
                return peer_deadline_ ? std::min(requested, *peer_deadline_) : requested;
            }

            auto fields(unsigned kind, std::span<http2::FieldView, NX_HTTP_TUNNEL_FIELDS> output) const noexcept {
                return http_record::fields(*config_.request.tunnel(), config_.request.context(), kind, output, grpc::text("0"));
            }

        public:
            Rpc(Driver& driver, http2::StreamTicket ticket, transport_detail::GrpcSettings const& config) noexcept
                : wire_(driver, ticket), config_(config),
                  records_(*this, *config.request.record(), transport_detail::grpc_record_limits(config.limits)) {}

            auto start() -> bool {
                auto state = wire_.inspect();
                if (!state || state->headers.empty() || state->headers.size() > 100) return false;
                std::array<nx_http_field, 100> incoming;
                auto fields_in = http_record::wire_fields(state->headers, incoming);
                std::int64_t timeout = -1;
                auto const& request = config_.request;
                if (request.tunnel()->request(request.context(), fields_in.data(), fields_in.size(), &timeout))
                    return false;
                if (timeout >= 0) {
                    auto now = Clock::now();
                    peer_deadline_ = now + std::min(Clock::time_point::max() - now,
                        std::chrono::duration_cast<Clock::duration>(std::chrono::nanoseconds(timeout)));
                }
                std::array<http2::FieldView, NX_HTTP_TUNNEL_FIELDS> output;
                return wire_.respond(fields(NX_HTTP_TUNNEL_RESPONSE, output), false);
            }

            auto peek() noexcept { return wire_.peek(); }
            auto consume(std::size_t bytes) noexcept { return wire_.consume(bytes); }
            auto wait(Clock::time_point until) { return wire_.wait(until); }
            auto failed() noexcept -> bool {
                auto state = wire_.inspect();
                return !state || state->failure.has_value();
            }
            auto remote_end() noexcept -> std::optional<bool> {
                auto state = wire_.inspect();
                if (!state || state->failure) return std::nullopt;
                return state->remote_end;
            }
            auto read(std::span<std::uint8_t> out, Clock::time_point deadline, bool preserve) {
                return records_.read(out, limit(deadline), preserve && (!peer_deadline_ || deadline < *peer_deadline_));
            }
            auto send(std::span<std::uint8_t const> input, Clock::time_point deadline) {
                return records_.send(input, limit(deadline));
            }
            auto send_borrowed(http2::BodyView body, Clock::time_point until) {
                return wire_.send_borrowed(body, until, true);
            }
            auto close_output(Clock::time_point deadline) { return records_.close_output(limit(deadline)); }
            auto close_record_output(Clock::time_point until) -> capy::task<bool> {
                std::array<http2::FieldView, NX_HTTP_TUNNEL_FIELDS> output;
                if (!wire_.finish(fields(NX_HTTP_TUNNEL_TRAILERS, output))) co_return false;
                co_return co_await wire_.wait_sent(until);
            }

            auto cancel() noexcept -> void { wire_.cancel(); }
        };

        struct GrpcSlots { bool primary = true; };

        auto serve_rpc(Session& session, corosio::io_context& context, rules::RouteProgram const& policy,
            Profile const& profile, Driver& driver, http2::StreamTicket ticket, GrpcSlots& slots)
            -> capy::task<> {
            Rpc rpc(driver, ticket, *profile.grpc);
            if (!rpc.start()) co_return;
            try {
                struct Primary { GrpcSlots& s; bool borrowed = false; ~Primary() { if (borrowed) s.primary = true; } } primary{slots};
                std::optional<SessionQuota::Lease> lease;
                if (session.quota) {
                    if (slots.primary && !profile.policy.multiplex) { slots.primary = false; primary.borrowed = true; }
                    else { lease = session.quota->try_acquire(); if (!lease) { rpc.cancel(); co_return; } }
                }
                transport_detail::GrpcByteStream<Rpc> adapted{rpc, &session};
                Session child(context);
                child.quota = std::move(lease);
                init_multiplexed_child(child, session, Clock::now() + std::chrono::seconds(10));
                if (!child.admit_principal_child(session)) { rpc.cancel(); co_return; }
                struct Close { Session& child; ~Close() { child.close(); } } close{child};
                std::stop_callback sc(session.stop.get_token(), [&]() noexcept { child.close(); rpc.cancel(); });
                std::stop_callback sc_child(child.stop.get_token(), [&]() noexcept { rpc.cancel(); });
                if (profile.policy.multiplex) {
                    co_await serve_multiplex(child, context, policy, profile, plugin::StreamIo(adapted),
                                             child.handshake_deadline);
                    co_return;
                }
                if (profile.policy.filter) {
                    co_await serve_filter(child, context, policy, profile, plugin::StreamIo(adapted), child.handshake_deadline);
                    co_return;
                }
                Incoming in(adapted, profile);
                auto accepted = co_await in.read_request(child.handshake_deadline);
                if (!accepted || child.closed) co_return;
                co_await serve_stream(child, context, policy, profile, in, child.handshake_deadline, *accepted);
            } catch (...) {
                rpc.cancel();
            }
        }
    }

    auto serve_grpc(Session& session, corosio::io_context& context, rules::RouteProgram const& policy,
        Profile const& profile, tls::detail::ApplicationConnection<net::UnifiedStreamSocket>& connection)
        -> capy::task<> {
        GrpcLower lower(connection);
        auto proto = http2::ServerStreams::create(transport_detail::grpc_h2_limits(profile.grpc->limits));
        if (!proto) co_return;
        Driver driver(lower, std::move(*proto));
        std::stop_callback stop_parent(session.stop.get_token(), [&]() noexcept { driver.cancel(); });
        if (session.closed) co_return;
        session.relaying = true;
        session.touched = Clock::now();
        GrpcSlots slots;
        StreamTasks tasks;
        auto run = [&]() -> capy::task<capy::results<>> {
            struct Close { Session& parent; ~Close() { parent.close(); } } close{session};
            co_return co_await driver.run();
        };
        auto accept = [&]() -> capy::task<capy::results<>> {
            while (!session.closed) {
                auto ticket = driver.protocol().accept();
                if (!ticket) {
                    if (!co_await driver.wait_change()) break;
                    continue;
                }
                try {
                    tasks.start(context, serve_rpc(session, context, policy, profile, driver, *ticket, slots));
                } catch (...) {
                    driver.protocol().release(*ticket, true);
                    driver.wake();
                }
            }
            co_return capy::results<>{};
        };
        try { (void)co_await capy::when_all(run(), accept()); }
        catch (...) { driver.cancel(); }
        session.close();
        driver.cancel();
        if (tasks.active()) co_await tasks.drain();
    }
}
