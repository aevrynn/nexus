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
import grpc.session;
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
        using ByteError = tls::detail::ByteStreamError;
        using Deadline = http_stream::H2Deadline;

        class Rpc {
            http_stream::H2ServerStreamIo<GrpcLower> wire_;
            transport_detail::GrpcSettings const& config_;
            nx_http_record record_{};
            std::size_t payload_read_ = 0;
            Deadline peer_deadline_;
            capy::async_mutex writer_;
            bool reading_ = false;

            struct Operation {
                Rpc& rpc;
                bool done = false;
                ~Operation() { if (!done) rpc.cancel(); }
            };

            auto limit(Deadline requested) const noexcept -> Deadline {
                if (!peer_deadline_) return requested;
                if (!requested) return peer_deadline_;
                return std::min(*requested, *peer_deadline_);
            }

            template<unsigned Kind>
            auto fields(std::span<http2::FieldView, NX_HTTP_TUNNEL_FIELDS> output) const noexcept {
                std::array<nx_http_field, NX_HTTP_TUNNEL_FIELDS> scratch;
                auto metadata = config_.request.outgoing(Kind, scratch, "0");
                std::ranges::transform(metadata, output.begin(), [](auto field) {
                    return http2::FieldView{{field.name.data, field.name.size}, {field.value.data, field.value.size}};
                });
                return output.first(metadata.size());
            }

            auto pull(std::span<std::uint8_t> output)
                -> std::expected<std::optional<std::size_t>, ByteError> {
                for (;;) {
                    auto input = wire_.peek();
                    if (!input) return std::unexpected(ByteError::protocol);
                    if (!record_.wire_bytes && !input->empty()) {
                        auto status = config_.request.record()->inspect(input->first.data(), input->first.size(),
                            input->second.data(), input->second.size(), config_.limits.message_bytes,
                            config_.limits.hunk_bytes, &record_);
                        if (status == NX_HTTP_RECORD_INCOMPLETE) {
                            auto state = wire_.inspect();
                            if (!state || state->remote_end) return std::unexpected(ByteError::protocol);
                            return std::nullopt;
                        }
                        if (status != NX_HTTP_RECORD_READY || !record_.wire_bytes || record_.wire_bytes > input->size() ||
                            record_.payload_offset > record_.wire_bytes ||
                            record_.payload_bytes > record_.wire_bytes - record_.payload_offset ||
                            record_.payload_bytes > config_.limits.hunk_bytes)
                            return std::unexpected(ByteError::protocol);
                    }
                    if (!record_.wire_bytes) {
                        auto state = wire_.inspect();
                        if (!state) return std::unexpected(ByteError::protocol);
                        return state->remote_end ? std::optional<std::size_t>{0} : std::nullopt;
                    }
                    auto count = std::min(output.size(), record_.payload_bytes - payload_read_);
                    auto offset = record_.payload_offset + payload_read_;
                    if (count) {
                        auto first = std::min(count, input->first.size() - std::min(offset, input->first.size()));
                        if (first) std::memcpy(output.data(), input->first.data() + offset, first);
                        if (first != count)
                            std::memcpy(output.data() + first, input->second.data() + (offset + first - input->first.size()),
                                        count - first);
                    }
                    payload_read_ += count;
                    if (payload_read_ == record_.payload_bytes) {
                        if (!wire_.consume(record_.wire_bytes)) return std::unexpected(ByteError::protocol);
                        record_ = {};
                        payload_read_ = 0;
                    }
                    if (count) return count;
                }
            }

        public:
            Rpc(Driver& driver, http2::StreamTicket ticket, transport_detail::GrpcSettings const& config) noexcept
                : wire_(driver, ticket), config_(config) {}

            auto start() -> bool {
                auto state = wire_.inspect();
                if (!state || state->headers.empty() || state->headers.size() > 100) return false;
                std::array<nx_http_field, 100> incoming;
                std::ranges::transform(state->headers, incoming.begin(), [](auto const& field) {
                    return nx_http_field{grpc::text(field.name), grpc::text(field.value)};
                });
                std::int64_t timeout = -1;
                auto const& request = config_.request;
                if (request.tunnel()->request(request.context(), incoming.data(), state->headers.size(), &timeout))
                    return false;
                if (timeout >= 0) {
                    auto now = Clock::now();
                    peer_deadline_ = now + std::min(Clock::time_point::max() - now,
                        std::chrono::duration_cast<Clock::duration>(std::chrono::nanoseconds(timeout)));
                }
                std::array<http2::FieldView, NX_HTTP_TUNNEL_FIELDS> output;
                return wire_.respond(fields<NX_HTTP_TUNNEL_RESPONSE>(output), false);
            }

            auto read(std::span<std::uint8_t> out, Clock::time_point deadline, bool preserve)
                -> capy::task<std::expected<std::size_t, ByteError>> {
                if (reading_) co_return std::unexpected(ByteError::state);
                if (out.empty()) co_return std::size_t{0};
                Operation guard{*this};
                reading_ = true;
                struct Read { bool& active; ~Read() { active = false; } } reading{reading_};
                auto until = *limit(deadline);
                while (Clock::now() < until) {
                    auto value = pull(out);
                    if (!value) co_return std::unexpected(value.error());
                    if (*value) {
                        guard.done = true;
                        co_return **value;
                    }
                    if (!co_await wire_.wait(until)) break;
                }
                if (Clock::now() < until) co_return std::unexpected(ByteError::io);
                if (preserve && (!peer_deadline_ || (deadline < *peer_deadline_ && Clock::now() < *peer_deadline_)))
                    guard.done = true;
                co_return std::unexpected(ByteError::timeout);
            }

            auto send(std::span<std::uint8_t const> input, Clock::time_point deadline) -> capy::task<bool> {
                Operation guard{*this};
                auto until = *limit(deadline);
                auto [error, lock] = co_await corosio::timeout(writer_.scoped_lock(), until);
                if (error || Clock::now() >= until) co_return false;
                auto max_payload = grpc::detail::max_payload_for(grpc::detail::MessageLimits(config_.limits));
                if (!max_payload) co_return input.empty();
                std::array<std::uint8_t, NX_HTTP_RECORD_PREFIX_CAPACITY> prefix;
                while (!input.empty()) {
                    auto payload = input.first(std::min(input.size(), max_payload));
                    std::size_t written = 0;
                    if (config_.request.record()->prefix(payload.size(), config_.limits.hunk_bytes,
                            prefix.data(), &written) != NX_HTTP_RECORD_READY || !written || written > prefix.size())
                        co_return false;
                    if (!co_await wire_.send_borrowed({std::span(prefix).first(written), false, payload}, until))
                        co_return false;
                    input = input.subspan(payload.size());
                }
                guard.done = true;
                co_return true;
            }

            auto close_output(Clock::time_point deadline) -> capy::task<bool> {
                Operation guard{*this};
                auto until = *limit(deadline);
                auto [error, lock] = co_await corosio::timeout(writer_.scoped_lock(), until);
                if (error || Clock::now() >= until) co_return false;
                std::array<http2::FieldView, NX_HTTP_TUNNEL_FIELDS> output;
                if (!wire_.finish(fields<NX_HTTP_TUNNEL_TRAILERS>(output))) co_return false;
                guard.done = co_await wire_.wait_sent(until);
                co_return guard.done;
            }

            auto cancel() noexcept -> void { wire_.cancel(); }
        };

        auto h2_limits(grpc::Limits const& config) noexcept -> http2::ClientLimits {
            http2::ClientLimits limits;
            limits.stream_window = config.input_window;
            limits.library_bytes = config.library_bytes;
            limits.max_body_chunk = config.output_bytes;
            limits.max_concurrent_streams = config.max_concurrent_streams;
            limits.idle_timeout_ms = config.idle_timeout_ms;
            limits.ping_timeout_ms = config.ping_timeout_ms;
            limits.permit_without_stream = config.permit_without_stream;
            auto slots = config.max_concurrent_streams ? config.max_concurrent_streams : std::uint32_t{0x7fffffff};
            auto per_stream = std::max<std::size_t>(65535, config.input_window) + limits.header_bytes * 4;
            auto ceiling = std::numeric_limits<std::size_t>::max();
            auto overhead = std::min(ceiling - limits.library_bytes, limits.max_body_chunk) + limits.library_bytes;
            limits.shared_bytes = overhead + std::min<std::size_t>(slots, (ceiling - overhead) / per_stream) * per_stream;
            return limits;
        }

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
        auto proto = http2::ServerStreams::create(h2_limits(profile.grpc->limits));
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
