module;
#include "../../../../include/nexus/protocol_http_record.h"
module grpc.multiplex;
import std;
import grpc.session;
import grpc.headers;
import http2.session_core;
import nghttp2;

namespace grpc {
    namespace detail {
        auto MultiplexPolicy::cleanup() noexcept -> void {
            slots.clear();
            free_slots.clear();
            id_to_slot.clear();
            ready_accept.clear();
            pending_reclaim.clear();
            live_slots = 0;
            open_streams = 0;
        }

        auto MultiplexPolicy::add(std::int32_t id, RequestProfile const* request) noexcept -> std::optional<RpcTicket> {
            std::uint32_t idx = 0;
            bool appended = false;
            while (!free_slots.empty()) {
                auto candidate = free_slots.front();
                free_slots.pop_front();
                if (candidate < slots.size() && !slots[candidate].stream &&
                    slots[candidate].generation != std::numeric_limits<std::uint32_t>::max()) {
                    idx = candidate;
                    goto acquired;
                }
            }
            if (slots.size() >= std::numeric_limits<std::uint32_t>::max() ||
                base_generation == std::numeric_limits<std::uint32_t>::max())
                return {};
            try {
                slots.emplace_back();
            } catch (...) {
                return {};
            }
            idx = static_cast<std::uint32_t>(slots.size() - 1);
            slots[idx].generation = base_generation;
            appended = true;
        acquired:
            auto& slot = slots[idx];
            try {
                slot.stream.emplace(role, request ? *request : profile, response_policy, limits);
                if (id != 0) {
                    id_to_slot.emplace(id, idx);
                    slot.stream->stream_ = id;
                }
            } catch (...) {
                slot.stream.reset();
                if (appended) slots.pop_back();
                else { try { free_slots.push_front(idx); } catch (...) {} }
                return {};
            }
            slot.flags = 0;
            slot.deadline.reset();
            ++slot.generation;
            max_generation = std::max(max_generation, slot.generation);
            ++live_slots;
            ++open_streams;
            return RpcTicket{idx, slot.generation, id};
        }

        auto MultiplexPolicy::erase_slot(std::uint32_t idx) noexcept -> void {
            if (idx >= slots.size()) return;
            auto& slot = slots[idx];
            if (!slot.stream) return;
            if (slot.stream->stream_ != 0) id_to_slot.erase(slot.stream->stream_);
            if (!slot.stream->closed_ && open_streams > 0) --open_streams;
            slot.stream.reset();
            slot.flags = 0;
            slot.deadline.reset();
            if (live_slots > 0) --live_slots;
            if (live_slots == 0 && slots.size() > kShrinkThreshold &&
                max_generation < std::numeric_limits<std::uint32_t>::max() - 1) {
                base_generation = max_generation;
                std::deque<Slot>{}.swap(slots);
                free_slots.clear();
                ready_accept.clear();
                pending_reclaim.clear();
                if (id_to_slot.capacity() > 128) decltype(id_to_slot){}.swap(id_to_slot);
                return;
            }
            if (slot.generation != std::numeric_limits<std::uint32_t>::max()) {
                try { free_slots.push_back(idx); } catch (...) {}
            }
        }

        auto MultiplexPolicy::queue_reclaim(std::uint32_t idx) noexcept -> void {
            auto& slot = slots[idx];
            if (!slot.stream || (slot.flags & kReclaimQueued)) return;
            slot.flags |= kReclaim | kReclaimQueued;
            try {
                pending_reclaim.push_back(RpcTicket{idx, slot.generation, slot.stream->stream_});
            } catch (...) {
                slot.flags &= static_cast<std::uint8_t>(~kReclaimQueued);
            }
        }
    }

    auto MultiplexSession::settings(Limits limits) noexcept -> http2::detail::CoreLimits {
        constexpr std::uint32_t kMaxH2Streams = static_cast<std::uint32_t>(std::numeric_limits<std::int32_t>::max());
        constexpr std::size_t kConnWindowCap = 32u * 1024u * 1024u;
        std::uint32_t const advertised = limits.max_concurrent_streams == 0
            ? kMaxH2Streams
            : std::min(limits.max_concurrent_streams, kMaxH2Streams);
        std::size_t const win_mult = limits.max_concurrent_streams == 0
            ? 32u
            : std::clamp<std::size_t>(limits.max_concurrent_streams, 1u, 32u);
        std::size_t const scaled = limits.input_window <= kConnWindowCap / win_mult
            ? limits.input_window * win_mult
            : kConnWindowCap;
        std::size_t const conn_window = std::min(
            std::max(limits.input_window, scaled),
            std::size_t(std::numeric_limits<std::int32_t>::max()));
        return {conn_window, limits.input_window, 100, 8192, advertised, 4096, 4096, 64};
    }

    MultiplexSession::MultiplexSession(Role role, RequestProfile const& profile, ResponsePolicy policy, Limits limits)
        : core_(settings(limits), http2::detail::LocalAccounting(limits.library_bytes), role, profile, policy, limits) {}

    auto MultiplexSession::abort_failed() noexcept -> void {
        if (!core_.failure()) return;
        core_.abort_native();
        for (auto& slot : state().slots) {
            if (slot.stream) {
                slot.stream->closed_ = true;
                if (!slot.stream->failure_) slot.stream->failure_ = core_.failure();
            }
        }
        state().open_streams = 0;
    }

    auto MultiplexSession::reclaim() noexcept -> void {
        auto& list = state().pending_reclaim;
        if (list.empty()) return;
        std::size_t keep = 0;
        for (std::size_t i = 0; i < list.size(); ++i) {
            auto t = list[i];
            auto idx = state().ticket_slot(t);
            if (!idx) continue;
            auto& slot = state().slots[*idx];
            if (!(slot.flags & Policy::kReclaim)) continue;
            if (!slot.stream->closed_ && !core_.failure()) {
                list[keep++] = t;
                continue;
            }
            (void)release(t);
            if (list.empty()) return;
        }
        list.resize(keep);
    }

    auto MultiplexSession::stream(RpcTicket ticket) noexcept -> std::expected<detail::GrpcPolicy*, Failure> {
        if (!core_.usable()) return std::unexpected(core_.failure().value_or(Failure{Error::state}));
        auto* value = state().ticket(ticket);
        if (!value) return std::unexpected(Failure{Error::state});
        if (value->failure_) return std::unexpected(*value->failure_);
        return value;
    }

    auto MultiplexSession::create(Role role, RequestProfile const& profile, ResponsePolicy policy, Limits limits)
        -> std::expected<std::unique_ptr<MultiplexSession>, Failure> {
        if (!detail::valid_limits(limits)) return std::unexpected(Failure{Error::limit});
        std::unique_ptr<MultiplexSession> self;
        try { self.reset(new MultiplexSession(role, profile, policy, limits)); }
        catch (...) { return std::unexpected(Failure{Error::allocation}); }
        auto started = self->core_.start(
            role == Role::client ? http2::detail::Role::client : http2::detail::Role::server, settings(limits));
        if (!started) return std::unexpected(started.error());
        return self;
    }

    auto MultiplexSession::accepting() const noexcept -> bool {
        return core_.usable() && core_.native() && state().role == Role::client && !state().draining && !state().peer_last &&
            h2::nghttp2_session_check_request_allowed(core_.native()) != 0;
    }

    auto MultiplexSession::available() const noexcept -> bool {
        if (!accepting() || state().at_local_limit()) return false;
        return state().open_streams <
            h2::nghttp2_session_get_remote_settings(core_.native(), h2::NGHTTP2_SETTINGS_MAX_CONCURRENT_STREAMS);
    }

    auto MultiplexSession::receive(std::span<std::uint8_t const> bytes) noexcept -> std::expected<std::size_t, Failure> {
        auto result = core_.receive(bytes);
        abort_failed();
        reclaim();
        return result;
    }

    auto MultiplexSession::output(std::span<std::uint8_t> bytes) noexcept -> std::expected<std::size_t, Failure> {
        auto result = core_.output(bytes);
        if (result && *result) {
            state().output_final = state().frame_complete && !core_.fragment_pending();
            for (auto id : state().pending_output_streams) {
                if (auto idx = state().find_slot(id))
                    state().slots[*idx].flags |= Policy::kOutputPending;
            }
            if (auto idx = state().find_slot(state().output_stream))
                state().slots[*idx].flags |= Policy::kOutputPending;
        }
        abort_failed();
        reclaim();
        return result;
    }

    auto MultiplexSession::written() noexcept -> void {
        if (!state().output_final) return;
        for (auto id : state().pending_output_streams) {
            if (auto idx = state().find_slot(id))
                state().slots[*idx].flags &= static_cast<std::uint8_t>(~Policy::kOutputPending);
        }
        state().pending_output_streams.clear();
        if (auto idx = state().find_slot(state().output_stream))
            state().slots[*idx].flags &= static_cast<std::uint8_t>(~Policy::kOutputPending);
    }

    auto MultiplexSession::open(RequestProfile const& request) noexcept -> std::expected<RpcTicket, Failure> {
        if (!core_.usable() || state().role != Role::client) return std::unexpected(Failure{Error::state});
        if (state().draining || state().peer_last || !core_.native() || !h2::nghttp2_session_check_request_allowed(core_.native()))
            return std::unexpected(Failure{Error::goaway});
        if (state().open_streams >= h2::nghttp2_session_get_remote_settings(core_.native(), h2::NGHTTP2_SETTINGS_MAX_CONCURRENT_STREAMS))
            return std::unexpected(Failure{Error::limit});
        if (state().at_local_limit()) return std::unexpected(Failure{Error::limit});
        bool const was_empty = state().open_streams == 0;
        auto added = state().add(0, &request);
        if (!added) return std::unexpected(Failure{Error::allocation});
        std::array<nx_http_field, NX_HTTP_TUNNEL_FIELDS> fields;
        auto outgoing = request.outgoing(NX_HTTP_TUNNEL_REQUEST, fields);
        if (outgoing.empty()) {
            state().erase_slot(added->slot);
            return std::unexpected(Failure{Error::headers});
        }
        std::array<h2::nghttp2_nv, NX_HTTP_TUNNEL_FIELDS> wire;
        std::ranges::transform(outgoing, wire.begin(), detail::GrpcPolicy::nv);
        auto source = core_.provider();
        auto id = h2::nghttp2_submit_request2(core_.native(), nullptr, wire.data(), outgoing.size(), &source, nullptr);
        if (id < 0) {
            state().erase_slot(added->slot);
            if (h2::nghttp2_is_fatal(id)) { state().core_fail(http2::detail::CoreError::http2, id); abort_failed(); }
            else if (!h2::nghttp2_session_check_request_allowed(core_.native())) state().draining = true;
            return std::unexpected(Failure{Error::http2, id});
        }
        try {
            state().bind_id(added->slot, id);
        } catch (...) {
            (void)h2::nghttp2_submit_rst_stream(core_.native(), 0, id, h2::NGHTTP2_CANCEL);
            state().erase_slot(added->slot);
            return std::unexpected(Failure{Error::allocation});
        }
        added->id = id;
        state().keepalive.on_stream_opened(was_empty);
        return *added;
    }

    auto MultiplexSession::accept() noexcept -> std::optional<RpcTicket> {
        if (!core_.usable() || state().role != Role::server) return {};
        while (!state().ready_accept.empty()) {
            auto ticket = state().ready_accept.front();
            state().ready_accept.pop_front();
            auto idx = state().ticket_slot(ticket);
            if (!idx) continue;
            auto& slot = state().slots[*idx];
            if (slot.stream && slot.stream->ready_ && !slot.stream->failure_ &&
                !(slot.flags & (Policy::kAccepted | Policy::kReclaim))) {
                slot.flags |= Policy::kAccepted;
                return ticket;
            }
        }
        return {};
    }

    auto MultiplexSession::queue(RpcTicket ticket, std::span<std::uint8_t const> bytes) noexcept -> std::expected<bool, Failure> {
        auto value = stream(ticket); if (!value) return std::unexpected(value.error());
        return (*value)->queue(core_, bytes);
    }

    auto MultiplexSession::close_output(RpcTicket ticket, std::uint32_t status) noexcept -> std::expected<void, Failure> {
        auto value = stream(ticket); if (!value) return std::unexpected(value.error());
        return (*value)->close_output(core_, status);
    }

    auto MultiplexSession::pull(RpcTicket ticket, std::span<std::uint8_t> bytes) noexcept -> std::expected<Pull, Failure> {
        auto value = stream(ticket); if (!value) return std::unexpected(value.error());
        auto result = (*value)->pull(core_, bytes);
        if (!result) (void)state().reject(core_, **value, result.error());
        return result;
    }

    auto MultiplexSession::reset(RpcTicket ticket, Failure reason) noexcept -> std::expected<void, Failure> {
        auto* value = state().ticket(ticket);
        if (!value || !core_.usable()) return std::unexpected(Failure{Error::state});
        if (state().reject(core_, *value, reason)) return std::unexpected(*core_.failure());
        return {};
    }

    auto MultiplexSession::release(RpcTicket ticket) noexcept -> std::expected<bool, Failure> {
        auto idx = state().ticket_slot(ticket);
        if (!idx || core_.active()) return std::unexpected(Failure{Error::state});
        auto& slot = state().slots[*idx];
        if (!slot.stream->closed_ && !core_.failure()) {
            auto result = reset(ticket);
            if (!result) return std::unexpected(result.error());
            return false;
        }
        if (slot.stream->uncredited_ && core_.native()) {
            auto rc = h2::nghttp2_session_consume_connection(core_.native(), slot.stream->uncredited_);
            if (rc) return std::unexpected(Failure{Error::http2, rc});
        }
        state().erase_slot(*idx);
        return true;
    }

    auto MultiplexSession::return_ticket(RpcTicket ticket) noexcept -> void {
        auto idx = state().ticket_slot(ticket);
        if (!idx || core_.active()) return;
        auto& slot = state().slots[*idx];
        if (slot.stream->closed_ || core_.failure()) {
            (void)release(ticket);
            return;
        }
        state().queue_reclaim(*idx);
        (void)reset(ticket);
        reclaim();
    }

    auto MultiplexSession::finish_input() noexcept -> std::expected<void, Failure> {
        state().draining = true;
        if (!all_closed()) {
            if (!state().connection_failure) state().connection_failure = Failure{Error::truncated};
            return std::unexpected(*state().connection_failure);
        }
        return {};
    }

    auto MultiplexSession::shutdown() noexcept -> std::expected<void, Failure> {
        if (!core_.usable()) return std::unexpected(Failure{Error::state});
        if (state().draining) return {};
        auto rc = h2::nghttp2_submit_goaway(core_.native(), 0, state().last_accepted, h2::NGHTTP2_NO_ERROR, nullptr, 0);
        if (rc) return std::unexpected(Failure{Error::http2, rc});
        state().draining = true;
        return {};
    }

    auto MultiplexSession::check_keepalive(std::chrono::steady_clock::time_point now) noexcept -> std::expected<bool, Failure> {
        if (!core_.usable()) return std::unexpected(core_.failure().value_or(Failure{Error::state}));
        auto res = state().keepalive.check(core_.native(), state().has_active_streams(), now);
        if (!res) { if (!state().connection_failure) state().connection_failure = res.error(); abort_failed(); }
        return res;
    }
}
