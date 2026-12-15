export module grpc.multiplex;
import std;
import containers.flat_hash_map;
import grpc.session;
import grpc.headers;
import grpc.message;
import http2.session_core;
import nghttp2;

export namespace grpc {
    struct RpcTicket {
        std::uint32_t slot = 0, generation = 0;
        std::int32_t id = 0;
        auto operator==(RpcTicket const&) const -> bool = default;
    };
    namespace detail {
        struct MultiplexPolicy {
            using Failure = grpc::Failure;
            static constexpr std::uint8_t kAccepted = 1;
            static constexpr std::uint8_t kReclaim = 2;
            static constexpr std::uint8_t kOutputPending = 4;
            static constexpr std::uint8_t kReclaimQueued = 8;
            static constexpr std::size_t kShrinkThreshold = 64;

            struct Slot {
                std::optional<GrpcPolicy> stream;
                std::uint32_t generation = 0;
                std::uint8_t flags = 0;
                std::optional<std::chrono::steady_clock::time_point> deadline;
            };

            Role role;
            RequestProfile profile;
            ResponsePolicy response_policy;
            Limits limits;
            std::deque<Slot> slots;
            std::deque<std::uint32_t> free_slots;
            containers::FlatHashMap<std::int32_t, std::uint32_t> id_to_slot;
            std::deque<RpcTicket> ready_accept;
            std::vector<RpcTicket> pending_reclaim;
            std::uint32_t base_generation = 0, max_generation = 0;
            std::size_t live_slots = 0, open_streams = 0;
            std::optional<Failure> connection_failure;
            std::int32_t last_accepted = 0, output_stream = 0;
            std::vector<std::int32_t> pending_output_streams;
            std::optional<std::int32_t> peer_last;
            bool draining = false, frame_complete = false, output_final = false;
            KeepaliveState keepalive;

            MultiplexPolicy(Role value, RequestProfile const& request, ResponsePolicy response, Limits bound)
                : role(value), profile(request), response_policy(response), limits(bound), keepalive(bound) {}

            static auto core_error(http2::detail::CoreError error, int code = 0) noexcept -> Failure {
                return GrpcPolicy::core_error(error, code);
            }
            auto core_fail(http2::detail::CoreError error, int code = 0) noexcept -> int {
                if (!connection_failure) connection_failure = core_error(error, code);
                return h2::NGHTTP2_ERR_CALLBACK_FAILURE;
            }
            auto failure() const noexcept -> std::optional<Failure> { return connection_failure; }
            auto memory_charge() const noexcept -> std::size_t { return 0; }
            auto cleanup() noexcept -> void;
            auto find_slot(std::int32_t id) const noexcept -> std::optional<std::uint32_t> {
                if (!id) return std::nullopt;
                auto it = id_to_slot.find(id);
                if (it == id_to_slot.end()) return std::nullopt;
                return it->second;
            }
            auto find(std::int32_t id) noexcept -> GrpcPolicy* {
                auto idx = find_slot(id);
                return idx && slots[*idx].stream ? &*slots[*idx].stream : nullptr;
            }
            auto ticket_slot(RpcTicket value) const noexcept -> std::optional<std::uint32_t> {
                if (value.slot >= slots.size()) return std::nullopt;
                auto const& slot = slots[value.slot];
                if (slot.generation != value.generation || !slot.stream || slot.stream->stream_ != value.id)
                    return std::nullopt;
                return value.slot;
            }
            auto ticket(RpcTicket value) noexcept -> GrpcPolicy* {
                auto idx = ticket_slot(value);
                return idx ? &*slots[*idx].stream : nullptr;
            }
            auto at_local_limit() const noexcept -> bool {
                return limits.max_concurrent_streams != 0 && live_slots >= limits.max_concurrent_streams;
            }
            auto server_at_limit() const noexcept -> bool {
                return limits.max_concurrent_streams != 0 && live_slots >= limits.max_concurrent_streams;
            }
            auto add(std::int32_t id, RequestProfile const* request = nullptr) noexcept -> std::optional<RpcTicket>;
            auto bind_id(std::uint32_t idx, std::int32_t id) -> void {
                id_to_slot.emplace(id, idx);
                slots[idx].stream->stream_ = id;
            }
            auto erase_slot(std::uint32_t idx) noexcept -> void;
            auto queue_reclaim(std::uint32_t idx) noexcept -> void;
            template<class Core> auto reject(Core& core, GrpcPolicy& stream, Failure reason) noexcept -> int {
                if (!stream.failure_) stream.failure_ = reason;
                auto rc = h2::nghttp2_submit_rst_stream(core.native(), 0, stream.stream_, h2::NGHTTP2_CANCEL);
                return rc ? core_fail(http2::detail::CoreError::http2, rc) : 0;
            }
            template<class Core> auto scoped(Core& core, GrpcPolicy& stream, int result) noexcept -> int {
                if (!result) return 0;
                if (stream.failure_ && stream.failure_->error == Error::http2 && h2::nghttp2_is_fatal(stream.failure_->code))
                    return core_fail(http2::detail::CoreError::http2, stream.failure_->code);
                return reject(core, stream, stream.failure_.value_or(Failure{Error::http2, result}));
            }
            auto accepts_header(std::int32_t id) noexcept -> bool { auto* stream = find(id); return stream && !stream->failure_; }
            template<class Core> auto reject_headers(Core& core, std::int32_t id, http2::detail::CoreError error) noexcept -> int {
                auto* stream = find(id); return stream ? reject(core, *stream, core_error(error)) : 0;
            }
            auto has_active_streams() const noexcept -> bool { return open_streams != 0; }
            template<class Core> auto begin(Core& core, h2::nghttp2_frame const& frame) noexcept -> int {
                if (role == Role::server && frame.headers.cat == h2::NGHTTP2_HCAT_REQUEST) {
                    bool const was_empty = open_streams == 0;
                    if (draining || server_at_limit() || !add(frame.hd.stream_id)) {
                        auto rc = h2::nghttp2_submit_rst_stream(core.native(), 0, frame.hd.stream_id, h2::NGHTTP2_REFUSED_STREAM);
                        return rc ? core_fail(http2::detail::CoreError::http2, rc) : h2::NGHTTP2_ERR_TEMPORAL_CALLBACK_FAILURE;
                    }
                    keepalive.on_stream_opened(was_empty);
                }
                return 0;
            }
            template<class Core> auto frame(Core& core, h2::nghttp2_frame const& frame) noexcept -> int {
                keepalive.on_rx(frame);
                if (frame.hd.type == h2::NGHTTP2_GOAWAY) {
                    if (frame.goaway.error_code)
                        return core_fail(http2::detail::CoreError::http2, static_cast<int>(frame.goaway.error_code));
                    peer_last = peer_last ? std::min(*peer_last, frame.goaway.last_stream_id) : frame.goaway.last_stream_id;
                    if (role == Role::client) {
                        for (auto const& [id, idx] : id_to_slot) {
                            auto& slot = slots[idx];
                            if (slot.stream && id > *peer_last && !slot.stream->failure_)
                                slot.stream->failure_ = Failure{Error::goaway};
                        }
                    }
                    return 0;
                }
                auto idx = find_slot(frame.hd.stream_id);
                if (!idx) return 0;
                auto& slot = slots[*idx];
                if (!slot.stream || slot.stream->failure_) return 0;
                auto initial = !slot.stream->ready_;
                auto result = scoped(core, *slot.stream, slot.stream->frame(core, frame));
                if (initial && slot.stream->ready_) {
                    if (slot.stream->peer_timeout_) {
                        auto now = std::chrono::steady_clock::now();
                        auto remaining = std::chrono::steady_clock::time_point::max() - now;
                        slot.deadline = *slot.stream->peer_timeout_ >= remaining
                            ? std::chrono::steady_clock::time_point::max()
                            : now + *slot.stream->peer_timeout_;
                    }
                    if (role == Role::server && !slot.stream->failure_) {
                        last_accepted = std::max(last_accepted, slot.stream->stream_);
                        try {
                            ready_accept.push_back(RpcTicket{*idx, slot.generation, slot.stream->stream_});
                        } catch (...) {
                            return reject(core, *slot.stream, Failure{Error::allocation});
                        }
                    }
                }
                return result;
            }
            template<class Core> auto sent(Core& core, h2::nghttp2_frame const& frame) noexcept -> int {
                output_stream = frame.hd.stream_id;
                if (frame.hd.stream_id > 0) {
                    try { pending_output_streams.push_back(frame.hd.stream_id); } catch (...) {}
                }
                frame_complete = true;
                if (frame.hd.type == h2::NGHTTP2_GOAWAY) {
                    draining = true;
                    if (frame.goaway.error_code)
                        return core_fail(http2::detail::CoreError::http2, static_cast<int>(frame.goaway.error_code));
                    return 0;
                }
                auto* stream = find(frame.hd.stream_id);
                return stream ? scoped(core, *stream, stream->sent(core, frame)) : 0;
            }
            template<class Core> auto before(Core&, h2::nghttp2_frame const& frame) noexcept -> int {
                output_stream = frame.hd.stream_id;
                if (frame.hd.stream_id > 0) {
                    try { pending_output_streams.push_back(frame.hd.stream_id); } catch (...) {}
                }
                frame_complete = false;
                return 0;
            }
            template<class Core> auto data(Core& core, std::uint8_t flags, std::int32_t id, std::span<std::uint8_t const> bytes) noexcept -> int {
                keepalive.on_activity();
                auto* stream = find(id);
                if (stream && !stream->failure_) return scoped(core, *stream, stream->data(core, flags, id, bytes));
                auto rc = h2::nghttp2_session_consume_connection(core.native(), bytes.size());
                return rc ? core_fail(http2::detail::CoreError::http2, rc) : 0;
            }
            template<class Core> auto closed(Core& core, std::int32_t id, std::uint32_t code) noexcept -> int {
                auto idx = find_slot(id);
                if (!idx) return 0;
                auto& slot = slots[*idx];
                if (!slot.stream) return 0;
                bool const was_open = !slot.stream->closed_;
                (void)slot.stream->closed(core, id, code);
                if (was_open && slot.stream->closed_ && open_streams > 0) --open_streams;
                if ((role == Role::server && !(slot.flags & kAccepted)) || (slot.flags & kReclaim))
                    queue_reclaim(*idx);
                return 0;
            }
            template<class Core> auto provide(Core& core, std::int32_t id, std::uint8_t* bytes, std::size_t count,
                std::uint32_t* flags, h2::nghttp2_data_source* source) noexcept -> h2::nghttp2_ssize {
                auto* stream = find(id);
                if (!stream || stream->failure_) return h2::NGHTTP2_ERR_TEMPORAL_CALLBACK_FAILURE;
                auto result = stream->provide(core, id, bytes, count, flags, source);
                if (result < 0 && result != h2::NGHTTP2_ERR_DEFERRED && stream->failure_ &&
                    stream->failure_->error == Error::http2 && h2::nghttp2_is_fatal(stream->failure_->code)) {
                    core_fail(http2::detail::CoreError::http2, stream->failure_->code);
                    return h2::NGHTTP2_ERR_CALLBACK_FAILURE;
                }
                return result < 0 && result != h2::NGHTTP2_ERR_DEFERRED ? h2::NGHTTP2_ERR_TEMPORAL_CALLBACK_FAILURE : result;
            }
        };
    }
    // A synchronous owner with dynamic O(1) slot dispatch. One transport Driver
    // serializes callbacks; ticket generations prevent a retired RPC task from
    // touching a recycled slot. max_concurrent_streams == 0 is unbounded.
    class MultiplexSession {
        using Policy = detail::MultiplexPolicy;
        using Core = http2::detail::SessionCore<Policy>;
        Core core_;
        static auto settings(Limits limits) noexcept -> http2::detail::CoreLimits;
        MultiplexSession(Role role, RequestProfile const& profile, ResponsePolicy policy, Limits limits);
        auto state() noexcept -> Policy& { return core_.policy(); }
        auto state() const noexcept -> Policy const& { return core_.policy(); }
        auto abort_failed() noexcept -> void;
        auto reclaim() noexcept -> void;
        auto stream(RpcTicket ticket) noexcept -> std::expected<detail::GrpcPolicy*, Failure>;
    public:
        static auto create(Role role, RequestProfile const& profile, ResponsePolicy policy = ResponsePolicy::standard, Limits limits = {})
            -> std::expected<std::unique_ptr<MultiplexSession>, Failure>;
        auto failure() const noexcept -> std::optional<Failure> { return core_.failure(); }
        auto accepting() const noexcept -> bool;
        auto available() const noexcept -> bool;
        auto live_streams() const noexcept -> std::size_t { return state().live_slots; }
        auto slot_capacity() const noexcept -> std::size_t { return state().slots.size(); }
        auto write_pending() const noexcept -> bool { return core_.write_pending(); }
        auto receive(std::span<std::uint8_t const> bytes) noexcept -> std::expected<std::size_t, Failure>;
        auto output(std::span<std::uint8_t> bytes) noexcept -> std::expected<std::size_t, Failure>;
        // A transport must acknowledge the returned chunk only after its
        // whole write completes. CONTINUATION/native-buffer and caller-size
        // fragmentation keep this RPC pending until the real last write.
        auto written() noexcept -> void;
        auto output_drained(RpcTicket ticket) const noexcept -> bool {
            auto idx = state().ticket_slot(ticket);
            return idx && !(state().slots[*idx].flags & Policy::kOutputPending);
        }
        auto open() noexcept -> std::expected<RpcTicket, Failure> { return open(state().profile); }
        auto open(RequestProfile const& request) noexcept -> std::expected<RpcTicket, Failure>;
        auto accept() noexcept -> std::optional<RpcTicket>;
        auto queue(RpcTicket ticket, std::span<std::uint8_t const> bytes) noexcept -> std::expected<bool, Failure>;
        auto close_output(RpcTicket ticket, std::uint32_t status = 0) noexcept -> std::expected<void, Failure>;
        auto pull(RpcTicket ticket, std::span<std::uint8_t> bytes) noexcept -> std::expected<Pull, Failure>;
        auto reset(RpcTicket ticket, Failure reason = {Error::canceled}) noexcept -> std::expected<void, Failure>;
        auto release(RpcTicket ticket) noexcept -> std::expected<bool, Failure>;
        auto return_ticket(RpcTicket ticket) noexcept -> void;
        auto finish_input() noexcept -> std::expected<void, Failure>;
        auto all_closed() const noexcept -> bool { return state().open_streams == 0; }
        auto transport_ended() const noexcept -> bool { return (state().draining || state().peer_last) && all_closed() && !failure(); }
        auto shutdown() noexcept -> std::expected<void, Failure>;
        auto rpc_failure(RpcTicket ticket) noexcept -> std::optional<Failure> {
            auto* value = state().ticket(ticket);
            return value ? (value->failure_ ? value->failure_ : core_.failure()) : std::optional<Failure>{{Error::state}};
        }
        auto rpc_complete(RpcTicket ticket) noexcept -> bool {
            auto* value = state().ticket(ticket);
            return value && value->local_end_ && value->remote_end_ && !rpc_failure(ticket);
        }
        auto ready(RpcTicket ticket) noexcept -> bool {
            auto* value = state().ticket(ticket);
            return value && value->ready_ && !value->failure_;
        }
        auto local_ended(RpcTicket ticket) noexcept -> bool {
            auto* value = state().ticket(ticket);
            return value && value->local_end_;
        }
        auto remote_ended(RpcTicket ticket) noexcept -> bool {
            auto* value = state().ticket(ticket);
            return value && value->remote_end_;
        }
        auto max_payload(RpcTicket ticket) noexcept -> std::size_t {
            auto* value = state().ticket(ticket);
            return value ? detail::max_payload_for(value->limits_) : 0;
        }
        auto peer_timeout(RpcTicket ticket) noexcept -> std::optional<std::chrono::nanoseconds> {
            auto* value = state().ticket(ticket);
            return value ? value->peer_timeout_ : std::optional<std::chrono::nanoseconds>{};
        }
        auto peer_deadline(RpcTicket ticket) const noexcept -> std::optional<std::chrono::steady_clock::time_point> {
            auto idx = state().ticket_slot(ticket);
            return idx ? state().slots[*idx].deadline : std::optional<std::chrono::steady_clock::time_point>{};
        }
        auto closed(RpcTicket ticket) noexcept -> bool {
            auto* value = state().ticket(ticket);
            return value && value->closed_;
        }
        auto queued_bytes(RpcTicket ticket) noexcept -> std::size_t {
            auto* value = state().ticket(ticket);
            return value ? value->outgoing_bytes_ : 0;
        }
        auto retained_output_bytes(RpcTicket ticket) noexcept -> std::size_t {
            auto* value = state().ticket(ticket);
            return value ? value->outgoing_reserved_ : 0;
        }
        auto uncredited_bytes(RpcTicket ticket) noexcept -> std::size_t {
            auto* value = state().ticket(ticket);
            return value ? value->uncredited_ : 0;
        }
        auto library_peak() const noexcept -> std::size_t { return core_.library_peak(); }
        auto keepalive_enabled() const noexcept -> bool { return state().keepalive.enabled(); }
        auto next_keepalive_deadline() const noexcept -> std::optional<std::chrono::steady_clock::time_point> {
            return core_.usable() ? state().keepalive.next_deadline(state().has_active_streams()) : std::nullopt;
        }
        auto ping_in_flight_deadline() const noexcept -> std::optional<std::chrono::steady_clock::time_point> {
            return core_.usable() ? state().keepalive.in_flight_deadline() : std::nullopt;
        }
        auto check_keepalive(std::chrono::steady_clock::time_point now) noexcept -> std::expected<bool, Failure>;
        auto pings_sent() const noexcept -> std::size_t { return state().keepalive.pings_sent; }
        auto ping_acks_received() const noexcept -> std::size_t { return state().keepalive.ping_acks; }
    };
}
