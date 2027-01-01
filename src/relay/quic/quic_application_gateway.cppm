module;
#include "../../../include/nexus/protocol_quic_profile.h"
export module relay.quic_application_gateway;
import std;
export import relay.quic_application_profile;
export import relay.quic_application_stream;
import relay.quic_application_buffer;
import quic.stream_slots;
import quic.http3;
import nghttp3;
import ngtcp2;

export namespace relay::quic_app {
    struct Opened {
        std::optional<Handle> channel;
        Flow flow{};
        bool early_write{}, retire{};
    };

    // HTTP and stream ownership do not depend on the TLS implementation
    // or the physical packet socket. Each connection owns this state on
    // its executor until every application and forwarding lease drains.
    class Gateway {
    public:
        // Each caller owns the result until its coroutine resumes. A later
        // datagram can finish before the preceding waiter runs again.
        class PacketLease {
            friend class Gateway;
            Gateway& owner_;
            Flow flow_;
            int result_ = NX_QUIC_BLOCKED;
            bool expired_{};
        public:
            PacketLease(Gateway& owner, Flow flow) noexcept : owner_(owner), flow_(flow) {}
            PacketLease(PacketLease const&) = delete;
            auto operator=(PacketLease const&) -> PacketLease& = delete;
            ~PacketLease();
            auto send(Destination const&, Bytes) -> int;
        };

        using Http = quic::Http3<Gateway>;
        using Native = ngtcp2::ngtcp2_conn;
        using Export = int (*)(Gateway&, nx_quic_bytes, nx_quic_bytes, Byte*);
        using Ticket = int (*)(Gateway&, std::uint32_t, std::uint32_t);
    protected:
        Binding const& binding_;
        Routes routes_;
        nghttp3::nghttp3_mem memory_;
        Http http3_{*this};
        Native* native_{};
        std::vector<std::unique_ptr<Stream>> streams_;
        quic::StreamSlots<0> slots_;
        quic::StreamQueue<&Stream::tx> tx_;
        quic::StreamQueue<&Stream::pending> requests_;
        quic::OutputTurns<3> turns_;
        std::uint64_t generation_ = 1, now_{};
        std::size_t stream_limit_;
        bool handshake_{}, ready_{}, early_{}, stopping_{}, joined_{}, failed_{};
        nx_quic_window expansion_{}, deferred_{};
        std::optional<std::pair<std::uint64_t, bool>> congestion_;
        std::size_t reserved_{}, replay_limit_{};
        static constexpr std::size_t queue_capacity = 256;
        DatagramQueue queued_;
        std::vector<std::vector<Byte>> replay_;
        auto datagram_space() const noexcept -> std::size_t {
            return queue_capacity - queued_.size() - replay_.size();
        }
        PacketLease* lease_{};
        std::optional<Handle> priority_;
        bool replaying_{};
        quic::StreamQueue<&Stream::shutdown> resets_;
        Export exporter_;
        Ticket ticket_;
        nx_quic_port_v1 port_;
        void* application_{};
        std::array<Byte, 8> http_prefix_{};
        std::size_t http_prefix_size_{};

        static auto port(Gateway*) noexcept -> nx_quic_port_v1;
        auto create(std::int64_t id) -> Stream*;
        auto open(std::uint32_t flags) -> nx_quic_stream*;
        auto release(Stream&) noexcept -> void;
        auto flush_resets() noexcept -> int;
        auto expire_flow(Flow flow) noexcept -> void;
        auto http_credit(std::int64_t id, std::size_t n) noexcept -> int;
        auto refund(bool uni) noexcept -> void;
        auto credit(std::int64_t id, std::size_t n) noexcept -> int;
        auto expand(nx_quic_window const&) noexcept -> int;
        auto expand(Stream&) noexcept -> int;
        auto queue(Stream&, nx_quic_bytes, bool end, std::size_t& consumed) -> int;
        auto queue_datagram(nx_quic_bytes, nx_quic_bytes) -> int;
        auto submit_headers(std::int64_t, nx_h3_field const*, std::size_t, unsigned) -> int;
        auto start_http() -> int;
        auto read_http(std::int64_t id, Bytes bytes, bool fin, std::size_t credited = 0) -> int;
        auto on_data(unsigned, std::int64_t id, std::uint64_t offset, Bytes, void*, bool early) -> int;
        auto on_ack(std::int64_t, std::uint64_t, std::uint64_t, void*) -> int;
        auto on_close(std::uint32_t, std::int64_t, std::uint64_t, std::uint64_t, void*) -> int;
        auto on_reset(std::int64_t, std::uint64_t, std::uint64_t, void*, bool stop) -> int;
        auto on_limit(std::int64_t, void*) -> int;
        auto on_datagram(Bytes) -> int;
        auto datagram_limit() const noexcept -> std::size_t;
        auto event(Stream&, unsigned, std::uint64_t = 0, std::uint64_t = 0) -> int;
        auto signal(unsigned, std::uint64_t = 0) -> int;
        auto next_datagram(nx_quic_bytes&, nx_quic_bytes&) -> bool;
        auto datagram_result(bool accepted) -> void;
        auto cancel_packet() noexcept -> void;
        auto owns(Flow flow) const noexcept -> bool {
            return lease_ && flow.id == lease_->flow_.id && flow.generation == lease_->flow_.generation;
        }
        auto begin_replay() -> void;
        auto reopen() -> int;

        auto changed(bool dispatch = false) noexcept -> void { routes_.changed(routes_.context, dispatch); }
        auto get(Handle h) noexcept -> Stream* {
            auto* s = h.slot < streams_.size() ? streams_[h.slot].get() : nullptr;
            return s && s->generation == h.generation ? s : nullptr;
        }
        auto find(std::int64_t id) noexcept -> Stream* { return slots_.find(streams_, id); }
        auto resolve(std::int64_t id, void* owner) noexcept -> Stream* {
            return owner ? static_cast<Stream*>(owner) : find(id);
        }
        auto peer(std::int64_t id) const noexcept -> bool { return (id & 1) != binding_.server; }
        auto peer_frame() const noexcept -> std::uint64_t {
            auto* params = native_ ? ngtcp2::ngtcp2_conn_get_remote_transport_params2(native_) : nullptr;
            return params ? params->max_datagram_frame_size : 0;
        }
    public:
        Gateway(Binding const&, Routes, nghttp3::nghttp3_mem, Export, Ticket);
        Gateway(Gateway const&) = delete;
        auto operator=(Gateway const&) -> Gateway& = delete;
        ~Gateway();

        auto configured() const noexcept -> bool { return application_ != nullptr; }
        auto authenticated() const noexcept -> bool { return ready_; }
        auto available() const noexcept -> bool { return !stopping() && (early_ || ready_); }
        auto handshake_complete() const noexcept -> bool { return handshake_; }
        auto stopping() const noexcept -> bool { return stopping_ || failed_ || !application_; }
        auto time(std::uint64_t now) noexcept -> void { now_ = now; }
        auto expire(std::uint64_t now) -> int;
        auto next_expiry() const noexcept -> std::optional<Clock::time_point>;
        auto request_stop() noexcept -> void;
        auto joined() noexcept -> void;
        auto drain() noexcept -> void;
        auto clean() const noexcept -> bool { return !http3_.native() && !native_; }
        auto take_congestion() noexcept -> std::optional<std::pair<std::uint64_t, bool>> {
            return std::exchange(congestion_, {});
        }
        auto open_outbound(Destination const&) -> std::expected<Opened, int>;
        auto claim() noexcept -> std::optional<Handle>;
        auto request(Handle h) noexcept -> Stream* { return get(h); }
        auto respond(Handle, int result) -> bool;
        auto document(Handle, std::uint16_t, std::string_view metadata, std::vector<Byte>) -> bool;
        auto abandon(Handle) noexcept -> void;
        auto reset(Handle, std::uint64_t = 0x100) noexcept -> bool;
        auto phase(Handle h) noexcept -> std::optional<Phase> {
            auto* s = get(h);
            return s ? std::optional(s->phase) : std::nullopt;
        }
        auto fin_accepted(Handle h) noexcept -> bool { auto* s = get(h); return s && s->fin_accepted; }
        auto output_stopped(Handle h) noexcept -> bool { auto* s = get(h); return !s || s->output_stopped; }
        auto reset_code(Handle h) noexcept -> std::optional<std::uint64_t> {
            if (auto* s = get(h); s && s->phase == Phase::reset) return s->reset_code;
            return {};
        }
        struct Read { std::size_t size; bool eof; };
        auto read(Handle, std::span<Byte>) -> std::optional<Read>;
        auto send(Handle, Bytes, bool early) -> std::optional<std::size_t>;
        auto close_output(Handle, bool early) noexcept -> bool;
        auto close_flow(Flow) noexcept -> void;

        auto closing(Http&, int) noexcept -> bool { return joined_ && !native_; }
        auto connection_closed(Http&, int) noexcept -> void;
        auto begin_headers(Http&, std::int64_t, bool, void*) -> int;
        auto header(Http&, std::int64_t, std::int32_t, nghttp3::nghttp3_rcbuf*, nghttp3::nghttp3_rcbuf*,
                    std::uint8_t, bool, void*) -> int;
        auto end_headers(Http&, std::int64_t, bool, bool, void*) -> int;
        auto data(Http&, std::int64_t, Bytes, void*) -> int;
        auto data_acked(Http&, std::int64_t, std::uint64_t, void*) -> int;
        auto deferred_consume(Http&, std::int64_t id, std::size_t n, void*) -> int { return http_credit(id, n); }
        auto end_stream(Http&, std::int64_t, void*) -> int;
        auto stream_closed(Http&, std::uint32_t, std::int64_t, std::uint64_t, std::uint64_t, void*) -> int { return 0; }
        auto stop_sending(Http&, std::int64_t id, std::uint64_t code, void*) -> int {
            return ngtcp2::ngtcp2_conn_shutdown_stream_read(native_, 0, id, code);
        }
        auto reset_stream(Http&, std::int64_t id, std::uint64_t code, void*) -> int {
            return ngtcp2::ngtcp2_conn_shutdown_stream_write(native_, 0, id, code);
        }
        auto shutdown(Http&, std::int64_t) -> int { return 0; }
        auto settings(Http&, nghttp3::nghttp3_settings const&) -> int { return 0; }
        auto read_data(Http&, std::int64_t, std::span<nghttp3::nghttp3_vec>, std::uint32_t&, void*)
            -> nghttp3::nghttp3_ssize;
    };
}
