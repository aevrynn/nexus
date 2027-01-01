module;
#include "../../../include/nexus/protocol_quic_profile.h"
module relay.quic_application_gateway;
import std;
import relay.quic_application_stream;
import relay.quic_application_profile;
import quic.stream_slots;
import ngtcp2;
import nghttp3;

namespace relay::quic_app {
    auto Gateway::create(std::int64_t id) -> Stream* {
        if (!generation_) return nullptr;
        return slots_.insert(streams_, std::make_unique<Stream>(id, generation_++, memory_, stream_limit_));
    }
    auto Gateway::open(std::uint32_t flags) -> nx_quic_stream* {
        if (stopping() || !native_ || ((flags & NX_QUIC_HTTP) && !http3_.active())) return nullptr;
        auto* s = create(-1);
        if (!s) return nullptr;
        s->local = true;
        s->control = flags & NX_QUIC_CONTROL;
        bool uni = flags & NX_QUIC_UNIDIRECTIONAL;
        auto open = uni ? ngtcp2::ngtcp2_conn_open_uni_stream : ngtcp2::ngtcp2_conn_open_bidi_stream;
        if (open(native_, &s->id, s)) {
            slots_.erase(streams_, s->slot);
            return nullptr;
        }
        s->descriptor.id = s->id;
        if (s->control) priority_ = s->handle();
        if (flags & NX_QUIC_HTTP) s->http = std::make_unique<HttpStream>();
        return &s->descriptor;
    }
    auto Gateway::release(Stream& s) noexcept -> void {
        auto id = s.id;
        if (s.control && priority_ == s.handle()) priority_.reset();
        tx_.remove(streams_, s.slot);
        requests_.remove(streams_, s.slot);
        resets_.remove(streams_, s.slot);
        (void)event(s, NX_QUIC_STREAM_DESTROY);
        slots_.erase(streams_, s.slot);
        if (id >= 0 && peer(id) && native_) refund(id & 2);
    }
    auto Gateway::refund(bool uni) noexcept -> void {
        if (!ready_ && binding_.has(NX_QUIC_DEFER_CREDIT)) {
            ++(uni ? deferred_.uni_streams : deferred_.bidi_streams);
            return;
        }
        if (uni) ngtcp2::ngtcp2_conn_extend_max_streams_uni(native_, 1);
        else ngtcp2::ngtcp2_conn_extend_max_streams_bidi(native_, 1);
    }
    auto Gateway::credit(std::int64_t id, std::size_t n) noexcept -> int {
        if (!native_ || !n) return 0;
        if (!ready_ && binding_.has(NX_QUIC_DEFER_CREDIT)) {
            deferred_.data += n;
            if (auto* s = find(id)) s->deferred += n;
            return 0;
        }
        auto err = ngtcp2::ngtcp2_conn_extend_max_stream_offset(native_, id, n);
        if (!err) ngtcp2::ngtcp2_conn_extend_max_offset(native_, n);
        return err;
    }
    auto Gateway::expand(Stream& s) noexcept -> int {
        if (s.local || s.transport_closed || s.expanded) return 0;
        s.expanded = true;
        auto delta = ((s.id & 2) ? expansion_.uni_bytes : expansion_.bidi_bytes) + s.deferred;
        return delta ? ngtcp2::ngtcp2_conn_extend_max_stream_offset(native_, s.id, delta) : 0;
    }
    auto Gateway::expand(nx_quic_window const& w) noexcept -> int {
        if (!native_ || ready_ || !binding_.has(NX_QUIC_DEFER_CREDIT)) return NX_QUIC_ERROR;
        expansion_ = w;
        ngtcp2::ngtcp2_conn_extend_max_offset(native_, w.data + deferred_.data);
        ngtcp2::ngtcp2_conn_extend_max_streams_uni(native_, w.uni_streams + deferred_.uni_streams);
        ngtcp2::ngtcp2_conn_extend_max_streams_bidi(native_, w.bidi_streams + deferred_.bidi_streams);
        for (std::size_t i = 0; i < slots_.size(); ++i)
            if (expand(*streams_[slots_[i]])) return NX_QUIC_ERROR;
        return NX_QUIC_OK;
    }
    auto Gateway::event(Stream& s, unsigned kind, std::uint64_t offset, std::uint64_t code) -> int {
        return binding_.application->stream_event(application_, &s.descriptor, kind, offset, code)
            ? ngtcp2::err_callback_failure : 0;
    }
    auto Gateway::signal(unsigned kind, std::uint64_t value) -> int {
        return binding_.application->signal(application_, kind, now_, value) ? ngtcp2::err_callback_failure : 0;
    }
    auto Gateway::on_data(unsigned flags, std::int64_t id, std::uint64_t offset, Bytes bytes,
                          void* owner, bool early) -> int {
        bool fin = flags & ngtcp2::stream_data_flag_fin;
        if (stopping() || (!handshake_ && !early)) return ngtcp2::err_callback_failure;
        if ((id & 2) && http3_.active()) return read_http(id, bytes, fin);
        auto* s = resolve(id, owner);
        if (!s) {
            if (!peer(id) || !(s = create(id))) return ngtcp2::err_callback_failure;
            if (auto rc = ngtcp2::ngtcp2_conn_set_stream_user_data(native_, id, s)) {
                release(*s);
                return rc;
            }
            if (ready_ && binding_.has(NX_QUIC_DEFER_CREDIT))
                if (auto rc = expand(*s)) return rc;
        }
        if (s->phase == Phase::reset || s->transport_closed) return 0;
        if (offset != s->received) return ngtcp2::err_callback_failure;
        s->received += bytes.size();
        if (s->http) return read_http(id, bytes, fin);
        // Once a stream is admitted, payload I/O stays entirely in the
        // transport. Only control streams and unfinished prefixes cross ABI.
        if (s->phase == Phase::opening || s->phase == Phase::held) {
            std::size_t consumed{};
            auto input_flags = ((id & 2) ? NX_QUIC_UNIDIRECTIONAL : 0) |
                (fin ? NX_QUIC_END : 0) | (early ? NX_QUIC_EARLY : 0);
            auto h = s->handle();
            auto rc = binding_.application->data(application_, &s->descriptor, offset,
                                                 {bytes.data(), bytes.size()}, input_flags, &consumed);
            if (rc || consumed > bytes.size()) return ngtcp2::err_callback_failure;
            if (!(s = get(h)) || s->phase == Phase::reset) return 0;
            bytes = bytes.subspan(consumed);
            if (s->http) {
                auto n = std::exchange(http_prefix_size_, 0);
                if (n < consumed) return ngtcp2::err_callback_failure;
                if (auto error = read_http(id, std::span(http_prefix_).first(n), false, n - consumed)) return error;
                return read_http(id, bytes, fin);
            }
            if (auto error = credit(id, consumed)) return error;
        }
        bool readable = !bytes.empty() && !s->input.size();
        // A waiting read owns its destination until the executor resumes
        // it. Only overflow or input that arrives before a reader needs a
        // receive block. Credit exactly the prefix transferred directly.
        if (readable && s->phase == Phase::ready && s->reader) {
            auto n = s->reader->copy(bytes);
            if (auto error = credit(id, n)) return error;
            bytes = bytes.subspan(n);
        }
        if (!s->input.append(bytes)) return ngtcp2::err_callback_failure;
        if (fin) s->input_fin = true;
        if (readable || fin) changed();
        return 0;
    }
    auto Gateway::on_ack(std::int64_t id, std::uint64_t offset, std::uint64_t size, void* owner) -> int {
        auto* s = resolve(id, owner);
        if (!s || s->http)
            return http3_.active() && http3_.acknowledged(id, size) ? ngtcp2::err_callback_failure : 0;
        if (!s->output.acknowledge(offset, size)) return ngtcp2::err_callback_failure;
        if (s->fin_accepted) s->output.release_if_drained();
        if (s->control)
            if (auto rc = event(*s, NX_QUIC_STREAM_ACK, offset, size)) return rc;
        if (s->blocked && s->output.available()) {
            s->blocked = false;
            if (auto rc = event(*s, NX_QUIC_STREAM_WRITABLE)) return rc;
        }
        if (s->borrowed) changed();
        return 0;
    }
    auto Gateway::on_close(std::uint32_t flags, std::int64_t id, std::uint64_t rx,
                           std::uint64_t tx, void* owner) -> int {
        if (early_ && !handshake_) return 0;
        auto* s = resolve(id, owner);
        auto rc = (!s || s->http) && http3_.active() && http3_.close_stream(flags, id, rx, tx)
            ? ngtcp2::err_callback_failure : 0;
        if (!s) {
            if (peer(id)) refund(id & 2);
            return rc;
        }
        (void)ngtcp2::ngtcp2_conn_set_stream_user_data(native_, id, nullptr);
        tx_.remove(streams_, s->slot);
        requests_.remove(streams_, s->slot);
        s->transport_closed = true;
        s->input_fin = true;
        s->connecting.request_stop();
        if (s->phase != Phase::reset && s->phase != Phase::rejected)
            s->phase = s->phase == Phase::opening ? Phase::reset : Phase::closed;
        if (auto notified = event(*s, NX_QUIC_STREAM_CLOSED, rx, tx)) return notified;
        if (!s->borrowed) release(*s);
        changed();
        return rc;
    }
    auto Gateway::on_reset(std::int64_t id, std::uint64_t offset, std::uint64_t code,
                           void* owner, bool stop) -> int {
        auto* s = resolve(id, owner);
        if (!s && peer(id) && !http3_.active()) {
            s = create(id);
            if (!s || ngtcp2::ngtcp2_conn_set_stream_user_data(native_, id, s)) return ngtcp2::err_callback_failure;
        }
        if (s) s->connecting.request_stop();
        if (!s || s->http) {
            if (!http3_.active()) return 0;
            if (!stop) return http3_.shutdown_read(id) ? ngtcp2::err_callback_failure : 0;
            http3_.shutdown_write(id);
            return 0;
        }
        if (s->control && priority_ == s->handle()) priority_.reset();
        auto kind = stop ? NX_QUIC_STREAM_STOP : NX_QUIC_STREAM_RESET;
        if (auto rc = event(*s, kind, offset, code)) return rc;
        tx_.remove(streams_, s->slot);
        s->output_stopped = true;
        if (!stop || !s->borrowed) {
            requests_.remove(streams_, s->slot);
            s->phase = Phase::reset;
            s->reset_code = code;
            if (!s->borrowed && ready_ && !(id & 2))
                resets_.push(streams_, s->slot);
        }
        changed();
        return 0;
    }
    auto Gateway::on_limit(std::int64_t id, void* owner) -> int {
        auto* s = resolve(id, owner);
        if (s && s->pending_output()) tx_.push(streams_, s->slot);
        changed();
        return http3_.active() && (!s || s->http) && http3_.unblock(id) ? ngtcp2::err_callback_failure : 0;
    }
    auto Gateway::on_datagram(Bytes bytes) -> int {
        return binding_.application->datagram(application_, -1, {bytes.data(), bytes.size()}, now_)
            ? ngtcp2::err_callback_failure : 0;
    }
    auto Gateway::datagram_limit() const noexcept -> std::size_t {
        if (!native_ || stopping()) return 0;
        auto max = ngtcp2::ngtcp2_conn_get_path_max_tx_udp_payload_size2(native_);
        auto peer = peer_frame();
        return max > 50 && peer > 3 ? std::min<std::size_t>(max - 50, peer - 3) : 0;
    }
    auto Gateway::queue_datagram(nx_quic_bytes header, nx_quic_bytes data) -> int {
        auto limit = datagram_limit();
        if (header.size > limit || data.size > limit - header.size) return NX_QUIC_ERROR;
        if (!datagram_space()) return NX_QUIC_BLOCKED;
        auto& packet = queued_.emplace_back();
        packet.reserve(header.size + data.size);
        if (header.size) packet.insert(packet.end(), header.data, header.data + header.size);
        if (data.size) packet.insert(packet.end(), data.data, data.data + data.size);
        return NX_QUIC_OK;
    }
    Gateway::PacketLease::~PacketLease() {
        if (owner_.lease_ == this) owner_.cancel_packet();
    }
    auto Gateway::PacketLease::send(Destination const& dst, Bytes payload) -> int {
        if (result_ != NX_QUIC_BLOCKED) return result_;
        if (owner_.lease_ || owner_.replaying_) return NX_QUIC_BLOCKED;
        if (!owner_.available()) return NX_QUIC_ERROR;
        owner_.now_ = timestamp();
        auto* tunnel = owner_.binding_.tunnel;
        result_ = tunnel->send(owner_.application_, flow_, &dst, {payload.data(), payload.size()}, owner_.now_);
        if (result_ == NX_QUIC_PENDING) {
            if (!tunnel->pending) return result_ = NX_QUIC_ERROR;
            owner_.lease_ = this;
        }
        if (result_ == NX_QUIC_OK || result_ == NX_QUIC_PENDING) owner_.changed();
        return result_;
    }
    auto Gateway::cancel_packet() noexcept -> void {
        auto* lease = std::exchange(lease_, nullptr);
        if (!lease) return;
        lease->result_ = NX_QUIC_ERROR;
        binding_.tunnel->cancel_send(application_);
        changed();
    }
    auto Gateway::expire_flow(Flow flow) noexcept -> void {
        // This runs inside a plugin callback. Release a matching lease on
        // the next driver turn to avoid reentering the plugin.
        if (owns(flow)) lease_->expired_ = true;
        if (routes_.close) routes_.close(routes_.context, flow);
    }
    auto Gateway::close_flow(Flow flow) noexcept -> void {
        if (owns(flow)) cancel_packet();
        binding_.tunnel->close_udp(application_, flow);
        changed();
    }
    auto Gateway::next_datagram(nx_quic_bytes& header, nx_quic_bytes& payload) -> bool {
        if (lease_) {
            if (!lease_->expired_ && !binding_.tunnel->pending(application_, &header, &payload)) return true;
            cancel_packet();
            return false;
        }
        if (queued_.empty()) return false;
        auto& packet = queued_.front();
        header = {};
        payload = {packet.data(), packet.size()};
        return true;
    }
    auto Gateway::datagram_result(bool accepted) -> void {
        if (lease_) {
            if (!accepted) { cancel_packet(); return; }
            auto rc = binding_.tunnel->accepted(application_);
            if (rc == NX_QUIC_PENDING) return;
            lease_->result_ = rc == NX_QUIC_OK ? NX_QUIC_OK : NX_QUIC_ERROR;
            lease_ = nullptr;
        } else {
            if (accepted && early_ && !handshake_ && replay_.size() < replay_limit_)
                replay_.push_back(std::move(queued_.front()));
            queued_.pop_front();
        }
        changed();
    }
    auto Gateway::begin_replay() -> void {
        replaying_ = true;
        for (std::size_t i = slots_.size(); i > 0; --i) {
            auto& s = *streams_[slots_[i - 1]];
            if (!s.local) continue;
            (void)ngtcp2::ngtcp2_conn_set_stream_user_data(native_, s.id, nullptr);
            if (s.abandoned || s.phase == Phase::reset) { release(s); continue; }
            s.id = -1;
            s.output.rewind_for_replay();
            s.fin_accepted = false;
            s.reopen = true;
        }
        while (!replay_.empty()) {
            queued_.push_front(std::move(replay_.back()));
            replay_.pop_back();
        }
        changed();
    }
    auto Gateway::reopen() -> int {
        if (!std::exchange(replaying_, false)) return 0;
        for (auto const& slot : streams_) {
            if (!slot || !slot->reopen) continue;
            auto open = (slot->descriptor.id & 2) ? ngtcp2::ngtcp2_conn_open_uni_stream : ngtcp2::ngtcp2_conn_open_bidi_stream;
            if (auto rc = open(native_, &slot->id, slot.get())) return rc;
            slot->descriptor.id = slot->id;
            slot->reopen = false;
            if (slot->pending_output()) tx_.push(streams_, slot->slot);
        }
        return 0;
    }
    auto Gateway::expire(std::uint64_t now) -> int {
        now_ = now;
        if (stopping()) return ngtcp2::err_callback_failure;
        auto expiry = binding_.application->expiry;
        auto next = expiry ? expiry(application_) : 0;
        return next && next <= now ? signal(NX_QUIC_TIMEOUT) : 0;
    }
    auto Gateway::next_expiry() const noexcept -> std::optional<Clock::time_point> {
        if (!application_ || !binding_.application->expiry) return {};
        auto when = binding_.application->expiry(application_);
        if (!when) return {};
        return Clock::time_point(std::chrono::nanoseconds(when));
    }
    auto Gateway::request_stop() noexcept -> void {
        if (std::exchange(stopping_, true)) return;
        cancel_packet();
        if (application_) (void)signal(NX_QUIC_STOPPING);
        if (routes_.stopping) routes_.stopping(routes_.context);
        http3_.stop();
        changed(true);
    }
    auto Gateway::joined() noexcept -> void {
        if (std::exchange(joined_, true)) return;
        for (auto& slot : streams_) if (slot) slot->input.clear();
    }
    auto Gateway::drain() noexcept -> void {
        http3_.stop();
        if (!native_ && joined_) while (slots_.size()) release(*streams_[slots_[slots_.size() - 1]]);
    }
}
