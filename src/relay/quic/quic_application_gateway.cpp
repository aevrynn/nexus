module;
#include "../../../include/nexus/protocol_quic_profile.h"
module relay.quic_application_gateway;
import std;
import relay.quic_application_profile;
import relay.quic_application_stream;
import quic.stream_slots;
import quic.http3;
import quic.transport_options;
import nghttp3;
import ngtcp2;

namespace relay::quic_app {
    namespace {
        auto self(void* p) noexcept -> Gateway& { return *static_cast<Gateway*>(p); }
    }

    auto Gateway::port(Gateway* gateway) noexcept -> nx_quic_port_v1 {
        static constexpr nx_quic_forward_v1 forward{
            .version = NX_QUIC_FORWARD_ABI, .size = sizeof(nx_quic_forward_v1),
            .admit = [](void* p, char const* name, std::size_t length) noexcept -> int {
                auto& s = self(p);
                if (!s.binding_.server || s.ready_ || !name || !length || length > 255) return NX_QUIC_ERROR;
                return s.routes_.admit(s.routes_.context, {name, length}) ? NX_QUIC_OK : NX_QUIC_DENIED;
            },
            .publish = [](void* p, std::uint32_t flags, std::uint64_t rate, int compensate) noexcept -> int {
                auto& s = self(p);
                if (s.ready_ || s.stopping() || rate > 1'000'000'000'000ULL) return NX_QUIC_ERROR;
                if (flags & NX_QUIC_ALLOW_EARLY) {
                    if (s.binding_.server || !s.binding_.has(NX_QUIC_ZERO_RTT)) return NX_QUIC_ERROR;
                    s.early_ = true;
                } else {
                    if (rate) s.congestion_ = std::pair{rate, bool(compensate)};
                    s.ready_ = true;
                    if (s.routes_.published) s.routes_.published(s.routes_.context);
                }
                s.changed();
                return NX_QUIC_OK;
            },
            .route_tcp = [](void* p, std::int64_t id, Target target) noexcept -> int {
                auto& s = self(p);
                auto* stream = s.find(id);
                if (!s.ready_ || !s.binding_.server || !stream || stream->transport_closed ||
                    (stream->phase != Phase::opening && stream->phase != Phase::held)) return NX_QUIC_ERROR;
                auto dst = destination(target, NX_TCP);
                stream->target = dst ? std::make_unique<Destination>(*dst) : nullptr;
                stream->phase = Phase::routing;
                stream->request = RequestKind::route;
                s.requests_.push(s.streams_, stream->slot);
                s.changed(true);
                return NX_QUIC_OK;
            },
            .ready = [](void* p, std::int64_t id, int result) noexcept -> int {
                auto& s = self(p);
                auto* stream = s.find(id);
                if (!stream || !stream->local || stream->phase != Phase::opening) return NX_QUIC_ERROR;
                stream->phase = result == NX_QUIC_OK ? Phase::ready : Phase::rejected;
                s.changed();
                return NX_QUIC_OK;
            },
            .route_udp = [](void* p, Flow flow, Target, std::uint32_t flags) noexcept -> int {
                auto& s = self(p);
                if (flags || !s.ready_ || !s.binding_.server || !flow.generation) return NX_QUIC_ERROR;
                return s.routes_.open(s.routes_.context, flow) ? NX_QUIC_OK : NX_QUIC_DENIED;
            },
            .deliver = [](void* p, Flow flow, Target target, nx_quic_bytes data) noexcept -> int {
                auto& s = self(p);
                if (!s.available() || !flow.generation || data.size > 65535) return NX_QUIC_ERROR;
                auto payload = Bytes(data.data, data.size);
                if (auto* address = target.address) {
                    if (!valid_destination(*address, NX_UDP)) return NX_QUIC_DENIED;
                    return s.routes_.deliver(s.routes_.context, flow, *address, payload);
                }
                auto dst = destination(target, NX_UDP);
                if (!dst) return NX_QUIC_DENIED;
                return s.routes_.deliver(s.routes_.context, flow, *dst, payload);
            },
            .close_udp = [](void* p, Flow flow) noexcept {
                self(p).expire_flow(flow);
            },
            .authority = authority,
            .available = [](void* p) noexcept -> nx_quic_credit {
                auto& s = self(p);
                if (!s.native_ || s.stopping()) return {};
                return {ngtcp2_abi::ngtcp2_conn_get_streams_uni_left2(s.native_), s.datagram_space()};
            },
            .expand = [](void* p, nx_quic_window const* credit) noexcept -> int {
                return credit ? self(p).expand(*credit) : NX_QUIC_ERROR;
            },
            .reserve = [](void* p, std::size_t n, std::size_t replay) noexcept {
                auto& s = self(p);
                s.reserved_ = n;
                s.replay_limit_ = std::min(replay, queue_capacity);
            },
            .ticket = [](void* p, std::uint32_t lifetime, std::uint32_t count) noexcept -> int {
                auto& s = self(p);
                if (!s.ready_ || !s.handshake_ || !s.binding_.has(NX_QUIC_ZERO_RTT)) return NX_QUIC_ERROR;
                return s.ticket_(s, lifetime, count);
            },
            .http = [](void* p, std::int64_t id, nx_quic_bytes prefix) noexcept -> int {
                auto& s = self(p);
                auto* stream = s.find(id);
                if (!s.http3_.active() || !stream || stream->http || !prefix.size ||
                    prefix.size > s.http_prefix_.size()) return NX_QUIC_ERROR;
                stream->http = std::make_unique<HttpStream>();
                s.http_prefix_size_ = prefix.size;
                std::copy_n(prefix.data, prefix.size, s.http_prefix_.begin());
                return NX_QUIC_OK;
            },
            .fetch = [](void* p, std::int64_t id, nx_quic_document const* source) noexcept -> int {
                auto& s = self(p);
                auto* stream = s.find(id);
                if (!source || !s.binding_.server || !s.binding_.tunnel->document || !stream || !stream->http ||
                    stream->http->document || stream->request != RequestKind::none) return NX_QUIC_ERROR;
                auto& doc = stream->http->document.emplace();
                auto copy = [](nx_quic_bytes bytes) {
                    return bytes.size ? std::string(reinterpret_cast<char const*>(bytes.data), bytes.size) : std::string{};
                };
                doc.path = copy(source->path);
                doc.host = copy(source->origin);
                doc.request = copy(source->request);
                doc.port = source->port;
                doc.secure = source->secure;
                doc.head = source->head;
                stream->request = RequestKind::document;
                s.requests_.push(s.streams_, stream->slot);
                s.changed(true);
                return NX_QUIC_OK;
            },
            .hold = [](void* p, std::int64_t id) noexcept -> int {
                auto* stream = self(p).find(id);
                if (!stream || stream->phase != Phase::opening) return NX_QUIC_ERROR;
                stream->phase = Phase::held;
                return NX_QUIC_OK;
            },
            .now_ns = [](void* p) noexcept -> std::uint64_t { return self(p).now_; }
        };
        return {
            .version = NX_QUIC_PORT_ABI, .size = sizeof(nx_quic_port_v1), .context = gateway,
            .open = [](void* p, std::uint32_t flags) noexcept -> nx_quic_stream* { return self(p).open(flags); },
            .headers = [](void* p, std::int64_t id, nx_h3_field const* fields, std::size_t n, unsigned flags) noexcept -> int {
                return self(p).submit_headers(id, fields, n, flags);
            },
            .write = [](void* p, std::int64_t id, nx_quic_bytes data, unsigned flags, std::size_t* n) noexcept -> int {
                auto& s = self(p);
                auto* stream = s.find(id);
                if (!stream || !n) return NX_QUIC_ERROR;
                auto rc = s.queue(*stream, data, flags & NX_QUIC_END, *n);
                if (rc == NX_QUIC_BLOCKED) stream->blocked = true;
                return rc;
            },
            .reset = [](void* p, std::int64_t id, std::uint64_t code) noexcept -> int {
                auto& s = self(p);
                auto* stream = s.find(id);
                return stream && s.reset(stream->handle(), code) ? NX_QUIC_OK : NX_QUIC_ERROR;
            },
            .datagram_limit = [](void* p, std::int64_t id) noexcept -> std::size_t {
                return id < 0 ? self(p).datagram_limit() : 0;
            },
            .datagram = [](void* p, std::int64_t id, nx_quic_bytes prefix, nx_quic_bytes data) noexcept -> int {
                return id < 0 ? self(p).queue_datagram(prefix, data) : NX_QUIC_ERROR;
            },
            .consume = [](void* p, std::int64_t id, std::size_t n) noexcept -> int { return self(p).credit(id, n); },
            .export32 = [](void* p, nx_quic_bytes label, nx_quic_bytes context, Byte* result) noexcept -> int {
                auto& s = self(p);
                return s.handshake_ ? s.exporter_(s, label, context, result) : NX_QUIC_ERROR;
            },
            .forward = &forward,
            .write_record = [](void* p, std::int64_t id, nx_quic_bytes header, nx_quic_bytes payload) noexcept -> int {
                auto& s = self(p);
                auto* stream = s.find(id);
                if (!stream || stream->output_fin || stream->http || stream->output_stopped ||
                    stream->transport_closed || stream->phase == Phase::reset || s.stopping()) return NX_QUIC_ERROR;
                auto room = stream->output.available();
                if (header.size > room || payload.size > room - header.size) {
                    stream->blocked = true;
                    return NX_QUIC_BLOCKED;
                }
                auto& output = stream->output;
                if (header.size + payload.size && !output.offset() && output.empty()) {
                    auto written = output.write_prefix(header.size + payload.size, [&](std::span<Byte> bytes) noexcept {
                        if (header.size) std::memcpy(bytes.data(), header.data, header.size);
                        if (payload.size) std::memcpy(bytes.data() + header.size, payload.data, payload.size);
                        return true;
                    });
                    if (!written) return NX_QUIC_ERROR;
                } else if (!output.append({header.data, header.size}) || !output.append({payload.data, payload.size}))
                    return NX_QUIC_ERROR;
                s.tx_.push(s.streams_, stream->slot);
                return NX_QUIC_OK;
            }
        };
    }

    Gateway::Gateway(Binding const& binding, Routes routes, nghttp3::nghttp3_mem memory, Export exporter, Ticket ticket)
        : binding_(binding), routes_(routes), memory_(memory),
          stream_limit_(Profile::auto_stream_window(binding.transport)),
          exporter_(exporter), ticket_(ticket), port_(port(this)) {
        now_ = timestamp();
        application_ = binding_.application->create(binding_.configuration, binding_.server ? NX_INBOUND : NX_OUTBOUND,
                                                     &port_, now_);
    }
    Gateway::~Gateway() {
        request_stop();
        joined();
        drain();
        if (application_) binding_.application->destroy(application_);
    }

    auto Gateway::open_outbound(Destination const& dst) -> std::expected<Opened, int> {
        if (!available() || binding_.server) return std::unexpected(NX_QUIC_ERROR);
        if (replaying_) return std::unexpected(NX_QUIC_BLOCKED);
        std::int64_t id = -1;
        std::uint32_t flags{};
        Opened result;
        now_ = timestamp();
        auto rc = binding_.tunnel->open_outbound(application_, &dst, &id, &result.flow, &flags, now_);
        if (rc) {
            if (auto* st = id >= 0 ? find(id) : nullptr) abandon(st->handle());
            return std::unexpected(rc);
        }
        if (dst.network == NX_TCP) {
            auto* st = id >= 0 ? find(id) : nullptr;
            if (!st || !st->local || st->borrowed) return std::unexpected(NX_QUIC_ERROR);
            st->borrowed = true;
            result.channel = st->handle();
            result.early_write = flags & NX_QUIC_ALLOW_WRITE;
        } else if (!result.flow.generation) return std::unexpected(NX_QUIC_ERROR);
        result.retire = flags & NX_QUIC_RETIRE;
        return result;
    }

    auto Gateway::claim() noexcept -> std::optional<Handle> {
        if (stopping() || !requests_.count) return {};
        auto& stream = *streams_[requests_.pop(streams_)];
        stream.borrowed = true;
        return stream.handle();
    }
    auto Gateway::respond(Handle h, int result) -> bool {
        auto* s = get(h);
        if (!s || stopping() || s->phase != Phase::routing || s->transport_closed) return false;
        if (binding_.tunnel->route_result(application_, &s->descriptor, result)) {
            (void)reset(h);
            return false;
        }
        s->phase = result == NX_QUIC_OK ? Phase::ready : Phase::rejected;
        changed();
        return true;
    }

    auto Gateway::queue(Stream& s, nx_quic_bytes data, bool end, std::size_t& consumed) -> int {
        consumed = 0;
        if (s.output_fin || s.transport_closed || s.output_stopped || s.phase == Phase::reset || stopping())
            return NX_QUIC_ERROR;
        if (s.http) {
            auto& http = *s.http;
            if (http.end || http.sent || (data.data != http.body.data() && data.size > 16 * 1024 * 1024 - http.body.size())) return NX_QUIC_ERROR;
            if (data.size && data.data != http.body.data()) http.body.insert(http.body.end(), data.data, data.data + data.size);
            consumed = data.size;
            http.end = end;
            return NX_QUIC_OK;
        }
        auto n = std::min(data.size, s.output.available());
        if (!s.output.append({data.data, n})) return NX_QUIC_ERROR;
        consumed = n;
        if (n == data.size && end) s.output_fin = true;
        if (s.pending_output()) tx_.push(streams_, s.slot);
        return n == data.size ? NX_QUIC_OK : NX_QUIC_BLOCKED;
    }

    auto Gateway::send(Handle h, Bytes bytes, bool early) -> std::optional<std::size_t> {
        auto* s = get(h);
        if (!s || (s->phase != Phase::ready && !(early && s->phase == Phase::opening))) return {};
        std::size_t n;
        if (queue(*s, {bytes.data(), bytes.size()}, false, n) < 0) return {};
        if (n) changed();
        return n;
    }
    auto Gateway::close_output(Handle h, bool early) noexcept -> bool {
        auto* s = get(h);
        if (!s || (s->phase != Phase::ready && !(early && s->phase == Phase::opening))) return false;
        if (s->output_fin) return true;
        std::size_t n;
        if (queue(*s, {}, true, n)) return false;
        changed();
        return true;
    }
    auto Gateway::read(Handle h, std::span<Byte> output) -> std::optional<Read> {
        auto* s = get(h);
        if (!s || (s->phase != Phase::ready && s->phase != Phase::closed)) return {};
        auto n = s->input.pull(output);
        if (n && native_) {
            if (s->transport_closed) ngtcp2::ngtcp2_conn_extend_max_offset(native_, n);
            else if (credit(s->id, n)) return {};
            changed();
        }
        return Read{n, s->input_fin && !s->input.size()};
    }

    auto Gateway::reset(Handle h, std::uint64_t code) noexcept -> bool {
        auto* s = get(h);
        if (!s || !native_ || s->transport_closed) return false;
        requests_.remove(streams_, s->slot);
        tx_.remove(streams_, s->slot);
        s->phase = Phase::reset;
        if (s->control && priority_ == h) priority_.reset();
        s->reset_code = code;
        if (s->id >= 0) resets_.push(streams_, s->slot);
        changed();
        return true;
    }
    // ngtcp2 may synchronously close the stream. Dispatch shutdown only
    // after returning from the plugin callback that requested the reset.
    auto Gateway::flush_resets() noexcept -> int {
        while (resets_.count) {
            auto& stream = *streams_[resets_.pop(streams_)];
            if (stream.transport_closed || stream.id < 0) continue;
            if (stream.http && http3_.active()) {
                if (http3_.shutdown_read(stream.id)) return ngtcp2::err_callback_failure;
                http3_.shutdown_write(stream.id);
            }
            if (auto rc = ngtcp2::ngtcp2_conn_shutdown_stream(native_, 0, stream.id, stream.reset_code))
                return rc;
        }
        return 0;
    }
    auto Gateway::abandon(Handle h) noexcept -> void {
        auto* s = get(h);
        if (!s) return;
        s->borrowed = false;
        s->abandoned = true;
        if (s->transport_closed || !native_ || s->id < 0) release(*s);
        else if (!stopping() && s->phase != Phase::reset && !s->http &&
                 !(s->phase == Phase::rejected && s->output_fin) &&
                 !(s->input_fin && s->output_fin && s->fin_accepted && !s->input.size()))
            (void)reset(h);
        changed();
    }
}
