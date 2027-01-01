module;
#include "../../../include/nexus/protocol_quic_profile.h"
export module relay.quic_application;
import std;
import crypto;
import tls.schedule;
import quic.connection;
import quic.cid_registry;
import quic.http3;
import quic.stream_slots;
import quic.stream_output;
import ngtcp2;
import nghttp3;
export import relay.quic_application_gateway;

export namespace relay::quic_app {
    // Only native QUIC callbacks depend on the TLS implementation and
    // registry capacity. Routing, HTTP/3, flow credit, packet leases and
    // stream ownership share the same non-templated gateway.
    template<class Tls, class Registry>
    class Application : public Gateway {
    public:
        using Transport = quic::Connection<Tls, Application>;
        using Gateway::connection_closed;
        using Gateway::stop_sending;
        using Gateway::handshake_complete;
    private:
        Tls& tls_;
        Registry& registry_;
        quic::SessionHandle owner_;
        Transport* transport_ = nullptr;
        std::uint8_t worker_;
        bool stamp_;
        using Output = std::expected<std::size_t, int>;

        static auto export_key(Gateway& gateway, nx_quic_bytes label, nx_quic_bytes context, Byte* result) -> int {
            auto& self = static_cast<Application&>(gateway);
            auto master = self.tls_.exporter_master();
            if (!master || !label.data || !result) return NX_QUIC_ERROR;
            auto material = tls::export_keying_material(master->hash, master->secret,
                {reinterpret_cast<char const*>(label.data), label.size}, {context.data, context.size}, 32);
            if (!material || material->view().size() != 32) return NX_QUIC_ERROR;
            std::ranges::copy(material->view(), result);
            return NX_QUIC_OK;
        }
        static auto issue_ticket(Gateway& gateway, std::uint32_t lifetime, std::uint32_t count) -> int {
            auto& self = static_cast<Application&>(gateway);
            if constexpr (requires { self.tls_.issue_early_ticket(*self.transport_, lifetime, count); })
                return self.tls_.issue_early_ticket(*self.transport_, lifetime, count) ? NX_QUIC_OK : NX_QUIC_ERROR;
            return NX_QUIC_ERROR;
        }

        auto write_http(std::span<Byte> output, ngtcp2::ngtcp2_path* path) -> Output {
            if (!http3_.active()) return 0;
            std::array<nghttp3::nghttp3_vec, 16> vectors;
            auto pending = http3_.write(vectors);
            if (!pending) return std::unexpected(pending.error());
            if (pending->stream < 0) return 0;
            std::array<ngtcp2::ngtcp2_vec, 16> data;
            for (std::size_t i = 0; i < pending->vectors; ++i) data[i] = {vectors[i].base, vectors[i].len};
            auto result = transport_->write_stream(output, path, nullptr, pending->stream,
                std::span(data).first(pending->vectors), pending->fin, now_);
            if (!result) {
                if (result.error() != ngtcp2::err_stream_data_blocked) return std::unexpected(result.error());
                http3_.block(pending->stream);
                return 0;
            }
            if (result->stream_bytes >= 0)
                if (auto error = http3_.accepted(pending->stream, result->stream_bytes)) return std::unexpected(error);
            return result->packet_bytes;
        }
        auto write_stream(std::span<Byte> output, ngtcp2::ngtcp2_path* path) -> Output {
            auto queued = tx_.count;
            if (!queued) return 0;
            auto credit = ngtcp2_abi::ngtcp2_conn_get_max_data_left2(native_);
            auto usable = credit - std::min<std::uint64_t>(credit, reserved_);
            for (std::size_t i = 0; i < queued && tx_.count; ++i) {
                auto slot = priority_ ? priority_->slot : tx_.rotate(streams_);
                auto& s = *streams_[slot];
                if (!s.pending_output()) {
                    if (s.control) priority_.reset();
                    tx_.remove(streams_, slot);
                    continue;
                }
                auto budget = s.control ? credit : usable;
                if (!budget && s.output.pending()) {
                    if (s.control) return 0;
                    continue;
                }
                auto result = s.output.write_to(*transport_, output, path, s.id, s.output_fin, now_, budget);
                if (!result) {
                    if (result.error() != ngtcp2::err_stream_data_blocked) return std::unexpected(result.error());
                    tx_.remove(streams_, slot);
                    if (s.control) return 0;
                    continue;
                }
                if (s.output_fin && !s.output.pending() && result->stream_bytes >= 0) {
                    s.fin_accepted = true;
                    s.output.release_if_drained();
                    if (s.control) {
                        priority_.reset();
                        if (auto rc = event(s, NX_QUIC_STREAM_SENT)) return std::unexpected(rc);
                    }
                    changed();
                }
                if (!s.pending_output()) tx_.remove(streams_, slot);
                if (result->packet_bytes || s.control) return result->packet_bytes;
            }
            return 0;
        }
        auto write_datagram(std::span<Byte> output, ngtcp2::ngtcp2_path* path) -> Output {
            if (!available() || replaying_) return 0;
            nx_quic_bytes header, payload;
            while (next_datagram(header, payload)) {
                auto limit = datagram_limit();
                if (header.size > limit || payload.size > limit - header.size) { datagram_result(false); continue; }
                std::array<ngtcp2::ngtcp2_vec, 2> data{{
                    {const_cast<Byte*>(header.data), header.size}, {const_cast<Byte*>(payload.data), payload.size}
                }};
                auto result = transport_->write_datagram(output, path, nullptr, 0,
                    std::span(data).subspan(header.size ? 0 : 1), now_);
                if (!result) return std::unexpected(result.error());
                if (result->accepted) datagram_result(true);
                if (!result->accepted || result->packet_bytes) return result->packet_bytes;
            }
            return 0;
        }

    public:
        Application(Tls& tls, Registry& registry, quic::SessionHandle owner, Binding const& binding,
                    Routes routes, nghttp3::nghttp3_mem memory, std::uint8_t worker = 0, bool stamp = false)
            : Gateway(binding, routes, memory, export_key, issue_ticket),
              tls_(tls), registry_(registry), owner_(owner), worker_(worker), stamp_(stamp) {}

        auto attach(Transport& t) noexcept -> void { transport_ = &t; }
        auto stamp_connection_id(std::span<Byte> cid) noexcept -> void {
            if (stamp_ && !cid.empty()) cid.front() = worker_;
        }
        auto add_connection_id(Transport&, ngtcp2::ngtcp2_cid const& id,
                               ngtcp2::ngtcp2_stateless_reset_token const&) noexcept -> int {
            return registry_.insert(owner_, {id.data, id.datalen}) ? 0 : ngtcp2::err_callback_failure;
        }
        auto remove_connection_id(Transport&, ngtcp2::ngtcp2_cid const& id) noexcept -> int {
            (void)registry_.remove(owner_, {id.data, id.datalen});
            return 0;
        }
        auto allow_early_data() -> void {
            native_ = transport_->native();
            failed_ |= !binding_.has(NX_QUIC_ZERO_RTT) || signal(NX_QUIC_EARLY_OFFER, peer_frame());
        }
        auto accept_early_data() -> void {
            failed_ |= signal(NX_QUIC_EARLY_ACCEPT) != 0;
            replay_.clear();
            replay_limit_ = 0;
            changed();
        }
        auto reject_early_data() -> void {
            failed_ |= signal(NX_QUIC_EARLY_REJECT) != 0;
            if (early_) begin_replay();
        }
        auto accept_server_early_data() -> void {
            native_ = transport_->native();
            failed_ |= !binding_.has(NX_QUIC_ZERO_RTT) || signal(NX_QUIC_EARLY_ACCEPT);
        }
        auto handshake_complete(Transport& t) -> int {
            if (!tls_.complete() || stopping()) return ngtcp2::err_callback_failure;
            native_ = t.native();
            handshake_ = true;
            early_ = false;
            if (binding_.has(NX_QUIC_HTTP3))
                if (auto rc = start_http()) return rc;
            if (auto rc = signal(NX_QUIC_HANDSHAKE_DONE, peer_frame())) return rc;
            changed();
            return reopen();
        }
        auto handshake_confirmed(Transport&) -> int { return 0; }
        auto stream_data(Transport&, unsigned flags, std::int64_t id, std::uint64_t offset, Bytes bytes, void* owner) -> int {
            return on_data(flags, id, offset, bytes, owner, false);
        }
        auto early_stream_data(Transport&, unsigned flags, std::int64_t id, std::uint64_t offset, Bytes bytes, void* owner) -> int {
            return on_data(flags, id, offset, bytes, owner, true);
        }
        auto stream_acked(Transport&, std::int64_t id, std::uint64_t offset, std::uint64_t size, void* owner) -> int {
            return on_ack(id, offset, size, owner);
        }
        auto stream_close(Transport&, unsigned flags, std::int64_t id, std::uint64_t rx, std::uint64_t tx, void* owner) -> int {
            return on_close(flags, id, rx, tx, owner);
        }
        auto stream_reset(Transport&, std::int64_t id, std::uint64_t size, std::uint64_t code, void* owner) -> int {
            return on_reset(id, size, code, owner, false);
        }
        auto stop_sending(Transport&, std::int64_t id, std::uint64_t code, void* owner) -> int {
            return on_reset(id, 0, code, owner, true);
        }
        auto stream_limit(Transport&, std::int64_t id, std::uint64_t, void* owner) -> int { return on_limit(id, owner); }
        auto stream_limit(Transport&, bool, std::uint64_t) -> int { changed(); return 0; }
        auto datagram(Transport&, Bytes bytes) -> int { return on_datagram(bytes); }
        auto early_datagram(Transport&, Bytes bytes) -> int { return on_datagram(bytes); }
        auto connection_closed(Transport&, int) noexcept -> void {
            native_ = nullptr;
            request_stop();
            http3_.stop();
            tls_.cancel();
        }
        auto output(std::span<Byte> bytes, std::uint64_t now, ngtcp2::ngtcp2_path* path) -> Output {
            if (stopping()) return std::unexpected(ngtcp2::err_callback_failure);
            now_ = now;
            native_ = transport_->native();
            if (auto rc = flush_resets()) return std::unexpected(rc);
            // The control stream owns the reserved connection credit.
            // Flush it before any previously queued application data.
            if (priority_) {
                auto urgent = write_stream(bytes, path);
                if (!urgent || *urgent) return urgent;
                if (priority_) return transport_->write_packet(bytes, path, nullptr, now);
            }
            auto result = turns_.write([&](unsigned type) -> Output {
                if (!type) return write_http(bytes, path);
                if (type == 1) return write_stream(bytes, path);
                return write_datagram(bytes, path);
            });
            if (!result || *result) return result;
            return transport_->write_packet(bytes, path, nullptr, now);
        }
    };
}
