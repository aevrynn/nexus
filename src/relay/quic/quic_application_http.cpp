module;
#include "../../../include/nexus/protocol_quic_profile.h"
module relay.quic_application_gateway;
import std;
import relay.quic_application_profile;
import relay.quic_application_stream;
import quic.http3;
import quic.http3_headers;
import nghttp3;
import ngtcp2;

namespace relay::quic_app {
    auto Gateway::start_http() -> int {
        nghttp3::nghttp3_settings settings{};
        nghttp3::nghttp3_settings_default_versioned(nghttp3::settings_version, &settings);
        settings.qpack_max_dtable_capacity = settings.qpack_encoder_max_dtable_capacity = 4096;
        settings.qpack_blocked_streams = 1024;
        if (auto rc = http3_.start(binding_.server, settings, memory_)) return rc;
        if (binding_.server) nghttp3::nghttp3_conn_set_max_client_streams_bidi(http3_.native(), 1024);
        nghttp3::nghttp3_conn_set_max_concurrent_streams(http3_.native(), 1024);
        std::array<std::int64_t, 3> ids{};
        for (auto& id : ids) if (auto rc = ngtcp2::ngtcp2_conn_open_uni_stream(native_, &id, nullptr)) return rc;
        return http3_.bind(ids[0], ids[1], ids[2]);
    }
    auto Gateway::read_http(std::int64_t id, Bytes bytes, bool fin, std::size_t credited) -> int {
        if (credited) {
            auto* s = find(id);
            if (!s || !s->http) return ngtcp2::err_callback_failure;
            s->http->credited += credited;
        }
        auto consumed = http3_.read(id, bytes, fin, now_);
        return consumed ? http_credit(id, *consumed) : ngtcp2::err_callback_failure;
    }
    auto Gateway::http_credit(std::int64_t id, std::size_t n) noexcept -> int {
        // A split application prefix may already have been credited before
        // HTTP/3 was selected. nghttp3 can defer consumption until QPACK
        // unblocks, so retire that credit across all later callbacks.
        if (auto* stream = find(id); stream && stream->http) {
            auto& prior = stream->http->credited;
            auto overlap = std::min(n, prior);
            prior -= overlap;
            n -= overlap;
        }
        return credit(id, n);
    }
    auto Gateway::submit_headers(std::int64_t id, nx_h3_field const* fields, std::size_t count,
                                 unsigned flags) -> int {
        auto* s = find(id);
        if (!s || !s->http || !http3_.active() || !fields || !count || count > 66) return NX_QUIC_ERROR;
        std::array<nghttp3::nghttp3_nv, 66> output;
        for (std::size_t i = 0; i < count; ++i) {
            auto& h = fields[i];
            if (!h.name_size || !h.name || (h.value_size && !h.value)) return NX_QUIC_ERROR;
            output[i] = {reinterpret_cast<Byte const*>(h.name), reinterpret_cast<Byte const*>(h.value),
                         h.name_size, h.value_size, nghttp3::nv_flag_never_index};
        }
        auto body = !(flags & NX_QUIC_END);
        auto headers = std::span(output).first(count);
        auto rc = binding_.server ? http3_.response(id, headers, body) : http3_.request(id, headers, body, s);
        if (rc) return NX_QUIC_ERROR;
        if (!body) s->http->end = true;
        changed();
        return NX_QUIC_OK;
    }
    auto Gateway::connection_closed(Http&, int) noexcept -> void {
        for (auto& slot : streams_) if (slot && slot->http) slot->http->headers.clear();
    }
    auto Gateway::begin_headers(Http&, std::int64_t id, bool, void*) -> int {
        auto* s = find(id);
        if (!s || !s->http) return nghttp3::err_callback_failure;
        s->http->headers.clear();
        return 0;
    }
    auto Gateway::header(Http&, std::int64_t id, std::int32_t, nghttp3::nghttp3_rcbuf* name,
                         nghttp3::nghttp3_rcbuf* value, std::uint8_t, bool, void*) -> int {
        auto* s = find(id);
        return s && s->http && s->http->headers.append(name, value) ? 0 : nghttp3::err_callback_failure;
    }
    auto Gateway::end_headers(Http&, std::int64_t id, bool fin, bool trailer, void*) -> int {
        auto* s = find(id);
        if (!s || !s->http) return nghttp3::err_callback_failure;
        auto fields = s->http->headers.fields();
        std::array<nx_h3_field, 64> views;
        if (fields.size() > views.size()) return nghttp3::err_callback_failure;
        for (std::size_t i = 0; i < fields.size(); ++i) {
            auto& h = fields[i];
            views[i] = {h.name.data(), h.value.data(), h.name.size(), h.value.size()};
        }
        auto flags = NX_QUIC_HTTP | (fin ? NX_QUIC_END : 0) | (trailer ? NX_QUIC_TRAILERS : 0);
        auto rc = binding_.application->headers(application_, &s->descriptor, views.data(), fields.size(), flags);
        s->http->headers.clear();
        return rc ? nghttp3::err_callback_failure : 0;
    }
    auto Gateway::data(Http&, std::int64_t id, Bytes bytes, void*) -> int {
        auto* s = find(id);
        if (!s || !s->http) return nghttp3::err_callback_failure;
        auto& offset = s->http->received;
        std::size_t consumed{};
        auto rc = binding_.application->data(application_, &s->descriptor, offset,
                                             {bytes.data(), bytes.size()}, NX_QUIC_HTTP, &consumed);
        if (rc || consumed > bytes.size()) return nghttp3::err_callback_failure;
        offset += bytes.size();
        return credit(id, consumed);
    }
    auto Gateway::end_stream(Http&, std::int64_t id, void*) -> int {
        auto* s = find(id);
        if (!s || !s->http) return nghttp3::err_callback_failure;
        std::size_t ignored{};
        auto rc = binding_.application->data(application_, &s->descriptor, s->http->received, {},
                                             NX_QUIC_HTTP | NX_QUIC_END, &ignored);
        return rc ? nghttp3::err_callback_failure : 0;
    }
    auto Gateway::data_acked(Http&, std::int64_t id, std::uint64_t count, void*) -> int {
        if (auto* s = find(id); s && s->http) {
            auto& h = *s->http;
            if (count > h.body.size() - h.acked) return nghttp3::err_callback_failure;
            h.acked += count;
            if (h.end && h.acked == h.body.size()) {
                std::vector<Byte>{}.swap(h.body);
                h.sent = h.acked = 0;
            }
        }
        return 0;
    }
    auto Gateway::read_data(Http&, std::int64_t id, std::span<nghttp3::nghttp3_vec> out,
                            std::uint32_t& flags, void*) -> nghttp3::nghttp3_ssize {
        auto* s = find(id);
        return s && s->http ? s->http->read(out, flags) : nghttp3::err_wouldblock;
    }
    auto Gateway::document(Handle h, std::uint16_t status, std::string_view metadata, std::vector<Byte> body) -> bool {
        auto* s = get(h);
        if (!s || !s->http || s->transport_closed || stopping()) return false;
        auto& buffer = s->http->body;
        buffer = std::move(body);
        auto rc = binding_.tunnel->document(application_, &s->descriptor, status,
            {reinterpret_cast<Byte const*>(metadata.data()), metadata.size()}, {buffer.data(), buffer.size()});
        if (rc) return false;
        if (s->http->document->head) std::vector<Byte>{}.swap(buffer);
        changed();
        return true;
    }
}
