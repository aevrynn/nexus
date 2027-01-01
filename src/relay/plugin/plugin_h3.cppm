// Optional HTTP/3 bootstrap for protocols that use raw QUIC after login.
module;
#include "../../../include/nexus/protocol_runtime.h"
module relay:plugin_h3;
import std;
import ngtcp2;
import nghttp3;
import quic.http3;
import quic.http3_headers;
import http.header;

namespace relay::plugin::quic_host {
    struct Bootstrap {
        using H3 = quic::Http3<Bootstrap>;
        nx_h3_headers callback;
        void* user;
        ngtcp2::ngtcp2_conn* transport = nullptr;
        bool server = false, submitted = false, received = false;
        quic::Http3Headers<> fields;
        H3 h3{*this};

        Bootstrap(nx_h3_headers callback, void* user) : callback(callback), user(user) {}
        static auto owns(std::int64_t id) noexcept -> bool { return id == 0 || (id & 2); }
        auto start(ngtcp2::ngtcp2_conn* native, bool inbound, nghttp3::nghttp3_mem memory) -> int {
            transport = native;
            server = inbound;
            nghttp3::nghttp3_settings settings{};
            nghttp3::nghttp3_settings_default_versioned(nghttp3::settings_version, &settings);
            if (h3.start(server, settings, memory)) return ngtcp2::err_callback_failure;
            if (server) nghttp3::nghttp3_conn_set_max_client_streams_bidi(h3.native(), 1);
            std::array<std::int64_t, 3> ids;
            for (auto& id : ids)
                if (ngtcp2::ngtcp2_conn_open_uni_stream(native, &id, nullptr)) return ngtcp2::err_callback_failure;
            if (h3.bind(ids[0], ids[1], ids[2])) return ngtcp2::err_callback_failure;
            std::int64_t request = -1;
            if (!server && (ngtcp2::ngtcp2_conn_open_bidi_stream(native, &request, nullptr) || request != 0))
                return ngtcp2::err_callback_failure;
            return 0;
        }
        auto submit(std::span<nx_h3_field const> headers) -> bool {
            if (submitted || !h3.active() || (server && !received) || headers.empty() || headers.size() > 64) return false;
            std::array<nghttp3::nghttp3_nv, 64> out;
            std::size_t left = 16384, count = 0;
            for (auto const& field : headers) {
                if (!field.name || !field.name_size || field.name_size > left ||
                    field.value_size > left - field.name_size || (!field.value && field.value_size)) return false;
                std::string_view name(field.name, field.name_size);
                std::string_view value(field.value ? field.value : "", field.value_size);
                auto token = name.starts_with(':') ? name.substr(1) : name;
                if (token.empty() || !std::ranges::all_of(token, [](char c) {
                        return http::header_token(c) && !(c >= 'A' && c <= 'Z');
                    }) || !http::valid_header_field_value(value)) return false;
                left -= name.size() + value.size();
                out[count++] = {reinterpret_cast<std::uint8_t const*>(name.data()),
                    reinterpret_cast<std::uint8_t const*>(value.data()), name.size(), value.size(),
                    nghttp3::nv_flag_never_index};
            }
            auto view = std::span(out).first(count);
            submitted = !(server ? h3.response(0, view) : h3.request(0, view));
            return submitted;
        }
        auto credit(std::int64_t id, std::size_t size) -> int {
            if (!size) return 0;
            if (ngtcp2::ngtcp2_conn_extend_max_stream_offset(transport, id, size)) return ngtcp2::err_callback_failure;
            ngtcp2::ngtcp2_conn_extend_max_offset(transport, size);
            return 0;
        }
        auto input(std::int64_t id, std::span<std::uint8_t const> bytes, bool fin, std::uint64_t now) -> int {
            auto read = h3.read(id, bytes, fin, now);
            return read ? credit(id, *read) : ngtcp2::err_callback_failure;
        }
        template<class Connection>
        auto flush(Connection& c, std::span<std::uint8_t> packet, std::uint64_t now) -> std::expected<std::size_t, int> {
            std::array<nghttp3::nghttp3_vec, 16> vectors;
            auto next = h3.write(vectors);
            if (!next) return std::unexpected(next.error());
            if (next->stream >= 0) {
                std::array<ngtcp2::ngtcp2_vec, 16> data;
                for (std::size_t i = 0; i < next->vectors; ++i) data[i] = {vectors[i].base, vectors[i].len};
                auto result = c.write_stream(packet, nullptr, nullptr, next->stream,
                    std::span(data).first(next->vectors), next->fin, now);
                if (!result) {
                    if (result.error() != ngtcp2::err_stream_data_blocked) return std::unexpected(result.error());
                    h3.block(next->stream);
                } else {
                    if (result->stream_bytes >= 0 && h3.accepted(next->stream, result->stream_bytes))
                        return std::unexpected(ngtcp2::err_callback_failure);
                    if (result->packet_bytes) return result->packet_bytes;
                }
            }
            return c.write_packet(packet, nullptr, nullptr, now);
        }
        auto begin_headers(H3&, std::int64_t id, bool trailer, void*) -> int {
            return id || trailer || received ? nghttp3::err_callback_failure : 0;
        }
        auto header(H3&, std::int64_t, std::int32_t, nghttp3::nghttp3_rcbuf* name,
                    nghttp3::nghttp3_rcbuf* value, std::uint8_t, bool, void*) -> int {
            return fields.append(name, value) ? 0 : nghttp3::err_callback_failure;
        }
        auto end_headers(H3&, std::int64_t, bool, bool, void*) -> int {
            std::array<nx_h3_field, 64> views;
            std::size_t count = 0;
            for (auto const& field : fields.fields())
                views[count++] = {field.name.data(), field.value.data(), field.name.size(), field.value.size()};
            received = !callback(user, views.data(), count);
            fields.clear();
            return received ? 0 : nghttp3::err_callback_failure;
        }
        auto closing(H3&, int) noexcept -> bool { return true; }
        auto connection_closed(H3&, int) noexcept -> void { fields.clear(); }
        auto data(H3&, std::int64_t, std::span<std::uint8_t const> bytes, void*) -> int {
            return bytes.empty() ? 0 : nghttp3::err_callback_failure;
        }
        auto deferred_consume(H3&, std::int64_t id, std::size_t size, void*) -> int { return credit(id, size); }
        auto data_acked(H3&, std::int64_t, std::uint64_t, void*) -> int { return 0; }
        auto end_stream(H3&, std::int64_t, void*) -> int { return 0; }
        auto stream_closed(H3&, std::uint32_t, std::int64_t, std::uint64_t, std::uint64_t, void*) -> int { return 0; }
        auto stop_sending(H3&, std::int64_t id, std::uint64_t code, void*) -> int {
            return ngtcp2::ngtcp2_conn_shutdown_stream_read(transport, 0, id, code);
        }
        auto reset_stream(H3&, std::int64_t id, std::uint64_t code, void*) -> int {
            return ngtcp2::ngtcp2_conn_shutdown_stream_write(transport, 0, id, code);
        }
        auto shutdown(H3&, std::int64_t) -> int { return 0; }
        auto settings(H3&, nghttp3::nghttp3_settings const&) -> int { return 0; }
        auto read_data(H3&, std::int64_t, std::span<nghttp3::nghttp3_vec>, std::uint32_t&, void*)
            -> nghttp3::nghttp3_ssize { return nghttp3::err_wouldblock; }
    };
}
