// Shared nghttp3 stream table and callback hooks for HTTP/3 CONNECT and XHTTP sessions.
export module quic.http3_stream_table;
import std;
import capy;
import containers.flat_id_map;
import http.header;
import http2.headers;
import nghttp3;
import ngtcp2;
import quic.cid_registry;

export namespace quic {
    template<class Registry, class StreamT, bool ServerSide, std::size_t Streams>
    class Http3StreamTable {
    protected:
        Registry& registry_;
        SessionHandle owner_;
        capy::async_event& event_;
        std::size_t pending_aborts_ = 0;

    public:
        static constexpr bool is_server = ServerSide;
        using Stream = StreamT;
        containers::FlatIdMap<std::int64_t, Stream> streams;
        bool dead = false, goaway = false;

        Http3StreamTable(Registry& registry, SessionHandle owner, capy::async_event& event)
            : registry_(registry), owner_(owner), event_(event) {
            streams.reserve(std::min<std::size_t>(Streams, 16));
        }

        static constexpr auto stream_capacity() noexcept -> std::size_t { return Streams; }
        auto changed() noexcept -> void { event_.set(); }

        auto add_connection_id(ngtcp2::ngtcp2_cid const& cid, ngtcp2::ngtcp2_stateless_reset_token const&) noexcept -> int {
            return registry_.insert(owner_, std::span(cid.data).first(cid.datalen)) ? 0 : ngtcp2::err_callback_failure;
        }
        auto remove_connection_id(ngtcp2::ngtcp2_cid const& cid) noexcept -> int {
            (void)registry_.remove(owner_, std::span(cid.data).first(cid.datalen));
            return 0;
        }

        auto find(std::int64_t id) noexcept -> Stream* {
            auto it = streams.find(id);
            return it == streams.end() ? nullptr : &it->second;
        }
        auto open(std::int64_t id) -> Stream* {
            if (dead || goaway || streams.size() >= Streams) return nullptr;
            auto [it, inserted] = streams.try_emplace(id);
            return inserted ? &it->second : nullptr;
        }
        auto fail(Stream& stream) noexcept -> void {
            stream.failed = true;
            if (!stream.closed && !stream.abort) {
                stream.abort = true;
                ++pending_aborts_;
            }
            changed();
        }
        auto take_abort() noexcept -> std::optional<std::pair<std::int64_t, std::uint64_t>> {
            if (!pending_aborts_) return {};
            for (auto& [id, stream] : streams) {
                if (std::exchange(stream.abort, false)) {
                    --pending_aborts_;
                    return std::pair{id, std::uint64_t{nghttp3::h3_request_cancelled}};
                }
            }
            pending_aborts_ = 0;
            return {};
        }

        auto begin_headers(std::int64_t id, bool trailers) -> int {
            if constexpr (ServerSide) {
                if (!trailers && !open(id)) return nghttp3::err_callback_failure;
            }
            return 0;
        }
        auto header(std::int64_t id, nghttp3::nghttp3_rcbuf* name, nghttp3::nghttp3_rcbuf* value, bool trailers) -> int {
            auto* stream = find(id);
            if (!stream || stream->failed || stream->retired || trailers) return 0;
            auto key = nghttp3::nghttp3_rcbuf_get_buf(name);
            auto field = nghttp3::nghttp3_rcbuf_get_buf(value);
            auto available = http::max_header_bytes - stream->header_bytes;
            if (stream->complete || stream->headers.size() >= 100 ||
                key.len > available || field.len > available - key.len) {
                fail(*stream);
                return 0;
            }
            stream->header_bytes += key.len + field.len;
            stream->headers.emplace_back(
                std::string(reinterpret_cast<char const*>(key.base), key.len),
                std::string(reinterpret_cast<char const*>(field.base), field.len));
            return 0;
        }
        auto end_headers(std::int64_t id, bool fin, bool trailers) noexcept -> int {
            if (auto* stream = find(id); stream && !stream->retired) {
                if (!trailers) {
                    stream->complete = true;
                    if constexpr (!ServerSide && requires(Stream& s) { s.status_code; }) {
                        stream->status_code = 0;
                        auto status = std::ranges::find(stream->headers, std::string_view(":status"),
                            [](auto const& x) noexcept -> auto const& { return x.name; });
                        if (status != stream->headers.end()) {
                            std::uint16_t code = 0;
                            auto const& v = status->value;
                            auto [end, ec] = std::from_chars(v.data(), v.data() + v.size(), code);
                            if (ec == std::errc{} && end == v.data() + v.size()) stream->status_code = code;
                        }
                    }
                }
                stream->remote_end |= fin;
                changed();
            }
            return 0;
        }
        auto end_stream(std::int64_t id) noexcept -> int { return end_headers(id, true, true); }
        auto data(std::int64_t id, std::span<std::uint8_t const> bytes) noexcept -> int {
            auto* stream = find(id);
            if (!stream) return 0;
            stream->credited = false;
            if (stream->failed || stream->retired) return 0;
            if (!stream->complete || !stream->input.append(bytes)) {
                fail(*stream);
                return 0;
            }
            stream->credited = true;
            changed();
            return 0;
        }
        auto defer_body_credit(std::int64_t id) noexcept -> bool {
            auto* stream = find(id);
            return stream && stream->credited;
        }
        auto data_acked(std::int64_t id, std::uint64_t count) noexcept -> int {
            auto* stream = find(id);
            if (!stream || count > stream->output.size() - stream->acked) return nghttp3::err_callback_failure;
            stream->acked += count;
            if (stream->acked == stream->output.size()) {
                stream->output.clear();
                stream->acked = 0;
                stream->supplied = false;
                changed();
            }
            return 0;
        }
        auto read_data(std::int64_t id, std::span<nghttp3::nghttp3_vec> vectors, std::uint32_t& flags) noexcept
            -> nghttp3::nghttp3_ssize {
            auto* stream = find(id);
            if (!stream || stream->failed || stream->retired) return nghttp3::err_wouldblock;
            if (stream->fin_requested) flags = nghttp3::data_flag_eof;
            if (stream->supplied || stream->output.empty() || vectors.empty())
                return stream->fin_requested ? 0 : nghttp3::err_wouldblock;
            vectors[0] = {stream->output.data(), stream->output.size()};
            stream->supplied = true;
            return 1;
        }
        auto fin_accepted(std::int64_t id) noexcept -> void {
            if (auto* stream = find(id)) stream->fin_written = true;
            changed();
        }
        auto receive_closed(std::int64_t id, std::uint64_t) noexcept -> void {
            if (auto* stream = find(id); stream && !stream->retired) fail(*stream);
        }
        auto send_closed(std::int64_t id, std::uint64_t code) noexcept -> void { receive_closed(id, code); }
        auto closed_reclaimed(std::int64_t id, std::uint64_t, std::uint64_t, std::size_t& discard_bytes) noexcept -> bool {
            auto it = streams.find(id);
            if (it == streams.end()) return true;
            if (std::exchange(it->second.abort, false) && pending_aborts_) --pending_aborts_;
            if (it->second.retired) {
                streams.erase(it);
                changed();
                return true;
            }
            if constexpr (ServerSide) {
                if (!it->second.accepted) {
                    discard_bytes = it->second.input.size();
                    streams.erase(it);
                    changed();
                    return true;
                }
            }
            auto& s = it->second;
            s.closed = true;
            s.failed |= !s.remote_end || !s.complete;
            s.output.clear();
            changed();
            return false;
        }
        auto closed(std::int64_t id, std::uint64_t rx, std::uint64_t tx) noexcept -> void {
            std::size_t discard = 0;
            (void)closed_reclaimed(id, rx, tx, discard);
        }
        auto shutdown(std::int64_t first_unprocessed) noexcept -> int {
            goaway = true;
            if constexpr (!ServerSide) {
                for (auto& [id, stream] : streams)
                    if (id >= first_unprocessed && !stream.closed) fail(stream);
            }
            changed();
            return 0;
        }
        auto stopping() noexcept -> void { dead = true; changed(); }
        auto h3_closed() noexcept -> void { stopping(); }
        auto transport_closed() noexcept -> void { stopping(); }
    };
}
