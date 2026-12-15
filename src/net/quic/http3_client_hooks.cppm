export module quic.http3_client_hooks;
import std;
import capy;
import functional;
import http.header;
import nghttp3;
import ngtcp2;
import quic.cid_registry;

export namespace quic {
    struct Http3Response {
        unsigned status = 0;
        std::vector<std::pair<std::string, std::string>> fields;
        std::string body;
    };

    using Http3HeaderSink = functional::function_ref<void(std::string_view, std::string_view)>;
    using Http3BodySink = functional::function_ref<capy::task<bool>(std::string_view, std::chrono::steady_clock::time_point)>;

    enum class Http3Error { transport, response };

    struct Http3Post {
        std::string_view media_type;
        std::span<std::uint8_t const> bytes;
    };
}

export namespace quic::detail {
    inline constexpr std::size_t http3_client_stream_window = 16 * 1024;
    using Http3ClientRegistry = CidRegistry<1, 8>;

    struct Http3ClientHooks {
        Http3ClientRegistry& registry;
        SessionHandle owner;
        capy::async_event& changed_event;
        bool conn_closed = false;
        bool http_goaway = false;
        std::optional<std::int64_t> goaway_id;

        struct Response {
            std::int64_t id;
            std::size_t limit;
            std::optional<std::uint64_t> length;
            Http3Response result;
            std::size_t received = 0, uncredited = 0, header_bytes = 0;
            std::uint8_t informational_responses = 0;
            std::vector<std::pair<std::string, std::string>> fields;
            bool streaming = false, reset = false, reset_sent = false, rejected = false, closed = false, returned = false;
            std::optional<std::vector<std::uint8_t>> request;
            bool request_sent = false, headers = false, complete = false, allow_not_modified = false, allow_redirect = false;
        };

        std::array<std::optional<Response>, 4> responses;

        Http3ClientHooks(Http3ClientRegistry& r, SessionHandle h, capy::async_event& ev) noexcept
            : registry(r), owner(h), changed_event(ev) {}

        auto changed() noexcept -> void { changed_event.set(); }
        auto h3_closed() noexcept -> void { conn_closed = true; }
        auto transport_closed() noexcept -> void { conn_closed = true; }
        [[nodiscard]] auto stream_capacity() const noexcept -> std::size_t { return responses.size(); }

        auto http_response(std::int64_t id) noexcept -> std::optional<Response>* {
            auto entry = std::ranges::find_if(responses, [id](auto const& item) { return item && item->id == id; });
            return entry == responses.end() ? nullptr : &*entry;
        }

        auto reject_http(Response& response) noexcept -> int {
            response.rejected = true;
            response.reset = !response.closed && !response.reset_sent;
            changed();
            return 0;
        }

        auto closed(std::int64_t id, std::uint64_t, std::uint64_t) noexcept -> void {
            if (auto* entry = http_response(id)) {
                if ((*entry)->returned) entry->reset();
                else {
                    (*entry)->closed = true;
                    (*entry)->reset = false;
                    if (!(*entry)->complete) (*entry)->rejected = true;
                }
            }
        }

        auto receive_closed(std::int64_t id, std::uint64_t) noexcept -> void {
            if (auto* entry = http_response(id); entry && !(*entry)->complete)
                (void)reject_http(**entry);
        }

        auto send_closed(std::int64_t id, std::uint64_t code) noexcept -> void { receive_closed(id, code); }

        auto begin_headers(std::int64_t id, bool) -> int {
            if (auto* entry = http_response(id)) {
                (*entry)->fields.clear();
                (*entry)->header_bytes = 0;
                return 0;
            }
            return nghttp3::err_callback_failure;
        }

        auto header(std::int64_t id, nghttp3::nghttp3_rcbuf* k, nghttp3::nghttp3_rcbuf* v, bool) -> int {
            auto* entry = http_response(id);
            if (!entry) return nghttp3::err_callback_failure;
            if ((*entry)->rejected) return 0;
            auto& target = (*entry)->fields;
            auto a = nghttp3::nghttp3_rcbuf_get_buf(k);
            auto b = nghttp3::nghttp3_rcbuf_get_buf(v);
            auto const available = http::max_header_bytes - (*entry)->header_bytes;
            if (target.size() >= 100 || a.len > available || b.len > available - a.len)
                return reject_http(**entry);
            (*entry)->header_bytes += a.len + b.len;
            target.emplace_back(std::string(reinterpret_cast<char const*>(a.base), a.len),
                                std::string(reinterpret_cast<char const*>(b.base), b.len));
            return 0;
        }

        auto end_headers(std::int64_t id, bool, bool trailers) -> int {
            auto* entry = http_response(id);
            if (!entry) return nghttp3::err_callback_failure;
            auto& response = **entry;
            if (response.rejected) return 0;
            if (trailers) return response.headers ? 0 : reject_http(response);
            auto& fields = response.fields;
            auto status = std::ranges::find(fields, std::string(":status"),
                [](auto const& x) noexcept -> auto const& { return x.first; });
            if (status == fields.end() || status->second.size() != 3)
                return reject_http(response);
            auto const& value = status->second;
            unsigned code = 0;
            auto [end, error] = std::from_chars(value.data(), value.data() + value.size(), code);
            if (error != std::errc{} || end != value.data() + value.size())
                return reject_http(response);
            if (code >= 100 && code < 200) {
                if (++response.informational_responses > 8) return reject_http(response);
                return 0;
            }
            auto unchanged = code == 304 && response.allow_not_modified;
            auto redirect = response.allow_redirect && http::redirect_status(code);
            auto accepted = response.request ? code >= 200 && code < 300 : code == 200 || unchanged || redirect;
            if (response.headers || !accepted) return reject_http(response);
            for (auto const& [name, val] : fields) {
                if (unchanged) break;
                if (name == "content-encoding" && !std::ranges::equal(val, std::string_view("identity"),
                    [](char a, char b) { return a == b || (a >= 'A' && a <= 'Z' && a - 'A' + 'a' == b); }))
                    return reject_http(response);
                if (name == "content-length") {
                    std::uint64_t length = 0;
                    auto end_ptr = val.data() + val.size();
                    auto [parsed, ec] = std::from_chars(val.data(), end_ptr, length);
                    if (response.length || ec != std::errc{} || parsed != end_ptr || length > response.limit)
                        return reject_http(response);
                    response.length = length;
                }
            }
            response.result.status = code;
            if (unchanged) response.length = 0;
            response.result.fields = std::move(fields);
            response.headers = true;
            changed();
            return 0;
        }

        auto defer_body_credit(std::int64_t id) noexcept -> bool {
            auto* entry = http_response(id);
            return entry && (*entry)->streaming && !(*entry)->rejected;
        }

        auto data(std::int64_t id, std::span<std::uint8_t const> bytes) -> int {
            auto* entry = http_response(id);
            if (!entry) return nghttp3::err_callback_failure;
            auto& response = **entry;
            if (response.rejected) return 0;
            auto limit = response.length.value_or(response.limit);
            auto& body = response.result.body;
            if (!response.headers || bytes.size() > limit - response.received ||
                (response.streaming && bytes.size() > http3_client_stream_window - response.uncredited))
                return reject_http(response);
            body.append(reinterpret_cast<char const*>(bytes.data()), bytes.size());
            response.received += bytes.size();
            if (response.streaming) {
                response.uncredited += bytes.size();
                changed();
            }
            return 0;
        }

        [[nodiscard]] auto peek_abort() const noexcept -> std::optional<std::pair<std::int64_t, std::uint64_t>> {
            for (auto const& r : responses)
                if (r && r->reset) return std::pair{r->id, std::uint64_t{nghttp3::h3_request_cancelled}};
            return {};
        }

        auto confirm_abort(std::int64_t id) noexcept -> void {
            if (auto* r = http_response(id); r && (*r)->reset) {
                (*r)->reset = false;
                (*r)->reset_sent = true;
            }
        }

        auto end_stream(std::int64_t id) -> int {
            auto* entry = http_response(id);
            if (!entry) return 0;
            auto& response = **entry;
            if (response.rejected) return 0;
            response.complete = response.headers && (!response.length || response.received == *response.length);
            if (!response.complete) return reject_http(response);
            changed();
            return 0;
        }

        auto shutdown(std::int64_t first_unprocessed) -> int {
            http_goaway = true;
            goaway_id = goaway_id ? std::min(*goaway_id, first_unprocessed) : first_unprocessed;
            for (auto& response : responses)
                if (response && response->id >= first_unprocessed && !response->complete)
                    (void)reject_http(*response);
            changed();
            return 0;
        }

        auto read_data(std::int64_t id, std::span<nghttp3::nghttp3_vec> out, std::uint32_t& flags) -> nghttp3::nghttp3_ssize {
            if (auto* entry = http_response(id); entry && (*entry)->request) {
                auto& response = **entry;
                flags = nghttp3::data_flag_eof;
                auto& request = *response.request;
                if (response.request_sent || request.empty()) return 0;
                if (out.empty()) return nghttp3::err_wouldblock;
                out[0] = {request.data(), request.size()};
                response.request_sent = true;
                return 1;
            }
            return nghttp3::err_wouldblock;
        }

        auto add_connection_id(ngtcp2::ngtcp2_cid const& id, ngtcp2::ngtcp2_stateless_reset_token const&) noexcept -> int {
            return registry.insert(owner, {id.data, id.datalen}) ? 0 : ngtcp2::err_callback_failure;
        }

        auto remove_connection_id(ngtcp2::ngtcp2_cid const& id) noexcept -> int {
            (void)registry.remove(owner, {id.data, id.datalen});
            return 0;
        }
    };
}
