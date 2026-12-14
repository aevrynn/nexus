// MASQUE QUIC/H3 client hooks & HTTP response types module.
export module masque.client_hooks;
import std;
import capy;
import functional;
import http.header;
import masque.capsule;
import masque.connect_ip;
import masque.datagram;
import masque.http3;
import masque.ip_control;
import masque.ip_receiver;
import masque.udp_session;
import nghttp3;
import ngtcp2;
import quic.cid_registry;

export namespace masque {
    struct HttpResponse {
        unsigned status = 0;
        std::vector<std::pair<std::string, std::string>> fields;
        std::string body;
    };

    using HttpHeaderSink = functional::function_ref<void(std::string_view, std::string_view)>;
    using HttpBodySink = functional::function_ref<capy::task<bool>(std::string_view, std::chrono::steady_clock::time_point)>;

    enum class HttpError { transport, response };
    enum class UdpOpenError : std::uint8_t { transport, refused };

    struct HttpPost {
        std::string_view media_type;
        std::span<std::uint8_t const> bytes;
    };
}

export namespace masque::detail {
    inline constexpr std::size_t client_stream_window = 16 * 1024;
    using ClientRegistry = quic::CidRegistry<1, 8>;

    struct OutboundPacket { std::uint64_t stream = 0; std::vector<std::uint8_t> payload; };
    struct OutboundView { std::uint64_t stream = 0; std::span<std::uint8_t const> payload; };

    inline auto read_capsule_queue(CapsuleQueue& q, std::span<nghttp3::nghttp3_vec> out, std::uint32_t& flags) noexcept
        -> nghttp3::nghttp3_ssize {
        if (q.submitted >= q.items.size() || out.empty()) return nghttp3::err_wouldblock;
        std::size_t n = 0;
        while (n < out.size() && q.submitted < q.items.size()) {
            auto& v = q.items[q.submitted++];
            out[n++] = {v.data(), v.size()};
        }
        flags = nghttp3::data_flag_none;
        return static_cast<nghttp3::nghttp3_ssize>(n);
    }

    struct IpSink {
        std::deque<std::vector<std::uint8_t>>& rx_dgrams;
        capy::async_event& changed_event;
        std::array<AddressEntry, 8> addresses;
        std::array<RouteEntry, 16> routes_list;
        std::size_t address_count = 0, route_count = 0;
        std::uint64_t epoch = 0, route_epoch = 0;
        bool requested_v4 = false, requested_v6 = false;

        auto assigned(std::span<AddressEntry const> v) noexcept -> bool {
            for (auto const& address : v) {
                if (!address.request_id) continue;
                if (address.request_id != address.version ||
                    !(address.version == 4 ? requested_v4 : requested_v6)) return false;
            }
            std::ranges::copy(v, addresses.begin());
            address_count = v.size();
            ++epoch;
            changed_event.set();
            return true;
        }
        auto routes(std::span<RouteEntry const> v) noexcept -> bool {
            if (route_epoch && std::ranges::equal(v, std::span(routes_list).first(route_count),
                [](RouteEntry const& a, RouteEntry const& b) {
                    return a.version == b.version && a.protocol == b.protocol && a.first == b.first && a.last == b.last;
                })) return true;
            std::ranges::copy(v, routes_list.begin());
            route_count = v.size();
            ++route_epoch;
            changed_event.set();
            return true;
        }
        auto requested(std::span<AddressEntry const>) noexcept -> bool { return true; }
        auto packet(std::span<std::uint8_t const> pkt) noexcept -> void {
            if (rx_dgrams.size() >= 256) return;
            try { rx_dgrams.emplace_back(pkt.begin(), pkt.end()); }
            catch (std::bad_alloc const&) { return; }
            changed_event.set();
        }
    };

    struct ClientHooks {
        ClientRegistry& registry;
        quic::SessionHandle owner;
        capy::async_event& changed_event;
        bool ready = false;
        bool rejected = false;
        bool conn_closed = false, ip_mode = false, udp_capsule_negotiated = false;
        std::uint16_t connect_status = 0;
        struct Response {
            std::int64_t id;
            std::size_t limit;
            std::optional<std::uint64_t> length;
            HttpResponse result;
            std::size_t received = 0, uncredited = 0, header_bytes = 0;
            std::vector<std::pair<std::string, std::string>> fields;
            bool streaming = false, reset = false, reset_sent = false, rejected = false, closed = false, returned = false;
            std::optional<std::vector<std::uint8_t>> request;
            bool request_sent = false, headers = false, complete = false, allow_not_modified = false, allow_redirect = false;
        };
        struct UdpStream {
            std::int64_t id = -1;
            std::uint16_t slot = 0, status = 0;
            std::uint32_t waiters = 0;
            capy::async_event event;
            std::vector<std::pair<std::string, std::string>> fields; std::size_t header_bytes = 0;
            std::deque<std::vector<std::uint8_t>> rx_dgrams;
            CapsuleQueue tx_capsules;
            UdpCapsules<65527> capsules;
            std::uint64_t abort_code = 0;
            bool ready = false, rejected = false, refused = false, capsule_negotiated = false, peer_fin = false;
            bool closed = false, canceled = false, released = false, abort_pending = false, abort_sent = false;
        };
        std::array<std::optional<Response>, 4> responses;
        std::array<std::unique_ptr<UdpStream>, 4> udp_streams;
        UdpStream* last_udp = nullptr;
        bool http_goaway = false;
        std::optional<std::int64_t> goaway_id;
        std::size_t max_budget = 1200;
        std::int64_t stream = -1;
        std::vector<std::pair<std::string, std::string>> fields; std::size_t header_bytes = 0;
        std::deque<OutboundPacket> tx_dgrams;
        std::deque<std::vector<std::uint8_t>> rx_dgrams;
        CapsuleQueue udp_tx_capsules;
        std::vector<std::uint8_t> tx_capsule;
        std::size_t tx_cap_off = 0, tx_cap_acked = 0;
        bool tx_cap_submitted = false, tx_cap_packet = false, requested_addresses = false;
        UdpCapsules<65527> capsules;
        IpSink ip_sink{rx_dgrams, changed_event};
        IpReceiver<IpSink, 65535, 8, 16, 4> ip_rx{ip_sink};
        std::optional<std::pair<std::int64_t, std::uint64_t>> abort;

        ClientHooks(ClientRegistry& r, quic::SessionHandle h, capy::async_event& ev) noexcept
            : registry(r), owner(h), changed_event(ev) {}

        auto changed() noexcept -> void { changed_event.set(); }
        auto mark_conn_closed() noexcept -> void {
            conn_closed = true; ready = false; udp_tx_capsules.clear();
            for (auto& s : udp_streams) if (s) {
                s->ready = false; s->closed = true; s->tx_capsules.clear(); s->event.set(); reclaim_udp_slot(*s);
            }
        }
        auto h3_closed() noexcept -> void { mark_conn_closed(); }
        auto transport_closed() noexcept -> void { mark_conn_closed(); }
        auto stream_capacity() const noexcept -> std::size_t { return responses.size(); }
        auto find_udp(std::int64_t id) noexcept -> UdpStream* {
            if (last_udp && last_udp->id == id) return last_udp;
            for (auto& s : udp_streams) if (s && s->id == id) { last_udp = s.get(); return last_udp; }
            return nullptr;
        }
        auto resolve_udp(std::int64_t id, void* user) noexcept -> UdpStream* {
            auto* u = static_cast<UdpStream*>(user);
            return u && u->id == id ? u : find_udp(id);
        }
        auto has_free_udp_slot() const noexcept -> bool { return std::ranges::any_of(udp_streams, [](auto const& s) { return !s; }); }
        auto udp_stream_count() const noexcept -> std::size_t { return static_cast<std::size_t>(std::ranges::count_if(udp_streams, [](auto const& s) { return static_cast<bool>(s); })); }
        auto open_udp_slot(std::int64_t id) noexcept -> UdpStream* {
            for (std::size_t i = 0; i < udp_streams.size(); ++i) if (!udp_streams[i]) {
                try {
                    auto* raw = new (std::nothrow) UdpStream();
                    if (!raw) return nullptr;
                    raw->id = id; raw->slot = static_cast<std::uint16_t>(i);
                    udp_streams[i].reset(raw); last_udp = raw;
                    return raw;
                } catch (...) { return nullptr; }
            }
            return nullptr;
        }
        auto queue_udp_abort(UdpStream& u, std::uint64_t code) noexcept -> void {
            if (!u.closed && !u.abort_sent && !u.abort_pending) { u.abort_code = code; u.abort_pending = true; }
            u.event.set(); changed();
        }
        auto reclaim_udp_slot(UdpStream& u, nghttp3::nghttp3_conn* h3 = nullptr) noexcept -> void {
            if (!u.released || u.waiters || (!u.closed && !conn_closed)) return;
            auto slot = u.slot;
            if (h3 && u.id >= 0) (void)nghttp3_abi::nghttp3_conn_set_stream_user_data(h3, u.id, nullptr);
            if (last_udp == &u) last_udp = nullptr;
            udp_streams[slot].reset();
        }
        auto cancel_udp(std::int64_t id) noexcept -> void {
            auto* u = find_udp(id);
            if (!u) return;
            u->canceled = true; u->ready = false; u->rx_dgrams.clear(); u->tx_capsules.drop_unsent();
            std::erase_if(tx_dgrams, [id](auto const& p) { return p.stream == static_cast<std::uint64_t>(id); });
            queue_udp_abort(*u, nghttp3::h3_request_cancelled);
        }
        auto release_udp(std::int64_t id, nghttp3::nghttp3_conn* h3 = nullptr) noexcept -> void {
            auto* u = find_udp(id); if (!u) return;
            cancel_udp(id); u->released = true; reclaim_udp_slot(*u, h3);
        }
        auto http_response(std::int64_t id) noexcept -> std::optional<Response>* {
            auto entry = std::ranges::find_if(responses, [id](auto const& item) { return item && item->id == id; });
            return entry == responses.end() ? nullptr : &*entry;
        }
        auto has_http_response(std::int64_t id) const noexcept -> bool { return std::ranges::any_of(responses, [id](auto const& item) { return item && item->id == id; }); }
        auto reject_http(Response& response) noexcept -> int {
            response.rejected = true; response.reset = !response.closed && !response.reset_sent;
            changed(); return 0;
        }
        auto stream_state(std::uint64_t id) noexcept -> Http3StreamState {
            if (has_http_response(static_cast<std::int64_t>(id)))
                return {Http3StreamKind::no_datagram, true, false};
            if (auto* u = find_udp(static_cast<std::int64_t>(id)))
                return u->ready && !u->canceled && !u->released
                    ? Http3StreamState{Http3StreamKind::datagram, true, true} : Http3StreamState{};
            return static_cast<std::int64_t>(id) == stream && ready
                ? Http3StreamState{Http3StreamKind::datagram, true, true}
                : Http3StreamState{};
        }
        auto datagram(std::uint64_t id, std::span<std::uint8_t const> pkt) -> int {
            if (auto* u = find_udp(static_cast<std::int64_t>(id))) {
                if (!u->ready || u->canceled || u->released) return 0;
                auto parsed = parse_proxy_datagram(pkt, true);
                if (!parsed) { u->ready = false; queue_udp_abort(*u, 0x33); return 0; }
                if (parsed->context_id == 0 && u->rx_dgrams.size() < 256)
                    u->rx_dgrams.emplace_back(parsed->payload.begin(), parsed->payload.end());
                u->event.set(); changed(); return 0;
            }
            if (static_cast<std::int64_t>(id) != stream || !ready) return ngtcp2::err_callback_failure;
            if (ip_mode) {
                if (ip_rx.datagram(pkt) != IpReceiveStatus::active) { ready = false; abort = {id, 0x33}; }
                changed(); return 0;
            }
            auto parsed = parse_proxy_datagram(pkt, true);
            if (!parsed) { ready = false; abort = {id, 0x33}; return 0; }
            if (parsed->context_id == 0 && rx_dgrams.size() < 256)
                rx_dgrams.emplace_back(parsed->payload.begin(), parsed->payload.end());
            changed();
            return 0;
        }
        auto datagram_output() -> std::optional<OutboundView> {
            if (tx_dgrams.empty()) return {};
            return OutboundView{tx_dgrams.front().stream, tx_dgrams.front().payload};
        }
        auto datagram_accepted() -> void { if (!tx_dgrams.empty()) tx_dgrams.pop_front(); }
        auto datagram_rejected() -> void { if (!tx_dgrams.empty()) tx_dgrams.pop_front(); }
        auto datagram_budget() const noexcept -> std::size_t { return max_budget; }
        auto closed_cb(std::int64_t id) noexcept -> void { if (id == stream) { ready = false; udp_tx_capsules.clear(); } }
        auto closed(std::int64_t id, std::uint64_t, std::uint64_t) noexcept -> void {
            closed_cb(id);
            if (auto* u = find_udp(id)) {
                u->ready = false; u->closed = true; u->abort_pending = false; u->tx_capsules.clear(); u->event.set();
                reclaim_udp_slot(*u);
                return;
            }
            if (auto* entry = http_response(id)) {
                if ((*entry)->returned) entry->reset();
                else { (*entry)->closed = true; (*entry)->reset = false; if (!(*entry)->complete) (*entry)->rejected = true; }
            }
        }
        auto receive_closed(std::int64_t id, std::uint64_t) noexcept -> void {
            closed_cb(id);
            if (auto* u = find_udp(id)) { u->ready = false; u->rejected = true; u->event.set(); return; }
            if (auto* entry = http_response(id); entry && !(*entry)->complete) (void)reject_http(**entry);
        }
        auto send_closed(std::int64_t id, std::uint64_t code) noexcept -> void { receive_closed(id, code); }
        auto begin_headers(std::int64_t id, bool trailers, void* user = nullptr) -> int {
            if (auto* entry = http_response(id)) { (*entry)->fields.clear(); (*entry)->header_bytes = 0; return 0; }
            if (auto* u = resolve_udp(id, user)) { if (!trailers && !u->canceled && !u->released) { u->fields.clear(); u->header_bytes = 0; } return 0; }
            if (id != stream || trailers) return nghttp3::err_callback_failure;
            fields.clear(); header_bytes = 0;
            return 0;
        }
        auto header(std::int64_t id, nghttp3::nghttp3_rcbuf* k, nghttp3::nghttp3_rcbuf* v, bool trailers, void* user = nullptr) -> int {
            auto* entry = http_response(id);
            auto* u = entry ? nullptr : resolve_udp(id, user);
            if (entry && (*entry)->rejected) return 0;
            if (u && (u->canceled || u->released || u->rejected || trailers)) return 0;
            if (!entry && !u && id != stream) return nghttp3::err_callback_failure;
            auto& target = entry ? (*entry)->fields : (u ? u->fields : fields);
            auto& hbytes = entry ? (*entry)->header_bytes : (u ? u->header_bytes : header_bytes);
            auto a = nghttp3::nghttp3_rcbuf_get_buf(k); auto b = nghttp3::nghttp3_rcbuf_get_buf(v);
            auto const avail = http::max_header_bytes - hbytes;
            if (target.size() >= 100 || a.len > avail || b.len > avail - a.len) {
                if (entry) return reject_http(**entry);
                if (u) { u->rejected = true; queue_udp_abort(*u, nghttp3::h3_request_cancelled); return 0; }
                return nghttp3::err_callback_failure;
            }
            hbytes += a.len + b.len;
            target.emplace_back(std::string(reinterpret_cast<char const*>(a.base), a.len),
                                std::string(reinterpret_cast<char const*>(b.base), b.len));
            return 0;
        }
        auto regular_headers(Response& response, bool trailers) -> int {
            if (response.rejected) return 0;
            if (trailers) return response.headers ? 0 : reject_http(response);
            auto& fields = response.fields;
            auto status = std::ranges::find(fields, std::string(":status"), [](auto const& x) noexcept -> auto const& { return x.first; });
            if (status == fields.end() || status->second.size() != 3)
                return reject_http(response);
            auto const& value = status->second;
            unsigned code = 0;
            auto [end, error] = std::from_chars(value.data(), value.data() + value.size(), code);
            if (error != std::errc{} || end != value.data() + value.size())
                return reject_http(response);
            if (code >= 100 && code < 200) return 0;
            auto unchanged = code == 304 && response.allow_not_modified;
            auto redirect = response.allow_redirect && http::redirect_status(code);
            auto accepted = response.request ? code >= 200 && code < 300 : code == 200 || unchanged || redirect;
            if (response.headers || !accepted) return reject_http(response);
            for (auto const& [name, value] : fields) {
                if (unchanged) break;
                if (name == "content-encoding" && !std::ranges::equal(value, std::string_view("identity"),
                    [](char a, char b) { return a == b || (a >= 'A' && a <= 'Z' && a - 'A' + 'a' == b); }))
                    return reject_http(response);
                if (name == "content-length") {
                    std::uint64_t length = 0;
                    auto end = value.data() + value.size();
                    auto [parsed, error] = std::from_chars(value.data(), end, length);
                    if (response.length || error != std::errc{} || parsed != end || length > response.limit)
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
        auto end_headers(std::int64_t id, bool fin, bool trailers, void* user = nullptr) -> int {
            if (auto* entry = http_response(id)) return regular_headers(**entry, trailers);
            if (auto* u = resolve_udp(id, user)) {
                if (u->canceled || u->released || u->rejected || trailers) return 0;
                auto kind = classify_connect_udp_response(u->fields, u->status);
                if (kind == ConnectUdpStatus::informational && !fin) { u->fields.clear(); u->header_bytes = 0; return 0; }
                if (kind == ConnectUdpStatus::accepted && !fin && !u->ready) {
                    u->ready = true;
                    u->capsule_negotiated = parse_capsule_protocol(u->fields);
                } else {
                    u->rejected = true;
                    u->refused = (kind == ConnectUdpStatus::refused);
                    queue_udp_abort(*u, nghttp3::h3_request_cancelled);
                }
                u->fields.clear(); u->event.set(); changed(); return 0;
            }
            if (id != stream || trailers) return nghttp3::err_callback_failure;
            if (ip_mode) {
                auto status = std::ranges::find_if(fields, [](auto const& header) { return header.first == ":status"; });
                if (status != fields.end() && status->second.size() == 3 &&
                    status->second[0] == '1' && status->second != "101") return 0;
                std::vector<http::HeaderField> headers; headers.reserve(fields.size());
                for (auto const& [k, v] : fields) headers.push_back({k, v});
                ready = !fin && parse_connect_ip_response(headers).has_value();
                rejected = !ready; changed(); return 0;
            }
            auto kind = classify_connect_udp_response(fields, connect_status);
            if (kind == ConnectUdpStatus::informational && !fin) { fields.clear(); header_bytes = 0; return 0; }
            if (kind == ConnectUdpStatus::accepted && !fin && !ready) {
                ready = true;
                udp_capsule_negotiated = parse_capsule_protocol(fields);
            } else {
                rejected = true;
                fields.clear();
                if (fin && kind == ConnectUdpStatus::accepted) return nghttp3::err_callback_failure;
            }
            fields.clear(); changed(); return 0;
        }
        auto defer_body_credit(std::int64_t id) noexcept -> bool {
            auto* entry = http_response(id);
            return entry && (*entry)->streaming && !(*entry)->rejected;
        }
        auto data(std::int64_t id, std::span<std::uint8_t const> bytes, void* user = nullptr) -> int {
            if (auto* entry = http_response(id)) {
                auto& response = **entry;
                if (response.rejected) return 0;
                auto limit = response.length.value_or(response.limit);
                auto& body = response.result.body;
                if (!response.headers || bytes.size() > limit - response.received ||
                    (response.streaming && bytes.size() > client_stream_window - response.uncredited))
                    return reject_http(response);
                body.append(reinterpret_cast<char const*>(bytes.data()), bytes.size());
                response.received += bytes.size();
                if (response.streaming) { response.uncredited += bytes.size(); changed(); }
                return 0;
            }
            if (auto* u = resolve_udp(id, user)) {
                if (u->canceled || u->released || u->rejected) return 0;
                auto r = u->capsules.feed(bytes, [&](auto pkt) {
                    if (u->ready && u->rx_dgrams.size() < 256) u->rx_dgrams.emplace_back(pkt.begin(), pkt.end());
                });
                if (r == UdpInput::malformed || r == UdpInput::too_large) { u->ready = false; u->rejected = true; queue_udp_abort(*u, 0x10e); }
                u->event.set(); changed(); return 0;
            }
            if (id != stream) return nghttp3::err_callback_failure;
            if (ip_mode) {
                if (ip_rx.feed(bytes).status != IpReceiveStatus::active) { ready = false; abort = {id, 0x10e}; }
                changed(); return 0;
            }
            auto r = capsules.feed(bytes, [&](auto pkt) {
                if (ready && rx_dgrams.size() < 256) rx_dgrams.emplace_back(pkt.begin(), pkt.end());
            });
            if (r == UdpInput::malformed || r == UdpInput::too_large) { ready = false; abort = {id, 0x10e}; }
            changed(); return 0;
        }
        auto peek_abort() const noexcept -> std::optional<std::pair<std::int64_t, std::uint64_t>> {
            if (abort) return abort;
            for (auto const& r : responses)
                if (r && r->reset) return std::pair{r->id, std::uint64_t{nghttp3::h3_request_cancelled}};
            for (auto const& s : udp_streams)
                if (s && s->abort_pending) return std::pair{s->id, s->abort_code};
            return {};
        }
        auto confirm_abort(std::int64_t id) noexcept -> void {
            if (abort && abort->first == id) { abort.reset(); return; }
            if (auto* r = http_response(id); r && (*r)->reset) { (*r)->reset = false; (*r)->reset_sent = true; return; }
            if (auto* s = find_udp(id); s && s->abort_pending) { s->abort_pending = false; s->abort_sent = true; }
        }
        auto data_acked(std::int64_t id, std::uint64_t size, void* user = nullptr) -> int {
            if (auto* u = resolve_udp(id, user)) {
                if (!u->tx_capsules.ack(size)) return nghttp3::err_callback_failure;
                u->event.set(); changed(); return 0;
            }
            if (id == stream && !ip_mode) return udp_tx_capsules.ack(size) ? 0 : nghttp3::err_callback_failure;
            if (id == stream && size <= tx_capsule.size() - tx_cap_acked) {
                tx_cap_acked += size;
                if (tx_cap_acked == tx_capsule.size()) { tx_capsule.clear(); tx_cap_off = 0; tx_cap_acked = 0; tx_cap_submitted = false; }
            }
            return 0;
        }
        auto end_stream(std::int64_t id, void* user = nullptr) -> int {
            if (auto* entry = http_response(id)) {
                auto& response = **entry;
                if (response.rejected) return 0;
                response.complete = response.headers && (!response.length || response.received == *response.length);
                if (!response.complete) return reject_http(response);
                changed(); return 0;
            }
            if (auto* u = resolve_udp(id, user)) {
                if (!u->canceled && !u->released && !u->rejected)
                    (void)u->capsules.finish([&](auto pkt) {
                        if (u->ready && u->rx_dgrams.size() < 256) u->rx_dgrams.emplace_back(pkt.begin(), pkt.end());
                    });
                u->peer_fin = true; u->ready = false; u->event.set(); changed(); return 0;
            }
            if (id != stream || rejected) return 0;
            if (ip_mode) { (void)ip_rx.finish(); }
            else (void)capsules.finish([&](auto pkt) { if (ready && rx_dgrams.size() < 256) rx_dgrams.emplace_back(pkt.begin(), pkt.end()); });
            ready = false; changed(); return 0;
        }
        auto shutdown(std::int64_t first_unprocessed) -> int {
            http_goaway = true;
            goaway_id = goaway_id ? std::min(*goaway_id, first_unprocessed) : first_unprocessed;
            if (stream >= 0 && stream >= first_unprocessed) { ready = false; rejected = true; }
            for (auto& s : udp_streams) if (s && s->id >= first_unprocessed) { s->ready = false; s->rejected = true; s->event.set(); }
            for (auto& response : responses)
                if (response && response->id >= first_unprocessed && !response->complete) (void)reject_http(*response);
            changed(); return 0;
        }
        auto read_data(std::int64_t id, std::span<nghttp3::nghttp3_vec> out, std::uint32_t& flags, void* user = nullptr) -> nghttp3::nghttp3_ssize {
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
            if (auto* u = resolve_udp(id, user)) {
                if (u->canceled || u->released) return nghttp3::err_wouldblock;
                return read_capsule_queue(u->tx_capsules, out, flags);
            }
            if (id == stream && !ip_mode) return read_capsule_queue(udp_tx_capsules, out, flags);
            if (id != stream || tx_cap_submitted || tx_cap_off >= tx_capsule.size() || out.empty())
                return nghttp3::err_wouldblock;
            out[0] = {tx_capsule.data() + tx_cap_off, tx_capsule.size() - tx_cap_off};
            tx_cap_submitted = true;
            flags = nghttp3::data_flag_none;
            return 1;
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
