module relay:http_h3_connect;
import std;
import :http_stream;
import :http_input_ring;
import http.header;
import http2.headers;
import http2.client_types;
import quic.h3_datagram_boundary;
import quic.h3_datagram_session;
import quic.h3_datagram;
import quic.http3_client_profile;
import quic.cid_registry;
import quic.connection;
import quic.http3;
import quic.http3_stream_table;
import quic.native_memory;
import quic.datagram_port;
import quic.datagram_session;
import quic.tls_client;
import net.datagram_driver;
import net.udp_connect;
import quic.transport_options;
import platform.socket_options;
import containers.flat_id_map;
import crypto;
import ngtcp2;
import nghttp3;
import capy;
import corosio;

namespace relay::http_stream {
    namespace h3 = ::nghttp3;
    namespace q = ::ngtcp2;
    using H3Clock = std::chrono::steady_clock;
    using H3Deadline = std::optional<H3Clock::time_point>;

    inline constexpr std::size_t kH3StreamCapacity = 32;
    inline constexpr std::size_t kH3Window = 128 * 1024;
    inline constexpr std::size_t kH3MaxDatagramQueue = 256;

    inline auto h3_nv(std::string_view key, std::string_view value) noexcept -> h3::nghttp3_nv {
        bool const sensitive = header_ci_equal(key, "authorization") || header_ci_equal(key, "proxy-authorization") ||
                               header_ci_equal(key, "cookie") || header_ci_equal(key, "set-cookie");
        return {reinterpret_cast<std::uint8_t const*>(key.data()),
                reinterpret_cast<std::uint8_t const*>(value.data()),
                key.size(), value.size(), static_cast<std::uint8_t>(sensitive ? h3::nv_flag_never_index : h3::nv_flag_none)};
    }

    inline auto build_connect_udp_path(std::string_view host, std::uint16_t port) -> std::optional<std::string> {
        if (host.empty() || host.size() > 255 || host == "." || host == "..") return std::nullopt;
        static constexpr char kHex[] = "0123456789ABCDEF";
        std::string encoded;
        encoded.reserve(host.size() * 3 + 32);
        encoded += "/.well-known/masque/udp/";
        for (unsigned char c : host) {
            bool const unreserved = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
                (c >= '0' && c <= '9') || c == '-' || c == '.' || c == '_' || c == '~';
            if (unreserved) {
                encoded.push_back(static_cast<char>(c));
            } else if (c == ':') {
                encoded.push_back('%');
                encoded.push_back(kHex[(c >> 4) & 0x0fu]);
                encoded.push_back(kHex[c & 0x0fu]);
            } else {
                return std::nullopt;
            }
        }
        encoded.push_back('/');
        encoded += std::to_string(port);
        encoded.push_back('/');
        return encoded;
    }

    struct H3ConnectStream {
        using DatagramQueue = std::deque<std::vector<std::uint8_t>>;
        LazyInputRing input{kH3Window};
        std::vector<http2::Header> headers;
        WriteBuffer output;
        // Only a CONNECT-UDP stream can receive datagrams. Keep ordinary
        // byte streams free of deque blocks even with eager allocators.
        std::unique_ptr<DatagramQueue> rx_dgrams;
        std::size_t header_bytes = 0, acked = 0;
        bool accepted = false, complete = false, failed = false, closed = false, retired = false, abort = false;
        bool remote_end = false, fin_requested = false, fin_written = false, supplied = false, credited = false;
        bool is_datagram = false;
    };

    template<class Registry, bool ServerSide, std::size_t Streams, bool EnableDatagrams>
    class H3ConnectHooks : public quic::Http3StreamTable<Registry, H3ConnectStream, ServerSide, Streams> {
        using Base = quic::Http3StreamTable<Registry, H3ConnectStream, ServerSide, Streams>;

    public:
        using Stream = H3ConnectStream;
        struct OutboundPacket {
            std::int64_t stream = -1;
            std::vector<std::uint8_t> payload;
        };
        struct OutboundView {
            std::uint64_t stream = 0;
            std::span<std::uint8_t const> payload;
        };

        std::deque<OutboundPacket> tx_dgrams;

        using Base::Base;
        using Base::streams;
        using Base::dead;
        using Base::goaway;
        using Base::changed;
        using Base::find;
        using Base::fail;

        auto stopping() noexcept -> void { tx_dgrams.clear(); Base::stopping(); }

        auto open(std::int64_t id, bool datagram_stream = false) -> Stream* {
            auto* s = Base::open(id);
            if (s) s->is_datagram = datagram_stream;
            return s;
        }

        auto stream_state(std::uint64_t id) noexcept -> quic::Http3StreamState {
            if constexpr (!EnableDatagrams) {
                (void)id;
                return {};
            } else {
                auto* s = find(static_cast<std::int64_t>(id));
                if (!s || !s->is_datagram || s->failed || s->closed || s->retired) return {};
                return {quic::Http3StreamKind::datagram, !s->remote_end, !s->fin_requested};
            }
        }
        auto datagram(std::uint64_t id, std::span<std::uint8_t const> pkt) -> int {
            if constexpr (!EnableDatagrams) {
                (void)id; (void)pkt;
                return 0;
            } else {
                auto* s = find(static_cast<std::int64_t>(id));
                if (!s || !s->is_datagram || s->failed || s->closed || s->retired) return 0;
                auto parsed = quic::parse_proxy_datagram(pkt, true);
                if (!parsed) {
                    fail(*s);
                    return 0;
                }
                if (parsed->context_id == 0) {
                    if (!s->rx_dgrams) s->rx_dgrams = std::make_unique<Stream::DatagramQueue>();
                    if (s->rx_dgrams->size() >= kH3MaxDatagramQueue) return 0;
                    s->rx_dgrams->emplace_back(parsed->payload.begin(), parsed->payload.end());
                    changed();
                }
                return 0;
            }
        }
        auto datagram_output() -> std::optional<OutboundView> {
            if constexpr (!EnableDatagrams) return {};
            else {
                if (tx_dgrams.empty()) return {};
                return OutboundView{static_cast<std::uint64_t>(tx_dgrams.front().stream), tx_dgrams.front().payload};
            }
        }
        auto datagram_accepted() -> void { if (!tx_dgrams.empty()) { tx_dgrams.pop_front(); changed(); } }
        auto datagram_rejected() -> void { if (!tx_dgrams.empty()) { tx_dgrams.pop_front(); changed(); } }
        auto datagram_budget() const noexcept -> std::size_t { return quic::max_udp_payload + 1; }
    };

    template<class Bundle, class Driver>
    class H3StreamHandle {
        Bundle& bundle_;
        Driver& driver_;
        std::int64_t id_;
        Channel exchange_;
        bool released_ = false;

    public:
        H3StreamHandle(Bundle& bundle, Driver& driver, std::int64_t id) noexcept
            : bundle_(bundle), driver_(driver), id_(id) {}
        H3StreamHandle(H3StreamHandle const&) = delete;
        auto operator=(H3StreamHandle const&) -> H3StreamHandle& = delete;
        ~H3StreamHandle() { release(); }

        auto id() const noexcept -> std::int64_t { return id_; }
        auto exchange() noexcept -> Channel& { return exchange_; }
        auto state() noexcept { return bundle_.hooks.find(id_); }

        auto wait(H3Deadline deadline = {}) -> capy::task<bool> {
            if (bundle_.hooks.dead) co_return false;
            auto& event = driver_.changed();
            event.clear();
            auto [error] = deadline ? co_await corosio::timeout(event.wait(), *deadline) : co_await event.wait();
            co_return !error && !bundle_.hooks.dead;
        }

        auto respond(std::span<h3::nghttp3_nv const> fields, bool body) -> bool {
            auto* s = state();
            if (!s || s->failed || s->closed) return false;
            if (bundle_.app.h3().response(id_, fields, body)) {
                if (bundle_.app.h3().terminal_error()) { bundle_.app.request_stop(); driver_.notify(); }
                return false;
            }
            if (auto* cur = state()) cur->fin_requested = !body;
            driver_.notify();
            return true;
        }

        auto reply(Output& out, bool local) -> bool {
            Storage<h3::nghttp3_nv, 8> scratch(out.wire_count());
            return respond(out.wire(scratch, h3_nv), !local || !out.body().empty());
        }

        auto finish_local(std::span<std::uint8_t const> body, H3Deadline until) -> capy::task<bool> {
            return write(body, WriteMode::local, until);
        }

    private:
        enum class WriteMode { stream, finish, local };

        // A final local response carries unfiltered HTTP content. Stream
        // writes keep the same deadline across every encoded DATA chunk.
        auto write(std::span<std::uint8_t const> bytes, WriteMode mode, H3Deadline until) -> capy::task<bool> {
            bool const fin = mode != WriteMode::stream;
            if (!fin && bytes.empty()) co_return true;
            // reply() already submitted FIN with the headers for a bodyless response.
            bool const headers_only = mode == WriteMode::local && bytes.empty();
            bool submitted = headers_only;
            for (;;) {
                auto* s = state();
                if (!s || s->failed || s->retired || bundle_.hooks.dead) co_return false;
                if (submitted && bytes.empty() && (fin ? s->fin_written : s->output.empty())) co_return true;
                if (s->closed) co_return headers_only;
                if (!s->output.empty() || (fin && submitted)) {
                    if (!co_await wait(until)) co_return false;
                    continue;
                }
                if (s->fin_requested) co_return false;
                auto chunk = fin ? bytes : bytes.first(std::min(bytes.size(), 1024 * 1024 - exchange_.expansion()));
                if (!fin && exchange_.writing()) {
                    if (!exchange_.encode(chunk, s->output)) { release(); co_return false; }
                } else s->output.assign(chunk);
                s->fin_requested = fin;
                if (bundle_.app.h3().resume(id_)) {
                    if (bundle_.app.h3().terminal_error()) bundle_.app.request_stop();
                    release();
                    co_return false;
                }
                submitted = true;
                bytes = bytes.subspan(chunk.size());
                driver_.notify();
            }
        }

    public:
        auto send(std::span<std::uint8_t const> bytes, H3Deadline until = {}) -> capy::task<bool> {
            return write(bytes, WriteMode::stream, until);
        }

        auto read(std::span<std::uint8_t> output, H3Deadline until = {})
            -> capy::task<std::expected<std::size_t, std::string>> {
            if (output.empty()) co_return std::size_t{0};
            for (;;) {
                auto* s = state();
                if (!s || s->failed || s->retired || bundle_.hooks.dead)
                    co_return std::unexpected("HTTP/3 stream failed");
                auto data = s->input.peek();
                if (!data.empty()) {
                    auto decoded = exchange_.decode(data, output);
                    if (!decoded) co_return std::unexpected("HTTP/3 stream decoding failed");
                    if (s->closed) bundle_.app.discard_body(decoded->consumed);
                    else if (!bundle_.app.consume_body(id_, decoded->consumed))
                        co_return std::unexpected("HTTP/3 flow control failure");
                    if (!s->input.consume(decoded->consumed))
                        co_return std::unexpected("HTTP/3 input consumption failed");
                    driver_.notify();
                    if (decoded->written) co_return decoded->written;
                    continue;
                }
                if (s->remote_end) {
                    if (!exchange_.finish()) co_return std::unexpected("truncated HTTP/3 frame");
                    co_return std::size_t{0};
                }
                if (!co_await wait(until))
                    co_return std::unexpected("HTTP/3 read timed out");
            }
        }

        auto send_datagram(std::span<std::uint8_t const> payload) -> bool {
            auto* s = state();
            if (!s || !s->is_datagram || s->failed || s->closed || s->retired || bundle_.hooks.dead)
                return false;
            if (bundle_.hooks.tx_dgrams.size() >= kH3MaxDatagramQueue || payload.size() > quic::max_udp_payload)
                return false;
            if constexpr (requires { bundle_.app.datagram_fits(static_cast<std::uint64_t>(id_), 1 + payload.size()); }) {
                if (!bundle_.app.datagram_fits(static_cast<std::uint64_t>(id_), 1 + payload.size()))
                    return false;
            } else if (1 + payload.size() > bundle_.hooks.datagram_budget()) {
                return false;
            }
            std::vector<std::uint8_t> prefixed;
            prefixed.reserve(1 + payload.size());
            prefixed.push_back(0x00); // RFC 9298 context-id = 0
            prefixed.insert(prefixed.end(), payload.begin(), payload.end());
            bundle_.hooks.tx_dgrams.push_back({id_, std::move(prefixed)});
            driver_.notify();
            return true;
        }

        auto recv_datagram(H3Deadline until = {}) -> capy::task<std::optional<std::vector<std::uint8_t>>> {
            for (;;) {
                auto* s = state();
                if (!s || !s->is_datagram || s->failed || s->retired || bundle_.hooks.dead)
                    co_return std::nullopt;
                if (s->rx_dgrams && !s->rx_dgrams->empty()) {
                    auto pkt = std::move(s->rx_dgrams->front());
                    s->rx_dgrams->pop_front();
                    co_return pkt;
                }
                if (s->remote_end || s->closed) co_return std::nullopt;
                if (!co_await wait(until)) co_return std::nullopt;
            }
        }

        auto close_output(H3Deadline until = {}) -> capy::task<bool> {
            return write({}, WriteMode::finish, until);
        }

        auto cancel() noexcept -> void { release(); }

        auto release() noexcept -> void {
            if (std::exchange(released_, true)) return;
            auto* s = state();
            if (!s || s->retired) return;
            bundle_.app.discard_body(s->input.size());
            s->input.discard();
            if (s->is_datagram)
                std::erase_if(bundle_.hooks.tx_dgrams, [id = id_](auto const& p) { return p.stream == id; });
            if (s->closed) {
                bundle_.hooks.streams.erase(id_);
                if ((id_ & 3) == 0) bundle_.app.extend_client_streams(1);
            } else {
                s->retired = true;
                if (!s->remote_end || !s->fin_written) {
                    bundle_.hooks.fail(*s);
                    if (!bundle_.app.stopping() && bundle_.app.flush_pending())
                        bundle_.app.request_stop();
                }
            }
            driver_.notify();
        }
    };
}
