module;
#include "../../../include/nexus/protocol_http_datagram.h"
module relay:http_h3_connect;
import std;
import :http_stream;
import :http_buffers;
import :http_h3_stream_io;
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
    inline constexpr std::size_t kH3StreamCapacity = 32;
    inline constexpr std::size_t kH3MaxDatagramQueue = 256;

    inline auto datagram_fields(nx_http_datagram_headers const& message,
                                std::span<h3::nghttp3_nv, NX_HTTP_DATAGRAM_FIELDS> scratch)
        -> std::span<h3::nghttp3_nv const> {
        if (!message.count || message.count > scratch.size()) return {};
        auto fields = std::span(message.fields).first(message.count);
        std::ranges::transform(fields, scratch.begin(), [](auto const& field) {
            return h3_nv(view(field.name), view(field.value));
        });
        return scratch.first(fields.size());
    }

    struct H3ConnectStream : H3ByteStream {
        using DatagramQueue = std::deque<std::vector<std::uint8_t>>;
        // Only a CONNECT-UDP stream can receive datagrams. Keep ordinary
        // byte streams free of deque blocks even with eager allocators.
        std::unique_ptr<DatagramQueue> rx_dgrams;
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
        nx_http_datagram_v1 const* datagrams = nullptr;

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
                if (!datagrams) return 0;
                std::size_t offset = 0;
                auto result = datagrams->decode(pkt.data(), pkt.size(), &offset);
                if (result == 1) return 0;
                if (result || offset > pkt.size()) { fail(*s); return 0; }
                if (!s->rx_dgrams) s->rx_dgrams = std::make_unique<Stream::DatagramQueue>();
                if (s->rx_dgrams->size() >= kH3MaxDatagramQueue) return 0;
                auto payload = pkt.subspan(offset);
                s->rx_dgrams->emplace_back(payload.begin(), payload.end());
                changed();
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
        auto datagram_budget() const noexcept -> std::size_t { return quic::max_udp_payload + NX_HTTP_DATAGRAM_PREFIX; }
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
            return wait_h3_stream_change(bundle_, driver_, deadline);
        }

        auto respond(std::span<h3::nghttp3_nv const> fields, bool body) -> bool {
            return respond_h3_stream(bundle_, driver_, id_, fields, body);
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

        auto accept_datagrams() -> bool {
            auto* stream = state();
            auto* datagrams = bundle_.hooks.datagrams;
            if (!stream || !datagrams) return false;
            nx_http_datagram_headers reply;
            if (datagrams->reply(&reply)) return false;
            std::array<h3::nghttp3_nv, NX_HTTP_DATAGRAM_FIELDS> scratch;
            auto fields = datagram_fields(reply, scratch);
            if (fields.empty()) return false;
            stream->is_datagram = true;
            return respond(fields, true);
        }

        auto send_datagram(std::span<std::uint8_t const> payload) -> bool {
            auto* s = state();
            auto* datagrams = bundle_.hooks.datagrams;
            if (!s || !s->is_datagram || !datagrams || s->failed || s->closed || s->retired || bundle_.hooks.dead ||
                bundle_.hooks.tx_dgrams.size() >= kH3MaxDatagramQueue || payload.size() > quic::max_udp_payload)
                return false;
            std::array<std::uint8_t, NX_HTTP_DATAGRAM_PREFIX> prefix;
            auto prefix_size = datagrams->prefix(prefix.data(), payload.size());
            if (!prefix_size || prefix_size > prefix.size()) return false;
            auto size = prefix_size + payload.size();
            if (!bundle_.app.datagram_fits(static_cast<std::uint64_t>(id_), size)) return false;
            std::vector<std::uint8_t> prefixed;
            prefixed.reserve(size);
            prefixed.insert(prefixed.end(), prefix.begin(), prefix.begin() + prefix_size);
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
            retire_h3_stream(bundle_, driver_, id_);
        }
    };
}
