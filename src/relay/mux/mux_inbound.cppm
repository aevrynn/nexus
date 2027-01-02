module;
#include "../../../include/nexus/protocol_multiplex_transport.h"
// Generic inbound sing-mux handler for authenticated byte streams.
export module relay:mux_inbound;
import std;
import capy;
import corosio;
import config;
import rules;
import socks5;
import sniff.tcp;
import sniff.tcp_io;
import sniff.route_tcp;
import net.datagram_frame;
import net.stream_datagrams;
import :stream_datagrams;
import platform.stream_peer;
import mux.sing_wire;
import mux.h2mux_session;
import relay.stream_relay;
import :types;
import :route_interface;
import :traffic_interface;
import :session_interface;
import :relay_pool;
import :internal_decls;
import :mux_transport;
import relay.plugin;

namespace relay::mux_in {
    template<class Stream>
    auto read_session_request(Stream& s) -> capy::task<std::optional<mux::sing::SessionRequest>> {
        std::array<std::uint8_t, 2> head{};
        if (!co_await mux::sing::read_exact(s, head)) co_return std::nullopt;
        if (head[0] > mux::sing::version_1 ||
            (head[1] != mux::sing::proto_smux && head[1] != mux::sing::proto_h2mux)) co_return std::nullopt;
        bool padded = false;
        if (head[0] == mux::sing::version_1) {
            std::array<std::uint8_t, 1> pflag{};
            if (!co_await mux::sing::read_exact(s, pflag) || pflag[0] > 1) co_return std::nullopt;
            padded = pflag[0] != 0;
            if (padded) {
                std::array<std::uint8_t, 2> plen_bytes{};
                if (!co_await mux::sing::read_exact(s, plen_bytes)) co_return std::nullopt;
                std::size_t plen = (static_cast<std::size_t>(plen_bytes[0]) << 8) | plen_bytes[1];
                std::array<std::uint8_t, 512> scratch{};
                while (plen > 0) {
                    auto take = std::min(plen, scratch.size());
                    if (!co_await mux::sing::read_exact(s, std::span(scratch).first(take))) co_return std::nullopt;
                    plen -= take;
                }
            }
        }
        co_return mux::sing::SessionRequest{head[0], head[1], padded};
    }

    template<class Stream>
    auto read_exact_deadline(Stream& s, std::span<std::uint8_t> dst, Clock::time_point deadline) -> capy::task<bool> {
        while (!dst.empty()) {
            if (Clock::now() >= deadline) co_return false;
            auto r = co_await s.read(dst, deadline);
            if (!r || *r == 0 || *r > dst.size()) co_return false;
            dst = dst.subspan(*r);
        }
        co_return true;
    }

    template<class Stream>
    auto read_stream_request(Stream& s, Clock::time_point deadline) -> capy::task<std::optional<mux::sing::StreamRequest>> {
        std::array<std::uint8_t, 264> buf;
        if (!co_await read_exact_deadline(s, std::span(buf).first(3), deadline)) co_return std::nullopt;
        std::size_t rest_len = 0, pos = 3;
        if (buf[2] == 1) rest_len = 6;
        else if (buf[2] == 4) rest_len = 18;
        else if (buf[2] == 3) {
            if (!co_await read_exact_deadline(s, std::span(buf).subspan(3,1), deadline) || !buf[3]) co_return std::nullopt;
            pos = 4;
            rest_len = static_cast<std::size_t>(buf[3]) + 2;
        } else {
            co_return std::nullopt;
        }
        if (!co_await read_exact_deadline(s, std::span(buf).subspan(pos, rest_len), deadline)) co_return std::nullopt;
        auto parsed = mux::sing::decode_stream_request(std::span(buf).first(pos + rest_len));
        if (!parsed || !*parsed) co_return std::nullopt;
        co_return (*parsed)->first;
    }

    template<class Reader>
    struct SingMuxReader {
        Reader reader;
        Session& parent;
        auto read(std::span<std::uint8_t> out, std::optional<Clock::time_point> dl = {}) {
            parent.touched = Clock::now();
            return reader.read(out, dl);
        }
    };

    template<class VirtualStream>
    struct SingMuxServerStream {
        VirtualStream stream;
        Session& parent;
        bool response_written = false;

        SingMuxServerStream(VirtualStream&& handle, Session& p)
            : stream(std::move(handle)), parent(p) {}

        auto input() noexcept { return SingMuxReader{stream.reader(),parent}; }
        auto read(std::span<std::uint8_t> out, std::optional<Clock::time_point> dl = {}) {
            return input().read(out, dl);
        }
        auto send(std::span<std::uint8_t const> bytes, std::optional<Clock::time_point> = {}) -> capy::task<bool> {
            parent.touched = Clock::now();
            if (response_written) return stream.send(bytes);
            return send_first(bytes);
        }
        auto send_first(std::span<std::uint8_t const> bytes) -> capy::task<bool> {
            std::vector<std::uint8_t> prefixed;
            prefixed.reserve(1 + bytes.size());
            prefixed.push_back(mux::sing::status_success);
            prefixed.insert(prefixed.end(), bytes.begin(), bytes.end());
            if (!co_await stream.send(prefixed)) co_return false;
            response_written = true;
            co_return true;
        }
        auto send_error(std::string_view msg) -> capy::task<bool> {
            if (response_written) co_return false;
            response_written = true;
            auto wire = mux::sing::encode_stream_response({mux::sing::status_error, std::string(msg)});
            if (!co_await stream.send(wire)) co_return false;
            // send() can just enqueue DATA. Keep the handle until the
            // terminal response and END_STREAM reach the lower transport.
            co_return co_await stream.close_output();
        }
        auto close_output() -> capy::task<bool> {
            if (!response_written) {
                std::array<std::uint8_t, 1> ok{mux::sing::status_success};
                if (!co_await stream.send(ok)) co_return false;
                response_written = true;
            }
            co_return co_await stream.close_output();
        }
        auto cancel() noexcept -> void { stream.cancel(); }
        auto peer_closed() const noexcept -> bool {
            return parent.closed || platform::stream_peer_closed(parent.client.native_handle());
        }
    };

    template<class In>
    auto sniff_mux_stream(void* stream, sniff::TcpSniffer& sniffer, Clock::time_point deadline)
        -> capy::task<sniff::TcpReadResult> {
        auto& incoming = *static_cast<In*>(stream);
        std::array<std::uint8_t, 4096> bytes{};
        for (;;) {
            auto state = sniffer.limit();
            if (state.status != sniff::TcpStatus::need_more) co_return {sniff::TcpReadStop::classified, state, {}};
            if (Clock::now() >= deadline) co_return {sniff::TcpReadStop::deadline, state, {}};
            auto n = co_await incoming.read(std::span(bytes).first(std::min(bytes.size(), sniffer.remaining())), deadline);
            if (!n) {
                if (Clock::now() >= deadline) co_return {sniff::TcpReadStop::deadline, sniffer.current(), {}};
                co_return {sniff::TcpReadStop::io_error, sniffer.current(), std::make_error_code(std::errc::io_error)};
            }
            if (!*n) co_return {sniff::TcpReadStop::eof, sniffer.finish(), {}};
            auto step = sniffer.feed(std::span(bytes).first(*n));
            if (step.consumed != *n)
                co_return {sniff::TcpReadStop::io_error, step, std::make_error_code(std::errc::protocol_error)};
        }
    }

    // The carrier owns the protocol labels. A child only selects a direction.
    struct TrafficLabels { TrafficProtocol tcp, udp; };

    template<class Stream>
    auto serve_mux_child(Session& parent, corosio::io_context& context, rules::RouteProgram const& policy,
        Stream stream, TrafficLabels labels) -> capy::task<> {
        auto lease = parent.quota ? parent.quota->try_acquire() : std::nullopt;
        if (parent.quota && !lease) co_return;
        Session child(context);
        child.quota = std::move(lease);
        init_multiplexed_child(child, parent, Clock::now() + std::chrono::seconds(10));
        if (!child.admit_principal_child(parent)) co_return;

        SingMuxServerStream incoming(std::move(stream), parent);
        std::stop_callback stop_parent(parent.stop.get_token(), [&]() noexcept { child.close(); });
        std::stop_callback stop_child(child.stop.get_token(), [&]() noexcept { incoming.cancel(); });
        if (child.closed) co_return;

        auto input = incoming.input();
        auto req = co_await read_stream_request(input, child.handshake_deadline);
        if (!req || child.closed) co_return;

        if (req->udp) {
            if (child.ordered_tcp && !child.ordered_tcp->udp) {
                (void)co_await incoming.send_error("UDP disabled");
                co_return;
            }
            child.begin_traffic(labels.udp, req->packet_addr ? 0 : req->destination.port);
            child.select_traffic_path(ConnectPath::datagrams);
            child.relaying = true;
            child.touched = Clock::now();
            UdpDomainResolver resolver{child, context};
            auto source = source_endpoint(child, child.ordered_tcp || policy.needs_source() || child.dns_requirements().source);
            auto router = child.ordered_tcp ? ordered_datagram_router(child, context, source)
                                            : net::stream_datagrams::OrderedRouter{};
            net::DatagramFraming framing{net::AddressWire::socks, !req->packet_addr, false};
            net::stream_datagrams::Server state(child, context, incoming, policy, resolver, framing,
                req->packet_addr ? net::ProxyAddress{} : req->destination, source, std::move(router));
            try { (void)co_await net::stream_datagrams::run(state); }
            catch (...) { child.close(); state.cancel(); throw; }
            co_return;
        }

        socks5::Request target;
        target.status = socks5::Status::accepted;
        target.address_type = req->destination.family == net::ProxyAddressFamily::ipv4 ? 1
            : req->destination.family == net::ProxyAddressFamily::ipv6 ? 4 : 3;
        target.address_length = req->destination.length;
        target.port = req->destination.port;
        std::copy_n(req->destination.bytes.begin(), req->destination.length, target.address.begin());
        child.begin_traffic(labels.tcp, target.port);

        if (child.ordered_tcp) {
            auto connected = co_await route_ordered_stream_tcp(child, context, target, &input, &sniff_mux_stream<decltype(input)>);
            if (!connected || child.closed) {
                (void)co_await incoming.send_error("route or dial failed");
                co_return;
            }
        } else {
            auto code = co_await dial_destination(child, context, policy, target);
            if (code != 0 || child.closed) {
                (void)co_await incoming.send_error("dial failed");
                co_return;
            }
        }
        child.relaying = true;
        child.touched = Clock::now();
        (void)co_await capy::when_all(
            stream_relay::direction(child, stream_relay::upload(child, input)),
            stream_relay::direction(child, stream_relay::download(child, incoming)));
    }

    struct MuxChildren {
        Session& parent;
        corosio::io_context& context;
        rules::RouteProgram const& policy;
        TrafficLabels labels;
        StreamTasks tasks{};

        using Loop = capy::task<capy::results<>>;
        template<class Streams>
        auto accept(Streams& mux) -> Loop {
            while (!parent.closed) {
                auto sid = co_await mux.accept_stream();
                if (!sid) break;
                // Own the accepted ID before any operation that can throw.
                typename Streams::StreamHandle stream(mux, *sid);
                try {
                    tasks.start(context,serve_mux_child(parent,context,policy,std::move(stream),labels));
                } catch (...) {
                    // The failed launch destroys the task and releases its ID.
                }
            }
            co_return capy::results<>{};
        }

        auto drive(Loop protocol, Loop accepting) -> capy::task<> {
            // Both protocol drivers cancel the accept wait on every exit.
            try {
                (void)co_await capy::when_all(std::move(protocol), std::move(accepting));
            } catch (...) {
                parent.close();
            }
            if (!parent.closed) parent.close();
            if (tasks.active()) co_await tasks.drain();
        }
    };

    template<class Lower>
    auto run_mux_server(Session& parent, corosio::io_context& context, rules::RouteProgram const& policy,
        Lower& lower, std::uint32_t max_streams, TrafficLabels labels) -> capy::task<> {
        if (parent.closed) co_return;
        MuxChildren children{parent, context, policy, labels};
        mux::h2mux::Session<Lower> mux(lower, false, mux::h2mux::Limits{.max_streams = max_streams});
        std::stop_callback stop(parent.stop.get_token(), [&]() noexcept { mux.cancel(); });
        co_await children.drive(mux.run(), children.accept<mux::h2mux::Streams>(mux));
    }

    struct PluginCarrier {
        plugin::Stream& stream;
        auto read(plugin::Bytes out, plugin::Deadline deadline) -> capy::task<std::expected<std::size_t, std::error_code>> {
            auto size = co_await stream.read(out, deadline);
            if (!size) co_return std::unexpected(std::make_error_code(
                size.error() == plugin::read_timeout ? std::errc::timed_out : std::errc::io_error));
            co_return *size;
        }
        auto send(plugin::Input bytes, plugin::Deadline deadline) { return stream.send(bytes, deadline); }
        auto close_output() { return stream.close_output(); }
        auto cancel() noexcept -> void { stream.cancel(); }
    };

    struct PreRead {
        plugin::StreamIo lower;
        plugin::Bytes prefix;
        auto read(plugin::Bytes out, plugin::Deadline deadline = {})
            -> capy::task<std::expected<std::size_t, std::error_code>> {
            if (prefix.empty()) co_return co_await lower.read(out, deadline);
            auto count = std::min(out.size(), prefix.size());
            std::copy_n(prefix.begin(), count, out.begin());
            prefix = prefix.subspan(count);
            co_return count;
        }
        auto send(plugin::Input bytes, plugin::Deadline deadline = {}) { return lower.send(bytes, deadline); }
        auto cancel() noexcept -> void { lower.cancel(); }
        auto close_output() { return lower.close_output(); }
    };
}

namespace relay {
    namespace admission {
        auto serve_transport(Session&, corosio::io_context&, rules::RouteProgram const&, mux_transport::Binding const&,
                             mux_in::TrafficLabels, plugin::StreamIo, Clock::time_point, plugin::Bytes) -> capy::task<>;
    }

    inline auto serve_mux_session(Session& session, corosio::io_context& context, rules::RouteProgram const& policy,
        plugin::StreamIo stream, mux_transport::Inbound const& cfg, mux_in::TrafficLabels labels) -> capy::task<> {
        std::array<std::uint8_t, 64> preface;
        auto deadline = session.handshake_deadline;
        std::size_t received = 0;
        auto const& table = *cfg.transport.table;
        while (received < table.max_probe) {
            auto out = std::span(preface).subspan(received, table.max_probe - received);
            auto size = co_await stream.read(out, deadline);
            if (!size || !*size || *size > out.size() || session.closed) co_return;
            received += *size;
        }
        auto prefix = std::span(preface).first(received);
        if (table.probe(prefix.data(), prefix.size()) == NX_READY) {
            co_await admission::serve_transport(session, context, policy, cfg.transport, labels, stream, deadline, prefix);
            co_return;
        }
        // Keep the remaining H2 carrier on its current driver until its
        // request policy binds to the shared HTTP/2 session role.
        mux_in::PreRead reader{stream, prefix};
        auto request = co_await mux_in::read_session_request(reader);
        if (!request || request->protocol != mux::sing::proto_h2mux || session.closed || (cfg.padding && !request->padding))
            co_return;
        session.relaying = true;
        session.touched = Clock::now();
        mux::sing::PaddingStream lower(reader, request->padding);
        co_await mux_in::run_mux_server(session, context, policy, lower, cfg.max_streams, labels);
    }
}
