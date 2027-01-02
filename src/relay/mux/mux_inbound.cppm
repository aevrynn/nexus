module;
#include "../../../include/nexus/protocol_multiplex_transport.h"
// Generic inbound multiplex handler for authenticated byte streams.
export module relay:mux_inbound;
import std;
import capy;
import corosio;
import rules;
import sniff.tcp;
import sniff.tcp_io;
import :types;
import :traffic_interface;
import :session_interface;
import :mux_transport;
import relay.plugin;

namespace relay::mux_in {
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

}

namespace relay {
    namespace admission {
        auto serve_transport(Session&, corosio::io_context&, rules::RouteProgram const&, mux_transport::Binding const&,
                             mux_in::TrafficLabels, plugin::StreamIo, Clock::time_point, plugin::Bytes) -> capy::task<>;
    }


    inline auto serve_mux_session(Session& session, corosio::io_context& context, rules::RouteProgram const& policy,
        plugin::StreamIo stream, mux_transport::Inbound const& cfg, mux_in::TrafficLabels labels,
        nx_destination const& destination) -> capy::task<> {
        std::array<std::uint8_t, 64> preface;
        auto deadline = session.handshake_deadline;
        auto received = std::size_t{0};
        for (;;) {
            auto next = received;
            for (auto const& transport : cfg.transports) {
                auto const& table = *transport.table;
                if (table.match(&destination) <= 0) continue;
                auto result = table.probe(preface.data(), std::min(received, table.max_probe));
                if (result == NX_READY) {
                    co_await admission::serve_transport(session, context, policy, transport, labels,
                        stream, deadline, std::span(preface).first(received));
                    co_return;
                }
                if (result < 0) co_return;
                if (result == NX_MORE) next = std::max(next, table.max_probe);
            }
            if (received == next) co_return;
            auto out = std::span(preface).subspan(received, next - received);
            auto size = co_await stream.read(out, deadline);
            if (!size || !*size || *size > out.size() || session.closed) co_return;
            received += *size;
        }
    }
}
