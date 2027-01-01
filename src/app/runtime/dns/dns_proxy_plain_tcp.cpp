module cli.dns_transports;
import std;
import capy;
import corosio;
import dns.corosio_query;
import dns.input_budget;
import dns.message;
import logging;
import logging.cli;
import net.connect_stage;
import relay;
import relay.session_quota;

namespace cli::plain_dns_detail {
    auto timed_out(Context& io, dns::Question const& question, DetourTimeout stage, net::ConnectStage connect) noexcept
        -> std::unexpected<Error> {
        detour_timeout_counts()[std::to_underlying(stage)].fetch_add(1, std::memory_order_relaxed);
        if (auto* logs = detour_logs(io); logs && logging::enabled_any(logging::Domain::dns, logging::Level::debug)) {
            constexpr std::array<std::string_view, 3> names{"connect", "send", "receive"};
            auto substage = stage == DetourTimeout::connect
                ? net::connect_stage_names[std::to_underlying(connect)] : std::string_view{"-"};
            try {
                logs->emit(logging::Level::debug, logging::Domain::dns, 125, {},
                    "DNS detour timed out: stage={} connect={} qtype={} qname={}",
                    names[std::to_underlying(stage)], substage, question.type, logs->private_text(question.name));
            } catch (...) {}
        }
        return std::unexpected(Error::timeout);
    }

    // The TCP exchange also handles a valid TC reply. The original deadline,
    // server, route generation and transaction ID survive the UDP attempt.
    auto query_tcp(Context& io, relay::Server& server, std::size_t outbound, Snapshot snapshot,
                   Endpoint peer, dns::Question const& question, std::uint16_t id, dns::Bytes encoded,
                   Clock::time_point deadline, dns::InputBudget& budget,
                   std::stop_token stop, std::stop_token network) -> capy::task<Answer> {
        if (stop.stop_requested() || network.stop_requested()) co_return std::unexpected(Error::canceled);
        if (Clock::now() >= deadline) co_return std::unexpected(Error::timeout);
        auto lease = server.acquire_session();
        if (!lease) co_return std::unexpected(Error::budget_exhausted);
        relay::Session session(io);
        server.attach_session(session, std::move(*lease));
        session.dns_transport_override = std::move(snapshot);
        session.relaying = true;
        auto cancel = [&]() noexcept { session.close(); };
        struct Guard { relay::Session& s; ~Guard() { s.close(); } } guard{session};
        std::stop_callback network_changed(network, cancel);
        std::stop_callback canceled(stop, cancel);
        auto connected = co_await server.open_stream(session, outbound, peer, deadline);
        if (stop.stop_requested() || network.stop_requested()) co_return std::unexpected(Error::canceled);
        if (connected == relay::PacketConnectResult::timeout || Clock::now() >= deadline) {
            record_connect_timeout(session);
            co_return timed_out(io, question, DetourTimeout::connect, session.connect_stage);
        }
        if (connected != relay::PacketConnectResult::connected || !session.tunnel)
            co_return std::unexpected(Error::transport);

        // A single timer covers the entire exchange. Read the length first
        // so the response is budgeted before allocating its only buffer.
        auto stage = DetourTimeout::send;
        auto exchange = [&]() -> capy::task<Answer> {
            auto size = encoded.size();
            encoded.insert(encoded.begin(), {static_cast<std::uint8_t>(size >> 8), static_cast<std::uint8_t>(size)});
            if (!co_await session.tunnel->send(encoded)) co_return std::unexpected(Error::transport);
            stage = DetourTimeout::receive;
            dns::Bytes{}.swap(encoded);
            std::array<std::uint8_t, 2> header;
            std::span<std::uint8_t> dst(header);
            dns::Bytes body;
            std::optional<dns::InputBudget::Lease> held;
            for (;;) {
                auto count = co_await session.tunnel->read(dst);
                if (!count || !*count || *count > dst.size()) co_return std::unexpected(Error::transport);
                dst = dst.subspan(*count);
                if (!dst.empty()) continue;
                if (!body.empty()) break;
                auto length = (std::size_t{header[0]} << 8) | header[1];
                if (length < 12) co_return std::unexpected(Error::protocol);
                held = budget.acquire(length);
                if (!held) co_return std::unexpected(Error::budget_exhausted);
                body.resize(length);
                dst = body;
            }
            auto parsed = dns::parse_owned_response(std::move(body), id, question);
            if (!parsed) co_return std::unexpected(parsed.error() == dns::MessageError::truncated
                ? Error::truncated : Error::protocol);
            co_return std::move(*parsed);
        };
        auto [expired, result] = co_await endpoint_dns_wire::await_with_deadline(exchange(), deadline, cancel);
        if (stop.stop_requested() || network.stop_requested()) co_return std::unexpected(Error::canceled);
        if (expired || Clock::now() >= deadline) co_return timed_out(io, question, stage, session.connect_stage);
        if (!result) co_return std::unexpected(Error::transport);
        co_return std::move(*result);
    }
}
