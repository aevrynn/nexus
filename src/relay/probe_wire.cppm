// Shared HTTP HEAD and HTTP/2 PING exchanges for plain and TLS probes.
module relay:probe_wire;
import std;
import capy;
import corosio;
import functional;
import http.connect;
import proxy.v4;
import :types;
import :tunnel_facade;
import :session_interface;

namespace relay::probe_detail {
    struct ProxyLowerStream {
        pro::proxy<TunnelFacade>& tunnel;
        auto read(std::span<std::uint8_t> bytes) { return tunnel->read(bytes); }
        auto send(std::span<std::uint8_t const> bytes) { return tunnel->send(bytes); }
        auto close_output() { return tunnel->close_output(); }
        auto cancel() noexcept -> void { tunnel->cancel(); }
    };

    inline constexpr std::array<std::uint8_t, 8> kPingOpaque{
        'N', 'X', '9', '5', 'P', 'I', 'N', 'G'
    };

    inline constexpr std::array<std::uint8_t, 50> kPrefaceSettingsPing{
        'P','R','I',' ','*',' ','H','T','T','P','/','2','.','0','\r','\n','\r','\n','S','M','\r','\n','\r','\n',
        0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x08, 0x06, 0x00, 0x00, 0x00, 0x00, 0x00,
        'N', 'X', '9', '5', 'P', 'I', 'N', 'G'
    };

    inline constexpr std::array<std::uint8_t, 9> kSettingsAck{
        0x00, 0x00, 0x00, 0x04, 0x01, 0x00, 0x00, 0x00, 0x00
    };

    // Borrow callbacks from the awaiting plain/TLS adapter. The parsing
    // coroutines are emitted once, independently of the stream type.
    using Write = functional::function_ref<capy::task<bool>(std::span<std::uint8_t const>)>;
    using Read = functional::function_ref<capy::task<std::optional<std::size_t>>(std::span<std::uint8_t>)>;
    using Measurement = std::optional<std::uint32_t>;

    inline auto elapsed_ms(Clock::time_point since) noexcept -> std::uint32_t {
        return static_cast<std::uint32_t>(std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now() - since).count());
    }

    inline auto exchange_http(Session const& session, OutboundProbe& probe, Write write_all, Read read_some)
        -> capy::task<Measurement> {
        auto const& plan = *probe.plan;
        auto const wire = std::span(reinterpret_cast<std::uint8_t const*>(plan.request.data()), plan.request.size());
        bool const reuse = plan.mode == OutboundProbeMode::http_reuse;
        std::array<std::uint8_t, 1024> buffer;
        Measurement first;
        while (!session.closed && Clock::now() < probe.deadline) {
            auto const sent = reuse ? Clock::now() : session.started;
            if (!co_await write_all(wire)) co_return first;
            http::ResponseDecoder decoder(true, false);
            bool again = false;
            while (!session.closed && Clock::now() < probe.deadline) {
                auto n = co_await read_some(buffer);
                if (!n || !*n || Clock::now() >= probe.deadline) co_return first;
                auto data = std::string_view(reinterpret_cast<char const*>(buffer.data()), *n);
                while (!data.empty()) {
                    auto step = decoder.feed(data);
                    if (!step.consumed || step.event == http::ResponseEvent::malformed) co_return std::nullopt;
                    data.remove_prefix(step.consumed);
                    if (step.event != http::ResponseEvent::header || step.informational) continue;
                    probe.status_code.store(step.status_code, std::memory_order_relaxed);
                    if (!plan.accepts(step.status_code)) co_return std::nullopt;
                    auto const latency = elapsed_ms(sent);
                    // A HEAD response ends at its headers. Never reuse a
                    // connection with unsolicited bytes after that boundary.
                    if (!reuse || first || !decoder.reusable() || !data.empty()) co_return latency;
                    first = latency;
                    again = true;
                }
                if (again) break;
            }
        }
        co_return first;
    }

    inline auto exchange_h2_ping(Session const& session, Clock::time_point deadline, Write write_all, Read read_some)
        -> capy::task<Measurement> {
        auto ping_sent = Clock::now();
        if (!co_await write_all(std::span<std::uint8_t const>(kPrefaceSettingsPing))) {
            co_return std::nullopt;
        }
        // Only PING needs its payload. Keep read-ahead for the next frame
        // and stream past larger payloads without materializing them.
        std::array<std::uint8_t, 512> chunk;
        std::span<std::uint8_t> buf;
        unsigned frames = 0;
        while (!session.closed && Clock::now() < deadline && frames < 32) {
            while (buf.size() < 9 || (buf[3] == 0x06 && buf.size() < 17)) {
                if (buf.size() >= 9 && (buf[0] || buf[1] || buf[2] != 8)) co_return std::nullopt;
                auto kept = buf.size();
                if (kept && buf.data() != chunk.data()) std::memmove(chunk.data(), buf.data(), kept);
                auto n = co_await read_some(std::span(chunk).subspan(kept));
                if (!n || !*n || *n > chunk.size() - kept || Clock::now() >= deadline) co_return std::nullopt;
                buf = std::span(chunk).first(kept + *n);
            }
            std::uint32_t len = (static_cast<std::uint32_t>(buf[0]) << 16) |
                (static_cast<std::uint32_t>(buf[1]) << 8) |
                static_cast<std::uint32_t>(buf[2]);
            std::uint8_t type = buf[3];
            std::uint8_t flags = buf[4];
            std::uint32_t stream_id = ((static_cast<std::uint32_t>(buf[5]) & 0x7fu) << 24) |
                (static_cast<std::uint32_t>(buf[6]) << 16) |
                (static_cast<std::uint32_t>(buf[7]) << 8) |
                static_cast<std::uint32_t>(buf[8]);
            if (len > 16384) co_return std::nullopt;

            ++frames;
            if (type == 0x06) { // PING
                if (len != 8 || stream_id != 0) co_return std::nullopt;
                if ((flags & 0x01u) != 0) {
                    if (!std::ranges::equal(buf.subspan(9, 8), kPingOpaque)) co_return std::nullopt;
                    auto rtt = std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now() - ping_sent);
                    co_return static_cast<std::uint32_t>(std::max<std::int64_t>(0, rtt.count()));
                }
                std::array<std::uint8_t, 17> pong{
                    0x00, 0x00, 0x08, 0x06, 0x01, 0x00, 0x00, 0x00, 0x00,
                    buf[9], buf[10], buf[11], buf[12], buf[13], buf[14], buf[15], buf[16]
                };
                if (!co_await write_all(std::span<std::uint8_t const>(pong))) co_return std::nullopt;
            }
            std::size_t remaining = 9u + len;
            while (remaining > buf.size()) {
                remaining -= buf.size();
                auto n = co_await read_some(chunk);
                if (!n || !*n || *n > chunk.size() || Clock::now() >= deadline) co_return std::nullopt;
                buf = std::span(chunk).first(*n);
            }
            buf = buf.subspan(remaining);
            if (type == 0x04) { // SETTINGS
                if (stream_id != 0) co_return std::nullopt;
                if ((flags & 0x01u) == 0) {
                    if (!co_await write_all(std::span<std::uint8_t const>(kSettingsAck))) co_return std::nullopt;
                }
            } else if (type == 0x07) { // GOAWAY
                co_return std::nullopt;
            }
        }
        co_return std::nullopt;
    }

    inline auto exchange(Session const& session, OutboundProbe& probe, Write write_all, Read read_some)
        -> capy::task<Measurement> {
        if (probe.plan->mode == OutboundProbeMode::h2_ping)
            return exchange_h2_ping(session, probe.deadline, write_all, read_some);
        return exchange_http(session, probe, write_all, read_some);
    }

    inline auto exchange_plain(Session& session, OutboundProbe& probe) -> capy::task<Measurement> {
        auto write_all = [&](std::span<std::uint8_t const> bytes) -> capy::task<bool> {
            if (session.tunnel) co_return co_await session.tunnel->send(bytes);
            if (bytes.empty()) co_return true;
            auto [error, n] = co_await capy::write(session.target, capy::const_buffer(bytes.data(), bytes.size()));
            co_return !error && n == bytes.size();
        };
        auto read_some = [&](std::span<std::uint8_t> out) -> capy::task<std::optional<std::size_t>> {
            if (session.tunnel) {
                auto r = co_await session.tunnel->read(out);
                co_return r ? std::optional<std::size_t>{*r} : std::nullopt;
            }
            auto [error, n] = co_await session.target.read_some(
                capy::mutable_buffer(out.data(), out.size()));
            if (error || n == 0) co_return std::nullopt;
            co_return n;
        };
        co_return co_await exchange(session, probe, write_all, read_some);
    }
}
