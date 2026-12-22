// Shared HTTP/2 PING probe wire exchange and ProxyLowerStream adapter.
module relay:probe_h2_wire;
import std;
import capy;
import corosio;
import proxy.v4;
import :types;
import :tunnel_facade;
import :session_interface;

namespace relay::probe_h2_detail {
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

    template<class WriteFn, class ReadFn>
    auto exchange_h2_ping(
        Session const& session,
        Clock::time_point deadline,
        WriteFn&& write_all,
        ReadFn&& read_some) -> capy::task<std::optional<std::uint32_t>> {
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

    inline auto exchange_plain_h2_ping(Session& session, OutboundProbe& probe)
        -> capy::task<std::optional<std::uint32_t>> {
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
        co_return co_await exchange_h2_ping(session, probe.deadline, write_all, read_some);
    }
}
