export module http2.keepalive;
import std;
import http2.client_types;
import nghttp2;

export namespace http2 {
    namespace h2 = ::nghttp2;
    struct KeepaliveConfig {
        std::uint32_t idle_timeout_ms = 0, ping_timeout_ms = 0;
        bool permit_without_stream = false;
    };

    struct Keepalive {
        std::uint32_t idle_timeout_ms=0,ping_timeout_ms=0;
        bool permit_without_stream=false,ping_in_flight=false;
        std::array<std::uint8_t,8> ping_opaque{};
        std::uint64_t ping_seq=0;
        std::chrono::steady_clock::time_point last_rx{};
        std::chrono::steady_clock::time_point ping_deadline{};
        std::size_t pings_sent=0,ping_acks=0;
        explicit Keepalive(KeepaliveConfig const& limits = {}) noexcept
            : idle_timeout_ms(limits.idle_timeout_ms),ping_timeout_ms(limits.ping_timeout_ms),
              permit_without_stream(limits.permit_without_stream),
              last_rx(enabled() ? std::chrono::steady_clock::now() : std::chrono::steady_clock::time_point{}) {}
        auto enabled() const noexcept -> bool { return idle_timeout_ms>0; }
        auto on_rx(h2::nghttp2_frame const& frame) noexcept -> void {
            last_rx=std::chrono::steady_clock::now();
            if (frame.hd.type==h2::NGHTTP2_PING && (frame.hd.flags&h2::NGHTTP2_FLAG_ACK) &&
                ping_in_flight && std::memcmp(frame.ping.opaque_data,ping_opaque.data(),8)==0) {
                ping_in_flight=false;
                ++ping_acks;
            }
        }
        auto on_activity() noexcept -> void { last_rx=std::chrono::steady_clock::now(); }
        auto on_stream_opened(bool was_empty) noexcept -> void {
            if (was_empty && !ping_in_flight) last_rx=std::chrono::steady_clock::now();
        }
        auto next_deadline(bool active_streams) const noexcept -> std::optional<std::chrono::steady_clock::time_point> {
            if (!enabled()) return {};
            if (ping_in_flight) return ping_deadline;
            if (!permit_without_stream && !active_streams) return {};
            return last_rx+std::chrono::milliseconds(idle_timeout_ms);
        }
        auto in_flight_deadline() const noexcept -> std::optional<std::chrono::steady_clock::time_point> {
            return ping_in_flight ? std::optional{ping_deadline} : std::nullopt;
        }
        auto check(h2::nghttp2_session* native,bool active_streams,std::chrono::steady_clock::time_point now) noexcept
            -> std::expected<bool,ClientFailure> {
            if (!enabled() || !native) return false;
            if (ping_in_flight) {
                if (now>=ping_deadline) return std::unexpected(ClientFailure{ClientError::timeout});
                return false;
            }
            if (!permit_without_stream && !active_streams) return false;
            if (now<last_rx+std::chrono::milliseconds(idle_timeout_ms)) return false;
            auto seq=++ping_seq;
            for (std::size_t i=0;i<8;++i) ping_opaque[i]=static_cast<std::uint8_t>((seq>>(i*8))&0xffu);
            auto rc=h2::nghttp2_submit_ping(native,h2::NGHTTP2_FLAG_NONE,ping_opaque.data());
            if (rc) return std::unexpected(ClientFailure{ClientError::http2,rc});
            ping_in_flight=true;
            auto const pt=ping_timeout_ms ? ping_timeout_ms : 15000u;
            ping_deadline=now+std::chrono::milliseconds(pt);
            ++pings_sent;
            return true;
        }
    };
}
