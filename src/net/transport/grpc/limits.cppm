export module grpc.limits;
import std;

export namespace grpc {
    inline constexpr std::size_t max_message_bytes = 4 * 1024 * 1024;
    inline constexpr std::size_t max_hunk_bytes = 1024 * 1024;
    struct Limits {
        std::size_t input_window=2*1024*1024,message_bytes=max_hunk_bytes+64,hunk_bytes=max_hunk_bytes;
        std::size_t output_bytes=2*1024*1024,output_messages=64,library_bytes=4*1024*1024;
        std::uint32_t idle_timeout_ms=0,ping_timeout_ms=0;
        bool permit_without_stream=false;
        std::uint32_t max_concurrent_streams=250; // 0 = unbounded
    };
    namespace detail {
    inline auto valid_limits(Limits limits) noexcept -> bool {
        return limits.hunk_bytes&&limits.hunk_bytes<=max_hunk_bytes&&limits.message_bytes<=max_message_bytes&&
            limits.message_bytes>=limits.hunk_bytes+4&&limits.input_window>=limits.message_bytes+5&&
            limits.input_window<=std::size_t(std::numeric_limits<std::int32_t>::max())&&limits.output_bytes>=5&&
            limits.output_messages&&limits.output_messages<=64&&limits.library_bytes&&
            limits.idle_timeout_ms<=3600000&&limits.ping_timeout_ms<=3600000;
    }
    struct MessageLimits {
        std::size_t input_window,message_bytes,hunk_bytes,output_bytes,output_messages;
        explicit MessageLimits(Limits value) noexcept
            : input_window(value.input_window),message_bytes(value.message_bytes),hunk_bytes(value.hunk_bytes),
              output_bytes(value.output_bytes),output_messages(value.output_messages) {}
    };
    inline auto max_payload_for(MessageLimits const& limits) noexcept -> std::size_t {
        auto const out=limits.output_bytes;
        std::size_t cap=0;
        if (out>=16384+9) cap=out-9;
        else if (out>=128+8) cap=std::min<std::size_t>(16383,out-8);
        else if (out>=8) cap=std::min<std::size_t>(127,out-7);
        return std::min(limits.hunk_bytes,cap);
    }
    }
}
