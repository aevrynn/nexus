module;
#include "../../../include/nexus/protocol_stream_transform.h"
export module net.stream_transform;
import std;
import capy;
import corosio;
import net.socket_stream;
import net.unified_stream;
import platform.socket_options;

export namespace net {
    class StreamTransformProfile {
        nx_stream_transform_v1 const* table_ = nullptr;
        std::shared_ptr<void> profile_;
        std::uint32_t flags_ = 0;

        friend class StreamTransform;

    public:
        static auto bind(nx_stream_transform_v1 const& table, nx_key_services_v1 const* keys,
                         nx_options_v1 const* options) -> StreamTransformProfile {
            StreamTransformProfile result;
            std::uint32_t flags = 0;
            auto* profile = table.configure(keys, options, &flags);
            if (!profile) return result;
            result.profile_ = std::shared_ptr<void>(profile, table.release);
            constexpr auto known = NX_STREAM_TRANSFORM_RECEIVE | NX_STREAM_TRANSFORM_SEND | NX_STREAM_TRANSFORM_LOW_LATENCY;
            if (!(flags & (NX_STREAM_TRANSFORM_RECEIVE | NX_STREAM_TRANSFORM_SEND)) || (flags & ~known)) return {};
            result.table_ = &table;
            result.flags_ = flags;
            return result;
        }

        explicit operator bool() const noexcept { return table_ != nullptr; }
    };

    // Binding owns no protocol. The surrounding dial or listener retains the
    // immutable profile and lower stream until all operations have drained.
    class StreamTransform {
        using Byte = std::uint8_t;
        using Input = std::span<Byte const>;
        using ReadResult = std::expected<std::size_t, std::string>;
        UnifiedStreamSocket& lower_;
        SocketByteStream<UnifiedStreamSocket> io_{lower_};
        nx_stream_transform_v1 const& table_;
        void* instance_;
        bool receiving_, sending_, low_latency_;
        bool canceled_ = false;

        auto write(Input first, Input second) -> capy::task<bool> {
            if (first.empty()) co_return co_await io_.send(second);
            if (second.empty()) co_return co_await io_.send(first);
            if (auto* socket = lower_.physical_socket()) {
                std::array<capy::const_buffer, 2> buffers{{{}, capy::const_buffer(second.data(), second.size())}};
                for (;;) {
                    buffers[0] = capy::const_buffer(first.data(), first.size());
                    auto [error, used] = co_await socket->write_some(buffers);
                    if (error || canceled_ || !used || used > first.size() + second.size()) co_return false;
                    if (used < first.size()) {
                        first = first.subspan(used);
                        continue;
                    }
                    second = second.subspan(used - first.size());
                    co_return second.empty() || co_await io_.send(second);
                }
            }
            if (!co_await io_.send(first)) co_return false;
            co_return co_await io_.send(second);
        }

    public:
        StreamTransform(UnifiedStreamSocket& lower, StreamTransformProfile const& profile) noexcept
            : lower_(lower), table_(*profile.table_), instance_(table_.open(profile.profile_.get())),
              receiving_(profile.flags_ & NX_STREAM_TRANSFORM_RECEIVE), sending_(profile.flags_ & NX_STREAM_TRANSFORM_SEND),
              low_latency_(profile.flags_ & NX_STREAM_TRANSFORM_LOW_LATENCY) {}
        StreamTransform(StreamTransform const&) = delete;
        ~StreamTransform() { if (instance_) table_.close(instance_); }

        explicit operator bool() const noexcept { return instance_ != nullptr; }

        auto cancel() noexcept -> void {
            canceled_ = true;
            lower_.cancel();
        }

        auto read(std::span<Byte> output) -> capy::task<ReadResult> {
            if (canceled_ || !instance_) co_return std::unexpected("stream transform closed");
            if (output.empty()) co_return 0;
            for (;;) {
                auto count = co_await io_.read(output);
                if (!count || canceled_) co_return std::unexpected("stream transform read failed");
                if (!receiving_) co_return *count;
                if (!*count) co_return std::unexpected("truncated stream prefix");
                std::size_t consumed = 0;
                auto status = table_.receive(instance_, output.data(), *count, &consumed);
                if (status == NX_MORE && consumed == *count) continue;
                if (status != NX_PASSTHROUGH || consumed > *count) co_return std::unexpected("invalid stream prefix");
                receiving_ = false;
                if (consumed == *count) continue;
                if (consumed) std::memmove(output.data(), output.data() + consumed, *count - consumed);
                co_return *count - consumed;
            }
        }

        auto send(Input input) -> capy::task<bool> {
            if (canceled_ || !instance_) co_return false;
            if (input.empty()) co_return true;
            if (std::exchange(low_latency_, false)) {
                if (auto* socket = lower_.physical_socket())
                    platform::tune_tcp_low_latency(static_cast<std::uintptr_t>(socket->native_handle()));
            }
            if (!sending_) co_return co_await io_.send(input);
            bool first = true;
            for (;;) {
                nx_stream_transform_write step{};
                auto status = table_.send(instance_, input.data(), input.size(), std::exchange(first, false), &step);
                if (status != NX_MORE && status != NX_READY && status != NX_PASSTHROUGH) co_return false;
                auto [a, b] = step.parts;
                if ((a.size && !a.data) || (b.size && !b.data) || (!a.size && !b.size) || step.delay_ms > 60000)
                    co_return false;
                if (step.delay_ms) {
                    auto [error] = co_await corosio::delay(std::chrono::milliseconds(step.delay_ms));
                    if (error || canceled_) co_return false;
                }
                if (!co_await write({a.data, a.size}, {b.data, b.size})) co_return false;
                if (status == NX_MORE) continue;
                sending_ = status != NX_PASSTHROUGH;
                co_return true;
            }
        }

        auto close_output() { return io_.close_output(); }
    };
}
