module;
#include "../../../include/nexus/protocol_plugin.h"
#include "../../../include/nexus/protocol_pool.h"
module relay.plugin;
import std;
import capy;
import relay.plugin_io;

namespace relay::plugin {
    // The relay can pass immutable input. Keep one writable allocation per
    // direction and wait for each raw send before reusing its storage.
    auto Stream::encode_blocks(Input in, Deadline until, bool final) -> capy::task<bool> {
        if (!state_ || output_closed_ || interrupted_) co_return false;
        if (in.empty() && !final) co_return true;
        // State may advance before a send fails or is cancelled. Only
        // reopen after the entire write commits, never retry a prefix.
        output_closed_ = true;
        auto const& stream = *profile_.stream;
        auto const head = std::size_t{stream.headroom};
        auto const tail = std::size_t{stream.tailroom};
        if (!tx_) {
            auto capacity = head + tail + (final ? 0 : chunk);
            tx_ = std::make_unique_for_overwrite<std::uint8_t[]>(capacity);
        }
        do {
            auto const size = std::min(in.size(), chunk);
            auto const capacity = head + size + tail;
            auto* const base = tx_.get();
            Input frame;
            if (auto encode_into = profile_.encode_into) {
                std::size_t written = 0;
                if (encode_into(state_, in.data(), size, base, capacity, &written, final) != NX_READY ||
                    written > capacity) {
                    co_return false;
                }
                frame = {base, written};
            } else {
                if (size) std::memcpy(base + head, in.data(), size);
                nx_buffer block{base, capacity, head, size};
                if (stream.encode_block(state_, &block, final) != NX_READY ||
                    block.base != base || block.capacity != capacity || !nx_buffer_valid(&block)) {
                    co_return false;
                }
                frame = {base + block.offset, block.length};
            }
            if (!frame.empty() && !co_await raw_.send(frame, until)) {
                co_return false;
            }
            if (interrupted_) co_return false;
            in = in.subspan(size);
        } while (!in.empty());
        output_closed_ = final;
        co_return true;
    }
    auto Stream::encode(Input in, Deadline until, bool final) -> capy::task<bool> {
        if (!state_ || output_closed_ || interrupted_) co_return false;
        output_closed_ = true;
        auto const capacity = profile_.cache.write_capacity ? std::size_t{profile_.cache.write_capacity} : chunk;
        if (!tx_) tx_ = std::make_unique_for_overwrite<std::uint8_t[]>(capacity);
        for (;;) {
            nx_io io{in.data(), in.size(), 0, tx_.get(), capacity, 0};
            auto rc = profile_.api->encode(state_, &io, final);
            bool const passthrough = rc == NX_PASSTHROUGH || rc == NX_DETACH;
            if (passthrough ? (io.produced > capacity || io.consumed > in.size() || profile_.pool)
                            : !valid(rc, io, in, capacity)) co_return false;
            if (io.produced && !co_await raw_.send(Input{tx_.get(), io.produced}, until)) co_return false;
            if (interrupted_) co_return false;
            if (passthrough) {
                if (rc == NX_DETACH && !co_await raw_.detach_output(until)) co_return false;
                in = in.subspan(io.consumed);
                if (!in.empty() && !co_await raw_.send(in, until)) co_return false;
                direct_output_ = true;
                tx_.reset();
            }
            if (rc == NX_READY || passthrough) {
                output_closed_ = final;
                co_return true;
            }
            in = in.subspan(io.consumed);
        }
    }
}
