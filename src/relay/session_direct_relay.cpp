// Fast-path direct TCP relay with pooled buffer burst I/O and splice promotion.
module relay;
import :session_internal;
import std;
import capy;
import corosio;
import platform.socket_fast_io;
import platform.socket_options;

namespace relay::session_detail {
    namespace {
        enum class DirectOutcome : std::uint8_t { done_eof, failed, promote_splice };

        [[gnu::noinline]] auto relay_direct_buffered(Session& session, bool upstream,
            bool allow_splice) -> capy::task<DirectOutcome> {
            auto& input = upstream ? session.client : session.target;
            auto& output = upstream ? session.target : session.client;
            auto const initial_in = platform::to_socket_handle(input.native_handle());
            auto const initial_out = platform::to_socket_handle(output.native_handle());
            if (initial_in == platform::kInvalidSocketHandle || initial_out == platform::kInvalidSocketHandle)
                co_return DirectOutcome::failed;
            if (upstream && allow_splice && (!session.direct_tcp_options || !session.direct_tcp_options->configured()))
                platform::tune_tcp_low_latency(initial_out);

            // Keep the coroutine frame <= 16 KiB so it fits mimalloc's 16 KiB bin.
            std::array<std::uint8_t, 14336> small_buf;
            DirectBufferPool::Lease large_buf;
            std::size_t total_bytes = 0;
            std::size_t burst_bytes = 0;
            std::size_t since_yield = 0;
            bool try_nonblock_read = false;

            constexpr std::size_t kPromoteLargeBytes = 64 * 1024;
            constexpr std::size_t kPromoteSpliceBytes = 16 * 1024;
            constexpr std::size_t kYieldBurstBytes = 2 * 1024 * 1024;
            bool const can_splice = allow_splice && session.resources && session.resources->splice_pipes;

            auto flush_accounting = [&]() noexcept {
                if (burst_bytes) {
                    session.count_traffic(upstream, burst_bytes);
                    session.touched = Clock::now();
                    burst_bytes = 0;
                }
            };

            while (!session.closed) {
                if (can_splice && total_bytes >= kPromoteSpliceBytes && !session.direct_shaping_pending()) {
                    flush_accounting();
                    large_buf.reset();
                    co_return DirectOutcome::promote_splice;
                }

                if (!large_buf && total_bytes >= kPromoteLargeBytes && session.resources) {
                    large_buf = session.resources->direct_buffers.try_acquire();
                }

                auto* ptr = large_buf ? large_buf.data() : small_buf.data();
                auto const cap = large_buf ? DirectBufferPool::kBufferSize : small_buf.size();

                std::size_t len = 0;
                bool need_async_read = !try_nonblock_read;
                if (try_nonblock_read) {
                    auto const in_h = platform::to_socket_handle(input.native_handle());
                    if (in_h == platform::kInvalidSocketHandle) {
                        flush_accounting();
                        co_return DirectOutcome::failed;
                    }
                    auto const res = platform::try_recv_nonblock(in_h, std::as_writable_bytes(std::span(ptr, cap)));
                    if (res.status == platform::FastIoStatus::ok) {
                        len = res.bytes;
                        try_nonblock_read = (len == cap);
                    } else if (res.status == platform::FastIoStatus::eof) {
                        flush_accounting();
                        session.mark_half_closed();
                        (void)output.shutdown(io::shutdown_send);
                        co_return DirectOutcome::done_eof;
                    } else if (res.status == platform::FastIoStatus::would_block) {
                        need_async_read = true;
                    } else {
                        flush_accounting();
                        co_return DirectOutcome::failed;
                    }
                }
                if (need_async_read) {
                    flush_accounting();
                    since_yield = 0;
                    auto [ec, n] = co_await input.read_some(capy::mutable_buffer(ptr, cap));
                    if (ec == capy::cond::eof || (!ec && n == 0)) {
                        session.mark_half_closed();
                        (void)output.shutdown(io::shutdown_send);
                        co_return DirectOutcome::done_eof;
                    }
                    if (ec || session.closed) co_return DirectOutcome::failed;
                    len = n;
                    try_nonblock_read = (n == cap);
                }

                std::optional<std::vector<std::uint8_t>> shaped;
                auto const* send_ptr = static_cast<std::uint8_t const*>(ptr);
                std::size_t prefix_len = 0;
                bool tls_frag = false;
                if (upstream && session.direct_shaping_pending()) {
                    shaped = shape_direct_first_payload(session, std::span(send_ptr, len), &prefix_len);
                    if (shaped) {
                        send_ptr = shaped->data();
                        len = shaped->size();
                        prefix_len = std::min<std::size_t>(prefix_len, len);
                        if (auto const* sh = session.direct_shaping_ptr()) tls_frag = sh->tls_record_fragment;
                    }
                }
                std::size_t off = 0;
                while (off < len && !session.closed) {
                    std::size_t step = len - off;
                    if (shaped && off < prefix_len) {
                        step = prefix_len - off;
                    } else if (shaped && tls_frag && step >= 5 &&
                        (send_ptr[off] == 0x16 || send_ptr[off] == 0x14) && send_ptr[off + 1] == 0x03) {
                        auto rec = std::size_t{5} + ((std::size_t{send_ptr[off + 3]} << 8) | send_ptr[off + 4]);
                        if (rec <= step) step = rec;
                    }
                    auto const out_h = platform::to_socket_handle(output.native_handle());
                    if (out_h == platform::kInvalidSocketHandle) {
                        flush_accounting();
                        co_return DirectOutcome::failed;
                    }
                    auto const res = platform::try_send_nonblock(out_h, std::as_bytes(std::span(send_ptr + off, step)));
                    if (res.status == platform::FastIoStatus::ok) {
                        off += res.bytes;
                        burst_bytes += res.bytes;
                        total_bytes += res.bytes;
                        since_yield += res.bytes;
                        continue;
                    }
                    if (res.status == platform::FastIoStatus::would_block) {
                        flush_accounting();
                        since_yield = 0;
                        auto [we, wn] = co_await output.write_some(capy::const_buffer(send_ptr + off, step));
                        if (wn) {
                            off += wn;
                            burst_bytes += wn;
                            total_bytes += wn;
                        }
                        if (we || !wn || session.closed) {
                            flush_accounting();
                            co_return DirectOutcome::failed;
                        }
                        continue;
                    }
                    flush_accounting();
                    co_return DirectOutcome::failed;
                }

                if (since_yield >= kYieldBurstBytes && !session.closed) {
                    flush_accounting();
                    since_yield = 0;
                    co_await capy::yield_to_executor();
                }
            }
            flush_accounting();
            co_return DirectOutcome::failed;
        }
    }

    auto relay_direct(Session& session, bool upstream) -> capy::task<bool> {
        auto outcome = co_await relay_direct_buffered(session, upstream, true);
        if (outcome != DirectOutcome::promote_splice)
            co_return outcome == DirectOutcome::done_eof;
        // Buffered small_buf frame (<= 16 KiB) is destroyed before relay_splice begins.
        auto transferred = co_await relay_splice(session, upstream);
        if (transferred.has_value()) co_return *transferred;
        if (session.closed) co_return false;
        auto fallback = co_await relay_direct_buffered(session, upstream, false);
        co_return fallback == DirectOutcome::done_eof;
    }
}
