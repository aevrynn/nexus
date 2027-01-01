module;
#include "../../../include/nexus/protocol_plugin.h"
#include "../../../include/nexus/protocol_pool.h"
#include "../../../include/nexus/protocol_secure_stream.h"
module relay.plugin;
import std;
import capy;
import net.record_reader;
import relay.plugin_io;

namespace relay::plugin {
    auto Stream::read(Bytes out, Deadline until, bool preserve) -> capy::task<std::expected<std::size_t, std::string>> {
        auto failure = [preserve](auto const& n) {
            if (preserve && !n && n.error() == std::errc::timed_out) return std::unexpected(std::string(read_timeout));
            return std::unexpected(std::string("plugin read failed"));
        };
        if (out.empty() || finished_) co_return 0;
        if (interrupted_) co_return std::unexpected("plugin read cancelled");
        if (early_) {
            auto n = std::min(pending_.size(), out.size());
            std::copy_n(pending_.data(), n, out.data());
            pending_ = pending_.subspan(n);
            if (pending_.empty()) discard_early();
            co_return n;
        }
        if (auto api = profile_.records) {
            if (!records_) {
                records_ = std::make_unique_for_overwrite<RecordInput>();
                records_->first = profile_.first_record;
            }
            for (;;) {
                auto result = records_->decoder.drain(*api, state_, pending_, out, &records_->first);
                if (!result) co_return std::unexpected("plugin record decode failed");
                if (*result) co_return *result;
                if (interrupted_) co_return std::unexpected("plugin read cancelled");
                auto n=co_await raw_.read(records_->wire,until,preserve);
                if (!n || *n>chunk) co_return failure(n);
                if (!*n) {
                    if (records_->first || !records_->decoder.finish()) co_return std::unexpected("truncated plugin record");
                    finished_=true;
                    co_return 0;
                }
                pending_=Input{records_->wire.data(),*n};
            }
        }
        if (direct_input_ || !profile_.api->decode) {
            auto n = co_await raw_.read(out, until, preserve);
            if (!n || *n > out.size()) co_return failure(n);
            co_return *n;
        }
        if (profile_.api->capabilities & NX_DECODE_IN_PLACE) {
            for (;;) {
                auto n = co_await raw_.read(out, until, preserve);
                if (!n || *n > out.size()) co_return failure(n);
                nx_io io{out.data(), *n, 0, out.data(), *n, 0};
                auto rc = profile_.api->decode(state_, &io, !*n);
                if (rc != NX_READY || io.consumed != *n || io.produced > *n)
                    co_return std::unexpected("invalid in-place plugin decode");
                finished_ = !*n;
                if (io.produced || finished_) co_return io.produced;
                if (interrupted_) co_return std::unexpected("plugin read cancelled");
            }
        }
        if (reply_timeout_ms_) {
            if (profile_.pool->awaiting_ack(state_)) {
                auto limit = std::chrono::steady_clock::now() + std::chrono::milliseconds(reply_timeout_ms_);
                if (!until || limit < *until) until = limit;
            } else reply_timeout_ms_ = 0;
        }
        until = io_deadline(until);
        auto capacity = profile_.exchange ? std::size_t{profile_.exchange->read_capacity} : chunk;
        if (!rx_) rx_ = std::make_unique_for_overwrite<std::uint8_t[]>(capacity);
        for (;;) {
            if (!drain_ && !eof_) {
                if (interrupted_) co_return std::unexpected("plugin read cancelled");
                auto n = co_await raw_.read(Bytes{rx_.get(), capacity}, until, preserve);
                if (!n || *n > capacity) co_return failure(n);
                pending_ = Input{rx_.get(), *n};
                eof_ = !*n;
            }
            nx_io io{pending_.data(), pending_.size(), 0, out.data(), out.size(), 0};
            auto rc = profile_.api->decode(state_, &io, eof_);
            if (rc == NX_STREAM_REMOTE_ERROR && profile_.pool && profile_.pool->remote_error) {
                std::uint8_t code = 0;
                auto detail = profile_.pool->remote_error(state_, &code);
                auto message = std::string(profile_.api->name) + " remote error " + std::to_string(code);
                if (detail.data && detail.size && detail.size <= 4096) {
                    auto text = std::string_view(detail.data, detail.size);
                    if (std::ranges::all_of(text, [](unsigned char ch) { return ch >= 32 && ch != 127; }))
                        message.append(": ").append(text);
                }
                co_return std::unexpected(std::move(message));
            }
            if (rc == NX_STREAM_EOF && (profile_.pool || profile_.exchange) && !eof_) {
                if (io.consumed != pending_.size() || io.produced > out.size())
                    co_return std::unexpected("invalid plugin stream boundary");
                pending_ = {};
                drain_ = false;
                finished_ = true;
                co_return io.produced;
            }
            if (rc == NX_PASSTHROUGH || rc == NX_DETACH) {
                if (io.produced > out.size() || io.consumed > pending_.size() || profile_.pool)
                    co_return std::unexpected("invalid plugin switch boundary");
                if (rc == NX_DETACH && !raw_.detach_input())
                    co_return std::unexpected("carrier does not support detaching its input");
                direct_input_ = true;
                pending_ = pending_.subspan(io.consumed);
                auto n = std::min(out.size() - io.produced, pending_.size());
                if (n) std::copy_n(pending_.data(), n, out.data() + io.produced);
                pending_ = pending_.subspan(n);
                early_ = !pending_.empty();
                if (!early_) rx_.reset();
                if (n || io.produced || eof_) co_return n + io.produced;
                if (interrupted_) co_return std::unexpected("plugin read cancelled");
                auto got = co_await raw_.read(out, until, preserve);
                if (!got || *got > out.size()) co_return failure(got);
                co_return *got;
            }
            if (!valid(rc, io, pending_, out.size())) co_return std::unexpected("plugin decode failed");
            pending_ = pending_.subspan(io.consumed);
            drain_ = rc == NX_MORE;
            finished_ = eof_ && !drain_;
            if (io.produced || finished_) co_return io.produced;
        }
    }
}
