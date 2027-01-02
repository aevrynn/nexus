module;
#include "../../../../include/nexus/protocol_websocket.h"
export module websocket.stream;
import std;
import websocket.handshake;
export import websocket.frame;
import httpupgrade;
import http.header;
import tls.byte_stream;
import net.unified_stream;
import tls.corosio_application;
import tls.application_io;
import crypto;
import capy;
import corosio;

export namespace websocket {
    using tls::detail::ApplicationDeadline;
    using tls::detail::ByteStreamError;
    using tls::detail::ReadTimeoutPolicy;

    namespace detail {
        template<class Lower>
        class BinaryFrames {
            static constexpr std::size_t kRxChunkSize=16640; // >= tls::ApplicationStreamReader::kMinDirectReadBuffer (16624)
            using Result=std::expected<std::size_t,ByteStreamError>;
            Lower& lower_;
            Frames const& codec_;
            capy::async_mutex writer_;
            capy::async_event upgrade_ready_;
            std::optional<httpupgrade::Profile> deferred_profile_;
            Clock::time_point deferred_deadline_{};
            std::vector<std::uint8_t> early_rx_;
            std::size_t early_rx_pos_=0;
            std::unique_ptr<std::uint8_t[]> rx_buf_;
            std::size_t rx_pos_=0,rx_len_=0;
            std::unique_ptr<std::uint8_t[]> tx_buf_;
            std::size_t tx_capacity_=0;
            bool client_;
            bool accept_text_=false;
            bool stream_fin_=false, close_sent_=false;
            static constexpr std::array<std::uint8_t,2> normal_close{3,232};
            bool pending_upgrade_=false,upgrading_=false,upgrade_failed_=false;
            bool message_end_=false;
            std::uint64_t remaining_=0,position_=0;
            std::array<std::uint8_t,4> mask_{};
            bool masked_=false,fragmented_=false,output_closed_=false,input_closed_=false,reading_=false;

            auto fail(ByteStreamError error) -> std::unexpected<ByteStreamError> {
                lower_.cancel();
                return std::unexpected(error);
            }

            // Caller MUST hold writer_ lock.
            auto finish_deferred_upgrade_locked(std::span<std::uint8_t const> early,ApplicationDeadline deadline)
                -> capy::task<bool> {
                if (!pending_upgrade_) co_return !upgrade_failed_;
                upgrading_=true;
                struct Reset { bool& flag; ~Reset() { flag=false; } } reset{upgrading_};
                auto dl=deferred_deadline_;
                if (deadline && *deadline<dl) dl=*deadline;
                auto ready=co_await websocket::upgrade_early(lower_,*deferred_profile_,dl,early);
                pending_upgrade_=false;
                deferred_profile_.reset();
                if (!ready) {
                    upgrade_failed_=true;
                    upgrade_ready_.set();
                    co_return false;
                }
                stream_fin_=ready->stream_fin;
                upgrade_ready_.set();
                co_return true;
            }

            auto ensure_upgraded_for_read(ApplicationDeadline deadline) -> capy::task<bool> {
                while (pending_upgrade_) {
                    upgrade_ready_.clear();
                    if (!pending_upgrade_) break;
                    if (!upgrading_) {
                        auto flush_dl=Clock::now()+std::chrono::milliseconds(50);
                        auto wait_dl=deadline ? std::min(*deadline,flush_dl) : flush_dl;
                        auto [err]=co_await corosio::timeout(upgrade_ready_.wait(),wait_dl);
                        if (!pending_upgrade_) break;
                        if (err && err!=capy::cond::timeout) co_return false;
                        if (deadline && Clock::now()>=*deadline) co_return false;
                        if (!upgrading_) {
                            auto op=writer_.scoped_lock();
                            auto [lerr,lock]=deadline ? co_await corosio::timeout(std::move(op),*deadline) : co_await std::move(op);
                            if (lerr) co_return false;
                            if (pending_upgrade_ && !co_await finish_deferred_upgrade_locked({},deadline)) co_return false;
                            break;
                        }
                    } else {
                        auto op=upgrade_ready_.wait();
                        auto [err]=deadline ? co_await corosio::timeout(std::move(op),*deadline) : co_await std::move(op);
                        if (err) co_return false;
                    }
                }
                co_return !upgrade_failed_;
            }

            auto fill_rx(ApplicationDeadline deadline,ReadTimeoutPolicy policy) -> capy::task<Result> {
                if (!rx_buf_) rx_buf_=std::make_unique_for_overwrite<std::uint8_t[]>(kRxChunkSize);
                auto received=co_await lower_.read(std::span(rx_buf_.get(),kRxChunkSize),deadline,policy);
                if (!received) co_return std::unexpected(received.error());
                if (*received>kRxChunkSize) co_return fail(ByteStreamError::protocol);
                rx_pos_=0; rx_len_=*received;
                co_return *received;
            }

            auto exact(std::span<std::uint8_t> bytes,ApplicationDeadline deadline,ReadTimeoutPolicy policy)
                -> capy::task<Result> {
                std::size_t count=0;
                while (count<bytes.size()) {
                    if (rx_pos_<rx_len_) {
                        auto const avail=std::min(bytes.size()-count,rx_len_-rx_pos_);
                        std::memcpy(bytes.data()+count,rx_buf_.get()+rx_pos_,avail);
                        rx_pos_+=avail;
                        count+=avail;
                        continue;
                    }
                    auto received=co_await fill_rx(deadline,policy);
                    if (!received) {
                        if (!count) co_return std::unexpected(received.error());
                        co_return fail(received.error());
                    }
                    if (!*received) co_return fail(ByteStreamError::protocol);
                }
                co_return count;
            }

            auto header(ApplicationDeadline deadline,ReadTimeoutPolicy policy)
                -> capy::task<std::expected<Frame,ByteStreamError>> {
                // Inspect directly from the stable receive buffer when the
                // complete frame prefix is present. Retain only the prefix
                // when the lower reader returns a fragment.
                if (rx_pos_ == rx_len_) {
                    auto read = co_await fill_rx(deadline, policy);
                    if (!read) co_return std::unexpected(read.error());
                    if (!*read) co_return fail(ByteStreamError::protocol);
                }
                std::array<std::uint8_t, NX_WEBSOCKET_PREFIX> scratch;
                auto input = std::span(rx_buf_.get() + rx_pos_, rx_len_ - rx_pos_);
                Frame result{};
                auto flags = (client_ ? NX_WEBSOCKET_CLIENT : 0u) | (fragmented_ ? NX_WEBSOCKET_FRAGMENTED : 0u) |
                    (accept_text_ ? NX_WEBSOCKET_ACCEPT_TEXT : 0u) | (stream_fin_ ? NX_WEBSOCKET_STREAM_FIN : 0u);
                constexpr std::size_t max_payload = 1024 * 1024;
                auto inspected = codec_.inspect(input.data(), input.size(), flags, max_payload, &result);
                if (inspected == 0) {
                    if (!result.prefix || result.prefix > input.size() || result.prefix > scratch.size())
                        co_return fail(ByteStreamError::protocol);
                    rx_pos_ += result.prefix;
                    co_return result;
                }
                if (inspected != 1 || result.prefix <= input.size() || result.prefix > scratch.size())
                    co_return fail(ByteStreamError::protocol);
                auto copied = input.size();
                std::ranges::copy(input, scratch.begin());
                rx_pos_ = rx_len_;
                while (inspected == 1) {
                    auto more = co_await exact(std::span(scratch).subspan(copied, result.prefix - copied), deadline, policy);
                    if (!more) co_return fail(more.error());
                    copied += *more;
                    inspected = codec_.inspect(scratch.data(), copied, flags, max_payload, &result);
                    if (inspected == 1 && (result.prefix <= copied || result.prefix > scratch.size()))
                        co_return fail(ByteStreamError::protocol);
                }
                if (inspected != 0 || !result.prefix || result.prefix != copied)
                    co_return fail(ByteStreamError::protocol);
                co_return result;
            }

            static auto failed_write() -> capy::task<bool> { co_return false; }

            auto emit(unsigned opcode,std::span<std::uint8_t const> payload,ApplicationDeadline deadline)
                -> capy::task<bool> {
                // Callers hold the writer. The frame remains contiguous at
                // the lower stream even when writes or control replies yield.
                if (payload.size() > 65535u) { lower_.cancel(); return failed_write(); }
                std::array<std::uint8_t, NX_WEBSOCKET_PREFIX> prefix;
                std::array<std::uint8_t,4> mask;
                auto* key = client_ ? mask.data() : nullptr;
                if (client_ && !crypto::random_bytes(mask)) { lower_.cancel(); return failed_write(); }
                auto off = codec_.prefix(static_cast<std::uint8_t>(opcode), payload.size(), key, prefix.data());
                if (!off || off > prefix.size()) { lower_.cancel(); return failed_write(); }
                auto size = off + payload.size();
                if (tx_capacity_ < size) {
                    auto cap = std::max(size, std::min<std::size_t>(tx_capacity_ * 2, 65535 + NX_WEBSOCKET_PREFIX));
                    tx_buf_ = std::make_unique_for_overwrite<std::uint8_t[]>(cap);
                    tx_capacity_ = cap;
                }
                auto* p = tx_buf_.get();
                std::memcpy(p, prefix.data(), off);
                if (!payload.empty()) {
                    if (client_) codec_.mask(p + off, payload.data(), payload.size(), key, 0);
                    else std::memcpy(p + off, payload.data(), payload.size());
                }
                return lower_.send(std::span<std::uint8_t const>(p,size),deadline);
            }

            static auto control_deadline(ApplicationDeadline deadline, ReadTimeoutPolicy policy) noexcept
                -> ApplicationDeadline {
                if (policy == ReadTimeoutPolicy::preserve_connection && deadline)
                    return std::max(*deadline, Clock::now() + std::chrono::seconds(5));
                return deadline;
            }

            auto control(unsigned opcode,std::span<std::uint8_t const> payload,ApplicationDeadline deadline)
                -> capy::task<bool> {
                auto operation=writer_.scoped_lock();
                auto [error,lock]=deadline ? co_await corosio::timeout(std::move(operation),*deadline) :
                    co_await std::move(operation);
                if (error) co_return false;
                if (close_sent_) co_return true;
                if (opcode==NX_WEBSOCKET_CLOSE) close_sent_=output_closed_=true;
                if (!co_await emit(opcode,payload,deadline)) co_return false;
                if (opcode==NX_WEBSOCKET_CLOSE) co_return co_await lower_.close_output(deadline);
                co_return true;
            }

        public:
            BinaryFrames(Lower& lower, Frames const& codec, bool client,std::vector<std::uint8_t> early_rx={},bool stream_fin=false,
                         bool accept_text=false)
                :lower_(lower),codec_(codec),early_rx_(std::move(early_rx)),client_(client),accept_text_(accept_text),stream_fin_(stream_fin) {}

            BinaryFrames(Lower& lower,httpupgrade::Profile profile,Clock::time_point deadline)
                :lower_(lower),codec_(*profile.frames()),deferred_profile_(std::move(profile)),deferred_deadline_(deadline),
                 client_(true),pending_upgrade_(true) {}

            auto cancel() noexcept -> void {
                if (pending_upgrade_) {
                    pending_upgrade_=false;
                    upgrade_failed_=true;
                    upgrade_ready_.set();
                }
            }

            // A listener may build a complete unmasked frame directly in
            // the owned queue. Serialize it with ping/close responses without
            // copying the payload into a second transmit buffer.
            auto send_server_frame(this BinaryFrames& self, std::span<std::uint8_t const> frame)
                -> capy::task<bool> {
                auto [error, lock] = co_await self.writer_.scoped_lock();
                if (error || self.client_ || self.output_closed_) co_return false;
                co_return co_await self.lower_.send(frame, {});
            }

            auto send(std::span<std::uint8_t const> data,ApplicationDeadline deadline) -> capy::task<bool> {
                auto operation=writer_.scoped_lock();
                auto [error,lock]=deadline ? co_await corosio::timeout(std::move(operation),*deadline) :
                    co_await std::move(operation);
                if (error || output_closed_ || upgrade_failed_) co_return false;
                if (pending_upgrade_) {
                    auto const early_len=std::min<std::size_t>(data.size(), deferred_profile_->max_early_data());
                    if (!co_await finish_deferred_upgrade_locked(data.first(early_len),deadline)) co_return false;
                    data=data.subspan(early_len);
                }
                while (!data.empty()) {
                    auto size=std::min<std::size_t>(data.size(),16384);
                    if (!co_await emit(NX_WEBSOCKET_BINARY,data.first(size),deadline)) co_return false;
                    data=data.subspan(size);
                }
                co_return true;
            }

            auto send_message(std::span<std::uint8_t const> data,ApplicationDeadline deadline) -> capy::task<bool> {
                auto operation=writer_.scoped_lock();
                auto [error,lock]=deadline ? co_await corosio::timeout(std::move(operation),*deadline) :
                    co_await std::move(operation);
                if (error || output_closed_ || pending_upgrade_ || upgrade_failed_) co_return false;
                co_return co_await emit(NX_WEBSOCKET_BINARY,data,deadline);
            }

            auto close_output(ApplicationDeadline deadline) -> capy::task<bool> {
                auto operation=writer_.scoped_lock();
                auto [error,lock]=deadline ? co_await corosio::timeout(std::move(operation),*deadline) :
                    co_await std::move(operation);
                if (error) co_return false;
                if (pending_upgrade_) {
                    if (!co_await finish_deferred_upgrade_locked({},deadline)) co_return false;
                }
                if (output_closed_) co_return true;
                output_closed_=true;
                // A WebSocket Close ends both directions. A negotiated empty
                // binary message ends only this byte-stream direction.
                if (stream_fin_ && !input_closed_) co_return co_await emit(NX_WEBSOCKET_BINARY,{},deadline);
                close_sent_=true;
                if (!co_await emit(NX_WEBSOCKET_CLOSE,normal_close,deadline)) co_return false;
                co_return co_await lower_.close_output(deadline);
            }

        private:
            template<bool message_only>
            auto read_data(std::span<std::uint8_t> output,ApplicationDeadline deadline,ReadTimeoutPolicy policy)
                -> capy::task<Result> {
                if (reading_) co_return std::unexpected(ByteStreamError::state);
                if (output.empty() || input_closed_) co_return 0;
                reading_=true;
                struct Reset {bool& reading;~Reset() {reading=false;}} reset{reading_};
                if (pending_upgrade_) {
                    if (!co_await ensure_upgraded_for_read(deadline)) {
                        if (deadline && Clock::now()>=*deadline && policy==ReadTimeoutPolicy::preserve_connection)
                            co_return std::unexpected(ByteStreamError::timeout);
                        co_return fail(ByteStreamError::io);
                    }
                }
                if (early_rx_pos_<early_rx_.size()) {
                    auto const count=std::min(output.size(),early_rx_.size()-early_rx_pos_);
                    std::copy_n(early_rx_.data()+early_rx_pos_,count,output.begin());
                    early_rx_pos_+=count;
                    if (early_rx_pos_==early_rx_.size()) { early_rx_.clear(); early_rx_.shrink_to_fit(); early_rx_pos_=0; }
                    co_return count;
                }
                while (!remaining_) {
                    auto frame=co_await header(deadline,policy);
                    if (!frame) co_return std::unexpected(frame.error());
                    if (frame->action == NX_WEBSOCKET_END_INPUT) {
                        if (frame->payload) co_return fail(ByteStreamError::protocol);
                        input_closed_=true;
                        if (output_closed_ && !co_await control(NX_WEBSOCKET_CLOSE,normal_close,control_deadline(deadline,policy)))
                            co_return fail(ByteStreamError::io);
                        co_return 0;
                    }
                    if (frame->action == NX_WEBSOCKET_PAYLOAD) {
                        fragmented_=!frame->final;
                        remaining_=frame->payload;
                        position_=0;
                        std::copy_n(frame->mask, 4, mask_.begin());
                        masked_=frame->masked != 0;
                        if constexpr (message_only) {
                            if (remaining_>output.size()) co_return fail(ByteStreamError::protocol);
                            if (!remaining_ && !fragmented_) {
                                message_end_=true;
                                co_return 0;
                            }
                        }
                        continue;
                    }
                    std::array<std::uint8_t,125> buffer;
                    if (frame->payload > buffer.size()) co_return fail(ByteStreamError::protocol);
                    auto payload=std::span(buffer).first(frame->payload);
                    if (!payload.empty()) {
                        auto read=co_await exact(payload,deadline,policy);
                        if (!read) co_return fail(read.error());
                        if (frame->masked) codec_.mask(payload.data(), payload.data(), payload.size(), frame->mask, 0);
                    }
                    if (frame->action == NX_WEBSOCKET_REPLY_CLOSE) {
                        if (!codec_.valid_close(payload.data(), payload.size())) co_return fail(ByteStreamError::protocol);
                        if (!co_await control(NX_WEBSOCKET_CLOSE,payload,control_deadline(deadline,policy))) co_return fail(ByteStreamError::io);
                        input_closed_=true;
                        co_return 0;
                    }
                    if (frame->action == NX_WEBSOCKET_REPLY_PONG) {
                        auto answered=co_await control(NX_WEBSOCKET_PONG,payload,control_deadline(deadline,policy));
                        if (!answered) co_return fail(ByteStreamError::io);
                    } else if (frame->action != NX_WEBSOCKET_IGNORE) co_return fail(ByteStreamError::protocol);
                }
                auto const want=static_cast<std::size_t>(std::min<std::uint64_t>(remaining_,output.size()));
                std::size_t got=0;
                if (rx_pos_==rx_len_ && want>=kRxChunkSize) {
                    auto read=co_await lower_.read(output.first(want),deadline,policy);
                    if (!read) co_return std::unexpected(read.error());
                    if (!*read || *read>want) co_return fail(ByteStreamError::protocol);
                    got=*read;
                    if (masked_) codec_.mask(output.data(), output.data(), got, mask_.data(), position_);
                } else {
                    if (rx_pos_==rx_len_) {
                        auto filled=co_await fill_rx(deadline,policy);
                        if (!filled) co_return std::unexpected(filled.error());
                        if (!*filled) co_return fail(ByteStreamError::protocol);
                    }
                    got=std::min(want,rx_len_-rx_pos_);
                    auto const* src=rx_buf_.get()+rx_pos_;
                    if (masked_) codec_.mask(output.data(), src, got, mask_.data(), position_);
                    else std::memcpy(output.data(),src,got);
                    rx_pos_+=got;
                }
                position_+=got;
                remaining_-=got;
                if constexpr (message_only) message_end_=!remaining_ && !fragmented_;
                co_return got;
            }
        public:
            auto read(std::span<std::uint8_t> output,ApplicationDeadline deadline,ReadTimeoutPolicy policy)
                -> capy::task<Result> {
                return read_data<false>(output,deadline,policy);
            }
            // The one reader owns the entire fragmented message, including
            // any interleaved control frames. An empty message is valid.
            auto read_message(std::span<std::uint8_t> output) -> capy::task<std::expected<std::optional<std::size_t>,ByteStreamError>> {
                std::size_t count=0;
                message_end_=false;
                while (!message_end_) {
                    // Read a possible zero-length final continuation even
                    // when the accumulated data has reached its limit.
                    std::uint8_t extra{};
                    auto remaining=output.subspan(count);
                    auto piece=co_await read_data<true>(remaining.empty() ? std::span(&extra,1) : remaining,
                                                      {},ReadTimeoutPolicy::cancel_connection);
                    if (!piece) co_return std::unexpected(piece.error());
                    if (*piece>remaining.size()) co_return fail(ByteStreamError::protocol);
                    if (!*piece && !message_end_) {
                        if (count || fragmented_) co_return fail(ByteStreamError::protocol);
                        co_return std::nullopt;
                    }
                    count+=*piece;
                }
                co_return count;
            }
        };
    }

    template<class Socket>
    class TlsByteStream {
        using Lower=tls::detail::ByteStream<Socket>;
        Lower lower_;
        std::unique_ptr<detail::BinaryFrames<Lower>> frames_;
    public:
        explicit TlsByteStream(tls::detail::ApplicationConnection<Socket>& connection) :lower_(connection) {}
        auto cancel() noexcept -> void {if (frames_) frames_->cancel(); lower_.cancel();}
        auto prepend_owned(std::vector<std::uint8_t>&& bytes) -> bool {return lower_.prepend_owned(std::move(bytes));}
        auto detach_input() -> bool { return !frames_ && lower_.detach_input(); }
        auto detach_output(ApplicationDeadline deadline = {}) -> capy::task<bool> {
            co_return !frames_ && co_await lower_.detach_output(deadline);
        }
        auto release_reader() noexcept -> tls::detail::ApplicationStreamReader<Socket>* {
            return frames_ ? nullptr : lower_.release_reader();
        }
        auto activate_websocket(httpupgrade::Profile const& profile,Clock::time_point deadline)
            -> capy::task<std::expected<std::size_t,UpgradeFailure>> {
            if (!profile.frames()) co_return std::unexpected(UpgradeFailure::upgrade);
            if (profile.is_client() && profile.max_early_data()>0) {
                frames_=std::make_unique<detail::BinaryFrames<Lower>>(lower_,profile,deadline);
                co_return std::size_t{0};
            }
            auto ready=co_await websocket::upgrade_early(lower_,profile,deadline);
            if (!ready) co_return std::unexpected(ready.error());
            auto const count=ready->prefetched+ready->early_data.size();
            frames_=std::make_unique<detail::BinaryFrames<Lower>>(lower_,*profile.frames(),profile.is_client(),std::move(ready->early_data),ready->stream_fin);
            co_return count;
        }
        auto read(std::span<std::uint8_t> data,ApplicationDeadline deadline={},
            ReadTimeoutPolicy policy=ReadTimeoutPolicy::cancel_connection) {
            return frames_ ? frames_->read(data,deadline,policy) : lower_.read(data,deadline,policy);
        }
        auto send(std::span<std::uint8_t const> data,ApplicationDeadline deadline={}) {
            return frames_ ? frames_->send(data,deadline) : lower_.send(data,deadline);
        }
        auto read_message(std::span<std::uint8_t> data) {
            return frames_->read_message(data);
        }
        auto send_message(std::span<std::uint8_t const> data,ApplicationDeadline deadline) {
            return frames_->send_message(data,deadline);
        }
        auto close_output(ApplicationDeadline deadline={}) {
            return frames_ ? frames_->close_output(deadline) : lower_.close_output(deadline);
        }
    };

    template<class Lower>
    class GenericStream {
        Lower& lower_;
        std::unique_ptr<detail::BinaryFrames<Lower>> frames_;
    public:
        explicit GenericStream(Lower& lower) noexcept :lower_(lower) {}
        auto cancel() noexcept -> void {if (frames_) frames_->cancel(); lower_.cancel();}
        auto activate_websocket(httpupgrade::Profile const& profile,Clock::time_point deadline)
            -> capy::task<std::expected<std::size_t,UpgradeFailure>> {
            if (!profile.frames()) co_return std::unexpected(UpgradeFailure::upgrade);
            if (profile.is_client() && profile.max_early_data()>0) {
                frames_=std::make_unique<detail::BinaryFrames<Lower>>(lower_,profile,deadline);
                co_return std::size_t{0};
            }
            auto ready=co_await websocket::upgrade_early(lower_,profile,deadline);
            if (!ready) co_return std::unexpected(ready.error());
            auto const count=ready->prefetched+ready->early_data.size();
            frames_=std::make_unique<detail::BinaryFrames<Lower>>(lower_,*profile.frames(),profile.is_client(),std::move(ready->early_data),ready->stream_fin);
            co_return count;
        }
        auto read(std::span<std::uint8_t> data,ApplicationDeadline deadline={},
            ReadTimeoutPolicy policy=ReadTimeoutPolicy::cancel_connection) {
            return frames_ ? frames_->read(data,deadline,policy) : lower_.read(data,deadline,policy);
        }
        auto send(std::span<std::uint8_t const> data,ApplicationDeadline deadline={}) {
            return frames_ ? frames_->send(data,deadline) : lower_.send(data,deadline);
        }
        auto close_output(ApplicationDeadline deadline={}) {
            return frames_ ? frames_->close_output(deadline) : lower_.close_output(deadline);
        }
    };
}

// TCP and layered connections share framing across all upgraded protocols.
template class websocket::detail::BinaryFrames<tls::detail::ByteStream<corosio::tcp_socket>>;
template class websocket::detail::BinaryFrames<tls::detail::ByteStream<net::UnifiedStreamSocket>>;
template class websocket::TlsByteStream<corosio::tcp_socket>;
template class websocket::TlsByteStream<net::UnifiedStreamSocket>;
