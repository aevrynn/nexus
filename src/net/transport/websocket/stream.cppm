export module websocket.stream;
import std;
import websocket.handshake;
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
        struct Frame {
            unsigned opcode;
            std::uint64_t length;
            std::array<std::uint8_t,4> mask{};
            bool final;
        };

        inline auto close_payload_valid(std::span<std::uint8_t const> bytes) noexcept -> bool {
            if (bytes.empty()) return true;
            if (bytes.size()==1) return false;
            auto status=(unsigned(bytes[0])<<8)|bytes[1];
            if (!(status>=3000 && status<5000) &&
                (status<1000 || status>1014 || status==1004 || status==1005 || status==1006)) return false;
            bytes=bytes.subspan(2);
            while (!bytes.empty()) {
                auto initial=bytes.front();
                if (initial<0x80) {bytes=bytes.subspan(1);continue;}
                auto size=initial>=0xc2 && initial<0xe0 ? 2u :
                    initial>=0xe0 && initial<0xf0 ? 3u : initial>=0xf0 && initial<=0xf4 ? 4u : 0u;
                if (!size || size>bytes.size()) return false;
                auto tail=bytes.subspan(1,size-1);
                if ((initial==0xe0 && tail.front()<0xa0) || (initial==0xed && tail.front()>=0xa0) ||
                    (initial==0xf0 && tail.front()<0x90) || (initial==0xf4 && tail.front()>=0x90) ||
                    !std::ranges::all_of(tail,[](auto byte) {return (byte&0xc0)==0x80;})) return false;
                bytes=bytes.subspan(size);
            }
            return true;
        }

        // The destination can be the input itself or a disjoint frame buffer.
        inline auto xor_mask(std::uint8_t* dst,std::span<std::uint8_t const> bytes,
            std::array<std::uint8_t,4> mask,std::uint64_t offset=0) noexcept -> void {
            if (bytes.empty()) return;
            std::size_t const n=bytes.size();
            auto const rot=static_cast<std::size_t>(offset&3u);
            std::array<std::uint8_t,8> pat{};
            for (std::size_t i=0;i<8;++i) pat[i]=mask[(rot+i)&3u];
            std::uint64_t m64=0;
            std::memcpy(&m64,pat.data(),8);
            std::size_t i=0;
            for (;i+8<=n;i+=8) {
                std::uint64_t w=0;
                std::memcpy(&w,bytes.data()+i,8);
                w^=m64;
                std::memcpy(dst+i,&w,8);
            }
            for (;i<n;++i) dst[i]=bytes[i]^pat[i&7u];
        }

        template<class Lower>
        class BinaryFrames {
            static constexpr std::size_t kRxChunkSize=16640; // >= tls::ApplicationStreamReader::kMinDirectReadBuffer (16624)
            using Result=std::expected<std::size_t,ByteStreamError>;
            Lower& lower_;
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
            bool stream_fin_=false, close_sent_=false;
            static constexpr std::array<std::uint8_t,2> normal_close{3,232};
            bool pending_upgrade_=false,upgrading_=false,upgrade_failed_=false;
            std::uint64_t remaining_=0,position_=0;
            std::array<std::uint8_t,4> mask_{};
            bool masked_=false,fragmented_=false,output_closed_=false,input_closed_=false,reading_=false;

            auto fail(ByteStreamError error) -> std::unexpected<ByteStreamError> {
                lower_.cancel();
                return std::unexpected(error);
            }

            auto max_fit_early_bytes() const noexcept -> std::size_t {
                if (!deferred_profile_) return 0;
                constexpr std::size_t kWsOverhead=80; // Sec-WebSocket-Version + Key + CRLFs
                auto const base=deferred_profile_->wire().size()+kWsOverhead+deferred_profile_->effective_early_data_header().size()+4;
                if (base>=http::max_header_bytes) return 0;
                auto const avail=std::min<std::size_t>(http::max_header_bytes-base,httpupgrade::max_ws_early_header_line_bytes-deferred_profile_->effective_early_data_header().size()-4);
                return std::min<std::size_t>(deferred_profile_->max_early_data(),(avail*3)/4);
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
                std::array<std::uint8_t,8> bytes;
                auto head=co_await exact(std::span(bytes).first(2),deadline,policy);
                if (!head) co_return std::unexpected(head.error());
                bool final=(bytes[0]&0x80)!=0;
                bool masked=(bytes[1]&0x80)!=0;
                unsigned opcode=bytes[0]&0x0f;
                std::uint64_t length=bytes[1]&0x7f;
                auto extension=length==126 ? 2u : length==127 ? 8u : 0u;
                if ((bytes[0]&0x70) || masked==client_ || (opcode>=8 && (!final || extension)))
                    co_return fail(ByteStreamError::protocol);
                if (extension) {
                    auto extended=co_await exact(std::span(bytes).first(extension),deadline,policy);
                    if (!extended) co_return fail(extended.error());
                    length=0;
                    for (auto byte:std::span(bytes).first(extension)) length=(length<<8)|byte;
                    if ((extension==2 && length<126) || (extension==8 && length<65536) || length>1024*1024)
                        co_return fail(ByteStreamError::protocol);
                }
                Frame result{opcode,length,{},final};
                if (masked) {
                    auto mask=co_await exact(result.mask,deadline,policy);
                    if (!mask) co_return fail(mask.error());
                }
                co_return result;
            }

            static auto failed_write() -> capy::task<bool> { co_return false; }

            auto emit(unsigned opcode,std::span<std::uint8_t const> payload,ApplicationDeadline deadline)
                -> capy::task<bool> {
                // Callers hold the writer. The frame remains contiguous at
                // the lower stream even when writes or control replies yield.
                if (payload.size() > 65535u) { lower_.cancel(); return failed_write(); }
                std::size_t const hdr_len=(payload.size()<126 ? 2u : 4u)+(client_ ? 4u : 0u);
                auto const size=hdr_len+payload.size();
                if (tx_capacity_<size) {
                    auto const cap=std::max(size,std::min<std::size_t>(tx_capacity_*2,65535+8));
                    tx_buf_=std::make_unique_for_overwrite<std::uint8_t[]>(cap);
                    tx_capacity_=cap;
                }
                auto* p=tx_buf_.get();
                p[0]=static_cast<std::uint8_t>(0x80|opcode);
                auto const masked=static_cast<std::uint8_t>(client_ ? 0x80 : 0);
                std::size_t off=2;
                if (payload.size()<126) p[1]=static_cast<std::uint8_t>(masked|payload.size());
                else {
                    p[1]=static_cast<std::uint8_t>(masked|126);
                    p[2]=static_cast<std::uint8_t>(payload.size()>>8);
                    p[3]=static_cast<std::uint8_t>(payload.size());
                    off=4;
                }
                std::array<std::uint8_t,4> mask{};
                if (client_) {
                    if (!crypto::random_bytes(mask)) {lower_.cancel();return failed_write();}
                    std::memcpy(p+off,mask.data(),4);
                    off+=4;
                }
                if (!payload.empty()) {
                    if (client_) xor_mask(p+off,payload,mask);
                    else std::memcpy(p+off,payload.data(),payload.size());
                }
                return lower_.send(std::span<std::uint8_t const>(p,size),deadline);
            }

            auto control(unsigned opcode,std::span<std::uint8_t const> payload,ApplicationDeadline deadline)
                -> capy::task<bool> {
                auto operation=writer_.scoped_lock();
                auto [error,lock]=deadline ? co_await corosio::timeout(std::move(operation),*deadline) :
                    co_await std::move(operation);
                if (error) co_return false;
                if (close_sent_) co_return true;
                if (opcode==8) close_sent_=output_closed_=true;
                if (!co_await emit(opcode,payload,deadline)) co_return false;
                if (opcode==8) co_return co_await lower_.close_output(deadline);
                co_return true;
            }

        public:
            BinaryFrames(Lower& lower,bool client,std::vector<std::uint8_t> early_rx={},bool stream_fin=false)
                :lower_(lower),early_rx_(std::move(early_rx)),client_(client),stream_fin_(stream_fin) {}

            BinaryFrames(Lower& lower,httpupgrade::Profile profile,Clock::time_point deadline)
                :lower_(lower),deferred_profile_(std::move(profile)),deferred_deadline_(deadline),
                 client_(true),pending_upgrade_(true) {}

            auto cancel() noexcept -> void {
                if (pending_upgrade_) {
                    pending_upgrade_=false;
                    upgrade_failed_=true;
                    upgrade_ready_.set();
                }
            }

            auto send(std::span<std::uint8_t const> data,ApplicationDeadline deadline) -> capy::task<bool> {
                auto operation=writer_.scoped_lock();
                auto [error,lock]=deadline ? co_await corosio::timeout(std::move(operation),*deadline) :
                    co_await std::move(operation);
                if (error || output_closed_ || upgrade_failed_) co_return false;
                if (pending_upgrade_) {
                    auto const early_len=std::min(data.size(),max_fit_early_bytes());
                    if (!co_await finish_deferred_upgrade_locked(data.first(early_len),deadline)) co_return false;
                    data=data.subspan(early_len);
                }
                while (!data.empty()) {
                    auto size=std::min<std::size_t>(data.size(),16384);
                    if (!co_await emit(2,data.first(size),deadline)) co_return false;
                    data=data.subspan(size);
                }
                co_return true;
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
                if (stream_fin_ && !input_closed_) co_return co_await emit(2,{},deadline);
                close_sent_=true;
                if (!co_await emit(8,normal_close,deadline)) co_return false;
                co_return co_await lower_.close_output(deadline);
            }

            auto read(std::span<std::uint8_t> output,ApplicationDeadline deadline,ReadTimeoutPolicy policy)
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
                    if (frame->opcode==0 || frame->opcode==2) {
                        if (fragmented_!=(frame->opcode==0)) co_return fail(ByteStreamError::protocol);
                        if (stream_fin_ && frame->opcode==2 && frame->final && !frame->length) {
                            input_closed_=true;
                            // Match Close-frame handling when preserve_connection
                            // is active. The peer FIN must not turn a short read
                            // deadline into a transport cancellation.
                            auto fin_deadline=(policy==ReadTimeoutPolicy::preserve_connection && deadline)
                                ? ApplicationDeadline{std::max(*deadline,std::chrono::steady_clock::now()+std::chrono::seconds(5))}
                                : deadline;
                            if (output_closed_ && !co_await control(8,normal_close,fin_deadline))
                                co_return fail(ByteStreamError::io);
                            co_return 0;
                        }
                        fragmented_=!frame->final;
                        remaining_=frame->length;
                        position_=0;
                        mask_=frame->mask;
                        masked_=!client_;
                        continue;
                    }
                    if (frame->opcode<8 || frame->opcode>10) co_return fail(ByteStreamError::protocol);
                    std::array<std::uint8_t,125> buffer;
                    auto payload=std::span(buffer).first(frame->length);
                    if (!payload.empty()) {
                        auto read=co_await exact(payload,deadline,policy);
                        if (!read) co_return fail(read.error());
                        if (!client_) xor_mask(payload.data(),payload,frame->mask);
                    }
                    auto ctrl_deadline=(policy==ReadTimeoutPolicy::preserve_connection && deadline)
                        ? ApplicationDeadline{std::max(*deadline,std::chrono::steady_clock::now()+std::chrono::seconds(5))}
                        : deadline;
                    if (frame->opcode==8) {
                        if (!close_payload_valid(payload)) co_return fail(ByteStreamError::protocol);
                        if (!co_await control(8,payload,ctrl_deadline)) co_return fail(ByteStreamError::io);
                        input_closed_=true;
                        co_return 0;
                    }
                    if (frame->opcode==9) {
                        auto answered=co_await control(10,payload,ctrl_deadline);
                        if (!answered) co_return fail(ByteStreamError::io);
                    }
                }
                auto const want=static_cast<std::size_t>(std::min<std::uint64_t>(remaining_,output.size()));
                std::size_t got=0;
                if (rx_pos_==rx_len_ && want>=kRxChunkSize) {
                    auto read=co_await lower_.read(output.first(want),deadline,policy);
                    if (!read) co_return std::unexpected(read.error());
                    if (!*read || *read>want) co_return fail(ByteStreamError::protocol);
                    got=*read;
                    if (masked_) xor_mask(output.data(),output.first(got),mask_,position_);
                } else {
                    if (rx_pos_==rx_len_) {
                        auto filled=co_await fill_rx(deadline,policy);
                        if (!filled) co_return std::unexpected(filled.error());
                        if (!*filled) co_return fail(ByteStreamError::protocol);
                    }
                    got=std::min(want,rx_len_-rx_pos_);
                    auto const* src=rx_buf_.get()+rx_pos_;
                    if (masked_) xor_mask(output.data(),std::span(src,got),mask_,position_);
                    else std::memcpy(output.data(),src,got);
                    rx_pos_+=got;
                }
                position_+=got;
                remaining_-=got;
                co_return got;
            }
        };
    }

    template<class Socket>
    class VlessByteStream {
        using Lower=tls::detail::ByteStream<Socket>;
        Lower lower_;
        std::unique_ptr<detail::BinaryFrames<Lower>> frames_;
    public:
        explicit VlessByteStream(tls::detail::ApplicationConnection<Socket>& connection) :lower_(connection) {}
        auto cancel() noexcept -> void {if (frames_) frames_->cancel(); lower_.cancel();}
        auto prepend_owned(std::vector<std::uint8_t>&& bytes) -> bool {return lower_.prepend_owned(std::move(bytes));}
        auto release_reader() noexcept -> tls::detail::ApplicationStreamReader<Socket>* {
            return frames_ ? nullptr : lower_.release_reader();
        }
        auto activate_websocket(httpupgrade::Profile const& profile,Clock::time_point deadline)
            -> capy::task<std::expected<std::size_t,UpgradeFailure>> {
            if (profile.is_client() && profile.max_early_data()>0) {
                frames_=std::make_unique<detail::BinaryFrames<Lower>>(lower_,profile,deadline);
                co_return std::size_t{0};
            }
            auto ready=co_await websocket::upgrade_early(lower_,profile,deadline);
            if (!ready) co_return std::unexpected(ready.error());
            auto const count=ready->prefetched+ready->early_data.size();
            frames_=std::make_unique<detail::BinaryFrames<Lower>>(lower_,profile.is_client(),std::move(ready->early_data),ready->stream_fin);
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

    template<class Lower>
    class GenericStream {
        Lower& lower_;
        std::unique_ptr<detail::BinaryFrames<Lower>> frames_;
    public:
        explicit GenericStream(Lower& lower) noexcept :lower_(lower) {}
        auto cancel() noexcept -> void {if (frames_) frames_->cancel(); lower_.cancel();}
        auto activate_websocket(httpupgrade::Profile const& profile,Clock::time_point deadline)
            -> capy::task<std::expected<std::size_t,UpgradeFailure>> {
            if (profile.is_client() && profile.max_early_data()>0) {
                frames_=std::make_unique<detail::BinaryFrames<Lower>>(lower_,profile,deadline);
                co_return std::size_t{0};
            }
            auto ready=co_await websocket::upgrade_early(lower_,profile,deadline);
            if (!ready) co_return std::unexpected(ready.error());
            auto const count=ready->prefetched+ready->early_data.size();
            frames_=std::make_unique<detail::BinaryFrames<Lower>>(lower_,profile.is_client(),std::move(ready->early_data),ready->stream_fin);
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
template class websocket::VlessByteStream<corosio::tcp_socket>;
template class websocket::VlessByteStream<net::UnifiedStreamSocket>;
