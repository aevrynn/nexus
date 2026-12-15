export module vless.vision_server;
import std;
import vless;
import vless.tls_server;
import vision;
import vision.corosio_reader;
import vision.corosio_writer;
import tls.application_io;
import tls.corosio_application;
import capy;
import corosio;

export namespace vless::detail {
    // Vision-only authenticated inbound with optional per-connection plain TLS
    // fallback (empty flow for non-Vision TCP, raw UDP/packetaddr, and plain XUDP).
    // The same executor owns the socket, TLS connection, this object and both
    // directions until calls are drained.
    template<class Socket>
    class VisionInbound {
        Socket& socket_;
        tls::detail::ApplicationConnection<Socket>& connection_;
        TlsInbound<Socket,true> inbound_;
        vision::TrafficFilter filter_;
        std::optional<vision::UserId> user_;
        std::optional<vision::detail::Writer<Socket>> writer_;
        std::optional<vision::detail::Reader<Socket>> reader_;
        tls::detail::ApplicationStreamReader<Socket>* plain_reader_=nullptr;
        std::span<std::uint8_t const> plain_initial_;
        capy::async_mutex plain_writer_;
        bool failed_=false;
    public:
        VisionInbound(Socket& socket,tls::detail::ApplicationConnection<Socket>& connection,ServerHandshake handshake)
            : socket_(socket),connection_(connection),inbound_(connection,std::move(handshake)) {}
        VisionInbound(VisionInbound const&)=delete;
        auto operator=(VisionInbound const&) -> VisionInbound& = delete;
        [[nodiscard]] auto send_status() const noexcept -> std::optional<vision::SendStatus> { return writer_ ? std::optional{writer_->status()} : std::nullopt; }
        [[nodiscard]] auto receive_direct() const noexcept -> bool { return reader_ && reader_->direct(); }
        [[nodiscard]] auto negotiated_vision() const noexcept -> bool { return inbound_.negotiated_vision(); }
        auto cancel() noexcept -> void { failed_=true; inbound_.cancel(); if (writer_) writer_->cancel(); if (reader_) reader_->cancel(); }
        [[nodiscard]] auto allow_mux() noexcept -> bool { return !failed_ && inbound_.allow_mux(); }
        [[nodiscard]] auto allow_plain_fallback() noexcept -> bool { return !failed_ && inbound_.allow_plain_fallback(); }
        auto read_header() -> capy::task<std::expected<InboundRequest,TlsInboundError>> {
            if (failed_ || user_ || !inbound_.vision_enabled()) co_return std::unexpected(TlsInboundError::state);
            auto result=co_await inbound_.read_header();
            if (!result || failed_) { cancel(); co_return std::unexpected(TlsInboundError::rejected); }
            if (auto request=std::get_if<TcpRequest>(&*result)) user_=request->user;
            else user_=std::get<UserId>(*result);
            co_return std::move(*result);
        }
        auto read_request() -> capy::task<std::expected<TcpRequest,TlsInboundError>> {
            auto result=co_await read_header();
            if (!result) co_return std::unexpected(result.error());
            if (auto request=std::get_if<TcpRequest>(&*result)) co_return std::move(*request);
            cancel(); co_return std::unexpected(TlsInboundError::rejected);
        }
        auto complete_dial(bool connected,tls::detail::ApplicationDeadline deadline={}) -> capy::task<std::expected<void,TlsInboundError>> {
            if (failed_ || !user_ || writer_ || plain_reader_) co_return std::unexpected(TlsInboundError::state);
            auto result=co_await inbound_.complete_dial(connected,deadline);
            if (!result || failed_) { cancel(); co_return std::unexpected(TlsInboundError::io); }
            auto handoff=inbound_.handoff_vision();
            if (!handoff) { cancel(); co_return std::unexpected(TlsInboundError::state); }
            if (inbound_.negotiated_vision()) {
                writer_.emplace(socket_,connection_,filter_,*user_);
                reader_.emplace(socket_,*handoff->reader,*writer_,filter_,*user_,handoff->initial);
            } else {
                plain_reader_=handoff->reader;
                plain_initial_=handoff->initial;
            }
            co_return std::expected<void,TlsInboundError>{};
        }
        auto read(std::span<std::uint8_t> bytes,tls::detail::ApplicationDeadline deadline={}) -> capy::task<std::expected<std::size_t,TlsInboundError>> {
            if (failed_) co_return std::unexpected(TlsInboundError::io);
            if (reader_) {
                auto result=co_await reader_->read(bytes,deadline);
                if (!result || failed_) { cancel(); co_return std::unexpected(TlsInboundError::io); }
                co_return *result;
            }
            if (!plain_reader_) co_return std::unexpected(TlsInboundError::state);
            if (!plain_initial_.empty()) {
                auto count=std::min(bytes.size(),plain_initial_.size());
                std::copy_n(plain_initial_.begin(),count,bytes.begin());
                plain_initial_=plain_initial_.subspan(count);
                co_return count;
            }
            for (;;) {
                auto result=co_await plain_reader_->read_some(bytes,deadline);
                if (!result || failed_) { cancel(); co_return std::unexpected(TlsInboundError::io); }
                if (result->kind==tls::detail::AsyncStreamReadKind::data) co_return result->size;
                if (result->kind==tls::detail::AsyncStreamReadKind::eof || (result->event && result->event->kind==tls::ApplicationEventKind::close_notify)) co_return 0;
                if (result->event && (result->event->kind==tls::ApplicationEventKind::fatal_alert || result->event->kind==tls::ApplicationEventKind::user_canceled)) {
                    cancel(); co_return std::unexpected(TlsInboundError::io);
                }
                if (result->kind==tls::detail::AsyncStreamReadKind::backpressure || (result->event && result->event->kind==tls::ApplicationEventKind::key_update_requested)) {
                    auto op=plain_writer_.scoped_lock();
                    auto [err,guard]=deadline ? co_await corosio::timeout(std::move(op),*deadline) : co_await std::move(op);
                    if (err || failed_) { cancel(); co_return std::unexpected(TlsInboundError::io); }
                    while (connection_.pending_output()) {
                        if (!co_await connection_.flush(deadline) || failed_) { cancel(); co_return std::unexpected(TlsInboundError::io); }
                    }
                }
            }
        }
        auto send(std::span<std::uint8_t const> bytes,tls::detail::ApplicationDeadline deadline={}) -> capy::task<bool> {
            if (failed_) co_return false;
            if (writer_) {
                if (!co_await writer_->write(bytes,deadline) || failed_) { cancel(); co_return false; }
                co_return true;
            }
            if (!plain_reader_) co_return false;
            auto op=plain_writer_.scoped_lock();
            auto [err,guard]=deadline ? co_await corosio::timeout(std::move(op),*deadline) : co_await std::move(op);
            if (err || failed_ || !co_await connection_.send_all(bytes,deadline) || failed_) { cancel(); co_return false; }
            co_return true;
        }
        auto close_output(tls::detail::ApplicationDeadline deadline={}) -> capy::task<bool> {
            if (failed_) co_return false;
            if (writer_) {
                if (!co_await writer_->close_output(deadline) || failed_) { cancel(); co_return false; }
                co_return true;
            }
            if (!plain_reader_) co_return false;
            auto op=plain_writer_.scoped_lock();
            auto [err,guard]=deadline ? co_await corosio::timeout(std::move(op),*deadline) : co_await std::move(op);
            if (err || failed_) { cancel(); co_return false; }
            while (connection_.pending_output()) {
                if (!co_await connection_.flush(deadline) || failed_) { cancel(); co_return false; }
            }
            if (!co_await connection_.close_notify(deadline) || failed_) { cancel(); co_return false; }
            co_return true;
        }
    };
}
