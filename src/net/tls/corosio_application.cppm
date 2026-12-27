export module tls.corosio_application;
export import :connection;
import std;
import tls.application_io;
import net.unified_stream;
import capy;
import corosio;

export namespace tls::detail {
    enum class AsyncStreamReadKind { data, event, backpressure, eof };
    struct AsyncStreamReadResult { AsyncStreamReadKind kind; std::size_t size=0; std::optional<ApplicationEvent> event; };
    struct DetachedStreamInput { crypto::Bytes plaintext; crypto::Bytes transport; };
    // Byte-oriented adapter for the single reader of an ApplicationConnection.
    template<class Socket>
    class ApplicationStreamReader {
        ApplicationConnection<Socket>& connection_;
        crypto::Bytes buffered_;
        std::optional<ApplicationEvent> deferred_event_;
        std::size_t offset_=0;
        bool reading_=false, closed_=false, detached_=false;
    public:
        inline explicit ApplicationStreamReader(ApplicationConnection<Socket>& connection) : connection_(connection) {}
        ApplicationStreamReader(ApplicationStreamReader const&)=delete;
        auto operator=(ApplicationStreamReader const&) -> ApplicationStreamReader& = delete;
        [[nodiscard]] inline auto idle() const noexcept -> bool { return !reading_ && !closed_ && !detached_ && !deferred_event_ && connection_.active(); }
        [[nodiscard]] inline auto pending_plaintext() const noexcept -> bool {return offset_<buffered_.size();}
        // Prepend startup bytes preceding retained same-record suffix (preserving both on failure).
        [[nodiscard]] inline auto prepend_owned(crypto::Bytes&& prefix) -> bool {
            if (!idle() || offset_>buffered_.size()) return false;
            auto remaining=buffered_.size()-offset_;
            if (prefix.size()>16384 || remaining>16384-prefix.size()) return false;
            if (prefix.empty()) return true;
            if (remaining) prefix.insert(prefix.end(),buffered_.begin()+static_cast<std::ptrdiff_t>(offset_),buffered_.end());
            buffered_=std::move(prefix);
            offset_=0; return true;
        }
        // Irreversibly detach plaintext and transport suffix for raw socket reads (sole reader).
        [[nodiscard]] inline auto detach_input() -> std::expected<DetachedStreamInput,AsyncApplicationError> {
            if (reading_ || closed_ || deferred_event_ || !connection_.active()) return std::unexpected(AsyncApplicationError::state);
            crypto::Bytes plaintext(buffered_.begin()+static_cast<std::ptrdiff_t>(offset_),buffered_.end());
            auto transport=connection_.detach_input();
            if (!transport) return std::unexpected(transport.error());
            crypto::Bytes{}.swap(buffered_); offset_=0; detached_=true;
            return DetachedStreamInput{std::move(plaintext),std::move(*transport)};
        }
        auto read_some(std::span<std::uint8_t> output, ApplicationDeadline deadline = {},ReadTimeoutPolicy policy=ReadTimeoutPolicy::cancel_connection) -> capy::task<std::expected<AsyncStreamReadResult,AsyncApplicationError>> {
            if (reading_ || detached_ || output.empty()) co_return std::unexpected(AsyncApplicationError::state);
            if (!connection_.active()) {
                if (deferred_event_ && deferred_event_->kind==ApplicationEventKind::fatal_alert && offset_==buffered_.size()) {
                    auto event=std::move(*deferred_event_); deferred_event_.reset();
                    co_return AsyncStreamReadResult{AsyncStreamReadKind::event,0,std::move(event)};
                }
                co_return std::unexpected(AsyncApplicationError::state);
            }
            if (expired(deadline)) { if(policy==ReadTimeoutPolicy::cancel_connection)connection_.cancel(); co_return std::unexpected(AsyncApplicationError::timeout); }
            reading_=true;
            try {
            while (true) {
                if (offset_<buffered_.size()) {
                    auto count=std::min(output.size(),buffered_.size()-offset_);
                    std::copy_n(buffered_.begin()+static_cast<std::ptrdiff_t>(offset_),count,output.begin());
                    offset_+=count;
                    if (offset_==buffered_.size()) { crypto::Bytes{}.swap(buffered_); offset_=0; }
                    reading_=false; co_return AsyncStreamReadResult{AsyncStreamReadKind::data,count,{}};
                }
                if (deferred_event_) {
                    auto event=std::move(*deferred_event_); deferred_event_.reset();
                    if (event.kind==ApplicationEventKind::data) { buffered_=std::move(event.data); offset_=0; continue; }
                    if (event.kind==ApplicationEventKind::close_notify) closed_=true;
                    reading_=false; co_return AsyncStreamReadResult{AsyncStreamReadKind::event,0,std::move(event)};
                }
                if (closed_) { reading_=false; co_return AsyncStreamReadResult{AsyncStreamReadKind::eof,0,{}}; }
#ifdef NEXUS_ENABLE_KTLS
                if constexpr (KtlsSocket<Socket>) {
                    if (connection_.ktls_active()) {
                        auto k = co_await connection_.read_ktls(output, deadline, policy);
                        reading_ = false;
                        if (!k) co_return std::unexpected(k.error());
                        if (*k == 0) { closed_ = true; co_return AsyncStreamReadResult{AsyncStreamReadKind::eof, 0, {}}; }
                        co_return AsyncStreamReadResult{AsyncStreamReadKind::data, *k, {}};
                    }
                }
#endif
                if (output.size()>=ApplicationInput::kMinDirectReadBuffer) {
                    auto res=co_await connection_.read_into(output,deadline,policy);
                    if (!res) { reading_=false; co_return std::unexpected(res.error()); }
                    if (res->kind==AsyncReadKind::backpressure) { reading_=false; co_return AsyncStreamReadResult{AsyncStreamReadKind::backpressure,0,{}}; }
                    if (res->kind==AsyncReadKind::eof) { closed_=true; reading_=false; co_return AsyncStreamReadResult{AsyncStreamReadKind::eof,0,{}}; }
                    if (res->data_size>0) { deferred_event_=std::move(res->deferred_event); reading_=false; co_return AsyncStreamReadResult{AsyncStreamReadKind::data,res->data_size,{}}; }
                    if (!res->event) continue;
                    auto event=std::move(*res->event);
                    if (event.kind==ApplicationEventKind::data) { buffered_=std::move(event.data); offset_=0; continue; }
                    if (event.kind==ApplicationEventKind::close_notify) closed_=true;
                    reading_=false; co_return AsyncStreamReadResult{AsyncStreamReadKind::event,0,std::move(event)};
                }
                auto result=co_await connection_.read(deadline,policy);
                if (!result) { reading_=false; co_return std::unexpected(result.error()); }
                if (result->kind==AsyncReadKind::backpressure) { reading_=false; co_return AsyncStreamReadResult{AsyncStreamReadKind::backpressure,0,{}}; }
                if (result->kind==AsyncReadKind::eof) { closed_=true; reading_=false; co_return AsyncStreamReadResult{AsyncStreamReadKind::eof,0,{}}; }
                auto event=std::move(*result->event);
                if (event.kind==ApplicationEventKind::data) {
                    if (!event.data.empty() && event.data.size()<=output.size()) {
                        auto count=event.data.size(); std::copy_n(event.data.begin(),count,output.begin());
                        crypto::Bytes{}.swap(event.data); reading_=false;
                        co_return AsyncStreamReadResult{AsyncStreamReadKind::data,count,{}};
                    }
                    buffered_=std::move(event.data); continue;
                }
                if (event.kind==ApplicationEventKind::close_notify) closed_=true;
                reading_=false; co_return AsyncStreamReadResult{AsyncStreamReadKind::event,0,std::move(event)};
            }
            } catch (...) { reading_=false; connection_.cancel(); throw; }
        }
    };
}
// Keep one set of coroutine resume/destroy functions per concrete transport.
template class tls::detail::ApplicationStreamReader<corosio::tcp_socket>;
template class tls::detail::ApplicationStreamReader<net::UnifiedStreamSocket>;
template class tls::detail::ApplicationStreamReader<tls::detail::FastOpenSocket>;
