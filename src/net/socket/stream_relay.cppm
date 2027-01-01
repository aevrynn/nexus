export module net.stream_relay;
import std;
import capy;
import corosio;
import platform.byte_pool;
import net.principal_bytes;
export import net.stream_views;
import platform.socket_fast_io;
import platform.socket_options;

export namespace net::stream_relay {
    template<std::size_t Size, std::size_t MaxCached>
    using PooledRelayBuffer = platform::ThreadLocalBytePool<Size, MaxCached>;

    struct Delivery {
        void* owner=nullptr;
        void (*notify)(void*,bool,std::size_t) noexcept=nullptr;
        auto operator()(bool upstream,std::size_t size) const noexcept -> void {
            if (notify) notify(owner,upstream,size);
        }
    };

    enum class ReadState { data, eof, failure };

    template<class Adapter>
    constexpr auto socket_peer(Adapter& adapter) noexcept -> decltype(auto) {
        if constexpr (requires {adapter.socket_peer();}) return adapter.socket_peer();
        else return (adapter);
    }

    template<bool Socket,class Adapter,class Result>
    auto read_state(Adapter&& adapter,Result const& result,std::size_t size,std::size_t& got) -> ReadState {
        if constexpr (Socket) {
            auto const& [error,n]=result;
            got=n;
            if (adapter.eof(error,n)) {
                if (n && (n>size || adapter.invalid_read(std::error_code{},n,size))) return ReadState::failure;
                return ReadState::eof;
            }
            if (adapter.invalid_read(error,n,size)) return ReadState::failure;
            return ReadState::data;
        } else {
            if (adapter.invalid_read(result) || *result > size) return ReadState::failure;
            got=*result;
            return got ? ReadState::data : ReadState::eof;
        }
    }

    // Share the cold allocation and release paths across the adapters.
    // Promotion happens only between writes and the next read.
    class TransferBuffer {
        PooledRelayBuffer<16640,16> small_;
        PooledRelayBuffer<NEXUS_STREAM_RELAY_LARGE_BYTES,NEXUS_STREAM_RELAY_POOL_CAP> large_;
        [[gnu::noinline]] auto replace(bool,std::span<std::uint8_t>) noexcept -> std::span<std::uint8_t>;
    public:
        static constexpr std::size_t initial_size=decltype(small_)::size;
        static constexpr std::size_t promoted_size=decltype(large_)::size;

        [[gnu::noinline]] auto acquire() noexcept -> std::span<std::uint8_t>;
        // Count complete TLS records as busy reads even though the staging
        // buffer includes header space. Separate thresholds avoid oscillation.
        static constexpr unsigned grow_reads=4, shrink_reads=8;
        auto adjust(std::span<std::uint8_t> current,std::size_t size,unsigned& streak) noexcept
            -> std::span<std::uint8_t> {
            bool const large=current.size()>initial_size;
            if (large ? size>4096 : size<16384) { streak=0; return current; }
            if (++streak<(large ? shrink_reads : grow_reads)) return current;
            streak=0;
            return replace(large,current);
        }
        [[gnu::noinline]] ~TransferBuffer() noexcept;
    };

    // A reservation lives across the write. Only a temporary denial needs
    // a coroutine and timer. A permanent denial leaves submit() empty.
    class StreamCredit {
        using Clock=std::chrono::steady_clock;
        std::optional<PrincipalBytes::Reservation> held_;
        auto attempt(PrincipalBytes const& budget,bool upstream,std::size_t size,Clock::time_point now)
            -> std::optional<Clock::duration>;
        auto retry(PrincipalBytes const& budget,bool upstream,std::size_t size,bool const& closed,
                   Clock::duration delay) -> capy::task<>;
    public:
        auto reserve(PrincipalBytes const& budget,bool upstream,std::size_t size,bool const& closed)
            -> std::optional<capy::task<>>;
        auto submit() noexcept -> std::size_t {
            if (!held_) return 0;
            held_->submit();
            return held_->size();
        }
        auto complete(std::size_t written) noexcept -> void {
            held_->complete(written);
            held_.reset();
        }
    };

    // A native socket and an optional routed stream share the same
    // coroutine frame. The route is selected once, before the first read.
    // Plain socket and framed adapters compile out the unused alternative.
    template<class Adapter>
    constexpr auto uses_tunnel(Adapter const& adapter) noexcept -> bool {
        if constexpr (requires { adapter.tunneled; }) return adapter.tunneled;
        else return false;
    }

    // No bytes and data status asks the caller to fall back to async I/O.
    template<class Adapter>
    auto try_read(Adapter&& adapter,std::span<std::uint8_t> buf,std::size_t& got) -> ReadState {
        auto handle=platform::kInvalidSocketHandle;
        if constexpr (requires { { adapter.input_handle() } -> std::convertible_to<std::uintptr_t>; })
            handle=static_cast<std::uintptr_t>(adapter.input_handle());
        else if constexpr (requires { { adapter.input_fd() } -> std::convertible_to<int>; })
            handle=platform::to_socket_handle(adapter.input_fd());
        if (handle==platform::kInvalidSocketHandle) return ReadState::data;
        if (adapter.invalid_read(std::error_code{},1,1)) return ReadState::failure;
        auto const res=platform::try_recv_nonblock(handle,std::as_writable_bytes(buf));
        if (res.status==platform::FastIoStatus::eof) return ReadState::eof;
        if (res.status==platform::FastIoStatus::error) return ReadState::failure;
        if (res.status==platform::FastIoStatus::ok) {
            got=res.bytes;
            if (!got || got>buf.size() || adapter.invalid_read(std::error_code{},got,buf.size())) return ReadState::failure;
        }
        return ReadState::data;
    }

    template<class Adapter>
    auto try_write(Adapter&& adapter,std::span<std::uint8_t>& pending) -> bool {
        auto handle=platform::kInvalidSocketHandle;
        if constexpr (requires { { adapter.output_handle() } -> std::convertible_to<std::uintptr_t>; })
            handle=static_cast<std::uintptr_t>(adapter.output_handle());
        else if constexpr (requires { { adapter.output_fd() } -> std::convertible_to<int>; })
            handle=platform::to_socket_handle(adapter.output_fd());
        if (handle==platform::kInvalidSocketHandle) return true;
        if (adapter.invalid_write(std::error_code{},1,1)) return false;
        while (!pending.empty()) {
            auto const res=platform::try_send_nonblock(handle,std::as_bytes(pending));
            if (res.status==platform::FastIoStatus::would_block || res.status==platform::FastIoStatus::unsupported) break;
            auto const n=res.bytes;
            if (res.status!=platform::FastIoStatus::ok || !n || n>pending.size()) return false;
            if constexpr (requires { adapter.delivered(n); }) adapter.delivered(n);
            if (adapter.invalid_write(std::error_code{},n,pending.size())) return false;
            adapter.after_write();
            pending=pending.subspan(n);
        }
        return true;
    }

    // Adapters describe a single direction. Socket operations expose partial
    // writes; framed streams expose complete writes. The owner drains the task.
    template<template<class> class Coroutine=capy::task,class Adapter>
    auto transfer(Adapter adapter) -> Coroutine<bool> {
        if constexpr (requires { adapter.delegates(); adapter.delegate(); })
            if (adapter.delegates()) co_return co_await adapter.delegate();
        if (!adapter.start()) co_return false;
        auto const cap=[&]() -> std::size_t {
            if constexpr (requires {adapter.read_limit();}) return adapter.read_limit();
            if constexpr (requires {Adapter::max_read_size;})
                if (Adapter::max_read_size) return Adapter::max_read_size;
            return std::numeric_limits<std::size_t>::max();
        }();
        TransferBuffer buffer;
        auto buf=buffer.acquire();
        if (buf.empty()) { adapter.read_failed(); co_return false; }
        if (buf.size()>cap) buf=buf.first(cap);
        [[maybe_unused]] unsigned streak=0;
        constexpr bool accounts=requires(StreamCredit& c) {
            adapter.meters_output(); adapter.reserve_output(c,std::size_t{});
        };
        [[maybe_unused]] std::conditional_t<accounts,StreamCredit,std::monostate> credit;
        [[maybe_unused]] bool const tunnel=uses_tunnel(adapter);
        bool try_nonblock_read=false;
        bool eof=false;
        while (!eof) {
            std::size_t got=0;
            ReadState state=ReadState::data;
            if constexpr (Adapter::socket_input) {
                if constexpr (requires {adapter.read_tunnel(buf);}) {
                    if (tunnel) {
                        auto result=co_await adapter.read_tunnel(buf);
                        state=read_state<false>(adapter,result,buf.size(),got);
                    }
                }
                if (!tunnel) {
                    if (try_nonblock_read) state=try_read(socket_peer(adapter),buf,got);
                    if (state==ReadState::data && !got) {
                        auto result=co_await adapter.read(buf);
                        state=read_state<true>(socket_peer(adapter),result,buf.size(),got);
                    }
                    try_nonblock_read=(got==buf.size());
                }
            } else {
                auto result=co_await adapter.read(buf);
                state=read_state<false>(adapter,result,buf.size(),got);
            }
            if (state==ReadState::failure) { adapter.read_failed(); co_return false; }
            // An EOF may accompany the final bytes. Drain them through the
            // normal credit and write paths before half-closing exactly once.
            eof=state==ReadState::eof;
            if (eof && !got) break;
            adapter.after_read();
            auto pending=buf.first(got);
            [[maybe_unused]] bool metered=false;
            if constexpr (accounts) metered=adapter.meters_output();
            if constexpr (Adapter::socket_output) {
                if (!tunnel && !metered && !try_write(socket_peer(adapter),pending)) {
                    adapter.write_failed(); co_return false;
                }
            }
            if constexpr (Adapter::locked_output) {
                auto [lock_error,guard]=co_await adapter.lock();
                if (lock_error || adapter.canceled()) co_return false;
                if (!co_await adapter.send_locked(pending)) { adapter.cancel(); co_return false; }
                if constexpr (requires { adapter.delivered(pending.size()); }) adapter.delivered(pending.size());
            } else while (!pending.empty()) {
                auto output=pending;
                if constexpr (accounts) {
                    if (metered) {
                        if (auto wait=adapter.reserve_output(credit,pending.size())) co_await std::move(*wait);
                        auto granted=credit.submit();
                        if (!granted) co_return false;
                        output=pending.first(granted);
                    }
                }
                std::size_t written=output.size();
                if constexpr (Adapter::socket_output) {
                    if constexpr (requires {adapter.write_tunnel(output);}) {
                        if (tunnel && !co_await adapter.write_tunnel(output)) co_return false;
                    }
                    if (!tunnel) {
                        auto [error,n]=co_await adapter.write(output);
                        written=n<=output.size() ? n : 0;
                        if constexpr (accounts) if (metered) credit.complete(written);
                        auto&& peer=socket_peer(adapter);
                        if constexpr (requires { peer.delivered(written); })
                            if (written) peer.delivered(written);
                        if (peer.invalid_write(error,n,output.size())) { adapter.write_failed(); co_return false; }
                        peer.after_write();
                        pending=pending.subspan(written);
                        continue;
                    }
                } else if (!co_await adapter.write(output)) co_return false;
                if constexpr (accounts) if (metered) credit.complete(written);
                if constexpr (requires { adapter.delivered(written); }) adapter.delivered(written);
                pending=pending.subspan(written);
            }
            // All writes (including partial and metered writes) have drained.
            if constexpr (TransferBuffer::promoted_size>TransferBuffer::initial_size) if (!eof && cap>TransferBuffer::initial_size) {
                buf=buffer.adjust(buf,got,streak);
                if (buf.size()>cap) buf=buf.first(cap);
            }
        }
        if constexpr (Adapter::locked_output) {
            auto [lock_error,guard]=co_await adapter.lock();
            if (lock_error || adapter.canceled()) co_return false;
            if (!co_await adapter.close_locked()) { adapter.cancel(); co_return false; }
            co_return true;
        } else if constexpr (requires { adapter.close_now(); }) {
            if constexpr (requires { adapter.close_tunnel(); })
                if (tunnel) co_return co_await adapter.close_tunnel();
            co_return adapter.close_now();
        } else co_return co_await adapter.close_output();
    }

    // Existing outbound adapters map their socket-to-stream direction here.
    template<class Adapter>
    struct UploadAdapter {
        Adapter adapter;
        static constexpr bool socket_input=true, socket_output=false, locked_output=Adapter::locked_upload;
        static constexpr std::size_t max_read_size = []() constexpr -> std::size_t {
            if constexpr (requires { Adapter::max_upload_chunk; }) return Adapter::max_upload_chunk;
            else return 0;
        }();
        auto delegates() const requires requires(Adapter const& a) { a.delegates(); } { return adapter.delegates(); }
        auto delegate() const requires requires(Adapter const& a) { a.delegate(); } { return adapter.delegate(); }
        auto start() { return adapter.start_upload(); }
        auto input_handle() noexcept -> std::uintptr_t {
            if constexpr (requires { { adapter.local().native_handle() } -> std::integral; })
                return platform::to_socket_handle(adapter.local().native_handle());
            else return platform::kInvalidSocketHandle;
        }
        auto read(std::span<std::uint8_t> bytes) { return adapter.local().read_some(capy::mutable_buffer(bytes.data(),bytes.size())); }
        template<class Error> auto eof(Error const& error,std::size_t n) { return adapter.upload_eof(error,n); }
        template<class Error> auto invalid_read(Error const& error,std::size_t n,std::size_t size) { return adapter.invalid_upload(error,n,size); }
        auto read_failed() { adapter.cancel(); }
        auto after_read() { adapter.after_local_read(); }
        auto close_now() requires requires(Adapter& a) { a.close_now(); } { return adapter.close_now(); }
        auto close_output() { return adapter.close_upload(); }
        auto write(std::span<std::uint8_t const> bytes) { return adapter.send_upload(bytes); }
        auto lock() { return adapter.lock(); }
        auto canceled() { return adapter.canceled(); }
        auto close_locked() { return adapter.close_locked(); }
        auto send_locked(std::span<std::uint8_t const> bytes) { return adapter.send_locked(bytes); }
        auto delivered(std::size_t size) requires requires(Adapter& a) { a.delivery(true,size); } {
            adapter.delivery(true,size);
        }
        auto cancel() { adapter.cancel(); }
    };

    // Stream-to-socket direction retains the stream's own error handling.
    template<class Adapter>
    struct DownloadAdapter {
        Adapter adapter;
        static constexpr bool socket_input=false, socket_output=true, locked_output=false;
        auto start() { return adapter.start_download(); }
        auto read(std::span<std::uint8_t> bytes) { return adapter.receive(bytes); }
        template<class Result> auto invalid_read(Result const& result) { return !result; }
        auto read_failed() {}
        auto after_read() {}
        auto close_now() { return adapter.shutdown_local(); }
        auto output_handle() noexcept -> std::uintptr_t {
            if constexpr (requires { { adapter.local().native_handle() } -> std::integral; })
                return platform::to_socket_handle(adapter.local().native_handle());
            else return platform::kInvalidSocketHandle;
        }
        auto write(std::span<std::uint8_t const> bytes) { return adapter.local().write_some(capy::const_buffer(bytes.data(),bytes.size())); }
        template<class Error> auto invalid_write(Error const& error,std::size_t n,std::size_t size) { return adapter.invalid_download(error,n,size); }
        auto write_failed() { adapter.cancel(); }
        auto after_write() { adapter.after_local_write(); }
        auto delivered(std::size_t size) requires requires(Adapter& a) { a.delivery(false,size); } {
            adapter.delivery(false,size);
        }
    };

    template<template<class> class Coroutine=capy::task,class Adapter>
    auto upload(Adapter adapter) -> Coroutine<bool> { return transfer<Coroutine>(UploadAdapter<Adapter>{std::move(adapter)}); }
    template<class Adapter>
    auto download(Adapter adapter) -> capy::task<bool> { return transfer(DownloadAdapter<Adapter>{std::move(adapter)}); }
}

export namespace net {
    // A plain stream already owns authentication/framing. Reuse the shared
    // directional loops for protocols that expose read/send/close_output.
    template<class Local,class Stream,class Touch,class Count>
    struct ByteRelayAdapter {
        Local& socket;
        Stream stream;
        Touch touch;
        bool cancel_local=true;
        Count delivery;
        static constexpr bool locked_upload=false;
        auto local() const -> Local& { return socket; }
        auto start_upload() const -> bool { return true; }
        auto start_download() const -> bool { return true; }
        template<class Error> auto upload_eof(Error const& error,std::size_t) const -> bool { return capy::is_eof(error); }
        template<class Error> auto invalid_upload(Error const& error,std::size_t n,std::size_t size) const -> bool { return error || !n || n>size; }
        template<class Error> auto invalid_download(Error const& error,std::size_t n,std::size_t size) const -> bool { return error || !n || n>size; }
        auto after_local_read() const -> void { touch(); }
        auto after_local_write() const -> void { touch(); }
        auto cancel() const noexcept -> void { stream.cancel(); if (cancel_local) socket.cancel(); }
        auto close_upload() const { return stream.close_output(); }
        auto send_upload(std::span<std::uint8_t const> bytes) const { return stream.send(bytes); }
        auto receive(std::span<std::uint8_t> bytes) const { return stream.read(bytes); }
        auto shutdown_local() const -> bool { (void)socket.shutdown(corosio::shutdown_send); return true; }
    };

    template<class Local,class Stream,class Touch,class Count>
    ByteRelayAdapter(Local&,Stream&,Touch,bool,Count) -> ByteRelayAdapter<Local,Stream&,Touch,Count>;

    namespace stream_relay {
        // Derived adapters may override start or use a custom operation.
        // Only exact byte adapters can borrow a directional view here.
        template<class L,class S,class T,class C>
        auto upload(ByteRelayAdapter<L,S&,T,C> a) -> capy::task<bool> {
            auto out=cancelable(a.stream,Writer::bind(a.stream));
            using Shared=ByteRelayAdapter<L,decltype(out),T,C>;
            return transfer(UploadAdapter<Shared>{{a.socket,out,a.touch,a.cancel_local,a.delivery}});
        }
        template<class L,class S,class T,class C>
        auto download(ByteRelayAdapter<L,S&,T,C> a) -> capy::task<bool> {
            auto in=cancelable(a.stream,reader(a.stream));
            using Shared=ByteRelayAdapter<L,decltype(in),T,C>;
            return transfer(DownloadAdapter<Shared>{{a.socket,in,a.touch,a.cancel_local,a.delivery}});
        }
    }

    // Adapts a framed byte stream to the partial-I/O interface used by TLS
    // and protocol handshakes. send() must consume the entire borrowed span on
    // success; read() returns 0 only for clean EOF. The owner drains pending
    // operations before destroying either object. No adapter coroutine is made.
    template<class Transport>
    class ByteStreamAdapter {
        Transport& transport_;
        template<class Operation,bool Write>
        class ResultAdapter {
            std::optional<Operation> operation_;
            std::size_t limit_;
            std::stop_token const* stop_=nullptr;
            auto failure() const -> std::error_code {
                return std::make_error_code(stop_ && stop_->stop_requested() ?
                    std::errc::operation_canceled : std::errc::io_error);
            }
        public:
            ResultAdapter(std::optional<Operation>&& operation,std::size_t limit)
                : operation_(std::move(operation)),limit_(limit) {}
            auto await_ready() const noexcept -> bool { return !operation_ || operation_->await_ready(); }
            template<class Context>
            auto await_suspend(std::coroutine_handle<> continuation,Context const* context) {
                stop_=&context->stop_token;
                return operation_->await_suspend(continuation,context);
            }
            [[nodiscard]] auto await_resume() -> capy::results<std::size_t> {
                if (!operation_) return {std::error_code{},0};
                if constexpr (Write) {
                    if (!operation_->await_resume()) return {failure(),0};
                    return {std::error_code{},limit_};
                } else {
                    auto result=operation_->await_resume();
                    if (!result) return {failure(),0};
                    if (*result>limit_) return {std::make_error_code(std::errc::protocol_error),0};
                    return {std::error_code{},*result};
                }
            }
        };
    public:
        explicit ByteStreamAdapter(Transport& transport) noexcept : transport_(transport) {}
        ByteStreamAdapter(ByteStreamAdapter const&)=delete;
        auto operator=(ByteStreamAdapter const&) -> ByteStreamAdapter& = delete;
        auto read_some(capy::mutable_buffer buffer) {
            using Operation=decltype(transport_.read(std::span<std::uint8_t>{}));
            std::optional<Operation> operation;
            if (buffer.size()) operation.emplace(transport_.read({static_cast<std::uint8_t*>(buffer.data()),buffer.size()}));
            return ResultAdapter<Operation,false>(std::move(operation),buffer.size());
        }
        auto write_some(capy::const_buffer buffer) {
            using Operation=decltype(transport_.send(std::span<std::uint8_t const>{}));
            std::optional<Operation> operation;
            if (buffer.size()) operation.emplace(transport_.send({static_cast<std::uint8_t const*>(buffer.data()),buffer.size()}));
            return ResultAdapter<Operation,true>(std::move(operation),buffer.size());
        }
        auto close_output() { return transport_.close_output(); }
        // Expose the asynchronous half-close as a cancellable results operation
        // so a caller can apply the same absolute deadline as its writes.
        auto close_output_some() {
            using Operation=decltype(transport_.close_output());
            std::optional<Operation> operation;
            operation.emplace(transport_.close_output());
            return ResultAdapter<Operation,true>(std::move(operation),0);
        }
        auto cancel() noexcept -> void { transport_.cancel(); }
    };
}

module :private;

namespace net::stream_relay {
    TransferBuffer::~TransferBuffer() noexcept = default;
    auto TransferBuffer::acquire() noexcept -> std::span<std::uint8_t> {
        if (!small_.acquire()) return {};
        return {small_.get(),initial_size};
    }
    // Acquire first. A failed replacement preserves the borrowed span.
    auto TransferBuffer::replace(bool was_large,std::span<std::uint8_t> current) noexcept -> std::span<std::uint8_t> {
        if (was_large) {
            auto next=acquire();
            if (next.empty()) return current;
            large_.reset();
            return next;
        }
        if (!large_.acquire()) return current;
        small_.reset();
        return {large_.get(),promoted_size};
    }

    auto StreamCredit::attempt(PrincipalBytes const& budget,bool upstream,std::size_t size,Clock::time_point now)
        -> std::optional<Clock::duration> {
        using namespace std::chrono_literals;
        auto reserved=budget.reserve(upstream,size,false,now);
        if (reserved) {
            held_.emplace(std::move(*reserved));
            return {};
        }
        auto const [reason,retry_at]=reserved.error();
        if (reason!=PrincipalBytes::Denial::rate && reason!=PrincipalBytes::Denial::pending) return {};
        return std::clamp(retry_at-now,Clock::duration(1ms),Clock::duration(100ms));
    }

    auto StreamCredit::reserve(PrincipalBytes const& budget,bool upstream,std::size_t size,bool const& closed)
        -> std::optional<capy::task<>> {
        if (!closed)
            if (auto delay=attempt(budget,upstream,size,Clock::now()))
                return retry(budget,upstream,size,closed,*delay);
        return {};
    }

    auto StreamCredit::retry(PrincipalBytes const& budget,bool upstream,std::size_t size,bool const& closed,
                             Clock::duration delay) -> capy::task<> {
        while (!closed) {
            auto [error]=co_await corosio::delay(delay);
            if (error || closed) break;
            auto next=attempt(budget,upstream,size,Clock::now());
            if (!next) break;
            delay=*next;
        }
    }
}
