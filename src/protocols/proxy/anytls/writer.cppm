export module anytls.writer;
import std;
import containers.inplace_vector;
import anytls;
import anytls.auth;
import anytls.settings;
import anytls.padding;
import tls.corosio_application_io;
import crypto;
import capy;
import corosio;

export namespace anytls {
    using IoClock=std::chrono::steady_clock;
    using Deadline=std::optional<IoClock::time_point>;
    // One writer serializes control and data, preserving the first session
    // record's settings+SYN+address grouping. After Upgrade/TLS composition,
    // Stream still supplies only complete send and cancellation.
    template<class Stream>
    class Writer {
        Stream& stream_;
        PaddingScheme& scheme_;
        capy::async_mutex mutex_;
        std::vector<std::uint8_t> settings_;
        std::vector<std::uint8_t> scratch_;
        std::uint32_t packet_=0;
        bool client_,failed_=false,authenticated_=false,pending_settings_=false,padding_=true;
        struct Guard { Writer& owner; bool done=false; ~Guard() { if (!done) owner.cancel(); } };
        auto expired(Deadline deadline) const noexcept -> bool { return deadline && IoClock::now()>=*deadline; }
        auto fail() noexcept -> bool { cancel(); return false; }
        auto shrink_scratch() noexcept -> void {
            scratch_.clear();
            if (scratch_.capacity() > 4096) std::vector<std::uint8_t>{}.swap(scratch_);
        }
        auto encode_into(Command command,std::uint32_t id,std::span<std::uint8_t const> payload) -> bool {
            if (payload.size()>max_payload) return false;
            scratch_.clear();
            auto const total=header_size+payload.size();
            if (scratch_.capacity()<total) scratch_.reserve(total);
            if (!append_header(scratch_,{command,id,static_cast<std::uint16_t>(payload.size())})) return false;
            scratch_.insert(scratch_.end(),payload.begin(),payload.end());
            return true;
        }
        auto write(std::span<std::uint8_t const> bytes,Deadline deadline) -> capy::task<bool> {
            if (failed_ || expired(deadline)) co_return fail();
            if (!client_ || !padding_) {
                if (!co_await stream_.send(bytes,deadline) || expired(deadline)) co_return fail();
                co_return true;
            }
            ++packet_;
            if (packet_>=scheme_.stop()) {
                padding_=false;
                if (!co_await stream_.send(bytes,deadline) || expired(deadline)) co_return fail();
                co_return true;
            }
            // A padding update can arrive while a send is suspended. Retain
            // this write's bounded plan, never a span into mutable settings.
            containers::inplace_vector<PaddingStep,256> plan;
            for (auto step:scheme_.steps(packet_)) plan.push_back(step);
            for (auto step:plan) {
                if (step.check) { if (bytes.empty()) co_return true; continue; }
                auto size=random_padding(step);
                if (!size) co_return fail();
                if (bytes.size()>*size) {
                    if (!co_await stream_.send(bytes.first(*size),deadline)) co_return fail();
                    bytes=bytes.subspan(*size);
                } else {
                    auto packet=pad_packet(bytes,*size);
                    if (!packet || !co_await stream_.send(*packet,deadline)) co_return fail();
                    bytes={};
                }
                if (failed_ || expired(deadline)) co_return fail();
            }
            if (!bytes.empty() && (!co_await stream_.send(bytes,deadline) || expired(deadline))) co_return fail();
            co_return !failed_;
        }
    public:
        Writer(Stream& stream,PaddingScheme& scheme,bool client) : stream_(stream),scheme_(scheme),client_(client) {}
        Writer(Writer const&)=delete;
        auto operator=(Writer const&) -> Writer& = delete;
        [[nodiscard]] auto failed() const noexcept -> bool { return failed_; }
        auto cancel() noexcept -> void { failed_=true; stream_.cancel(); }
        auto start(std::span<std::uint8_t const> key,std::string_view metadata,IoClock::time_point deadline) -> capy::task<bool> {
            if (!client_ || authenticated_ || failed_) co_return false;
            Guard operation_guard{*this};
            auto [error,guard]=co_await corosio::timeout(mutex_.scoped_lock(),deadline);
            if (error || failed_ || IoClock::now()>=deadline) co_return fail();
            std::size_t padding=0;
            auto steps=scheme_.steps(0);
            if (!steps.empty() && !steps.front().check) {
                auto size=random_padding(steps.front());
                if (!size || *size>65535) co_return fail();
                padding=*size;
            }
            auto request=encode_authentication(key,padding);
            if (!request) co_return fail();
            struct Erase { std::vector<std::uint8_t>& bytes; ~Erase() { crypto::cleanse(bytes); } } erase{*request};
            auto fingerprint=padding_fingerprint(scheme_);
            if (!fingerprint) co_return fail();
            auto settings=encode_client_settings(*fingerprint,metadata);
            if (!settings) co_return fail();
            auto frame=encode_frame(Command::settings,0,*settings);
            if (!frame || !co_await stream_.send(*request,deadline) || failed_ || IoClock::now()>=deadline) co_return fail();
            settings_=std::move(*frame); pending_settings_=true; authenticated_=true; operation_guard.done=true; co_return true;
        }
        auto open(std::uint32_t id,Address const& address,IoClock::time_point deadline) -> capy::task<bool> {
            if (!client_ || !authenticated_ || failed_ || !id || !net::valid_proxy_address(address) || IoClock::now()>=deadline)
                co_return false;
            std::vector<std::uint8_t> destination;
            if (!net::append_proxy_address(destination,address,net::AddressWire::socks)) co_return false;
            auto address_frame=encode_frame(Command::push,id,destination);
            auto syn=encode_frame(Command::syn,id);
            if (!address_frame || !syn) co_return false;
            auto [error,guard]=co_await corosio::timeout(mutex_.scoped_lock(),deadline);
            if (error || failed_ || IoClock::now()>=deadline) co_return false;
            Guard operation_guard{*this};
            if (pending_settings_) {
                settings_.insert(settings_.end(),syn->begin(),syn->end());
                settings_.insert(settings_.end(),address_frame->begin(),address_frame->end());
                if (!co_await write(settings_,deadline)) co_return false;
                std::vector<std::uint8_t>{}.swap(settings_); pending_settings_=false;
            } else if (!co_await write(*syn,deadline) || !co_await write(*address_frame,deadline)) co_return false;
            operation_guard.done=true; co_return true;
        }
        auto frame(Command command,std::uint32_t id,std::span<std::uint8_t const> payload={},Deadline deadline={}) -> capy::task<bool> {
            if (failed_ || expired(deadline) || payload.size()>max_payload || (client_ && (!authenticated_ || pending_settings_)))
                co_return false;
            auto operation=mutex_.scoped_lock();
            auto [error,guard]=deadline ? co_await corosio::timeout(std::move(operation),*deadline) : co_await std::move(operation);
            if (error || failed_ || expired(deadline) || (client_ && (!authenticated_ || pending_settings_))) co_return false;
            if (!encode_into(command,id,payload)) co_return false;
            Guard operation_guard{*this};
            auto sent=co_await write(scratch_,deadline);
            shrink_scratch();
            operation_guard.done=sent; co_return sent;
        }
        auto frame_timeout(Command command,std::uint32_t id,std::span<std::uint8_t const> payload={},
            IoClock::duration write_timeout=std::chrono::seconds(5),
            IoClock::duration lock_timeout=std::chrono::seconds(30)) -> capy::task<bool> {
            if (failed_ || write_timeout<=IoClock::duration::zero() || lock_timeout<=IoClock::duration::zero() ||
                payload.size()>max_payload || (client_ && (!authenticated_ || pending_settings_)))
                co_return false;
            auto [error,guard]=co_await corosio::timeout(mutex_.scoped_lock(),IoClock::now()+lock_timeout);
            if (error || failed_ || (client_ && (!authenticated_ || pending_settings_))) co_return false;
            if (!encode_into(command,id,payload)) co_return false;
            Guard operation_guard{*this};
            auto sent=co_await write(scratch_,IoClock::now()+write_timeout);
            shrink_scratch();
            operation_guard.done=sent; co_return sent;
        }
        template<class Pred>
        auto data_if(std::uint32_t id,std::span<std::uint8_t const> input,Deadline deadline,Pred&& can_send) -> capy::task<bool> {
            if (failed_ || expired(deadline) || !id || (client_ && (!authenticated_ || pending_settings_))) co_return false;
            auto operation=mutex_.scoped_lock();
            auto [error,guard]=deadline ? co_await corosio::timeout(std::move(operation),*deadline) : co_await std::move(operation);
            if (error || failed_ || expired(deadline) || (client_ && (!authenticated_ || pending_settings_)) || !can_send())
                co_return false;
            Guard operation_guard{*this};
            if (!client_ || !padding_) {
                constexpr std::size_t kMaxBatchPayload = 131072;
                tls::detail::TlsIoBuffer batch_buf;
                if (batch_buf.acquire()) {
                    auto* dst = batch_buf.get();
                    while (!input.empty()) {
                        auto const batch = std::min(input.size(), kMaxBatchPayload);
                        auto out_len = pack_data(id, input.first(batch), {dst, tls::detail::TlsIoBuffer::size});
                        if (!out_len) co_return false;
                        if (!co_await write(std::span<std::uint8_t const>(dst, out_len), deadline)) co_return false;
                        input = input.subspan(batch);
                    }
                    operation_guard.done=true; co_return true;
                }
                while (!input.empty()) {
                    auto amount=std::min(input.size(),max_payload);
                    if (!encode_into(Command::push,id,input.first(amount)) || !co_await write(scratch_,deadline)) { shrink_scratch(); co_return false; }
                    input=input.subspan(amount);
                }
                shrink_scratch();
            } else {
                while (!input.empty()) {
                    auto amount=std::min(input.size(),max_payload);
                    if (!encode_into(Command::push,id,input.first(amount)) || !co_await write(scratch_,deadline)) { shrink_scratch(); co_return false; }
                    input=input.subspan(amount);
                }
                shrink_scratch();
            }
            operation_guard.done=true; co_return true;
        }
        auto data(std::uint32_t id,std::span<std::uint8_t const> input,Deadline deadline={}) -> capy::task<bool> {
            co_return co_await data_if(id,input,deadline,[]() noexcept { return true; });
        }
    };
}
