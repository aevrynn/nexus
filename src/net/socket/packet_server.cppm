module;
#include "../../../include/nexus/protocol_packet_stream.h"
export module net.packet_server;
import std;
import platform.socket_options;
import net.packet_activity;
import net.packet_channel;
import net.packet_ports;
import net.datagram_frame;
import net.udp_socket;
import net.udp_dial;
import rules;
import capy;
import corosio;

export namespace net::channel {
    enum class ServerIoError { closed, state, protocol, transport };
    // Stream provides read(span), write(span), cancel(); resolver provides
    // resolve(Address)->task<expected<vector<net::UdpEndpoint>,E>> and cancel(). One
    // executor, one reader, one poller; cancel and drain both before destruction.
    // The owner drives poll_one repeatedly and enforces idle/resolve deadlines.
    struct NoServerAccounting {
        auto opened(ServerToken,Address const&) noexcept -> bool {return true;}
        auto close_requested() const noexcept -> std::optional<ServerToken> {return {};}
        auto retired(ServerToken) noexcept -> void {}
        auto delivered(ServerToken,bool,std::size_t) noexcept -> void {}
        auto close() noexcept -> void {}
    };
    namespace detail {
        struct Unmetered {
            auto submit() noexcept -> void {}
            auto complete(std::size_t) noexcept -> void {}
        };
        template<class Accounting>
        auto reserve(Accounting& accounting,bool upstream,std::size_t size) {
            if constexpr (requires { accounting.reserve(upstream,size); }) return accounting.reserve(upstream,size);
            else return std::optional<Unmetered>(std::in_place);
        }

        // These operations share the same direct transport and accounting
        // across stream types. Only the caller owns the lock and can suspend.
        template<class Direct,class Accounting>
        auto admit(Direct& direct,Accounting& accounting,ServerActivityWait& wake, PacketEvent const& packet) -> ServerEvent {
            auto event = event_from(packet);
            direct.update(event, packet.event.handover);
            if (event.action==ServerAction::opened) {
                wake.notify();
                if (!accounting.opened(event.token,*event.destination)) {
                    (void)direct.retire(event.token);
                    event.action=ServerAction::limit;
                }
            } else if (event.action==ServerAction::ended) {
                wake.notify();
                accounting.retired(event.token);
            }
            return event;
        }

        // Delivery, expiry and quota drops all finish this datagram without
        // closing a potentially reused session ID.
        enum class SendStep { done, retry, next };
        template<class Direct,class Accounting,class Credit>
        auto finish_send(Direct& direct,Accounting& accounting,ServerActivityWait& wake,ServerEvent const& event,
                         Credit& credit,std::expected<void,ServerDirectFailure> const& result) -> SendStep {
            if (!wake.watching() || direct.watches_dirty()) wake.notify();
            if (result) {
                credit.complete(event.payload.size());
                accounting.delivered(event.token,true,event.payload.size());
                return SendStep::done;
            }
            if (auto failure=std::get_if<ServerDirectError>(&result.error()); failure && *failure==ServerDirectError::stale)
                return SendStep::done;
            auto code=std::get_if<std::error_code>(&result.error());
            if (code && *code==std::errc::operation_canceled) return SendStep::done;
            if (code && (*code==std::errc::resource_unavailable_try_again ||
                         *code==std::errc::operation_would_block || *code==std::errc::interrupted))
                return SendStep::retry;
            return SendStep::next;
        }
    }
    template<class Stream,class Resolver,class Direct=ServerDirect,class Accounting=NoServerAccounting>
    class ServerIo {
        Stream& stream_; Resolver& resolver_;
        PacketCodec codec_;
        Direct direct_;
        // Registrations must be removed before destroying the wake descriptor.
        detail::ServerActivityWait activity_wait_;
        std::atomic_bool close_pending_{false};
        [[no_unique_address]] Accounting accounting_;
        static auto signal_close(void* ctx) noexcept -> void {
            auto& self=*static_cast<ServerIo*>(ctx);
            if (!self.close_pending_.exchange(true,std::memory_order_release))
                self.activity_wait_.signal();
        }
        static constexpr bool close_events=requires(Accounting& a) { a.set_close_wake(nullptr,&signal_close); };
        auto requested_close() noexcept -> std::optional<ServerToken> {
            if constexpr (close_events) {
                if (!close_pending_.load(std::memory_order_acquire)) return {};
                (void)close_pending_.exchange(false,std::memory_order_acquire);
                auto token=accounting_.close_requested();
                if (token) close_pending_.store(true,std::memory_order_release);
                return token;
            } else return accounting_.close_requested();
        }
        capy::async_mutex mutex_;
        auto sync_watches() -> void {
            if (direct_.watches_dirty())
                direct_.sync_watches([this](int fd,std::uint64_t id) { return activity_wait_.watch(fd,id); });
        }
        std::array<std::uint8_t,16384> input_;
        // The write mutex keeps both header and datagram alive across suspension.
        std::unique_ptr<std::uint8_t[]> output_;
        std::size_t head_, capacity_;
        auto write_packet(nx_association event) -> capy::task<bool> {
            auto packet = codec_.encode_in_place(event, {output_.get(), capacity_}, event.payload_size);
            if (!packet) co_return false;
            auto sent = co_await stream_.write(packet->wire);
            co_return codec_.finish(packet->transaction, sent) && sent;
        }
        std::size_t begin_=0,end_=0;
        bool closed_=false,reading_=false,polling_=false,expiring_=false;
        struct OpGuard {
            ServerIo& self; bool& flag; bool ok = false;
            ~OpGuard() {
                flag=false;
                if (!ok) self.cancel();
            }
        };
        auto fail(ServerIoError error) noexcept -> std::unexpected<ServerIoError> { cancel(); return std::unexpected(error); }
        auto write_end(std::uint64_t id,bool error) -> capy::task<bool> {
            return write_packet({.flow = id, .flags = NX_ASSOC_END | (error ? NX_ASSOC_ERROR : 0)});
        }
        static auto literal(Address const& address) noexcept -> net::UdpEndpoint {
            net::UdpEndpoint peer{address.family==Family::ipv4 ? std::uint8_t{4} : std::uint8_t{6},{},address.port};
            std::copy_n(address.bytes.begin(),address.length,peer.address.begin()); return peer;
        }
    public:
        ServerIo(Stream& stream, Resolver& resolver, PacketTransport transport, void const* session,
                 ::rules::RouteProgram const& policy, std::size_t sessions,
                 net::UdpEndpoint const* source=nullptr,std::optional<std::string_view> auth_user={},
                 ::platform::SocketBinding const* binding=nullptr,Accounting accounting={})
            : stream_(stream),resolver_(resolver),codec_(transport, session, NX_ASSOC_LISTEN, sessions),
              direct_(codec_,policy,sessions,source,auth_user,binding), accounting_(std::move(accounting)),
              head_(transport.codec->headroom), capacity_(head_ + 65535 + transport.codec->tailroom) {
            output_ = std::make_unique_for_overwrite<std::uint8_t[]>(capacity_);
            if constexpr (close_events) {
                if constexpr (requires { resolver_.context; } && detail::ServerActivityWait::kSupportsFdWatch)
                    (void)activity_wait_.prepare(resolver_.context);
                accounting_.set_close_wake(this,&signal_close);
            }
        }
        ServerIo(ServerIo const&)=delete;
        auto operator=(ServerIo const&) -> ServerIo& = delete;
        auto cancel() noexcept -> void {
            if (closed_) return; closed_=true;
            accounting_.close(); activity_wait_.close();
            direct_.close();
            // A pending first send may still borrow a split frame's bytes.
            resolver_.cancel(); stream_.cancel();
        }
        auto enable_handover(ServerDirect::Handover& owner,std::string_view user) noexcept -> void {
            direct_.enable_handover(owner,user);
        }
        ~ServerIo() = default;
        // The single-frame API and the continuous driver leave any unread
        // stream tail intact. The stop flag belongs to the session executor.
        [[nodiscard]] auto read_one() { return read_frames(nullptr); }
        [[nodiscard]] auto read_until_closed(bool& stop) { return read_frames(&stop); }
    private:
        struct SendCheck {
            ServerIo& server;
            ServerToken token;
            std::uint64_t version=0;

            static auto current(void* ptr) noexcept -> bool {
                auto& c=*static_cast<SendCheck*>(ptr);
                auto& s=c.server;
                if (s.closed_ || !s.direct_.contains(c.token)) return false;
                if constexpr (requires { s.accounting_.current(c.token,c.version); })
                    return s.accounting_.current(c.token,c.version);
                return true;
            }
        };
        auto read_frames(bool const* stop) -> capy::task<std::expected<void,ServerIoError>> {
            if (closed_) co_return std::unexpected(ServerIoError::closed);
            if (reading_) co_return std::unexpected(ServerIoError::state);
            if (stop && *stop) co_return std::expected<void,ServerIoError>{};
            reading_=true; OpGuard og{*this, reading_};
            while (true) {
                if (begin_==end_) {
                    auto n=co_await stream_.read(input_);
                    if (!n || !*n || *n>input_.size() || closed_) co_return fail(ServerIoError::transport);
                    begin_=0; end_=*n;
                }
                // Literal targets can be admitted and sent in one critical
                // section. DNS, protection and backpressure release the lock so a
                // pending reply, close or expiry can still make progress.
                auto [error,guard]=co_await mutex_.scoped_lock();
                if (error || closed_) co_return fail(ServerIoError::closed);
                auto bytes = PacketInput(input_).subspan(begin_, end_ - begin_);
                auto parsed = codec_.receive(bytes);
                begin_ = end_ - bytes.size();
                if (!parsed) co_return fail(ServerIoError::protocol);
                if (!*parsed) continue;
                auto event = detail::admit(direct_, accounting_, activity_wait_, **parsed);
                if (event.action==ServerAction::duplicate || event.action==ServerAction::invalid)
                    co_return fail(ServerIoError::protocol);
                bool reject=event.action==ServerAction::limit;
                bool unknown=event.action==ServerAction::unknown && event.control;
                if ((reject || unknown) && !co_await write_end(event.token.id,reject)) co_return fail(ServerIoError::transport);
                if ((event.action==ServerAction::opened || event.action==ServerAction::datagram) && event.has_data) {
                    if (!event.destination) co_return fail(ServerIoError::protocol);
                    auto allowed=direct_.preflight(*event.destination);
                    std::vector<net::UdpEndpoint> resolved_peers;
                    net::UdpEndpoint peer;
                    std::span<net::UdpEndpoint const> candidates;
                    if (allowed) {
                        if (event.destination->family==Family::domain) {
                            guard={};
                            auto resolved=co_await resolver_.resolve(*event.destination);
                            auto [ec,resumed]=co_await mutex_.scoped_lock();
                            if (ec || closed_) co_return fail(ServerIoError::closed);
                            guard=std::move(resumed);
                            if (resolved) {
                                resolved_peers=std::move(*resolved);
                                candidates=resolved_peers;
                            }
                        } else {
                            peer=literal(*event.destination);
                            candidates={&peer,1};
                        }
                    }
                    auto step=detail::SendStep::next;
                    unsigned retries=0;
                    for (auto const& candidate:candidates.first(std::min(candidates.size(),std::size_t{64}))) {
                        while (!closed_) {
                            if (!direct_.contains(event.token)) { step=detail::SendStep::done; break; }
                            auto credit=detail::reserve(accounting_,true,event.payload.size());
                            if (!credit) { step=detail::SendStep::done; break; }
                            ServerDirect::Protection protect;
                            auto result=direct_.send(event.token,*event.destination,candidate,event.payload,&protect);
                            bool const waiting=bool(protect);
                            if constexpr (requires { resolver_.context; }) {
                                if (waiting) {
                                    // No other reader can consume this frame or overtake
                                    // this send. The poller may close or expire the slot.
                                    SendCheck check{*this,event.token};
                                    if constexpr (requires { accounting_.network_version(); })
                                        check.version=accounting_.network_version();
                                    auto until=std::chrono::steady_clock::now()+std::chrono::milliseconds(250);
                                    if constexpr (requires { accounting_.send_deadline(); })
                                        until=std::min(until,accounting_.send_deadline());
                                    guard={};
                                    result=co_await direct_.send_protected(resolver_.context,protect,event.payload,
                                        until,&SendCheck::current,&check);
                                    if (closed_) co_return fail(ServerIoError::closed);
                                }
                            }
                            step=detail::finish_send(direct_,accounting_,activity_wait_,event,*credit,result);
                            credit.reset();
                            if constexpr (requires { resolver_.context; }) {
                                if (waiting) {
                                    auto [ec,resumed]=co_await mutex_.scoped_lock();
                                    if (ec || closed_) co_return fail(ServerIoError::closed);
                                    guard=std::move(resumed);
                                }
                            }
                            if (step!=detail::SendStep::retry || retries++>=100) break;
                            guard={};
                            auto [delay_error]=co_await corosio::delay(std::chrono::milliseconds(5));
                            if (delay_error || closed_) co_return fail(ServerIoError::closed);
                            auto [ec,resumed]=co_await mutex_.scoped_lock();
                            if (ec || closed_) co_return fail(ServerIoError::closed);
                            guard=std::move(resumed);
                        }
                        if (step==detail::SendStep::done) break;
                    }
                    if (step!=detail::SendStep::done && direct_.contains(event.token)) {
                        (void)direct_.retire(event.token);
                        accounting_.retired(event.token);
                        if (!co_await write_end(event.token.id,true)) co_return fail(ServerIoError::transport);
                    }
                }
                if (stop && !*stop && !closed_) continue;
                og.ok=true; co_return std::expected<void,ServerIoError>{};
            }
        }
    public:
        // The owner schedules this periodically; one call removes at most one
        // idle session and serializes its end with all other stream writes.
        [[nodiscard]] auto expire_one(std::chrono::steady_clock::time_point now,std::chrono::steady_clock::duration idle)
            -> capy::task<std::expected<bool,ServerIoError>> {
            if (closed_) co_return std::unexpected(ServerIoError::closed);
            if (expiring_) co_return std::unexpected(ServerIoError::state);
            expiring_=true; OpGuard og{*this, expiring_};
            auto [error,guard]=co_await mutex_.scoped_lock();
            if (error || closed_) co_return fail(ServerIoError::closed);
            auto token=direct_.expire_one(now,idle);
            if (token) {
                accounting_.retired(*token);
                if (!co_await write_end(token->id,false)) co_return fail(ServerIoError::transport);
            }
            og.ok=true; co_return bool(token);
        }
        // A true result means one datagram was consumed, including a rejected
        // source. The mutex covers poll and write so an end/reopen cannot pass
        // an old reply while a partial write is outstanding.
        [[nodiscard]] auto poll_one() { return poll_replies({},nullptr); }
        // Drain immediately available replies in the same coroutine. Recheck
        // the expiry deadline and release the mutex after every datagram.
        [[nodiscard]] auto poll_ready(std::chrono::steady_clock::duration idle,bool& stop) {
            return poll_replies(idle,&stop);
        }
    private:
        auto poll_replies(std::chrono::steady_clock::duration idle,bool const* stop)
            -> capy::task<std::expected<bool,ServerIoError>> {
            if (closed_) co_return std::unexpected(ServerIoError::closed);
            if (polling_) co_return std::unexpected(ServerIoError::state);
            polling_=true; OpGuard og{*this, polling_};
            do {
                auto [error,guard]=co_await mutex_.scoped_lock();
                if (error || closed_) co_return fail(ServerIoError::closed);
                if (auto token=requested_close()) {
                    bool const live=direct_.contains(*token);
                    if (live) (void)direct_.retire(*token);
                    accounting_.retired(*token);
                    if (live && !co_await write_end(token->id,false)) co_return fail(ServerIoError::transport);
                    continue;
                }
                std::optional<std::uint64_t> ready;
                if constexpr (detail::ServerActivityWait::kSupportsFdWatch) {
                    if (activity_wait_.watching() && direct_.multiple()) {
                        sync_watches();
                        // An incomplete watch set or epoll error needs a full poll.
                        if (!direct_.watches_dirty()) {
                            if (auto event=activity_wait_.ready()) {
                                if (!*event) { og.ok=true; co_return false; }
                                ready=*event;
                            }
                        }
                    }
                }
                auto payload = std::span(output_.get() + head_, 65535);
                bool dropped=false; auto reply=direct_.poll(payload,&dropped,ready);
                if (!reply) co_return fail(ServerIoError::transport);
                if (!*reply) {
                    if (dropped) continue;
                    og.ok=true; co_return false;
                }
                auto const& packet=**reply;
                auto credit=detail::reserve(accounting_,false,packet.size);
                if (!credit) continue;
                nx_association event{.flow = packet.token.id, .generation = packet.token.generation,
                    .handover = packet.handover, .flags = NX_ASSOC_PAYLOAD, .peer = packet_destination(packet.source),
                    .payload_size = packet.size};
                credit->submit();
                if (!co_await write_packet(event)) co_return fail(ServerIoError::transport);
                credit->complete(packet.size);
                accounting_.delivered(packet.token,false,packet.size);
            } while (stop && !*stop && !closed_ && next_expiry(idle)>std::chrono::steady_clock::now());
            og.ok=true; co_return true;
        }
    public:
        [[nodiscard]] auto next_expiry(std::chrono::steady_clock::duration idle) const noexcept {
            if (auto oldest=direct_.oldest_activity()) return *oldest+idle;
            return std::chrono::steady_clock::now()+idle;
        }
        [[nodiscard]] auto wait_activity(std::chrono::steady_clock::time_point until) -> capy::task<bool> {
            if (closed_) co_return false;
            if constexpr (requires { resolver_.context; } && detail::ServerActivityWait::kSupportsFdWatch) {
                if (activity_wait_.prepare(resolver_.context)) {
                    sync_watches();
                    if (direct_.watches_dirty())
                        until=std::min(until,std::chrono::steady_clock::now()+std::chrono::milliseconds(250));
                    co_return co_await activity_wait_.wait_fds(until, closed_);
                }
            }
            if (!direct_.empty())
                until=std::min(until,std::chrono::steady_clock::now()+std::chrono::milliseconds(250));
            co_return co_await activity_wait_.wait_event(until, closed_);
        }
    };
}
