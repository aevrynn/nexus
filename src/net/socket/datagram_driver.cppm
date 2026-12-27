export module net.datagram_driver;
import std;
import capy;
import corosio;
import platform.ip_address;
import platform.socket_options;
import platform.udp_batch;

export namespace net {
    using DatagramClock=std::chrono::steady_clock;
    using DatagramDeadline=std::optional<DatagramClock::time_point>;
    inline constexpr int kWsaMsgSize = 10040;
    inline constexpr int kWinMoreData = 234;
    // Matches POSIX EMSGSIZE and raw Windows WSAEMSGSIZE (10040) on toolchains
    // where std::system_category() does not map WSA codes to std::errc.
    [[nodiscard]] inline auto is_message_size_error(std::error_code const& error) noexcept -> bool {
        return error && (error == std::errc::message_size ||
            (error.category() == std::system_category() && error.value() == kWsaMsgSize));
    }
    enum class DatagramError { canceled,deadline,receive,send,short_send,invalid_output,expiry_stalled,allocation,callback,already_started };
    struct DatagramFailure { DatagramError code; std::error_code system{}; };
    struct DatagramOutput { corosio::endpoint peer; std::size_t size=0; std::uint64_t token=0; bool mtu_probe=false,mtu_recoverable=false; };
    struct DatagramBatchOutput { corosio::endpoint peer; std::size_t total_size=0; std::uint16_t segment_size=0; std::uint64_t token=0; bool mtu_probe=false,mtu_recoverable=false; };
    namespace datagram_detail {
        struct Slab {
            std::unique_ptr<std::uint8_t[]> data; std::size_t cap=0; bool in_use=false;
            static auto reclaim(void* p) noexcept -> void { if (auto* s=static_cast<Slab*>(p); !s->in_use) { s->data.reset(); s->cap=0; } }
            Slab() noexcept { platform::register_thread_reclaim_hook(&reclaim,this); } ~Slab() { platform::unregister_thread_reclaim_hook(&reclaim,this); } };
        struct SlabLease {
            std::uint8_t* data=nullptr; bool* flag=nullptr;
            SlabLease(std::uint8_t* d=nullptr,bool* f=nullptr) noexcept : data(d),flag(f) {}
            ~SlabLease() { release(); }
            SlabLease(SlabLease const&)=delete; auto operator=(SlabLease const&) -> SlabLease& = delete;
            SlabLease(SlabLease&& o) noexcept : data(std::exchange(o.data,nullptr)),flag(std::exchange(o.flag,nullptr)) {}
            auto release() noexcept -> void { if (flag) { *flag=false; flag=nullptr; } data=nullptr; }
            explicit operator bool() const noexcept { return data!=nullptr; }
        };
        inline auto acquire_slab(Slab& slab,std::size_t required) noexcept -> SlabLease {
            if (slab.in_use) return {};
            if (slab.cap<required) {
                auto* fresh=new (std::nothrow) std::uint8_t[required];
                if (!fresh) return {};
                slab.data.reset(fresh); slab.cap=required;
            }
            slab.in_use=true; return {slab.data.get(),&slab.in_use};
        }
        inline auto recv_batch_slab(std::size_t required) noexcept -> SlabLease { thread_local Slab slab; return acquire_slab(slab,required); }
        inline auto send_pool() noexcept -> Slab& { thread_local Slab slab; return slab; }
        inline auto send_batch_slab(std::size_t required) noexcept -> SlabLease { return acquire_slab(send_pool(),required); }
        // Transfer ownership before suspending. Never keep a lease or a pointer
        // to another worker's thread-local storage across an await.
        inline auto detach_send_batch(SlabLease& lease) noexcept -> std::unique_ptr<std::uint8_t[]> {
            auto& pool=send_pool();
            auto owned=std::move(pool.data);
            pool.cap=0;
            lease.release();
            return owned;
        }
        inline auto return_send_batch(std::unique_ptr<std::uint8_t[]> owned,std::size_t size) noexcept -> void {
            auto& pool=send_pool();
            if (!pool.in_use && !pool.data) { pool.data=std::move(owned); pool.cap=size; }
        }
        [[nodiscard]] auto supports_sync_udp_batch() noexcept -> bool;
        [[nodiscard]] auto supports_udp_gro() noexcept -> bool;
        [[nodiscard]] auto is_transient_peer_send_error(std::error_code const& e) noexcept -> bool;
        [[nodiscard]] auto is_transient_unconnected_recv_error(std::error_code const& e) noexcept -> bool;
        [[nodiscard]] auto is_unconnected_socket(std::uintptr_t handle) noexcept -> bool;
        [[nodiscard]] auto decode_udp_peer(void const* addr, std::size_t len) noexcept -> std::optional<corosio::endpoint>;
        [[nodiscard]] auto encode_udp_peer(corosio::endpoint const& ep, void* out, std::size_t cap) noexcept -> std::size_t;
        using SockAddrStorage = decltype(platform::UdpRecvSlot::peer);
        using SockLen = decltype(platform::UdpRecvSlot::peer_len);
        [[nodiscard]] inline auto endpoint_to_sockaddr(corosio::endpoint const& ep, SockAddrStorage& s) noexcept -> SockLen {
            return static_cast<SockLen>(encode_udp_peer(ep, &s, sizeof(s)));
        }
        [[nodiscard]] auto send_udp_single_sync(int fd, corosio::endpoint const& peer,
            std::span<std::uint8_t const> payload) noexcept -> std::expected<std::size_t, std::error_code>;
        [[nodiscard]] auto send_udp_gso_sync(platform::UdpGsoSender& sender, int fd, corosio::endpoint const& peer,
            std::span<std::uint8_t const> payload, std::uint16_t segment_size) noexcept -> std::expected<std::size_t, std::error_code>;
        // All drivers share the same asynchronous wait state machine. Only
        // selecting the next deadline and handling expiry needs the protocol.
        using ArmTimer=bool (*)(void*,std::error_code) noexcept;
        auto wait_expiry(void* owner,ArmTimer arm,capy::async_event& wake,DatagramDeadline& armed)
            -> capy::task<capy::results<>> {
            std::error_code error;
            while (arm(owner,error)) {
                if (armed) {
                    struct Clear { DatagramDeadline& value; ~Clear() { value.reset(); } } clear{armed};
                    auto [ec]=co_await corosio::timeout(wake.wait(),*armed);
                    error=ec && !capy::is_timeout(ec) ? ec : std::error_code{};
                } else {
                    auto [ec]=co_await wake.wait();
                    error=ec;
                }
            }
            co_return capy::results<>{};
        }
        // A short final segment is allowed. A partial GSO fallback has already
        // sent whole segments: never retry that prefix or acknowledge it twice.
        struct SendProgress {
            std::size_t sent=0;
            std::error_code error;
            bool complete=false;
        };
        inline auto send_sync(platform::UdpGsoSender& sender,int fd,DatagramBatchOutput const& packet,
                              std::uint8_t const* data) noexcept -> SendProgress {
            std::span<std::uint8_t const> bytes(data,packet.total_size);
            if (packet.total_size>packet.segment_size) {
                auto sent=send_udp_gso_sync(sender,fd,packet.peer,bytes,packet.segment_size);
                if (!sent) return {0,sent.error(),true};
                return {*sent,{},*sent==packet.total_size};
            }
            auto sent=send_udp_single_sync(fd,packet.peer,bytes);
            if (!sent) return {0,sent.error(),true};
            if (*sent==1) return {packet.total_size,{},true};
            return {};
        }
    }
    // One executor, one borrowed concrete UDP socket and one typed protocol.
    // Protocol request_stop gates business only; stop/drain may delete native
    // transport and H3 only after all three persistent tasks have joined.
    template<class Protocol,class Socket=corosio::udp_socket,
        std::size_t ReceiveCapacity=4096,std::size_t SendCapacity=1500>
    class DatagramDriver {
        static_assert(ReceiveCapacity && ReceiveCapacity<=65536 && SendCapacity && SendCapacity<=65535);
    public:
        using Failure=std::variant<DatagramFailure,typename Protocol::Failure>;
    private:
        static constexpr std::size_t kRecvBatch=32,kMaxSyncSendBurst=128,kSendBatchSlabSize=65536;
        auto discard_receive_error(std::error_code const& e) noexcept -> bool {
            // A truncated UDP datagram is consumed even on a connected socket.
            // Classify it before querying the peer, which requires a syscall.
            return is_message_size_error(e) ||
                (e.category()==std::system_category() && e.value()==kWinMoreData) ||
                (datagram_detail::is_transient_unconnected_recv_error(e) && unconnected_socket());
        }
        auto unconnected_socket() noexcept -> bool {
            if constexpr (requires(Socket& s) { { s.native_handle() } -> std::integral; }) {
                return datagram_detail::is_unconnected_socket(platform::to_socket_handle(socket_.native_handle()));
            }
            return false;
        }
        Socket& socket_; Protocol& protocol_;
        DatagramDeadline armed_deadline_,deadline_;
        capy::async_event write_work_,expiry_work_,changed_;
        std::optional<Failure> failure_;
        platform::UdpGsoSender gso_sender_;
        std::uint64_t rebind_epoch_=0;
        bool started_=false,running_=false,stopped_=false,finalized_=false,gro_enabled_=false;
        struct RunGuard {
            // One explicit activation bit shares the aligned owner pointer.
            // A never-started duplicate task must not clean up another run.
            std::uintptr_t state;
            explicit RunGuard(DatagramDriver& value) noexcept:state(reinterpret_cast<std::uintptr_t>(&value)) { static_assert(alignof(DatagramDriver)>=2); }
            RunGuard(RunGuard const&)=delete;
            RunGuard(RunGuard&& other) noexcept:state(std::exchange(other.state,0)) {}
            auto owner() const noexcept -> DatagramDriver* { return reinterpret_cast<DatagramDriver*>(state&~std::uintptr_t{1}); }
            auto activate() noexcept -> void { state|=1; }
            ~RunGuard() {
                // The when_all awaiter releases its children before this
                // parameter guard on normal exit and context abandonment.
                // No I/O array may still be borrowed by native stop/drain.
                if (state&1) {
                    auto* value=owner();
                    value->request_stop(); value->finalize(); value->running_=false; value->changed_.set();
                }
            }
        };
        auto wake_expiry() noexcept -> void {
            // A queued wake already makes the timer recompute both deadlines.
            if (stopped_ || expiry_work_.is_set()) return;
            auto next=protocol_.next_expiry();
            if (next && (!armed_deadline_ || *next<*armed_deadline_)) expiry_work_.set();
        }
        auto request_stop() noexcept -> void {
            if (std::exchange(stopped_,true)) return;
            static_assert(noexcept(protocol_.request_stop()) && noexcept(socket_.close()));
            protocol_.request_stop(); socket_.close();
            write_work_.set(); expiry_work_.set(); changed_.set();
        }
        auto finalize() noexcept -> void {
            if (std::exchange(finalized_,true)) return;
            static_assert(noexcept(protocol_.stop()) && noexcept(protocol_.drain()));
            protocol_.stop(); protocol_.drain(); changed_.set();
        }
        auto fail(DatagramFailure failure) noexcept -> void { if (!failure_) failure_.emplace(std::in_place_index<0>,failure); request_stop(); }
        auto fail_protocol(typename Protocol::Failure failure) noexcept -> void {
            static_assert(std::is_nothrow_move_constructible_v<typename Protocol::Failure>);
            if (!failure_) failure_.emplace(std::in_place_index<1>,std::move(failure));
            request_stop();
        }
        auto expired(DatagramClock::time_point time) noexcept -> bool { if (deadline_ && time>=*deadline_) { fail({DatagramError::deadline}); return true; } return false; }
        template<class Function> auto invoke(Function&& function) noexcept -> bool {
            try {
                auto result=std::forward<Function>(function)();
                if (!result) { fail_protocol(std::move(result.error())); return false; }
                return !stopped_;
            } catch (std::bad_alloc const&) { fail({DatagramError::allocation}); }
            catch (...) { fail({DatagramError::callback}); }
            return false;
        }
        // True only when we stopped at the work budget before observing EAGAIN.
        auto drain_gro_batch(int fd,std::uint64_t epoch) noexcept -> bool {
            auto slab=datagram_detail::recv_batch_slab(platform::kUdpGroBufferSize);
            if (!slab) { fail({DatagramError::allocation}); return false; }
            constexpr std::size_t kMaxGroPackets=512,kMaxGroSyscalls=32;
            std::size_t delivered=0,syscalls=0;
            bool drained=false;
            while (!stopped_ && epoch==rebind_epoch_ && delivered<kMaxGroPackets && syscalls<kMaxGroSyscalls) {
                ++syscalls;
                auto rx=platform::recv_udp_gro(fd,{slab.data,platform::kUdpGroBufferSize});
                if (!rx) {
                    if (discard_receive_error(rx.error())) continue;
                    fail({DatagramError::receive,rx.error()}); return false;
                }
                if (!rx->has_packet) { drained=true; break; }
                if (rx->truncated) continue;
                auto peer=datagram_detail::decode_udp_peer(&rx->peer,rx->peer_len>0 ? static_cast<std::size_t>(rx->peer_len) : 0u);
                if (!peer) continue;
                auto const now=DatagramClock::now(); if (stopped_ || expired(now)) return false;
                auto deliver=[&](std::span<std::uint8_t> packet) noexcept {
                    if (packet.size()>ReceiveCapacity) return true;
                    if (!invoke([&] { return protocol_.receive(*peer,packet,now); })) return false;
                    ++delivered;
                    return epoch==rebind_epoch_;
                };
                if (!platform::split_udp_gro({rx->data,rx->received},rx->segment_size,deliver)) break;
            }
            if (stopped_) return false;
            slab.release();
            if (delivered>0) notify();
            return delivered && !drained && (delivered>=kMaxGroPackets || syscalls>=kMaxGroSyscalls);
        }
        auto reader() -> capy::task<capy::results<>> {
            if constexpr (requires(Socket& s) { { s.native_handle() } -> std::same_as<int>; s.wait(corosio::wait_type::read); }) {
                if (datagram_detail::supports_udp_gro()) return gro_reader();
            }
            return packet_reader(false);
        }
        // Keep the private recv_from array out of the GRO coroutine frame.
        // Probe the new socket on every rebind, even after a non-GRO path.
        auto gro_reader() -> capy::task<capy::results<>> {
            while (!stopped_) {
                auto const epoch=rebind_epoch_;
                int const fd=socket_.native_handle();
                gro_enabled_=fd>=0 && bool(datagram_detail::recv_batch_slab(platform::kUdpGroBufferSize)) &&
                    platform::enable_udp_gro(fd);
                if (!gro_enabled_) {
                    auto [error]=co_await packet_reader(true);
                    if (error) co_return capy::results<>{error};
                    continue;
                }
                // A full batch may leave data queued. Yield before one more
                // nonblocking drain, then require readiness again for fairness.
                bool retried=false;
                while (!stopped_ && epoch==rebind_epoch_) {
                    if (socket_.native_handle()!=fd) { fail({DatagramError::receive,std::make_error_code(std::errc::bad_file_descriptor)}); break; }
                    auto const more=drain_gro_batch(fd,epoch);
                    if (stopped_ || epoch!=rebind_epoch_) break;
                    if (more && !retried) {
                        retried=true;
                        co_await capy::yield_to_executor();
                        if (stopped_ || epoch!=rebind_epoch_ || expired(DatagramClock::now())) break;
                        continue;
                    }
                    retried=false;
                    if (socket_.native_handle()!=fd) { fail({DatagramError::receive,std::make_error_code(std::errc::bad_file_descriptor)}); break; }
                    auto [error]=co_await socket_.wait(corosio::wait_type::read);
                    if (stopped_ || expired(DatagramClock::now()) || epoch!=rebind_epoch_) break;
                    if (!error) continue;
                    if (error==capy::cond::canceled || error==std::errc::operation_canceled) {
                        fail({DatagramError::canceled,error}); break;
                    }
                    if (datagram_detail::is_transient_unconnected_recv_error(error) && unconnected_socket()) continue;
                    fail({DatagramError::receive,error}); break;
                }
            }
            co_return capy::results<>{};
        }
        auto packet_reader(bool reprobe) -> capy::task<capy::results<>> {
            std::array<std::uint8_t,ReceiveCapacity> bytes;
            auto const initial=rebind_epoch_;
            bool const sync=datagram_detail::supports_sync_udp_batch();
            while (!stopped_ && (!reprobe || initial==rebind_epoch_)) {
                auto const seen_rebind=rebind_epoch_;
                corosio::endpoint source;
                auto [error,size]=co_await socket_.recv_from(capy::mutable_buffer(bytes.data(),bytes.size()),source);
                auto now=DatagramClock::now();
                if (stopped_ || expired(now)) break;
                if (seen_rebind!=rebind_epoch_) continue;
                if (error) {
                    if (discard_receive_error(error)) continue;
                    fail({DatagramError::receive, error}); break;
                }
                if (size>bytes.size()) continue;
                if (!invoke([&] { return protocol_.receive(source,std::span(bytes).first(size),now); })) break;
                if (seen_rebind==rebind_epoch_ && sync) {
                    if constexpr (requires(Socket& s) { { s.native_handle() } -> std::same_as<int>; }) {
                        if (int const fd=socket_.native_handle(); !stopped_ && fd>=0) {
                            if (auto slab=datagram_detail::recv_batch_slab(kRecvBatch*ReceiveCapacity)) {
                                std::array<platform::UdpRecvSlot,kRecvBatch> slots{};
                                for (std::size_t i=0;i<kRecvBatch;++i) { slots[i].data=slab.data+i*ReceiveCapacity; slots[i].capacity=ReceiveCapacity; }
                                for (int round=0;round<2 && !stopped_ && seen_rebind==rebind_epoch_;++round) {
                                    auto got=platform::recv_udp_batch(fd,slots);
                                    if (!got) {
                                        if (discard_receive_error(got.error())) break;
                                        fail({DatagramError::receive,got.error()}); break;
                                    }
                                    if (*got==0) break;
                                    for (std::size_t i=0;i<*got && !stopped_ && seen_rebind==rebind_epoch_;++i) {
                                        if (slots[i].truncated || slots[i].received>ReceiveCapacity) continue;
                                        auto peer=datagram_detail::decode_udp_peer(&slots[i].peer,slots[i].peer_len>0 ? static_cast<std::size_t>(slots[i].peer_len) : 0u);
                                        if (!peer) continue;
                                        now=DatagramClock::now(); if (stopped_ || expired(now)) break;
                                        if (!invoke([&] { return protocol_.receive(*peer,std::span(slots[i].data,slots[i].received),now); })) break;
                                    }
                                    if (*got<kRecvBatch) break;
                                }
                            }
                        }
                    }
                }
                if (stopped_) break;
                notify();
            }
            co_return capy::results<>{};
        }
        auto writer() -> capy::task<capy::results<>> {
            std::array<std::uint8_t,SendCapacity> bytes;
            auto now=DatagramClock::now();
            bool dirty=false;
            std::size_t sync_burst=0;
            auto flush_signals=[&]() noexcept { wake_expiry(); if (dirty) { changed_.set(); dirty=false; } };
            constexpr bool native=requires(Socket& s) { { s.native_handle() } -> std::same_as<int>; };
            constexpr bool batching=native && requires(Protocol& p,std::span<std::uint8_t> sp) { p.output_batch(sp,now); };
            bool const sync=native && datagram_detail::supports_sync_udp_batch();
            while (!stopped_) {
                auto const seen_rebind=rebind_epoch_;
                // Clear before asking for output so a notification raised by
                // that callback survives an empty result.
                write_work_.clear();
                if (expired(now)) break;
                int fd=-1;
                if constexpr (native) {
                    if (sync && sync_burst<kMaxSyncSendBurst) fd=socket_.native_handle();
                }
                auto slab=batching && fd>=0 ? datagram_detail::send_batch_slab(kSendBatchSlabSize)
                                            : datagram_detail::SlabLease{};
                std::optional<DatagramBatchOutput> packet;
                bool const batch=bool(slab);
                if (!invoke([&]() -> std::expected<void,typename Protocol::Failure> {
                    if constexpr (batching) if (batch) {
                        auto r=protocol_.output_batch(std::span(slab.data,kSendBatchSlabSize),now);
                        if (!r) return std::unexpected(std::move(r.error()));
                        packet=std::move(*r);
                        return {};
                    }
                    auto r=protocol_.output(bytes,now);
                    if (!r) return std::unexpected(std::move(r.error()));
                    if (*r) {
                        auto const& item=**r;
                        packet=DatagramBatchOutput{item.peer,item.size,static_cast<std::uint16_t>(item.size),
                            item.token,item.mtu_probe,item.mtu_recoverable};
                    }
                    return {};
                })) break;
                if (!packet) {
                    slab.release(); flush_signals(); sync_burst=0;
                    auto [error]=co_await write_work_.wait();
                    if (error && !stopped_) fail({DatagramError::canceled,error});
                    now=DatagramClock::now(); continue;
                }
                auto const total=packet->total_size;
                if (batch ? (!total || !packet->segment_size || total>kSendBatchSlabSize || packet->segment_size>SendCapacity)
                          : total>SendCapacity) { fail({DatagramError::invalid_output}); break; }
                datagram_detail::SendProgress progress;
                if (seen_rebind!=rebind_epoch_) progress.complete=true;
                else if constexpr (native) {
                    if (fd>=0) progress=datagram_detail::send_sync(gso_sender_,fd,*packet,batch ? slab.data : bytes.data());
                }
                if (progress.complete) {
                    slab.release();
                    if (progress.error) { sync_burst=0; now=DatagramClock::now(); }
                    else if ((++sync_burst & (batch ? 7u : 15u))==0 || total>packet->segment_size)
                        now=DatagramClock::now();
                } else {
                    // One send site for zero-length datagrams, ordinary packets
                    // and unsent GSO tails. Release TLS before any suspension.
                    std::unique_ptr<std::uint8_t[]> detached;
                    auto const* src=bytes.data();
                    auto const remaining=total-progress.sent;
                    if constexpr (batching) if (batch) {
                        if (remaining<=bytes.size()) std::memcpy(bytes.data(),slab.data+progress.sent,remaining);
                        else {
                            detached=datagram_detail::detach_send_batch(slab);
                            src=detached.get()+progress.sent;
                        }
                        slab.release();
                    }
                    flush_signals(); sync_burst=0;
                    std::size_t off=0;
                    bool short_send=false;
                    do {
                        auto const segment=std::min<std::size_t>(packet->segment_size,remaining-off);
                        auto [error,n]=co_await socket_.send_to(capy::const_buffer(src+off,segment),packet->peer);
                        if (error) { progress.error=error; break; }
                        if (n!=segment) { short_send=true; break; }
                        off+=n; progress.sent+=n;
                    } while (off<remaining && !stopped_ && seen_rebind==rebind_epoch_);
                    if constexpr (batching) if (detached)
                        datagram_detail::return_send_batch(std::move(detached),kSendBatchSlabSize);
                    now=DatagramClock::now();
                    if (short_send && !stopped_ && !expired(now) && (!batch || seen_rebind==rebind_epoch_)) {
                        if (batch) fail({DatagramError::send,std::make_error_code(std::errc::io_error)});
                        else fail({DatagramError::short_send});
                        break;
                    }
                }
                if (stopped_ || expired(now)) break;
                if (auto const& error=progress.error; error && seen_rebind==rebind_epoch_) {
                    bool const mtu=is_message_size_error(error);
                    if constexpr (requires { protocol_.mtu_rejected(packet->token,now); }) {
                        if (mtu && !packet->mtu_probe && packet->mtu_recoverable && !progress.sent) {
                            if (!invoke([&] { return protocol_.mtu_rejected(packet->token,now); })) break;
                            dirty=true; flush_signals(); continue;
                        }
                    }
                    if (!(mtu && packet->mtu_probe) &&
                        !(datagram_detail::is_transient_peer_send_error(error) && unconnected_socket())) {
                        fail({DatagramError::send,error}); break;
                    }
                }
                if (!invoke([&] { return protocol_.transmitted(packet->token,now); })) break;
                dirty=true; if (!progress.complete || progress.error) flush_signals();
            }
            co_return capy::results<>{};
        }
        auto arm_timer(std::error_code error) noexcept -> bool {
            if (stopped_) return false;
            if (error) { fail({DatagramError::canceled,error}); return false; }
            expiry_work_.clear();
            auto const now=DatagramClock::now();
            if (expired(now)) return false;
            return invoke([&]() -> std::expected<void,typename Protocol::Failure> {
                DatagramDeadline next=protocol_.next_expiry();
                if (next && *next<=now) {
                    auto result=protocol_.expire(now);
                    if (!result) return std::unexpected(std::move(result.error()));
                    if (stopped_) return {};
                    write_work_.set(); changed_.set();
                    next=protocol_.next_expiry();
                    if (next && *next<=now) { fail({DatagramError::expiry_stalled}); return {}; }
                }
                armed_deadline_=deadline_ && (!next || *deadline_<*next) ? deadline_ : next;
                return {};
            });
        }
        auto timer() -> capy::task<capy::results<>> {
            return datagram_detail::wait_expiry(this,[](void* owner,std::error_code error) noexcept {
                return static_cast<DatagramDriver*>(owner)->arm_timer(error);
            },expiry_work_,armed_deadline_);
        }
    public:
        DatagramDriver(Socket& socket,Protocol& protocol,DatagramDeadline deadline={}) noexcept
            :socket_(socket),protocol_(protocol),deadline_(deadline) {}
        ~DatagramDriver() { cancel(); if (running_) std::terminate(); finalize(); }
        DatagramDriver(DatagramDriver const&)=delete; auto operator=(DatagramDriver const&) -> DatagramDriver& = delete;
        DatagramDriver(DatagramDriver&&)=delete; auto operator=(DatagramDriver&&) -> DatagramDriver& = delete;
        auto notify() noexcept -> void { write_work_.set(); wake_expiry(); changed_.set(); }
        auto notify_rebind() noexcept -> void { ++rebind_epoch_; gso_sender_=platform::UdpGsoSender{}; notify(); }
        auto finish() noexcept -> void { request_stop(); }
        auto cancel() noexcept -> void { if (!stopped_) fail({DatagramError::canceled}); }
        auto running() const noexcept -> bool { return running_ && !stopped_; }
        auto drained() const noexcept -> bool { return started_ && !running_ && finalized_; }
        auto gro_enabled() const noexcept -> bool { return gro_enabled_; }
        auto failure() const noexcept -> std::optional<Failure> const& { return failure_; }
        auto changed() noexcept -> capy::async_event& { return changed_; }
    private:
        // The frame's single owner pointer is the guard parameter, replacing the
        // member coroutine's implicit this parameter; natural context abandonment
        // releases child I/O before the guard finalizes.
        static auto drive(RunGuard guard) -> capy::task<capy::results<>> {
            if (guard.owner()->started_ || guard.owner()->stopped_)
                co_return capy::results<>{std::make_error_code(std::errc::operation_not_permitted)};
            guard.activate(); guard.owner()->started_=guard.owner()->running_=true;
            try {
                auto [error,input,output,expiry]=co_await capy::when_all(guard.owner()->reader(),guard.owner()->writer(),guard.owner()->timer());
                (void)input; (void)output; (void)expiry;
                if (error && !guard.owner()->stopped_) guard.owner()->fail({DatagramError::canceled,error});
            } catch (std::bad_alloc const&) { guard.owner()->fail({DatagramError::allocation}); }
            catch (...) { guard.owner()->fail({DatagramError::callback}); }
            co_return capy::results<>{guard.owner()->failure_ ? std::make_error_code(std::errc::operation_canceled) : std::error_code{}};
        }
    public:
        auto run() -> capy::task<capy::results<>> { return drive(RunGuard{*this}); }
    };
}
