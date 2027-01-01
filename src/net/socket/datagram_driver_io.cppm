export module net.datagram_driver:io;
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
        [[gnu::cold, gnu::noinline]] inline auto grow_slab(Slab& slab,std::size_t required) noexcept -> bool {
            auto* fresh=new (std::nothrow) std::uint8_t[required];
            if (!fresh) return false;
            slab.data.reset(fresh); slab.cap=required;
            return true;
        }
        inline auto acquire_slab(Slab& slab,std::size_t required) noexcept -> SlabLease {
            if (slab.in_use || (slab.cap<required && !grow_slab(slab,required))) return {};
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
}

export namespace net::datagram_detail {
    inline constexpr std::size_t kSendBatchSlabSize=65536;
    using DriverTask=capy::task<capy::results<>>;
    // One frame per socket type. A detached slab owns the unsent tail while
    // the coroutine is suspended. No thread-local pointer survives a yield.
    template<std::size_t Capacity>
    struct PendingSend {
        std::array<std::uint8_t,Capacity> bytes;
        std::optional<DatagramBatchOutput> packet;
        std::unique_ptr<std::uint8_t[]> detached;
        std::uint64_t epoch;
        SendProgress progress;
        bool batch;

        // Retain only the unsent suffix for the next write. Release the
        // thread-local lease before waking anyone or suspending on the socket.
        [[gnu::noinline]] auto retain_batch_tail(SlabLease& slab) noexcept -> void {
            auto const remaining=packet->total_size-progress.sent;
            if (remaining<=bytes.size()) {
                std::memcpy(bytes.data(),slab.data+progress.sent,remaining);
                slab.release();
            } else detached=detach_send_batch(slab);
        }
    };

    class DriverCore {
    protected:
        struct Operations {
            DriverTask (*reader)(DriverCore&);
            DriverTask (*writer)(DriverCore&);
            bool (*arm)(DriverCore&,std::error_code) noexcept;
            void (*stop)(DriverCore&) noexcept;
            void (*drain)(DriverCore&) noexcept;
            void (*record_failure)(DriverCore&,DatagramFailure) noexcept;
        };
        Operations const& ops_;
        DatagramDeadline armed_deadline_,deadline_;
        capy::async_event write_work_,expiry_work_,changed_;
        platform::UdpGsoSender gso_sender_;
        std::uint64_t rebind_epoch_=0;
        bool started_=false,running_=false,stopped_=false,finalized_=false,gro_enabled_=false;
        bool failed_=false;

        DriverCore(Operations const& ops,DatagramDeadline deadline) noexcept :ops_(ops),deadline_(deadline) {}
        auto request_stop() noexcept -> void {
            if (std::exchange(stopped_,true)) return;
            ops_.stop(*this);
            write_work_.set(); expiry_work_.set(); changed_.set();
        }
        auto finalize() noexcept -> void {
            if (std::exchange(finalized_,true)) return;
            ops_.drain(*this);
            changed_.set();
        }
        [[gnu::cold, gnu::noinline]] auto fail(DatagramFailure failure) noexcept -> void {
            if (!std::exchange(failed_,true)) ops_.record_failure(*this,failure);
            request_stop();
        }
        auto expired(DatagramClock::time_point time) noexcept -> bool { if (deadline_ && time>=*deadline_) { fail({DatagramError::deadline}); return true; } return false; }
        template<class Socket>
        static auto unconnected_socket(Socket& socket) noexcept -> bool {
            if constexpr (requires(Socket& s) { { s.native_handle() } -> std::integral; }) {
                return datagram_detail::is_unconnected_socket(platform::to_socket_handle(socket.native_handle()));
            }
            return false;
        }
        enum class SendAction { acknowledge, reject_mtu, stop };
        // Query the peer only for a transient error that still needs a
        // decision. A probe consumes its token even when it exceeds the MTU.
        template<class Socket>
        [[gnu::cold, gnu::noinline]] auto send_error(Socket& socket,SendProgress const& progress,
                                                    DatagramBatchOutput const& packet,bool can_reject_mtu) noexcept
            -> SendAction {
            auto const& error=progress.error;
            if (is_message_size_error(error)) {
                if (packet.mtu_probe) return SendAction::acknowledge;
                if (can_reject_mtu && packet.mtu_recoverable && !progress.sent)
                    return SendAction::reject_mtu;
            }
            if (is_transient_peer_send_error(error) && unconnected_socket(socket))
                return SendAction::acknowledge;
            fail({DatagramError::send,error});
            return SendAction::stop;
        }
        template<class Socket>
        static auto discard_receive_error(Socket& socket,std::error_code const& e) noexcept -> bool {
            // A truncated UDP datagram is consumed even on a connected socket.
            // Classify it before querying the peer, which requires a syscall.
            return is_message_size_error(e) ||
                (e.category()==std::system_category() && e.value()==kWinMoreData) ||
                (datagram_detail::is_transient_unconnected_recv_error(e) && unconnected_socket(socket));
        }

        using Deliver=void (*)(DriverCore&,corosio::endpoint&,std::span<std::uint8_t>,DatagramClock::time_point,std::uint64_t,bool);
        using DrainGro=bool (*)(DriverCore&,int,std::uint64_t) noexcept;

        template<std::size_t ReceiveCapacity,class Socket>
        auto packet_reader(Socket& socket_,Deliver deliver,bool reprobe) -> DriverTask {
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
                    if (discard_receive_error(socket_,error)) continue;
                    fail({DatagramError::receive, error}); break;
                }
                if (size>bytes.size()) continue;
                deliver(*this,source,std::span(bytes).first(size),now,seen_rebind,sync);
            }
            co_return capy::results<>{};
        }
        // Keep the private recv_from array out of the GRO coroutine frame.
        // Probe the new socket on every rebind, even after a non-GRO path.
        template<std::size_t ReceiveCapacity,class Socket>
        auto gro_reader(Socket& socket_,Deliver deliver,DrainGro drain) -> DriverTask {
            while (!stopped_) {
                auto const epoch=rebind_epoch_;
                int const fd=socket_.native_handle();
                gro_enabled_=fd>=0 && bool(datagram_detail::recv_batch_slab(platform::kUdpGroBufferSize)) &&
                    platform::enable_udp_gro(fd);
                if (!gro_enabled_) {
                    auto [error]=co_await packet_reader<ReceiveCapacity>(socket_,deliver,true);
                    if (error) co_return capy::results<>{error};
                    continue;
                }
                // A full batch may leave data queued. Yield before one more
                // nonblocking drain, then require readiness again for fairness.
                bool retried=false;
                while (!stopped_ && epoch==rebind_epoch_) {
                    if (socket_.native_handle()!=fd) { fail({DatagramError::receive,std::make_error_code(std::errc::bad_file_descriptor)}); break; }
                    auto const more=drain(*this,fd,epoch);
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
                    if (datagram_detail::is_transient_unconnected_recv_error(error) && unconnected_socket(socket_)) continue;
                    fail({DatagramError::receive,error}); break;
                }
            }
            co_return capy::results<>{};
        }

        // A single dispatch per wake or asynchronous completion. The protocol
        // runs its entire synchronous burst before returning here.
        template<std::size_t Capacity,class Socket>
        auto writer(Socket& socket_,void (*pump)(DriverCore&,PendingSend<Capacity>&,DatagramClock::time_point,bool))
            -> DriverTask {
            PendingSend<Capacity> pending;
            constexpr bool native=requires(Socket& s) { { s.native_handle() } -> std::same_as<int>; };
            bool const sync=native && supports_sync_udp_batch();
            while (!stopped_) {
                pump(*this,pending,DatagramClock::now(),sync);
                if (stopped_) break;
                if (!pending.packet) {
                    auto [error]=co_await write_work_.wait();
                    if (error && !stopped_) fail({DatagramError::canceled,error});
                    continue;
                }
                auto& progress=pending.progress;
                auto& packet=*pending.packet;
                auto const remaining=packet.total_size-progress.sent;
                auto const* src=pending.detached ? pending.detached.get()+progress.sent : pending.bytes.data();
                std::size_t off=0;
                bool short_send=false;
                do {
                    auto const segment=std::min<std::size_t>(packet.segment_size,remaining-off);
                    auto [error,n]=co_await socket_.send_to(capy::const_buffer(src+off,segment),packet.peer);
                    if (error) { progress.error=error; break; }
                    if (n!=segment) { short_send=true; break; }
                    off+=n; progress.sent+=n;
                } while (off<remaining && !stopped_ && pending.epoch==rebind_epoch_);
                if (pending.detached) return_send_batch(std::move(pending.detached),kSendBatchSlabSize);
                if (short_send && !stopped_ && !expired(DatagramClock::now()) && (!pending.batch || pending.epoch==rebind_epoch_)) {
                    if (pending.batch) fail({DatagramError::send,std::make_error_code(std::errc::io_error)});
                    else fail({DatagramError::short_send});
                    break;
                }
            }
            co_return capy::results<>{};
        }
    private:
        struct RunGuard {
            // One explicit activation bit shares the aligned owner pointer.
            // A never-started duplicate task must not clean up another run.
            std::uintptr_t state;
            explicit RunGuard(DriverCore& value) noexcept:state(reinterpret_cast<std::uintptr_t>(&value)) { static_assert(alignof(DriverCore)>=2); }
            RunGuard(RunGuard const&)=delete;
            RunGuard(RunGuard&& other) noexcept:state(std::exchange(other.state,0)) {}
            auto owner() const noexcept -> DriverCore* { return reinterpret_cast<DriverCore*>(state&~std::uintptr_t{1}); }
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
        auto timer() -> DriverTask {
            auto& armed=armed_deadline_;
            auto& wake=expiry_work_;
            std::error_code error;
            while (ops_.arm(*this,error)) {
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
        // The frame's single owner pointer is the guard parameter, replacing the
        // member coroutine's implicit this parameter; natural context abandonment
        // releases child I/O before the guard finalizes.
        static auto drive(RunGuard guard) -> capy::task<capy::results<>> {
            auto& driver=*guard.owner();
            if (driver.started_ || driver.stopped_)
                co_return capy::results<>{std::make_error_code(std::errc::operation_not_permitted)};
            guard.activate(); driver.started_=driver.running_=true;
            try {
                auto [error,input,output,expiry]=co_await capy::when_all(
                    driver.ops_.reader(driver),driver.ops_.writer(driver),driver.timer());
                (void)input; (void)output; (void)expiry;
                if (error && !driver.stopped_) driver.fail({DatagramError::canceled,error});
            } catch (std::bad_alloc const&) { driver.fail({DatagramError::allocation}); }
            catch (...) { driver.fail({DatagramError::callback}); }
            co_return capy::results<>{driver.failed_ ? std::make_error_code(std::errc::operation_canceled) : std::error_code{}};
        }
    protected:
        auto run() -> capy::task<capy::results<>> { return drive(RunGuard{*this}); }
    };
}
