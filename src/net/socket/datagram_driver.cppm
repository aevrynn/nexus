export module net.datagram_driver;
import std;
import capy;
import corosio;
import platform.ip_address;
import platform.socket_options;
import platform.udp_batch;
export import :io;

export namespace net {
    // One executor, one borrowed concrete UDP socket and one typed protocol.
    // Protocol request_stop gates business only; stop/drain may delete native
    // transport and H3 only after all three persistent tasks have joined.
    template<class Protocol,class Socket=corosio::udp_socket,
        std::size_t ReceiveCapacity=4096,std::size_t SendCapacity=1500>
    class DatagramDriver : private datagram_detail::DriverCore {
        static_assert(ReceiveCapacity && ReceiveCapacity<=65536 && SendCapacity && SendCapacity<=65535);
    public:
        using Failure=std::variant<DatagramFailure,typename Protocol::Failure>;
    private:
        using Pending=datagram_detail::PendingSend<SendCapacity>;
        static constexpr std::size_t kRecvBatch=32,kMaxSyncSendBurst=128;
        Socket& socket_; Protocol& protocol_;
        std::optional<Failure> failure_;

        // The table only bridges persistent task boundaries. Per-datagram
        // protocol operations in each ready batch keep their concrete type.
        static auto operations() noexcept -> Operations const& {
            static constexpr Operations ops{
                [](DriverCore& owner) { return static_cast<DatagramDriver&>(owner).reader(); },
                [](DriverCore& owner) { return static_cast<DatagramDriver&>(owner).start_writer(); },
                [](DriverCore& owner,std::error_code error) noexcept {
                    return static_cast<DatagramDriver&>(owner).arm_timer(error);
                },
                [](DriverCore& owner) noexcept {
                    auto& driver=static_cast<DatagramDriver&>(owner);
                    static_assert(noexcept(driver.protocol_.request_stop()) && noexcept(driver.socket_.close()));
                    driver.protocol_.request_stop(); driver.socket_.close();
                },
                [](DriverCore& owner) noexcept {
                    auto& driver=static_cast<DatagramDriver&>(owner);
                    static_assert(noexcept(driver.protocol_.stop()) && noexcept(driver.protocol_.drain()));
                    driver.protocol_.stop(); driver.protocol_.drain();
                },
                [](DriverCore& owner,DatagramFailure failure) noexcept {
                    static_cast<DatagramDriver&>(owner).failure_.emplace(std::in_place_index<0>,failure);
                }
            };
            return ops;
        }
        // Keep timer-before-change ordering in one call at each flush site.
        [[gnu::noinline]] auto signal_progress(bool changed) noexcept -> void {
            // A queued wake already makes the timer recompute both deadlines.
            if (!stopped_ && !expiry_work_.is_set()) {
                auto next=protocol_.next_expiry();
                if (next && (!armed_deadline_ || *next<*armed_deadline_)) expiry_work_.set();
            }
            if (changed) changed_.set();
        }
        [[gnu::cold, gnu::noinline]] auto fail_protocol(typename Protocol::Failure failure) noexcept -> void {
            static_assert(std::is_nothrow_move_constructible_v<typename Protocol::Failure>);
            if (!std::exchange(failed_,true)) failure_.emplace(std::in_place_index<1>,std::move(failure));
            request_stop();
        }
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
                    if (discard_receive_error(socket_,rx.error())) continue;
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
        auto reader() -> datagram_detail::DriverTask {
            auto deliver=+[](DriverCore& owner,corosio::endpoint& source,std::span<std::uint8_t> bytes,
                              DatagramClock::time_point now,std::uint64_t epoch,bool sync) {
                static_cast<DatagramDriver&>(owner).receive_batch(source,bytes,now,epoch,sync);
            };
            if constexpr (requires(Socket& s) { { s.native_handle() } -> std::same_as<int>; s.wait(corosio::wait_type::read); }) {
                if (datagram_detail::supports_udp_gro())
                    return gro_reader<ReceiveCapacity>(socket_,deliver,[](DriverCore& owner,int fd,std::uint64_t epoch) noexcept {
                        return static_cast<DatagramDriver&>(owner).drain_gro_batch(fd,epoch);
                    });
            }
            return packet_reader<ReceiveCapacity>(socket_,deliver,false);
        }
        auto receive_batch(corosio::endpoint& source,std::span<std::uint8_t> bytes,DatagramClock::time_point now,
                           std::uint64_t seen_rebind,bool sync) -> void {
            if (!invoke([&] { return protocol_.receive(source,bytes,now); })) return;
            if constexpr (requires(Socket& s) { { s.native_handle() } -> std::same_as<int>; }) {
                if (sync && seen_rebind==rebind_epoch_) {
                    if (int const fd=socket_.native_handle(); fd>=0) drain_packets(fd,seen_rebind);
                }
            }
            if (!stopped_) notify();
        }
        auto drain_packets(int fd,std::uint64_t epoch) -> void {
            auto slab=datagram_detail::recv_batch_slab(kRecvBatch*ReceiveCapacity);
            if (!slab) return;
            std::array<platform::UdpRecvSlot,kRecvBatch> slots{};
            for (std::size_t i=0;i<kRecvBatch;++i) {
                slots[i].data=slab.data+i*ReceiveCapacity;
                slots[i].capacity=ReceiveCapacity;
            }
            for (int round=0;round<2 && !stopped_ && epoch==rebind_epoch_;++round) {
                auto got=platform::recv_udp_batch(fd,slots);
                if (!got) {
                    if (!discard_receive_error(socket_,got.error())) fail({DatagramError::receive,got.error()});
                    return;
                }
                for (std::size_t i=0;i<*got && !stopped_ && epoch==rebind_epoch_;++i) {
                    auto& slot=slots[i];
                    if (slot.truncated || slot.received>ReceiveCapacity) continue;
                    auto peer=datagram_detail::decode_udp_peer(&slot.peer,slot.peer_len>0 ? static_cast<std::size_t>(slot.peer_len) : 0u);
                    if (!peer) continue;
                    auto const now=DatagramClock::now();
                    if (expired(now)) return;
                    if (!invoke([&] { return protocol_.receive(*peer,std::span(slot.data,slot.received),now); })) return;
                }
                if (*got<kRecvBatch) return;
            }
        }
        auto start_writer() -> datagram_detail::DriverTask {
            return writer<SendCapacity>(socket_,+[](DriverCore& owner,Pending& send,DatagramClock::time_point now,bool sync) {
                static_cast<DatagramDriver&>(owner).pump(send,now,sync);
            });
        }
        auto pump(Pending& send,DatagramClock::time_point now,bool sync) -> void {
            using datagram_detail::kSendBatchSlabSize;
            auto& [bytes,packet,_,seen_rebind,progress,batch]=send;
            bool dirty=false;
            std::size_t sync_burst=0;
            auto flush_signals=[&]() noexcept { signal_progress(dirty); dirty=false; };
            constexpr bool native=requires(Socket& s) { { s.native_handle() } -> std::same_as<int>; };
            constexpr bool batching=native && requires(Protocol& p,std::span<std::uint8_t> sp) { p.output_batch(sp,now); };
            constexpr bool can_reject_mtu=requires { protocol_.mtu_rejected(packet->token,now); };
            while (!stopped_) {
                // On resumption the previous asynchronous send still owns its
                // token. Acknowledge it exactly once before asking for more.
                if (!packet) {
                    seen_rebind=rebind_epoch_;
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
                    batch=bool(slab);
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
                        slab.release(); flush_signals();
                        return;
                    }
                    auto const total=packet->total_size;
                    if (batch ? (!total || !packet->segment_size || total>kSendBatchSlabSize || packet->segment_size>SendCapacity)
                              : total>SendCapacity) { fail({DatagramError::invalid_output}); break; }
                    progress={};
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
                        if constexpr (batching) if (batch) send.retain_batch_tail(slab);
                        flush_signals();
                        return;
                    }
                }
                if (stopped_ || expired(now)) break;
                if (progress.error && seen_rebind==rebind_epoch_) {
                    auto const action=send_error(socket_,progress,*packet,can_reject_mtu);
                    if (action==SendAction::stop) break;
                    if constexpr (can_reject_mtu) {
                        if (action==SendAction::reject_mtu) {
                            if (!invoke([&] { return protocol_.mtu_rejected(packet->token,now); })) break;
                            packet.reset(); dirty=true; flush_signals(); continue;
                        }
                    }
                }
                if (!invoke([&] { return protocol_.transmitted(packet->token,now); })) break;
                packet.reset();
                dirty=true; if (!progress.complete || progress.error) flush_signals();
            }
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
    public:
        DatagramDriver(Socket& socket,Protocol& protocol,DatagramDeadline deadline={}) noexcept
            :DriverCore(operations(),deadline),socket_(socket),protocol_(protocol) {}
        ~DatagramDriver() { cancel(); if (running_) std::terminate(); finalize(); }
        DatagramDriver(DatagramDriver const&)=delete; auto operator=(DatagramDriver const&) -> DatagramDriver& = delete;
        DatagramDriver(DatagramDriver&&)=delete; auto operator=(DatagramDriver&&) -> DatagramDriver& = delete;
        auto notify() noexcept -> void { write_work_.set(); signal_progress(true); }
        auto notify_rebind() noexcept -> void { ++rebind_epoch_; gso_sender_=platform::UdpGsoSender{}; notify(); }
        auto finish() noexcept -> void { request_stop(); }
        auto cancel() noexcept -> void { if (!stopped_) fail({DatagramError::canceled}); }
        auto running() const noexcept -> bool { return running_ && !stopped_; }
        auto drained() const noexcept -> bool { return started_ && !running_ && finalized_; }
        auto gro_enabled() const noexcept -> bool { return gro_enabled_; }
        auto failure() const noexcept -> std::optional<Failure> const& { return failure_; }
        auto changed() noexcept -> capy::async_event& { return changed_; }
        auto run() -> datagram_detail::DriverTask { return DriverCore::run(); }
    };
}
