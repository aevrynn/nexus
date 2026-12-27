#if !defined(_WIN32)
#include <sys/socket.h>
#endif
import std;
import net.datagram_driver;
import platform.udp_batch;
import capy;
import corosio;

namespace io = ::corosio;
using Clock=std::chrono::steady_clock;
using namespace std::chrono_literals;
namespace {
    struct Active { bool& flag; explicit Active(bool& value):flag(value) { flag=true; } ~Active() { flag=false; } };
    struct Socket {
        io::io_context& context_;
        capy::async_event readable,writable,started;
        bool closed=false,read_active=false,send_active=false,hold=true,queued=false;
        unsigned receives=0,sends=0,close_calls=0;
        std::size_t incoming_size=3;
        std::error_code send_error,receive_error;
        bool short_send=false,corrupt=false;
        std::span<std::uint8_t const> pending;
        explicit Socket(io::io_context& context):context_(context) {}
        auto context() noexcept -> io::io_context& { return context_; }
        auto close() noexcept -> void { ++close_calls; closed=true; readable.set(); writable.set(); }
        auto recv_from(capy::mutable_buffer bytes,io::endpoint& source) -> capy::task<capy::results<std::size_t>> {
            Active guard(read_active); ++receives;
            while (!closed && !queued) { auto [error]=co_await readable.wait(); if (error) co_return capy::results<std::size_t>{error,0}; }
            if (closed) co_return capy::results<std::size_t>{std::make_error_code(std::errc::operation_canceled),0};
            if (receive_error) co_return capy::results<std::size_t>{std::exchange(receive_error,std::error_code{}),0};
            if (incoming_size>bytes.size()) co_return capy::results<std::size_t>{std::error_code{},std::exchange(incoming_size,3u)};
            queued=false; readable.clear(); source=io::endpoint(io::ipv4_address::loopback(),4321);
            std::memset(bytes.data(),7,std::min(incoming_size,bytes.size()));
            co_return capy::results<std::size_t>{std::error_code{},incoming_size};
        }
        auto send_to(capy::const_buffer bytes,io::endpoint) -> capy::task<capy::results<std::size_t>> {
            Active guard(send_active); ++sends; pending={static_cast<std::uint8_t const*>(bytes.data()),bytes.size()};
            if (hold) { started.set(); auto [error]=co_await writable.wait(); if (error) co_return capy::results<std::size_t>{error,0}; }
            if (closed) co_return capy::results<std::size_t>{std::make_error_code(std::errc::operation_canceled),0};
            for (std::size_t i=0;i<pending.size();++i) corrupt|=pending[i]!=static_cast<std::uint8_t>(i*73);
            co_return capy::results<std::size_t>{send_error,short_send ? bytes.size()-1 : bytes.size()};
        }
        auto input(std::size_t size=3) noexcept -> void { incoming_size=size; queued=true; readable.set(); }
    };
    struct Protocol {
        enum class Failure { receive=71,output=72,transmitted=73,expiry=74 };
        using Driver=net::DatagramDriver<Protocol,Socket,64,64>;
        Socket& socket;
        Driver* driver=nullptr;
        bool alive=true,business=true,broken=false,stalled=false,no_output=false,renotified=false;
        unsigned action=0,outputs=0,transmissions=0,mtu_rejections=0,received=0,expiries=0,requested=0,stops=0,drains=0;
        net::DatagramDeadline expiry=Clock::now()+8ms;
        explicit Protocol(Socket& value):socket(value) {}
        auto request_stop() noexcept -> void { ++requested; business=false; broken|=!alive; }
        auto stop() noexcept -> void { ++stops; broken|=socket.read_active || socket.send_active; alive=false; }
        auto drain() noexcept -> void { ++drains; broken|=alive || socket.read_active || socket.send_active; }
        auto next_expiry() const noexcept -> net::DatagramDeadline { return expiry; }
        auto receive(io::endpoint const&,std::span<std::uint8_t const> bytes,Clock::time_point) -> std::expected<void,Failure>;
        auto output(std::span<std::uint8_t> bytes,Clock::time_point) -> std::expected<std::optional<net::DatagramOutput>,Failure>;
        auto transmitted(std::uint64_t token,Clock::time_point) -> std::expected<void,Failure>;
        auto mtu_rejected(std::uint64_t token,Clock::time_point now) -> std::expected<void,Failure> {++mtu_rejections;return transmitted(token,now);}
        auto expire(Clock::time_point time) -> std::expected<void,Failure>;
    };
    auto Protocol::receive(io::endpoint const&,std::span<std::uint8_t const> bytes,Clock::time_point) -> std::expected<void,Failure> {
        broken|=!alive || !business; ++received;
        if (action==2 || action>=26) driver->finish();
        if (action==8) return std::unexpected(Failure::receive);
        if (action==9) throw std::bad_alloc();
        if (action==10) throw std::runtime_error("receive policy exception");
        for (auto byte:bytes) if (byte!=7) return std::unexpected(Failure::receive);
        return {};
    }
    auto Protocol::output(std::span<std::uint8_t> bytes,Clock::time_point) -> std::expected<std::optional<net::DatagramOutput>,Failure> {
        broken|=!alive || !business || socket.send_active;
        if (action==35 && !std::exchange(renotified,true)) {
            driver->notify();
            return std::optional<net::DatagramOutput>{};
        }
        if (no_output || outputs) return std::optional<net::DatagramOutput>{};
        ++outputs; for (std::size_t i=0;i<bytes.size();++i) bytes[i]=static_cast<std::uint8_t>(i*73);
        if (action==3) driver->finish();
        if (action==11) return std::unexpected(Failure::output);
        return net::DatagramOutput{io::endpoint(io::ipv4_address::loopback(),1234),action==12 ? bytes.size()+1 : bytes.size(),91,action==19 || action==21 || action==24,action==22 || action==23 || action==25 || action==31};
    }
    auto Protocol::transmitted(std::uint64_t token,Clock::time_point) -> std::expected<void,Failure> {
        ++transmissions; broken|=!alive || !business || socket.send_active || token!=91;
        if (action==4 || action==31 || action==35) driver->finish();
        if (action==13) return std::unexpected(Failure::transmitted);
        return {};
    }
    auto Protocol::expire(Clock::time_point time) -> std::expected<void,Failure> {
        ++expiries; broken|=!alive || !business;
        if (!stalled) expiry=time+8ms;
        if (action==5 || action==32 || action==33) driver->finish();
        if (action==14) return std::unexpected(Failure::expiry);
        return {};
    }
    struct Trial {
        io::io_context context;
        Socket socket{context};
        Protocol protocol{socket};
        Clock::time_point began=Clock::now(),ended{};
        Protocol::Driver driver;
        bool done=false,controller_ok=true,task_error=false;
        unsigned mode;
        Trial(bool uring,unsigned kind):context(io::make_io_context(uring)),driver(socket,protocol,(kind==33 || kind==34) ? net::DatagramDeadline{} :
            net::DatagramDeadline{began+(kind==1 ? 70ms : 500ms)}),mode(kind) { protocol.driver=&driver; }
    };
    auto control(Trial& trial) -> capy::task<capy::results<>> {
        auto& socket=trial.socket; auto& protocol=trial.protocol;
        if (trial.mode==35) co_return capy::results<>{};
        if (trial.mode==34) {
            auto [error]=co_await socket.started.wait();
            if (error) co_return capy::results<>{error};
            trial.driver.cancel();
        } else if (trial.mode==32 || trial.mode==33) {
            auto [error]=co_await socket.started.wait();
            if (error) co_return capy::results<>{error};
            protocol.expiry=Clock::now();
            for (int i=0;i<128;++i) trial.driver.notify();
        } else if (trial.mode==31) {
            auto [error]=co_await socket.started.wait();
            if (error) co_return capy::results<>{error};
            trial.controller_ok=socket.send_active && !protocol.transmissions;
            trial.driver.notify_rebind();
            socket.writable.set();
        } else if (trial.mode>=26) {
            if (trial.mode==26) socket.receive_error=std::error_code(net::kWsaMsgSize,std::system_category());
            if (trial.mode==27) socket.receive_error=std::make_error_code(std::errc::message_size);
            if (trial.mode==30) socket.receive_error=std::error_code(net::kWinMoreData,std::system_category());
            if (trial.mode==29) socket.receive_error=std::make_error_code(std::errc::permission_denied);
            socket.input(trial.mode==28 ? 65 : 3);
        } else if (trial.mode==0) {
            auto [error]=co_await io::delay(48ms); if (error) co_return capy::results<>{error};
            trial.controller_ok=socket.send_active && protocol.outputs==1 && !protocol.transmissions && protocol.expiries>=4 && protocol.alive;
            for (std::size_t i=0;i<socket.pending.size();++i) trial.controller_ok&=socket.pending[i]==static_cast<std::uint8_t>(i*73);
            socket.writable.set();
            for (unsigned i=0;i<100 && !protocol.transmissions;++i) { auto [error]=co_await io::delay(1ms); if (error) co_return capy::results<>{error}; }
            trial.controller_ok&=protocol.transmissions==1;
            trial.driver.finish();
        } else if (trial.mode==1) {
            auto [error]=co_await io::delay(50ms); if (error) co_return capy::results<>{error};
            socket.input(); // late valid input cannot restart the 70ms budget
        } else if (trial.mode==2 || (trial.mode>=8 && trial.mode<=10) || trial.mode==17) {
            auto [error]=co_await io::delay(12ms); if (error) co_return capy::results<>{error};
            socket.input(trial.mode==17 ? 0 : 3);
            if (trial.mode==17) { auto [error]=co_await io::delay(2ms); (void)error; trial.driver.finish(); }
        } else if (trial.mode==6 || trial.mode==7 || trial.mode==15 || trial.mode==19 || trial.mode==20 || trial.mode==21 || trial.mode==22 || trial.mode==23 || trial.mode==24 || trial.mode==25) {
            auto [error]=co_await io::delay(12ms); if (error) co_return capy::results<>{error};
            socket.writable.set();
            if (trial.mode==19 || trial.mode==22 || trial.mode==24 || trial.mode==25) {
                for (unsigned i=0;i<100 && !protocol.transmissions;++i) {auto [error]=co_await io::delay(1ms);if(error)co_return capy::results<>{error};}
                trial.controller_ok=protocol.transmissions==1 && trial.driver.running();trial.driver.finish();
            }
        } else if (trial.mode==18) {
            auto [error]=co_await io::delay(12ms); if (error) co_return capy::results<>{error};
            trial.driver.cancel(); trial.driver.cancel();
        }
        co_return capy::results<>{};
    }
    auto execute(Trial& trial) -> capy::task<> {
        auto [error,run,controller]=co_await capy::when_all(trial.driver.run(),control(trial));
        (void)run; (void)controller; trial.task_error=bool(error); trial.ended=Clock::now(); trial.done=true;
    }
    auto fault(Trial const& trial,net::DatagramError code) -> bool {
        return trial.driver.failure() && std::holds_alternative<net::DatagramFailure>(*trial.driver.failure()) && std::get<net::DatagramFailure>(*trial.driver.failure()).code==code;
    }
    auto protocol_fault(Trial const& trial,Protocol::Failure code) -> bool {
        return trial.driver.failure() && std::holds_alternative<Protocol::Failure>(*trial.driver.failure()) && std::get<Protocol::Failure>(*trial.driver.failure())==code;
    }
    auto scenario(bool uring,unsigned mode) -> int {
        Trial trial(uring,mode); auto& socket=trial.socket; auto& protocol=trial.protocol;
        protocol.action=mode;
        if (mode==32) protocol.expiry=Clock::time_point::max();
        if (mode>=33) protocol.expiry.reset();
        if (mode==4 || mode==13 || mode==35) socket.hold=false;
        if (mode==6) socket.send_error=std::make_error_code(std::errc::permission_denied);
        if (mode==19 || mode==20 || mode==22 || mode==31) socket.send_error=std::make_error_code(std::errc::message_size);
        if (mode==24 || mode==25) socket.send_error=std::error_code(net::kWsaMsgSize,std::system_category());
        if (mode==21 || mode==23) socket.send_error=std::make_error_code(std::errc::permission_denied);
        if (mode==7) socket.short_send=true;
        if (mode==15) protocol.stalled=true;
        if (mode==16) { protocol.no_output=true; protocol.stalled=true; }
        capy::run_async(trial.context.get_executor())(execute(trial)); trial.context.run_for(700ms);
        if (!trial.done || !trial.controller_ok || !trial.driver.drained() || trial.driver.gro_enabled() || protocol.broken || socket.corrupt || protocol.requested!=1 || protocol.stops!=1 || protocol.drains!=1 || protocol.alive || socket.read_active || socket.send_active) return 1;
        bool success=false;
        switch (mode) {
        case 31:
            success=!trial.driver.failure() && protocol.transmissions==1 && !protocol.mtu_rejections && !trial.task_error; break;
        case 26: case 27: case 28: case 30:
            success=!trial.driver.failure() && socket.receives==2 && protocol.received==1 && !trial.task_error; break;
        case 29: success=fault(trial,net::DatagramError::receive) && socket.receives==1 && !protocol.received; break;
        case 32: case 33: success=!trial.driver.failure() && protocol.expiries==1 && !trial.task_error; break;
        case 0: success=!trial.driver.failure() && protocol.transmissions==1 && protocol.expiries>=4 && !trial.task_error; break;
        case 1: { auto elapsed=trial.ended-trial.began; success=fault(trial,net::DatagramError::deadline) && protocol.received==1 && !protocol.transmissions && elapsed>=65ms && elapsed<130ms; break; }
        case 2: case 3: case 4: case 5: success=!trial.driver.failure() && !trial.task_error; break;
        case 6: success=fault(trial,net::DatagramError::send) && !protocol.transmissions; break;
        case 7: success=fault(trial,net::DatagramError::short_send) && !protocol.transmissions; break;
        case 8: success=protocol_fault(trial,Protocol::Failure::receive); break;
        case 9: success=fault(trial,net::DatagramError::allocation); break;
        case 10: success=fault(trial,net::DatagramError::callback); break;
        case 11: success=protocol_fault(trial,Protocol::Failure::output); break;
        case 12: success=fault(trial,net::DatagramError::invalid_output) && socket.sends==0; break;
        case 13: success=protocol_fault(trial,Protocol::Failure::transmitted) && protocol.transmissions==1; break;
        case 14: success=protocol_fault(trial,Protocol::Failure::expiry); break;
        case 15: case 16: success=fault(trial,net::DatagramError::expiry_stalled); break;
        case 17: success=!trial.driver.failure() && protocol.received==1 && !trial.task_error; break;
        case 35: success=!trial.driver.failure() && protocol.renotified && protocol.transmissions==1 && !trial.task_error; break;
        case 34: success=fault(trial,net::DatagramError::canceled) && !protocol.expiries; break;
        case 18: success=fault(trial,net::DatagramError::canceled); break;
        case 19: success=!trial.driver.failure() && protocol.transmissions==1 && !trial.task_error; break;
        case 20: case 21: success=fault(trial,net::DatagramError::send) && !protocol.transmissions; break;
        case 22: case 25: success=!trial.driver.failure() && protocol.transmissions==1 && protocol.mtu_rejections==1 && !trial.task_error; break;
        case 23: success=fault(trial,net::DatagramError::send) && !protocol.transmissions && !protocol.mtu_rejections; break;
        case 24: success=!trial.driver.failure() && protocol.transmissions==1 && !protocol.mtu_rejections && !trial.task_error; break;
        }
        if (!success) { std::println("driver details mode={} failure={} task={} expiry={} received={} output={} tx={}",mode,trial.driver.failure() ? static_cast<int>(trial.driver.failure()->index()) : -1,trial.task_error,protocol.expiries,protocol.received,protocol.outputs,protocol.transmissions); return 2; }
        return 0;
    }
    auto live_batch_writer(bool uring) -> bool {
        if (!net::datagram_detail::supports_sync_udp_batch()) return true;
        io::io_context ctx=io::make_io_context(uring);
        io::udp_socket socket(ctx);
        io::endpoint lo(io::ipv4_address::loopback(),0);
        if (socket.open(lo.address().family()) || socket.bind(lo)) return false;
        struct Batch {
            using Failure=int;
            net::DatagramDriver<Batch>* driver=nullptr;
            io::endpoint peer;
            unsigned sent=0,received=0;
            auto request_stop() noexcept -> void {}
            auto stop() noexcept -> void {}
            auto drain() noexcept -> void {}
            auto next_expiry() const noexcept -> net::DatagramDeadline { return {}; }
            auto expire(Clock::time_point) -> std::expected<void,int> { return {}; }
            auto output(std::span<std::uint8_t>,Clock::time_point)
                -> std::expected<std::optional<net::DatagramOutput>,int> { return std::unexpected(1); }
            auto output_batch(std::span<std::uint8_t> bytes,Clock::time_point)
                -> std::expected<std::optional<net::DatagramBatchOutput>,int> {
                if (sent==2) return std::optional<net::DatagramBatchOutput>{};
                std::size_t total=sent ? 23 : 1200*2+17;
                for (std::size_t i=0;i<total;++i)
                    bytes[i]=static_cast<std::uint8_t>(sent ? 4 : 1+i/1200);
                return net::DatagramBatchOutput{peer,total,1200,sent+1};
            }
            auto transmitted(std::uint64_t token,Clock::time_point) -> std::expected<void,int> {
                if (token!=++sent) return std::unexpected(2);
                if (received==4 && sent==2) driver->finish();
                return {};
            }
            auto receive(io::endpoint from,std::span<std::uint8_t const> bytes,Clock::time_point)
                -> std::expected<void,int> {
                constexpr std::array<std::size_t,4> sizes{1200,1200,17,23};
                if (from!=peer || received>=sizes.size() || bytes.size()!=sizes[received] ||
                    !std::ranges::all_of(bytes,[this](auto b) {return b==received+1;})) return std::unexpected(3);
                if (++received==4 && sent==2) driver->finish();
                return {};
            }
        } protocol;
        protocol.peer=socket.local_endpoint();
        net::DatagramDriver<Batch> driver(socket,protocol,Clock::now()+2s);
        protocol.driver=&driver;
        bool ok=false;
        capy::run_async(ctx.get_executor(),[&](capy::results<> result) { ok=!std::get<0>(result); },
            [](std::exception_ptr) noexcept {})(driver.run());
        ctx.run_for(2500ms);
        return ok && driver.drained() && !driver.failure() && protocol.sent==2 && protocol.received==4;
    }
    auto live_gro_scenario(bool uring,bool cancel_mode,bool rebind=false) -> int {
        io::io_context ctx=io::make_io_context(uring);
        io::udp_socket rx(ctx),tx(ctx),replacement(ctx);
        io::endpoint lo(io::ipv4_address::loopback(),0);
        if (rx.open(lo.address().family()) || rx.bind(lo) || tx.open(lo.address().family()) || tx.bind(lo)) return 10;
        if (rebind && (replacement.open(lo.address().family()) || replacement.bind(lo))) return 16;
        auto rx_ep=rx.local_endpoint();
        auto tx_ep=tx.local_endpoint();
        bool gro_probe=false;
        {
            io::udp_socket probe(ctx);
            if (!probe.open(lo.address().family())) gro_probe=platform::enable_udp_gro(probe.native_handle());
        }
        struct GroProto {
            enum class Failure { none=1 };
            std::vector<std::vector<std::uint8_t>> packets;
            bool bad_peer=false,stopped=false,drained=false;
            io::endpoint expected_peer;
            io::udp_socket* active=nullptr;
            io::udp_socket* fresh=nullptr;
            net::DatagramDriver<GroProto,io::udp_socket>* driver=nullptr;
            auto request_stop() noexcept -> void {}
            auto stop() noexcept -> void { stopped=true; }
            auto drain() noexcept -> void { drained=true; }
            auto next_expiry() const noexcept -> net::DatagramDeadline { return {}; }
            auto receive(io::endpoint const& ep,std::span<std::uint8_t const> bytes,Clock::time_point) -> std::expected<void,Failure> {
                if (ep!=expected_peer) bad_peer=true;
                packets.emplace_back(bytes.begin(),bytes.end());
                if (fresh && packets.size()==1) {
                    *active=std::move(*fresh);
                    driver->notify_rebind();
                } else if (packets.size()==(fresh ? 2u : 77u)) driver->finish();
                return {};
            }
            auto output(std::span<std::uint8_t>,Clock::time_point) -> std::expected<std::optional<net::DatagramOutput>,Failure> { return std::optional<net::DatagramOutput>{}; }
            auto transmitted(std::uint64_t,Clock::time_point) -> std::expected<void,Failure> { return {}; }
            auto expire(Clock::time_point) -> std::expected<void,Failure> { return {}; }
        } proto;
        proto.expected_peer=tx_ep;
        net::DatagramDriver<GroProto,io::udp_socket> driver(rx,proto,Clock::now()+2s);
        proto.driver=&driver;
        if (rebind) { proto.active=&rx; proto.fresh=&replacement; }

        std::vector<std::uint8_t> burst(1200*5+333);
        for (std::size_t i=0;i<burst.size();++i) burst[i]=static_cast<std::uint8_t>((i*29u+11u)&0xffu);
        bool done=false,gro_seen=false,send_ok=true;
        auto sender=[&]() -> capy::task<capy::results<>> {
            auto [e1]=co_await io::delay(15ms);
            if (e1) co_return capy::results<>{e1};
            gro_seen=driver.gro_enabled();
            if (cancel_mode) {
                driver.cancel();
                co_return capy::results<>{};
            }
            // Queue the replacement packet before the old burst. The first old
            // segment swaps sockets inside receive(), before the slab is released.
            if (rebind) {
                auto [ec,n]=co_await tx.send_to(capy::const_buffer(burst.data(),17),replacement.local_endpoint());
                if (ec || n!=17) send_ok=false;
            }
            sockaddr_storage ss{};
            auto slen=net::datagram_detail::endpoint_to_sockaddr(rx_ep,ss);
            platform::UdpGsoSender gso(true);
            auto s1=gso.send_segments(tx.native_handle(),reinterpret_cast<sockaddr const*>(&ss),slen,burst,1200);
            if (!s1 || *s1!=burst.size()) send_ok=false;
            if (rebind) co_return capy::results<>{};
            // Cross two 32-syscall receive budgets without relying on a new
            // readiness edge. Each send is an independent non-GSO datagram.
            for (std::uint8_t i=0;i<70;++i) {
                auto result=net::datagram_detail::send_udp_single_sync(tx.native_handle(),rx_ep,{&i,1});
                if (!result || *result!=1) { send_ok=false; break; }
            }
            auto [e2,n2]=co_await tx.send_to(capy::const_buffer(burst.data(),0),rx_ep);
            if (e2 || n2!=0) send_ok=false;
            co_return capy::results<>{};
        };
        auto run_all=[&]() -> capy::task<> {
            (void)co_await capy::when_all(driver.run(),sender());
            done=true;
        };
        capy::run_async(ctx.get_executor())(run_all());
        ctx.run_for(2500ms);
        if (!done || !driver.drained() || !proto.stopped || !proto.drained || !send_ok) return 11;
        if (gro_seen!=gro_probe) return 12;
        if (cancel_mode) {
            if (!driver.failure() || !std::holds_alternative<net::DatagramFailure>(*driver.failure()) ||
                std::get<net::DatagramFailure>(*driver.failure()).code!=net::DatagramError::canceled) return 13;
            return 0;
        }
        if (rebind) {
            if (driver.failure() || proto.bad_peer || proto.packets.size()!=2 || driver.gro_enabled()!=gro_probe ||
                !std::ranges::equal(proto.packets[0],std::span(burst).first(1200)) ||
                !std::ranges::equal(proto.packets[1],std::span(burst).first(17))) return 17;
            return 0;
        }
        if (driver.failure() || proto.bad_peer || proto.packets.size()!=77 || !proto.packets.back().empty()) return 14;
        std::vector<std::uint8_t> joined;
        for (std::size_t i=0;i<6;++i) joined.insert(joined.end(),proto.packets[i].begin(),proto.packets[i].end());
        if (joined!=burst) return 15;
        for (std::size_t i=0;i<70;++i)
            if (proto.packets[i+6].size()!=1 || proto.packets[i+6][0]!=i) return 18;
        return 0;
    }
}
auto main() -> int {
    {
        using namespace net::datagram_detail;
        auto batch=send_batch_slab(65536);
        if (!batch || send_batch_slab(1)) return 1;
        batch.data[65000]=42;
        auto owned=detach_send_batch(batch);
        auto nested=send_batch_slab(65536);
        if (batch || !nested || owned.get()==nested.data || owned[65000]!=42) return 1;
        return_send_batch(std::move(owned),65536);
        if (send_batch_slab(1)) return 1;
        auto* original=nested.data;
        return_send_batch(detach_send_batch(nested),65536);
        if (send_batch_slab(65536).data!=original) return 1;
    }
    if (!net::is_message_size_error(std::error_code(net::kWsaMsgSize,std::system_category())) ||
        net::is_message_size_error(std::make_error_code(std::errc::permission_denied))) return 1;
    for (bool uring:{false,true}) {
        if (uring && !io::has_uring) continue;
        for (unsigned mode=0;mode<36;++mode) if (auto error=scenario(uring,mode)) { std::println("datagram driver backend={} scenario={} failed {}",uring,mode,error); return 1; }
        if (!live_batch_writer(uring)) { std::println("driver batch writer backend={} failed",uring); return 1; }
        if (auto error=live_gro_scenario(uring,false,true)) { std::println("driver rebind backend={} failed {}",uring,error); return 1; }
        for (bool cancel_mode:{false,true}) if (auto error=live_gro_scenario(uring,cancel_mode)) { std::println("datagram driver GRO backend={} cancel={} failed {}",uring,cancel_mode,error); return 1; }
    }
    std::println("datagram driver deterministic+GRO cases passed: truncated input recovery, pending send, deadlines, stop, PMTU probe and ordinary packet rejection (incl. WSAEMSGSIZE 10040), UDP_GRO split/cancel, I/O faults and drain; direct owner={} bytes",sizeof(Protocol::Driver));
}
