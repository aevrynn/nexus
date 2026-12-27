import std;
import net.stream_relay;
import net.principal_bytes;
import capy;
import corosio;
import tls.client_handshake_io;
import tls.corosio_client;

namespace io = ::corosio;
using namespace std::chrono_literals;

struct Transport {
    io::local_stream_socket& socket;
    unsigned reads=0,writes=0,closes=0,cancels=0;
    bool fail_read=false,fail_write=false;
    auto read(std::span<std::uint8_t> bytes) -> capy::task<std::expected<std::size_t,std::string>> {
        ++reads; if (fail_read) co_return std::unexpected("read failure");
        auto [error,n]=co_await socket.read_some(capy::mutable_buffer(bytes.data(),bytes.size()));
        if (capy::is_eof(error)) co_return 0;
        if (error) co_return std::unexpected(error.message());
        co_return n;
    }
    auto send(std::span<std::uint8_t const> bytes) -> capy::task<bool> {
        ++writes;
        if (fail_write) co_return false;
        while (!bytes.empty()) {
            auto [error,n]=co_await socket.write_some(capy::const_buffer(bytes.data(),bytes.size()));
            if (error || !n || n>bytes.size()) co_return false;
            bytes=bytes.subspan(n);
        }
        co_return true;
    }
    auto close_output() -> capy::task<bool> { ++closes; co_return !socket.shutdown(io::shutdown_send); }
    auto cancel() noexcept -> void { ++cancels; socket.cancel(); }
};

struct Fixture {
    io::io_context context;
    io::local_stream_socket client{context}, peer{context};
    Transport transport{client}; net::ByteStreamAdapter<Transport> stream{transport};
    bool done=false,ok=false;
    explicit Fixture(bool uring) : context(io::make_io_context(uring)) {}
    ~Fixture() { client.close(); peer.close(); context.restart(); (void)context.run_for(1s); }
};

auto exchange(Fixture& f) -> capy::task<> {
    std::array<std::uint8_t,8> buffer{};
    auto [empty_error,empty_count]=co_await f.stream.write_some(capy::const_buffer(nullptr,0));
    auto [empty_read_error,empty_read_count]=co_await f.stream.read_some(capy::mutable_buffer(nullptr,0));
    if (empty_error || empty_count || empty_read_error || empty_read_count || f.transport.writes || f.transport.reads) { f.done=true; co_return; }
    std::array<std::uint8_t,3> outgoing{1,2,3};
    auto [write_error,written]=co_await f.stream.write_some(capy::const_buffer(outgoing.data(),outgoing.size()));
    auto [read_error,received]=co_await f.peer.read_some(capy::mutable_buffer(buffer.data(),buffer.size()));
    if (write_error || written!=3 || read_error || received!=3 || !std::equal(outgoing.begin(),outgoing.end(),buffer.begin())) { f.done=true; co_return; }
    if (!co_await f.stream.close_output()) { f.done=true; co_return; }
    auto [end_error,end_count]=co_await f.peer.read_some(capy::mutable_buffer(buffer.data(),buffer.size()));
    if (!capy::is_eof(end_error) && (end_error || end_count)) { f.done=true; co_return; }
    auto [peer_error,peer_count]=co_await f.peer.write_some(capy::const_buffer(outgoing.data(),outgoing.size()));
    auto [reply_error,reply_count]=co_await f.stream.read_some(capy::mutable_buffer(buffer.data(),buffer.size()));
    if (peer_error || peer_count!=3 || reply_error || reply_count!=3 || !std::equal(outgoing.begin(),outgoing.end(),buffer.begin())) { f.done=true; co_return; }
    auto [timeout,count]=co_await io::timeout(f.stream.read_some(capy::mutable_buffer(buffer.data(),buffer.size())),std::chrono::steady_clock::now()+50ms);
    f.ok=capy::is_timeout(timeout) && count==0 && f.transport.closes==1 && f.transport.writes==1;
    if (!f.ok) std::cerr << "timeout=" << timeout.message() << " count=" << count << " closes=" << f.transport.closes << " writes=" << f.transport.writes << '\n';
    f.done=true;
}

auto failures(Fixture& f) -> capy::task<> {
    std::array<std::uint8_t,1> bytes{1};
    f.transport.fail_read=true; f.transport.fail_write=true;
    auto [read_error,read_count]=co_await f.stream.read_some(capy::mutable_buffer(bytes.data(),bytes.size()));
    auto [write_error,write_count]=co_await f.stream.write_some(capy::const_buffer(bytes.data(),bytes.size()));
    f.ok=read_error==std::errc::io_error && write_error==std::errc::io_error && !read_count && !write_count;
    f.done=true;
}

auto handshake(Fixture& f,tls::ClientHandshakeIo&& handshake) -> capy::task<> {
    tls::detail::ClientConnection<net::ByteStreamAdapter<Transport>> client(f.stream,std::move(handshake));
    auto result=co_await client.start();
    f.ok=!result && result.error()==tls::detail::AsyncHandshakeError::timeout && client.idle();
    f.done=true;
}

struct FinalRead {
    static constexpr bool socket_input=true, socket_output=false, locked_output=false;
    Fixture& f;
    std::size_t count;
    unsigned reads=0;
    auto start() -> bool { return true; }
    enum class Status { eof };
    auto read(std::span<std::uint8_t> buffer) -> capy::task<std::pair<Status,std::size_t>> {
        ++reads;
        buffer[0]=42;
        co_return std::pair{Status::eof,count};
    }
    auto eof(Status status,std::size_t) -> bool { return status==Status::eof; }
    auto invalid_read(Status,std::size_t,std::size_t) -> bool { return true; }
    auto invalid_read(std::error_code error,std::size_t n,std::size_t size) -> bool {
        return error || n>size || !n;
    }
    auto read_failed() -> void { f.transport.fail_read=true; }
    auto after_read() -> void { ++f.transport.reads; }
    auto write(std::span<std::uint8_t> bytes) -> capy::task<bool> {
        ++f.transport.writes;
        co_return reads==1 && bytes.size()==1 && bytes[0]==42;
    }
    auto close_now() -> bool { ++f.transport.closes; return reads==1 && f.transport.writes==count; }
};

auto final_read(Fixture& f,std::size_t count) -> capy::task<> {
    auto ok=co_await net::stream_relay::transfer(FinalRead{f,count});
    f.ok=count>1 ? !ok && f.transport.fail_read && !f.transport.writes && !f.transport.closes :
        ok && f.transport.reads==count && f.transport.writes==count && f.transport.closes==1;
    f.done=true;
}

template<std::size_t Limit>
struct GrowingRead {
    static constexpr bool socket_input=false, socket_output=false, locked_output=false;
    static constexpr std::size_t max_read_size=Limit;
    std::size_t total=0,written=0;
    bool failed=false;
    auto start() -> bool { return true; }
    auto read(std::span<std::uint8_t> bytes) -> capy::task<std::optional<std::size_t>> {
        using Buffer=net::stream_relay::TransferBuffer;
        auto expected=total<65536 ? Buffer::initial_size : std::max(Buffer::initial_size,Buffer::promoted_size);
        if (bytes.size()!=(Limit ? std::min(Limit,expected) : expected) || written!=total) co_return std::nullopt;
        if (total>=100000) co_return 0;
        auto n=std::min<std::size_t>(bytes.size(),100000-total);
        bytes.front()=static_cast<std::uint8_t>(total);
        bytes[n-1]=42;
        total+=n;
        co_return n;
    }
    auto invalid_read(std::optional<std::size_t> n) -> bool { return !n; }
    auto read_failed() -> void { failed=true; }
    auto after_read() -> void {}
    auto write(std::span<std::uint8_t> bytes) -> capy::task<bool> {
        if (bytes.back()!=42 || (bytes.size()>1 && bytes.front()!=static_cast<std::uint8_t>(written))) co_return false;
        written+=bytes.size();
        co_return true;
    }
    auto close_now() -> bool { return !failed && written==100000; }
};

template<bool Socket>
struct Metered {
    static constexpr bool socket_input=false, socket_output=Socket, locked_output=false;
    using Result=std::conditional_t<Socket,std::pair<std::error_code,std::size_t>,bool>;
    net::PrincipalBytes& budget;
    std::size_t& accepted;
    bool fail=false,closed=false,read_once=false;
    auto start() -> bool { return true; }
    auto read(std::span<std::uint8_t> bytes) -> capy::task<std::optional<std::size_t>> {
        if (std::exchange(read_once,true)) co_return 0;
        std::iota(bytes.begin(),bytes.begin()+7,0);
        co_return 7;
    }
    auto invalid_read(std::optional<std::size_t> n) -> bool { return !n; }
    auto read_failed() -> void {}
    auto after_read() -> void {}
    auto meters_output() const -> bool { return budget.metered(); }
    auto reserve_output(net::stream_relay::StreamCredit& credit,std::size_t n) {
        return credit.reserve(budget,true,n,closed);
    }
    auto write(std::span<std::uint8_t> bytes) -> capy::task<Result> {
        if constexpr (Socket) {
            std::error_code ec;
            if (fail || bytes.front()!=accepted) ec=std::make_error_code(std::errc::io_error);
            co_return std::pair{ec,std::min<std::size_t>(bytes.size(),2)};
        } else co_return !fail && bytes.front()==accepted;
    }
    auto invalid_write(std::error_code ec,std::size_t n,std::size_t size) -> bool { return ec || !n || n>size; }
    auto delivered(std::size_t n) -> void { accepted+=n; }
    auto after_write() -> void {}
    auto write_failed() -> void {}
    auto close_now() -> bool { return true; }
};

auto verify_credit() -> capy::task<bool> {
    using namespace net::stream_relay;
    using Clock=std::chrono::steady_clock;
    for (bool socket : {false,true}) for (bool fail : {false,true}) for (auto limit : {5u,7u}) {
        net::PrincipalBytes budget;
        budget.publish({.quota=limit},Clock::now());
        std::size_t accepted=0;
        bool ok=socket ? co_await transfer(Metered<true>{budget,accepted,fail})
                       : co_await transfer(Metered<false>{budget,accepted,fail});
        auto used=budget.usage();
        auto delivered=fail ? (socket ? 2u : 0u) : limit;
        if (ok!=(!fail && limit==7) || accepted!=delivered || used.uploaded!=delivered ||
            used.downloaded || used.unconfirmed!=(fail && !socket ? limit : 0)) co_return false;
    }

    net::PrincipalBytes budget;
    budget.publish({.quota=10},Clock::now());
    bool closed=false;
    StreamCredit a,b;
    if (a.reserve(budget,true,10,closed) || a.submit()!=10) co_return false;
    auto blocked=b.reserve(budget,false,10,closed);
    if (!blocked) co_return false;
    a.complete(4);
    co_await std::move(*blocked);
    if (b.submit()!=6) co_return false;
    b.complete(6);
    if (a.reserve(budget,true,1,closed) || a.submit()) co_return false;
    auto used=budget.usage();
    co_return used.uploaded==4 && used.downloaded==6 && !used.unconfirmed;
}

auto adaptive_buffers() -> bool {
    using Buffer=net::stream_relay::TransferBuffer;
    if constexpr (Buffer::promoted_size<=Buffer::initial_size) return true;
    Buffer buffer;
    auto current=buffer.acquire();
    if (current.size()!=Buffer::initial_size) return false;
    unsigned streak=0;
    auto feed=[&](std::size_t n) { current=buffer.adjust(current,n,streak); };
    for (unsigned i=0;i<128;++i) feed(1024);
    if (current.size()!=Buffer::initial_size) return false;
    for (unsigned i=0;i<Buffer::grow_reads-1;++i) feed(16384);
    feed(31);
    if (current.size()!=Buffer::initial_size) return false;
    for (unsigned pass=0;pass<2;++pass) {
        for (unsigned i=0;i<Buffer::grow_reads;++i) feed(16384);
        if (current.size()!=Buffer::promoted_size) return false;
        for (unsigned i=0;i<Buffer::shrink_reads-1;++i) feed(512);
        feed(16384);
        if (current.size()!=Buffer::promoted_size) return false;
        for (unsigned i=0;i<Buffer::shrink_reads;++i) feed(1);
        if (current.size()!=Buffer::initial_size) return false;
    }
    return true;
}

auto verify_buffers(Fixture& f) -> capy::task<> {
    f.ok=adaptive_buffers() && co_await verify_credit() &&
         co_await net::stream_relay::transfer(GrowingRead<0>{}) &&
         co_await net::stream_relay::transfer(GrowingRead<8192>{}) &&
         co_await net::stream_relay::transfer(GrowingRead<20000>{});
    f.done=true;
}

auto run(bool uring) -> int {
    {
        Fixture f(uring);
        capy::run_async(f.context.get_executor())(verify_buffers(f));
        (void)f.context.run_for(2s);
        if (!f.done || !f.ok) return 10;
    }
    for (auto count : {0u,1u,1000000u}) {
        Fixture f(uring);
        capy::run_async(f.context.get_executor())(final_read(f,count));
        (void)f.context.run_for(2s);
        if (!f.done || !f.ok) return 9;
    }
    {
        Fixture f(uring); if (io::connect_pair(f.client,f.peer)) return 1;
        capy::run_async(f.context.get_executor())(exchange(f)); (void)f.context.run_for(2s);
        if (!f.done || !f.ok) return 2;
    }
    {
        Fixture f(uring); if (io::connect_pair(f.client,f.peer)) return 3;
        tls::ClientHello hello; hello.cipher_suites={0x1301}; hello.compression_methods={0};
        hello.extensions={{43,{2,3,4}},{10,{0,2,0,0x1d}},{51,{0,0}}};
        std::array<std::uint8_t,1> root{1}, name{'a'}; std::array<std::span<std::uint8_t const>,1> anchors{root};
        auto session=tls::ClientSessionHandshake::create(std::move(hello),0,anchors,tls::PeerNameKind::dns,name,0);
        if (!session) return 4;
        auto now=std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now().time_since_epoch()).count();
        auto io=tls::ClientHandshakeIo::create(std::move(*session),now,now+150);
        if (!io) return 5;
        capy::run_async(f.context.get_executor())(handshake(f,std::move(*io))); (void)f.context.run_for(2s);
        if (!f.done || !f.ok || !f.transport.reads || !f.transport.writes) return 6;
    }
    {
        Fixture f(uring); if (io::connect_pair(f.client,f.peer)) return 7;
        capy::run_async(f.context.get_executor())(failures(f)); (void)f.context.run_for(2s);
        if (!f.done || !f.ok) return 8;
    }
    return 0;
}
int main() {
    if (auto result=run(false)) return result;
    if (io::has_uring) if (auto result=run(true)) return result;
    std::cout << "framed byte stream adapter, half-close and TLS timeout passed\n";
}
