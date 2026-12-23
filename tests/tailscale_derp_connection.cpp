import std;
import capy;
import corosio;
import crypto;
import tls.connector;
import tls.corosio_application;
import tailscale.derp_connection;
import tailscale.derp_messages;

namespace d = tailscale::derp;
namespace io = corosio;
using Result = tls::detail::ConnectResult;
using Clock = std::chrono::steady_clock;
using namespace std::chrono_literals;

struct Probe {
    using Socket = io::tcp_socket;
    Socket& socket;
    Result result;
    unsigned& starts;
    unsigned& cancels;

    auto start(Clock::time_point) -> capy::task<Result> {
        ++starts;
        co_return result;
    }
    auto application() noexcept -> tls::detail::ApplicationConnection<Socket>* { return nullptr; }
    auto cancel() noexcept -> void { ++cancels; socket.close(); }
};

auto exercise(d::Connection<Probe>& relay, io::tcp_socket& socket, bool& ok) -> capy::task<> {
    auto deadline = Clock::now() + 1s;
    if (co_await relay.start(deadline)) co_return;
    if (socket.is_open() || relay.settings() || relay.server_key()) co_return;
    if (co_await relay.start(deadline)) co_return;
    relay.cancel();
    ok = true;
}

int main() {
    std::array<std::uint8_t,8> token{0,1,2,3,4,5,6,255};
    auto reference = d::encode_ping(d::Type::pong, token);
    if (!reference || !std::ranges::equal(*reference,d::encode_pong(token))) return 1;
    std::array<std::uint8_t,32> bytes{};
    std::iota(bytes.begin(),bytes.end(),1);
    auto identity = crypto::X25519Private::from_bytes(bytes);
    if (!identity) return 2;
    for (auto result : {Result::failed,Result::timeout,Result::retryable,Result::connected}) {
        auto context = io::make_io_context(false);
        io::tcp_socket socket(context);
        if (socket.open()) return 3;
        unsigned starts=0,cancels=0;
        bool ok=false;
        {
            d::Connection<Probe> relay("localhost",*identity,std::nullopt,socket,result,starts,cancels);
            capy::run_async(context.get_executor())(exercise(relay,socket,ok));
            context.run_for(2s);
        }
        if (!ok || starts!=1 || cancels!=1) return 4;
    }
    std::println("DERP failed startup, single cancellation, socket release and pong encoding passed");
}
