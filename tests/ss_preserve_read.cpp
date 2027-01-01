#include <sys/socket.h>
import std;
import capy;
import corosio;
import net.socket_stream;
import net.datagram_frame;
import relay.module_loader;
import relay.plugin;
#include "support/shadowsocks_stream.hpp"

namespace {
    using namespace std::chrono_literals;
    using namespace ss_test;

    auto exercise(bool uring, bool first_record) -> bool {
        auto context = corosio::make_io_context(uring);
        Socket receiver(context), sender(context);
        if (corosio::connect_pair(receiver, sender)) return false;
        net::SocketByteStream carrier(receiver);
        Pair pair(carrier, sender);
        if (!pair.establish(context)) return false;
        std::array<std::uint8_t, 3> payload{1, 2, 3};
        auto encode = [&] {
            auto& api = *pair.server_profile->stream;
            std::vector<std::uint8_t> wire(payload.size() + api.headroom + api.tailroom);
            std::size_t written = 0;
            if (api.encode_into(pair.server.state(), payload.data(), payload.size(), wire.data(),
                                wire.size(), &written, 0) != NX_READY) return std::vector<std::uint8_t>{};
            wire.resize(written);
            return wire;
        };
        auto send = [&](std::span<std::uint8_t const> bytes) {
            return ::send(sender.native_handle(), bytes.data(), bytes.size(), MSG_NOSIGNAL) ==
                   static_cast<ssize_t>(bytes.size());
        };
        auto read = [&](bool expect_timeout) {
            bool done = false, ok = false;
            auto task = [&] -> capy::task<> {
                std::array<std::uint8_t,32> bytes{};
                auto value = co_await pair.client.read(bytes, Time::now() + (expect_timeout ? 50ms : 1s), true);
                ok = expect_timeout ? !value && value.error() == relay::plugin::read_timeout :
                    value && *value == payload.size() && std::ranges::equal(payload, std::span{bytes}.first(*value));
                done = true;
            };
            context.restart();
            capy::run_async(context.get_executor())(task());
            context.run_for(2s);
            return done && ok;
        };
        if (!first_record) {
            auto initial = encode();
            if (initial.empty() || !send(initial) || !read(false)) return false;
        }
        auto wire = encode();
        if (wire.size() < 7 || !send(std::span{wire}.first<6>()) || !read(true)) return false;
        return send(std::span{wire}.subspan<6>()) && read(false);
    }
}

auto main() -> int {
    for (bool initial : {false, true})
        if (!exercise(false, initial) || (corosio::has_uring && !exercise(true, initial))) return 1;
    std::println("SS initial and ordinary records resume after a partial read timeout");
}
