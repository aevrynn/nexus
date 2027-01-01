#pragma once
#include "../../include/nexus/protocol_listener.h"

namespace ss_test {
    using Socket = corosio::local_stream_socket;
    using Stream = relay::plugin::Stream;
    using Time = std::chrono::steady_clock;
    using namespace std::chrono_literals;

    inline auto bind(bool inbound) -> relay::plugin::Handle {
        auto descriptor = relay::module_descriptor("shadowsocks", inbound ? NX_INBOUND : NX_OUTBOUND);
        if (!descriptor) throw std::runtime_error(descriptor.error());
        std::array<std::uint8_t,16> psk{};
        std::array keys{relay::plugin::KeyView{psk.data(),psk.size()}};
        auto profile = relay::plugin::bind_keyed(*descriptor, inbound, "2022-blake3-aes-128-gcm", keys, 0);
        if (!profile) throw std::runtime_error(profile.error());
        return std::move(*profile);
    }

    struct Pair {
        relay::plugin::Handle client_profile = bind(false), server_profile = bind(true);
        net::SocketByteStream<Socket> peer;
        Stream client, server;

        Pair(auto& carrier, Socket& socket)
            : peer(socket), client(*client_profile, carrier), server(*server_profile, peer) {}

        auto establish(corosio::io_context& context) -> bool {
            bool connected = false, accepted = false;
            auto until = Time::now() + 1s;
            auto outgoing = [&] -> capy::task<> {
                connected = co_await client.connect({corosio::ipv4_address::loopback(), 443},
                                                    "example.org", false, until, {});
            };
            auto incoming = [&] -> capy::task<> {
                auto target = co_await server.accept(until, {});
                accepted = target && *target && (**target).port == 443 && (**target).length == 11 &&
                    std::memcmp((**target).bytes.data(), "example.org", 11) == 0;
            };
            context.restart();
            auto ex = context.get_executor();
            capy::run_async(ex)(outgoing());
            capy::run_async(ex)(incoming());
            context.run_for(2s);
            return connected && accepted;
        }
    };
}
