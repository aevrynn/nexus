#include "../../include/nexus/protocol_keyed.h"
#include "../../include/nexus/protocol_multiplex.h"
import std;
import relay.module_loader;
import relay.plugin;
import plugin.anytls.wire;
#include "../support/anytls_fixture.hpp"

namespace {
    using namespace anytls_test;

    auto authentication() -> void {
        Endpoint client(NX_OUTBOUND), server(NX_INBOUND);
        auto auth = client.take();
        require(auth.size() == 64 && auth[32] == 0 && auth[33] == 30);
        require(std::ranges::all_of(std::span(auth).subspan(34), [](Byte b) { return b == 0; }));
        for (std::size_t size : {0u, 30u, 65535u}) {
            auth.resize(34 + size);
            auth[32] = Byte(size >> 8);
            auth[33] = Byte(size);
            auto bytes = auth;
            bytes.push_back(123);
            for (std::size_t n : std::array<std::size_t, 6>{0, 1, 31, 32, 33, auth.size()}) {
                server.restart();
                auto wire = std::span(bytes);
                server.receive(wire.first(n));
                if (n < auth.size()) {
                    require(!(server.poll().flags & NX_MULTIPLEX_READY));
                    std::size_t used = 0;
                    auto rest = wire.subspan(n);
                    require(api().feed(server.get(), rest.data(), rest.size(), &used) == NX_MORE);
                    require(n + used == auth.size());
                }
                auto accepted = server.poll();
                require((accepted.flags & NX_MULTIPLEX_READY) && accepted.principal == 0);
            }
            server.restart();
            for (std::size_t i = 0; i < auth.size(); ++i) {
                server.receive(std::span(auth).subspan(i, 1));
                require(bool(server.poll().flags & NX_MULTIPLEX_READY) == (i + 1 == auth.size()));
            }
        }
    }

    auto batches() -> void {
        Endpoint client(NX_OUTBOUND);
        (void)client.take();
        auto stop = frame(6, 0, "stop=0");
        client.receive(stop);
        auto id = client.open();
        (void)client.drain();
        Wire payload(131073);
        std::iota(payload.begin(), payload.end(), 0);
        std::size_t used = 0;
        Id ticket = 0;
        require(api().write(client.get(), id, payload.data(), payload.size(), &used, &ticket) == NX_READY);
        require(used == 131072 && ticket);
        auto wire = client.take();
        require(wire.size() == used + 3 * 7 && client.poll().committed == ticket);
        auto remaining = anytls::Input(wire);
        std::size_t offset = 0;
        for (auto n : {65535u, 65535u, 2u}) {
            require(remaining.size() >= n + 7 && anytls::read16(remaining.data() + 5) == n);
            auto part = anytls::Frame::parse(remaining.first(7 + n));
            require(part.command == anytls::Command::push && part.id == id &&
                    std::ranges::equal(part.payload, std::span(payload).subspan(offset, n)));
            offset += n;
            remaining = remaining.subspan(7 + n);
        }
        require(remaining.empty());
        auto tail = client.write(id, std::span(payload).subspan(used));
        require(client.take() == frame(2, 1, std::span(payload).last(1)) && client.poll().committed == tail);
        client.release(id);
    }

    auto frames() -> void {
        using anytls::Command;
        for (auto command : {Command::waste, Command::syn, Command::push, Command::fin, Command::settings,
                             Command::alert, Command::padding, Command::syn_ack, Command::heart_request,
                             Command::heart_response, Command::server_settings, static_cast<Command>(255)}) {
            for (auto n : {0u, 1u, 4096u, 65535u}) {
                Wire payload(n, 173);
                auto wire = frame(std::to_underlying(command), 0x01020304, payload);
                std::array<Byte, 7> prefix{};
                anytls::header(prefix.data(), command, 0x01020304, payload.size());
                require(std::ranges::equal(prefix, std::span(wire).first(7)));
                auto pair = wire;
                pair.insert(pair.end(), wire.begin(), wire.end());
                for (std::size_t chunk : {1u, 3u, 4095u, 65542u, 131084u}) {
                    anytls::Decoder decoder;
                    unsigned count = 0;
                    auto on_frame = [&](anytls::Frame f) {
                        require(f.command == command && f.id == 0x01020304 && std::ranges::equal(f.payload, payload));
                        ++count;
                        return NX_READY;
                    };
                    for (std::size_t pos = 0; pos < pair.size();) {
                        auto part = anytls::Input(pair).subspan(pos, std::min(chunk, pair.size() - pos));
                        pos += part.size();
                        require(decoder.feed(part, on_frame) == NX_READY && part.empty());
                        require(count == pos / wire.size());
                    }
                }
            }
        }
        Wire wire{2, 1, 2, 3, 4, 0, 4, 0, 1, 2, 255};
        for (auto split : {0u, 4u, 10u}) {
            anytls::Decoder decoder;
            auto part = anytls::Input(wire).first(split);
            auto block = [](anytls::Frame) { return NX_WAIT; };
            require(decoder.feed(part, block) == NX_READY && part.empty());
            part = anytls::Input(wire).subspan(split);
            require(decoder.feed(part, block) == NX_WAIT);
            require(part.size() == (split ? 0 : wire.size()));
            bool retried = false;
            require(decoder.feed(part, [&](anytls::Frame f) {
                retried = f.id == 0x01020304 && std::ranges::equal(f.payload, anytls::Input(wire).subspan(7));
                return NX_READY;
            }) == NX_READY && retried && part.empty());
        }
    }
}

auto main() -> int {
    authentication();
    frames();
    batches();
    std::println("AnyTLS authentication limits, split frames, coalescing and resumable backpressure passed");
}
