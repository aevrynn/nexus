#include "../include/nexus/protocol_keyed.h"
#include "../include/nexus/protocol_multiplex.h"
import std;
import relay.module_loader;
import relay.plugin;
#include "support/anytls_fixture.hpp"

namespace {
    using namespace anytls_test;
    Id clock_ms = 0;

    auto reused(Id timeout, bool progress, bool early, bool version_two) -> void {
        auto host = *relay::plugin::host_services();
        host.monotonic_ms = []() -> Id { return clock_ms; };
        clock_ms = 1000;
        Endpoint client(NX_OUTBOUND, {"password"}, host);
        (void)client.take();
        auto first = client.open(target, clock_ms + 1000);
        (void)client.drain();
        require(first == 1 && client.poll().wake_ms == UINT64_MAX);
        auto settings = frame(10, 0, version_two ? "v=2" : "v=1");
        client.receive(settings);
        auto first_byte = frame(2, 1, "x");
        client.receive(first_byte);
        Byte byte = 0;
        std::size_t n = 0;
        require(api().read(client.get(), first, &byte, 1, &n) == NX_READY && n == 1 && byte == 'x');
        auto fin = client.finish(first);
        (void)client.drain();
        require(client.poll().committed == fin);
        client.release(first);

        auto deadline = clock_ms + timeout;
        auto second = client.open(target, deadline);
        require(second == 2 && client.poll().wake_ms == UINT64_MAX);
        auto cover = frame(0, 0, Wire(UINT16_MAX, 0x7e));
        if (early) client.receive(cover);
        clock_ms += 10;
        (void)client.drain();
        auto armed = client.poll();
        auto expected = std::min(deadline, clock_ms + 3000);
        if (early || !version_two) require(armed.wake_ms == UINT64_MAX);
        else require(armed.wake_ms == expected);

        if (progress) {
            // Skipping fragmented waste must keep the watchdog armed until
            // the entire declared payload arrives, including its last byte.
            clock_ms += 20;
            auto rest = std::span(cover);
            for (auto n : {6u, 1u, 16384u, 49150u}) {
                client.receive(rest.first(n));
                rest = rest.subspan(n);
                require(client.poll().wake_ms == expected);
            }
            require(rest.size() == 1);
            client.receive(rest);
            require(client.poll().wake_ms == UINT64_MAX);
        }
        clock_ms = expected - 1;
        require(client.poll().flags & NX_MULTIPLEX_READY);
        if (!progress && !early && version_two) {
            clock_ms = expected;
            nx_multiplex_state state{};
            require(api().poll(client.get(), clock_ms, &state) < 0);
        } else {
            clock_ms = expected + 150;
            auto next = frame(2, 2, "y");
            client.receive(next);
            require(client.poll().flags & NX_MULTIPLEX_READY);
            require(api().read(client.get(), second, &byte, 1, &n) == NX_READY && n == 1 && byte == 'y');
        }
        client.release(second);
    }
}

auto main() -> int {
    reused(80, false, false, true);
    reused(5000, false, false, true);
    reused(80, true, false, true);
    reused(80, false, true, true);
    reused(80, false, false, false);
    std::println("AnyTLS watchdog honors open deadlines, 3s cap, version and peer progress before and after commit");
}
