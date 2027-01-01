#include "../include/nexus/protocol_keyed.h"
#include "../include/nexus/protocol_multiplex.h"
import std;
import capy;
import corosio;
import net.socket_stream;
import relay.module_loader;
import relay.plugin;
#include "support/anytls_fixture.hpp"

namespace {
    namespace io = corosio;
    using namespace anytls_test;
    using namespace std::chrono_literals;
    using Clock = std::chrono::steady_clock;
    using Lower = net::SocketByteStream<io::local_stream_socket>;

    auto deadlines_and_leases() -> void {
        Endpoint client(NX_OUTBOUND), server(NX_INBOUND);
        auto auth = client.take();
        server.receive(auth);
        auto id = client.open();
        auto first = client.drain();
        server.receive(first);
        Id stream = 0, ticket = 0;
        require(api().accept(server.get(), &stream) == NX_READY && stream == id);
        nx_destination dest{};
        require(api().target(server.get(), id, &dest) == NX_READY && dest.port == target.port);
        auto reply = server.take();
        client.receive(reply);
        require(!server.poll().length && server.limits.write_timeout_ms == 5000);

        // A busy physical writer retains its lease while another command
        // enters the queue. Waiting does not consume the control write budget.
        std::array<Byte, 4> data{1, 2, 3, 4};
        auto data_ticket = server.write(id, data);
        auto held = server.poll();
        require(held.flags & NX_MULTIPLEX_DATA);
        auto ping = frame(8, 7);
        server.receive(ping);
        std::size_t used = 0;
        require(api().write(server.get(), id, data.data(), data.size(), &used, &ticket) == NX_WAIT && !used);
        auto waiting = server.poll();
        require(waiting.wire == held.wire && waiting.length == held.length && waiting.committed < data_ticket);
        require(std::ranges::equal(std::span(waiting.wire, waiting.length), frame(2, 1, data)));
        require(api().commit(server.get()) == NX_READY);
        auto pending = server.poll();
        require(pending.committed == data_ticket && !(pending.flags & NX_MULTIPLEX_DATA));
        require(server.take() == frame(9, 7));
        require(!server.poll().length);

        // Cancel one stream between submission and completion. Neither
        // cancellation nor release invalidates the borrowed physical write.
        auto delayed = server.write(id, data);
        auto before = server.poll();
        api().cancel(server.get(), id);
        server.release(id);
        auto after = server.poll();
        require(before.wire == after.wire && after.committed < delayed);
        require(server.take() == frame(2, 1, data) && server.poll().committed == delayed);
        require(server.take() == frame(3, 1) && !server.poll().length);
        client.release(id);

        // The original connection remains available for the next stream
        // after the queued FIN has completed.
        auto again = client.open();
        require(again == 2);
        (void)client.drain();
        client.release(again);
    }

    struct Link {
        Endpoint& from;
        Endpoint& to;
        Lower& output;
        Lower& input;
        std::size_t chunk;

        auto flush(this Link& self) -> capy::task<> {
            std::array<Byte, 4096> buffer;
            auto deadline = Clock::now() + 2s;
            while (true) {
                auto state = self.from.poll();
                if (!state.length) co_return;
                auto pending = std::span(state.wire, state.length);
                while (!pending.empty()) {
                    auto part = pending.first(std::min(pending.size(), self.chunk));
                    require(co_await self.output.send(part, deadline));
                    auto left = part.size();
                    while (left) {
                        auto n = co_await self.input.read(std::span(buffer).first(left), deadline);
                        require(n && *n && *n <= left);
                        self.to.receive(std::span(buffer).first(*n));
                        left -= *n;
                    }
                    pending = pending.subspan(part.size());
                }
                require(api().commit(self.from.get()) == NX_READY);
            }
        }
    };

    auto read_exact(Endpoint& peer, Id stream, std::span<Byte> out) -> void {
        while (!out.empty()) {
            auto part = out.first(std::min<std::size_t>(out.size(), 1009));
            std::size_t n = 0;
            require(api().read(peer.get(), stream, part.data(), part.size(), &n) == NX_READY && n && n <= part.size());
            out = out.subspan(n);
        }
    }

    auto duplex(Lower& a, Lower& b, bool& complete) -> capy::task<> {
        Endpoint client(NX_OUTBOUND), server(NX_INBOUND);
        Link sending{client, server, a, b, 1}, receiving{server, client, b, a, 13};
        co_await sending.flush();
        require(server.poll().principal == 0 && (client.poll().flags & NX_MULTIPLEX_AVAILABLE));

        // A negotiated padding plan belongs to the worker. The next
        // connection advertises its fingerprint and uses it for auth.
        auto padding = frame(6, 0, "stop=4\n0=17-17\n1=8-8,128-128\n2=9-9,500-500");
        client.receive(padding);
        client.restart();
        server.restart();
        require(client.poll().length == 51);
        co_await sending.flush();
        require(server.poll().principal == 0);
        for (std::uint32_t round = 1; round <= 5; ++round) {
            auto id = client.open();
            require(id == round);
            if (round == 1) require(client.poll().length == 8);
            co_await sending.flush();
            auto flags = server.poll().flags;
            require(flags & NX_MULTIPLEX_ACCEPT);
            Id accepted = 0, ticket = 0;
            require(api().accept(server.get(), &accepted) == NX_READY && id == accepted);
            nx_destination dest{};
            require(api().target(server.get(), id, &dest) == NX_READY);
            require(dest.network == NX_TCP && dest.port == target.port && dest.family == 4 && dest.length == 4 &&
                    std::ranges::equal(std::span(dest.host).first(4), std::span(target.host).first(4)));
            if (round == 1) {
                // A fingerprint mismatch asks the client to switch back to
                // the server's default scheme before its next connection.
                auto update = server.poll();
                require(update.length && update.wire[0] == 6);
            }
            if (round != 3 && round != 4)
                require(api().result(server.get(), id, round != 2, &ticket) == NX_READY && ticket);
            co_await receiving.flush();
            sending.chunk = 4096;
            receiving.chunk = 2047;
            std::size_t count = 0;
            std::array<Byte, 4096> request{}, response{};
            if (round == 2) {
                require(api().read(client.get(), id, response.data(), response.size(), &count) < 0);
                require(api().closed(client.get(), id));
            } else if (round == 4) {
                api().cancel(client.get(), id);
                co_await sending.flush();
                require(api().read(server.get(), id, response.data(), response.size(), &count) == NX_READY && !count);
            } else {
                for (unsigned i = 0; i < 32; ++i) {
                    std::ranges::fill(request, static_cast<Byte>(i));
                    auto written = client.write(id, request);
                    co_await sending.flush();
                    require(client.poll().committed == written);
                    read_exact(server, id, response);
                    require(request == response);
                    if (round == 3 && !i)
                        require(api().result(server.get(), id, 1, &ticket) == NX_READY && ticket);
                    co_await receiving.flush();
                    auto reply = server.write(id, response);
                    co_await receiving.flush();
                    require(server.poll().committed == reply);
                    read_exact(client, id, response);
                    require(response == request);
                }
                auto fin = server.finish(id);
                co_await receiving.flush();
                require(server.poll().committed == fin);
                require(api().read(client.get(), id, response.data(), response.size(), &count) == NX_READY && !count);
                require(!client.finish(id));
            }
            client.release(id);
            server.release(id);
            require(client.poll().flags & NX_MULTIPLEX_AVAILABLE);
            require(server.poll().flags & NX_MULTIPLEX_READY);
        }
        // A deadline failure leaves the outstanding ticket uncommitted.
        // Keep the range alive until the socket has returned, then drop
        // the connection without replaying any of its bytes.
        auto id = client.open();
        auto before = client.poll();
        require(before.length && !(before.flags & NX_MULTIPLEX_DATA));
        auto sent = co_await a.send({before.wire, before.length}, Clock::now() - 1ms);
        require(!sent);
        auto failed = client.poll();
        require(failed.wire == before.wire && failed.committed == before.committed);
        api().cancel(client.get(), id);
        client.release(id);
        client.restart();
        auto fresh = client.poll();
        require(fresh.length == 64 && fresh.committed == 0 && !(fresh.flags & NX_MULTIPLEX_READY));
        complete = true;
    }

    auto uot_and_long_targets() -> void {
        Endpoint client(NX_OUTBOUND), server(NX_INBOUND);
        auto auth = client.take();
        server.receive(auth);
        nx_destination domain{.network = NX_TCP, .length = 255, .port = 80};
        std::ranges::fill(domain.host, 'n');
        nx_destination ipv6{.network = NX_TCP, .family = 6, .length = 16, .port = 443};
        ipv6.host[15] = 1;
        for (auto const& target : {domain, ipv6, nx_destination{.network = NX_UDP}}) {
            auto id = client.open(target);
            auto wire = client.drain();
            // The request may span PUSH frames. Supply each address byte
            // independently to the stream parser before application data.
            auto raw = std::span(wire);
            if (id == 1) {
                require(raw.size() >= 63);
                server.receive(raw.first(63));
                raw = raw.subspan(63);
            }
            require(raw.size() >= 7 && raw.front() == 1);
            server.receive(raw.first(7));
            raw = raw.subspan(7);
            // Reused streams split SYN and destination into independent
            // carrier writes. Ignore legal waste frames between them.
            while (raw.size() >= 7 && raw.front() == 0) {
                auto skip = std::size_t{7} + (raw[5] << 8) + raw[6];
                require(skip <= raw.size());
                raw = raw.subspan(skip);
            }
            require(raw.size() >= 7 && raw.front() == 2);
            auto length = (std::size_t{raw[5]} << 8) + raw[6];
            require(length && raw.size() >= 7 + length);
            raw = raw.subspan(7, length);
            Id accepted = 0;
            require(api().accept(server.get(), &accepted) == NX_READY && accepted == id);
            nx_destination result{};
            for (std::size_t i = 0; i < length; ++i) {
                auto part = frame(2, static_cast<std::uint32_t>(id), raw.subspan(i, 1));
                server.receive(part);
                result = {};
                require(api().target(server.get(), id, &result) == (i + 1 == length ? NX_READY : NX_WAIT));
            }
            require(result.network == target.network);
            if (target.network == NX_UDP) {
                require(result.port == 443 && !result.family &&
                        std::string_view(reinterpret_cast<char const*>(result.host), result.length) ==
                            "sp.v2.udp-over-tcp.arpa");
            } else {
                require(result.family == target.family && result.port == target.port && result.length == target.length);
                require(std::ranges::equal(std::span(result.host).first(result.length),
                                           std::span(target.host).first(target.length)));
            }
            client.release(id);
            server.release(id);
        }
    }
}

auto main() -> int {
    deadlines_and_leases();
    uot_and_long_targets();
    for (bool uring : {false, true}) {
        if (uring && !corosio::has_uring) continue;
        auto context = corosio::make_io_context(uring);
        corosio::local_stream_socket a(context), b(context);
        if (corosio::connect_pair(a, b)) return 1;
        Lower first(a), second(b);
        bool done = false, failed = false;
        capy::run_async(context.get_executor(), [] {}, [&](std::exception_ptr) noexcept {
            failed = true;
            first.cancel();
            second.cancel();
        })(duplex(first, second, done));
        context.run_for(std::chrono::seconds(10));
        if (!context.stopped()) {
            first.cancel();
            second.cancel();
            context.restart();
            context.run_for(std::chrono::seconds(1));
        }
        if (failed || !done || !context.stopped()) return 2;
    }
    std::println("AnyTLS duplex socket I/O, queued controls, stable wire leases, UoT, delayed ACK and FIN passed");
}
