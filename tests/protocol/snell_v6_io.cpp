import std;
import relay.module_loader;
import relay.plugin_keys;
import plugin.snell.crypto;
import plugin.snell.config;
import plugin.snell.record;
#include "snell_records.hpp"

namespace {
    using namespace snell_test;

    auto tcp(std::string_view mode) -> void {
        Credentials client{.user = "bob-secret-userkey"};
        Credentials listener{.users = {{"alice", "alice-key"}, {"bob", client.user}}};
        auto group = resources();
        auto inbound = listener.prepare(true, mode, group.get());
        auto outbound = client.prepare(false, mode, nullptr, true);
        Peer receiver(inbound), sender(outbound, target());
        for (auto size : {21789u, 204800u, 13u}) {
            sender.destination = target("echo.example", static_cast<std::uint16_t>(1024 + size % 1024));
            auto greeting = sender.start();
            check(sender.step() == NX_READY && sender.pool.awaiting_ack(sender.state.get()), "TCP may write before the reply");
            View request = greeting;
            check(receiver.consume(request) == NX_READY && request.empty() && receiver.principal() == "bob" &&
                  receiver.destination.network == NX_TCP && receiver.destination.port == sender.destination.port &&
                  receiver.data().empty(), "authenticated target and no stale early data");
            auto payload = sequence(size);
            auto upload = sender.encode(payload);
            upload.append_range(sender.encode({}, true));
            check(!sender.park(), "unacknowledged stream cannot park");
            auto download = receiver.reply();
            Bytes received;
            check(receiver.decode(upload, received, 251, 383) == NX_STREAM_EOF && received == payload,
                  "read fragmented upload to logical EOF");
            check(!receiver.park(), "incomplete response cannot park");
            download.append_range(receiver.encode(received));
            download.append_range(receiver.encode({}, true));
            Bytes echoed;
            check(sender.decode(download, echoed, 197, 271) == NX_STREAM_EOF && echoed == payload &&
                  !sender.pool.awaiting_ack(sender.state.get()), "reply, fragmented payload and logical EOF");
            check(receiver.park() && sender.park(), "resume both directions on the same connection");
        }

        auto hello = sender.start();
        View request = hello;
        check(sender.step() == NX_READY && receiver.consume(request) == NX_READY, "last request");
        Bytes data;
        auto error = receiver.reply(6);
        check(sender.decode(error, data, 1, 1) == NX_STREAM_REMOTE_ERROR && data.empty(), "route failure");
        Byte code = 0;
        auto message = sender.pool.remote_error(sender.state.get(), &code);
        check(code == 6 && std::string_view(message.data, message.size) == "dial failed" &&
              !receiver.park() && !sender.park(), "preserve failure code and message");
    }

    auto udp(std::string_view mode) -> void {
        Credentials client{.user = "udp-user"};
        Credentials listener{.users = {{"udp", client.user}}};
        auto group = resources();
        auto inbound = listener.prepare(true, mode, group.get());
        auto outbound = client.prepare(false, mode, nullptr, true);
        Peer sender(outbound, nx_destination{.network = NX_UDP}), receiver(inbound);
        auto hello = sender.start();
        View request = hello;
        check(receiver.consume(request) == NX_READY && request.empty() && receiver.principal() == "udp" &&
              receiver.destination.network == NX_UDP && receiver.data().empty(), "UDP association authentication");
        auto ack = receiver.reply();
        View reply = ack;
        check(sender.consume(reply) == NX_READY && reply.empty() && !sender.pool.awaiting_ack(sender.state.get()),
              "wait for UDP ACK during handshake");
        Bytes ipv4{1, 1, 1, 1}, resolver{8, 8, 8, 8};
        Bytes ipv6{0x20, 1, 0x48, 0x60, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x88, 0x88};
        auto exchange = [&](Byte family, View address, std::uint16_t port, View payload) {
            auto outgoing = packet(family, address, port, payload);
            Bytes incoming;
            check(receiver.decode(sender.encode(outgoing), incoming, 379, 273) == NX_READY && incoming == outgoing,
                  "fragmented UDP request retains address, port and payload");
            auto response = family == 6 ? packet(6, ipv6, port, payload) : packet(4, resolver, port, payload);
            Bytes returned;
            check(sender.decode(receiver.encode(response), returned, 181, 439) == NX_READY && returned == response,
                  "fragmented UDP response");
        };
        exchange(0, bytes("dns.example"), 53, bytes("query-domain"));
        exchange(4, ipv4, 53, sequence(24000));
        exchange(6, ipv6, 443, bytes("quic-v6"));
        exchange(6, ipv6, 65535, {});
        exchange(4, ipv4, 443, sequence(65535 - 9));
        check(!sender.park() && !receiver.park(), "UDP association never enters TCP pool");
        nx_io io{};
        check(sender.api.encode(sender.state.get(), &io, 1) < 0, "UDP cannot send a logical EOF");

        Source source(client.psk, mode);
        auto bad = message(source, raw_request(6, client.user, {}, 0, "trailing"));
        request = bad;
        Peer malformed(inbound);
        check(malformed.consume(request) < 0, "v6 packet greeting cannot carry trailing bytes");
    }

    auto ping_and_replay(std::string_view mode, std::uint32_t capacity) -> void {
        Credentials creds{.users = {{"alice", "alice-key"}, {"bob", "bob-key"}}};
        auto group = resources();
        auto cfg = creds.prepare(true, mode, group.get(), false, capacity);
        Source source(creds.psk, mode);
        auto accept = [&](View wire, int expected) {
            Peer peer(cfg);
            auto status = peer.consume(wire);
            if (expected < 0) {
                check(status < 0 && peer.principal().empty(), "reject unauthenticated, replayed or excess request");
                return;
            }
            check(status == expected && wire.empty() && peer.principal() == "bob", "authenticated request");
            if (status == NX_WRITE) {
                auto reply = peer.data();
                View pong = reply;
                snell::Reader reader(source.cfg);
                check(read_record(reader, pong) == Bytes{1} && pong.empty() && peer.step() == NX_FINISH,
                      "ping handled locally with one pong");
            } else check(peer.data() == bytes("hi"), "authenticated early TCP payload");
        };
        accept(message(source, raw_request(0)), -1);
        accept(message(source, raw_request(0, "wrong")), -1);
        auto ping = message(source, raw_request(0, "bob-key"));
        accept(ping, NX_WRITE);
        accept(ping, mode == "unsafe-raw" ? NX_WRITE : -1);
        auto count = capacity ? capacity : 300u;
        for (auto i = 1u; i < count; ++i) accept(message(source, raw_request(0, "bob-key")), NX_WRITE);
        if (capacity) accept(message(source, raw_request(0, "bob-key")), -1);

        // A full ping window leaves every tunnel slot available.
        auto tunnel = raw_request(5, "bob-key", "example.com", 443, "hi");
        for (auto i = 0u; i < (capacity ? capacity : 4u); ++i) accept(message(source, tunnel), NX_READY);
        if (capacity) accept(message(source, tunnel), -1);
    }

    auto rejected_credentials(std::string_view mode) -> void {
        Credentials creds{.users = {{"bob", "right-key"}}};
        auto group = resources();
        auto cfg = creds.prepare(true, mode, group.get());
        Source source(creds.psk, mode);
        source.salt(snell::Salt{1, 2, 3});
        auto rejected = message(source, raw_request(5, "wrong-key"));
        auto accepted = message(source, raw_request(5, "right-key"));
        Peer bad(cfg), good(cfg), duplicate(cfg);
        View v = rejected;
        check(bad.consume(v) < 0, "bad key");
        v = accepted;
        check(good.consume(v) == NX_READY && good.principal() == "bob", "failed authentication did not consume salt");
        v = accepted;
        check(duplicate.consume(v) < 0, "published salt cannot be replayed");
    }

    auto long_request() -> void {
        auto key = std::string(255, 'k');
        auto host = std::string(255, 'h');
        Credentials creds{.users = {{"big", key}}};
        auto group = resources();
        auto cfg = creds.prepare(true, "default", group.get());
        Source source(creds.psk, "default");
        snell::Writer writer(source.cfg);
        auto request = raw_request(5, key, host, 65535, "early!");
        auto split = View(request);
        auto wire = records(writer, split.first(2));
        wire.append_range(records(writer, split.subspan(2, 300)));
        wire.append_range(records(writer, split.subspan(302)));
        View input = wire;
        Peer receiver(cfg);
        check(receiver.consume(input) == NX_READY && receiver.principal() == "big" &&
              receiver.destination.length == 255 && receiver.destination.port == 65535 &&
              std::ranges::equal(receiver.destination.host, bytes(host)), "maximum-sized fragmented header");
        auto early = receiver.data();
        (void)receiver.reply();
        check(receiver.decode(input, early) == NX_READY && early == bytes("early!"), "deliver early bytes exactly once");
    }
}

auto main() -> int {
    for (auto mode : {"default", "unshaped", "unsafe-raw"}) {
        tcp(mode);
        udp(mode);
        ping_and_replay(mode, 0);
    }
    for (auto mode : {"none", "default", "unshaped"}) {
        ping_and_replay(mode, 16);
        rejected_credentials(mode);
    }
    long_request();
    std::println("Snell fragmented streams, UDP, authentication, replay and reuse passed");
}
