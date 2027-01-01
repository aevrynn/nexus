import std;
import relay.module_loader;
import relay.plugin_keys;
import plugin.snell.crypto;
import plugin.snell.config;
import plugin.snell.record;
import plugin.snell.wire;
#include "snell_records.hpp"

namespace {
    using namespace snell_test;

    auto policy(std::string_view mode) -> void {
        Credentials creds;
        auto group = resources();
        auto server = creds.prepare(true, mode, group.get());
        auto outbound = creds.prepare(false, mode, nullptr, true);
        auto single = creds.prepare(false, mode);
        Peer listener(server), pooled(outbound, target()), once(single, target());
        check(pooled.policy.idle_limit == 10 && pooled.policy.idle_ms == 180000 &&
              pooled.policy.io_timeout_ms == 300000, "outbound idle budget, lifetime and default deadline");
        check(!listener.policy.idle_limit && listener.policy.idle_ms == 300000, "inbound waits for next request");
        check(!once.policy.idle_limit && !once.policy.idle_ms, "outbound cache disabled by default");
        auto request = once.start();
        View input = request;
        check(once.step() == NX_READY && listener.consume(input) == NX_READY, "one-shot connection");
        auto reply = listener.reply();
        reply.append_range(listener.encode({}, true));
        Bytes output;
        check(once.decode(reply, output) == NX_STREAM_EOF && output.empty(), "empty downstream");
        check(listener.decode(once.encode({}, true), output) == NX_STREAM_EOF && output.empty(), "empty upstream");
        check(!once.park() && listener.park(), "outbound controls retention");
        (void)pooled.start();
        check(pooled.step() == NX_READY, "start second connection");
        nx_io final{};
        check(pooled.api.decode(pooled.state.get(), &final, 1) < 0 && !pooled.park(),
              "physical EOF cannot complete a logical exchange");
    }

    auto replies(std::string_view mode) -> void {
        Credentials creds;
        auto cfg = creds.prepare(false, mode, nullptr, true);
        Source source(creds.psk, mode, true);
        for (auto body : {Bytes{0, 0xaa, 0xbb, 0xcc}, Bytes{0}, Bytes{2, 9, 1}, Bytes{1}, Bytes{}}) {
            Peer client(cfg, target());
            (void)client.start();
            check(client.step() == NX_READY, "wait for ACK");
            auto response = message(source, body);
            Bytes data;
            auto status = client.decode(response, data, 1, 2);
            if (!body.empty() && body[0] == 0) {
                check(status == NX_READY && std::ranges::equal(data, View(body).subspan(1)) &&
                      !client.pool.awaiting_ack(client.state.get()), "preserve ACK payload across short reads");
            } else check(status < 0 && data.empty() && !client.park(), "reject malformed, unexpected or missing ACK");
        }
    }

    auto pipelined(std::string_view mode, bool change_user) -> void {
        Credentials creds{.users = {{"alice", "key-a"}, {"bob", "key-b"}}};
        auto group = resources();
        auto cfg = creds.prepare(true, mode, group.get());
        Peer server(cfg);
        Source source(creds.psk, mode);
        snell::Writer writer(source.cfg);
        auto first = records(writer, raw_request(5, "key-a"));
        auto eof = records(writer, {});
        check(writer.resumable(), "logical EOF");
        writer.resume();
        auto second = raw_request(5, change_user ? "key-b" : "key-a", "another.example", 8443, "new");
        auto next = records(writer, second);
        View in = first;
        check(server.consume(in) == NX_READY && server.principal() == "alice", "authenticate first request");
        (void)server.reply();
        (void)server.encode({}, true);
        // Deliver all but one byte of the first EOF, then finish the EOF and
        // supply the entire second request in one read from the carrier.
        Bytes data;
        check(server.decode(View(eof).first(eof.size() - 1), data) == NX_READY &&
              data.empty() && !server.park(), "no parking on incomplete padded EOF");
        Bytes suffix{eof.back()};
        suffix.append_range(next);
        check(server.decode(suffix, data, suffix.size()) == NX_STREAM_EOF && server.park(),
              "retain bytes following a completed logical EOF");
        View empty;
        auto status = server.consume(empty);
        if (change_user) check(status < 0, "identity cannot change on reuse");
        else check(status == NX_READY && server.principal() == "alice" && server.destination.port == 8443 &&
                   server.data() == bytes("new"), "resume without another read or salt");
    }

    auto listener_lifetimes() -> void {
        static std::int64_t now = 0;
        auto keys = *relay::plugin::key_services();
        keys.monotonic_ns = [] { return now; };
        Credentials creds;
        auto shared = resources();
        auto make = [&](std::string_view mode, std::uint32_t seconds, std::uint32_t capacity) {
            return creds.prepare(true, mode, shared.get(), false, capacity, seconds, {}, &keys);
        };
        auto old = make("none", 10, 64);
        auto current = make("default", 10, 64);
        check(old && current, "two generations can share a credential");
        check(!make("default", 11, 64) && creds.field == "replay-window-seconds" && creds.reason == NX_OPTION_CONFLICT,
              "reject incompatible overlapping window");
        check(!make("unshaped", 10, 128) && creds.field == "replay-cache-capacity" && creds.reason == NX_OPTION_CONFLICT,
              "reject incompatible overlapping capacity");
        auto salt = snell::Salt{17, 18, 19};
        auto admission = [&](Owned const& cfg, std::string_view mode) {
            Source source(creds.psk, mode);
            source.salt(salt);
            auto packet = message(source, raw_request(5));
            View in = packet;
            Peer peer(cfg);
            return peer.consume(in);
        };
        check(admission(old, "none") == NX_READY && admission(current, "default") < 0,
              "same salt rejected across legacy and modern profiles");
        old.reset();
        current.reset();
        check(!make("none", 11, 64) && creds.reason == NX_OPTION_CONFLICT, "retain history after the last listener drained");
        now = 10'000'000'000;
        auto fresh = make("unshaped", 11, 128);
        check(fresh && admission(fresh, "unshaped") == NX_READY, "expired history permits policy change");
    }

    auto packet_views() -> void {
        auto body = sequence(65535 - 9);
        Bytes ip{127, 0, 0, 1};
        auto framed = packet(4, ip, 53, body);
        snell::Scratch storage;
        check(!snell::write_packet(framed, true, storage, snell::legacy_limit), "legacy packet limit");
        auto record = snell::write_packet(framed, true, storage, snell::packet_limit);
        check(record && record->size() == 65535, "maximum v6 IPv4 packet");
        auto parsed = snell::read_packet(*record, true);
        check(parsed && parsed->payload == record->data() + 9 && parsed->address == record->data() + 3 &&
              std::ranges::equal(View(parsed->payload, parsed->payload_size), body), "packet payload borrows record");
        body.push_back(1);
        auto large = packet(4, ip, 53, body);
        check(!snell::write_packet(large, true, storage, snell::packet_limit), "reject oversized packet");
        check(!snell::write_packet(packet(0, bytes("dns.example"), 53, {}), false, storage, snell::packet_limit),
              "a response requires a numeric address");

        Source raw("test-raw-mode", "unsafe-raw");
        snell::Reader reader(raw.cfg);
        std::array<Byte, 7> padded{4, 0, 0, 0, 8, 0, 0};
        View wire = padded;
        check(!reader.next(wire) && !reader.resumable(), "raw EOF cannot contain padding");
    }
}

auto main() -> int {
    for (auto mode : {"none", "default", "unshaped", "unsafe-raw"}) {
        policy(mode);
        replies(mode);
        pipelined(mode, true);
        pipelined(mode, false);
    }
    listener_lifetimes();
    packet_views();
    std::println("Snell cache policy, pipelined handshakes, identity binding and replay lifetime passed");
}
