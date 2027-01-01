import std;
import capy;
import corosio;
import relay.plugin;
import relay.module_loader;
import relay.plugin_keys;
import plugin.snell.crypto;
import plugin.snell.config;
import plugin.snell.record;
import plugin.snell.envelope;
#include "snell_records.hpp"

namespace {
    using namespace snell_test;
    using namespace std::chrono_literals;
    using Clock = std::chrono::steady_clock;

    auto golden_vectors() -> void {
        // Original Go sing-snell client and server captures. Only the time
        // and random fields are injected. All record bytes are generated.
        constexpr std::string_view go_client_hex =
            "16030100f9010000f503036b10a9b2b771fc8aea493397477a889fc97b5cf81d"
            "c17c3820f68e79f62bb5af20d2b5dd0206366fe68de5aa46752974aeaee3f42f"
            "b406f800e6c6b2f34a50071d0038c02cc030009fcca9cca8ccaac02bc02f009e"
            "c024c028006bc023c0270067c00ac0140039c009c0130033009d009c003d003c"
            "0035002f00ff010000740023001646495253545f544c535f4f4246535f504159"
            "4c4f414400000014001200000f63646e2e6578616d706c652e6e6574000b0004"
            "03010002000a000a0008001d001700190018000d0020001e0601060206030501"
            "0502050304010402040303010302030302010202020300160000001700001703"
            "03000d5345434f4e445f5245434f5244";
        constexpr std::string_view go_server_hex =
            "160301005b0200005703036b10a9b24ebc55815352426c3627acfbe99ef5890e"
            "f4ae4ded9f66b5a9d8af9220f328fb81c4a6072c537ff5b6c93324023424b143"
            "33df1f89cac42ecc03b4d9d1cca8000000ff0100010000170000000b00020100"
            "14030300010116030300155345525645525f544c535f4f4246535f5245504c59"
            "170303000b5345525645525f4d4f5245";
        static std::array<Byte, 60> random{};
        for (bool server : {false, true}) {
            auto capture = from_hex(server ? go_server_hex : go_client_hex);
            Source source("snell-envelope-test", "tls", server);
            source.cfg.host = "cdn.example.net";
            source.keys.wall_seconds = []() -> std::int64_t { return 0x6b10a9b2; };
            std::copy_n(capture.data() + 15, 28, random.begin());
            std::copy_n(capture.data() + 44, 32, random.begin() + 28);
            source.host.secure_random = [](Byte* out, std::size_t n) {
                if (n != random.size()) return -1;
                std::ranges::copy(random, out);
                return 0;
            };
            auto first = bytes(server ? "SERVER_TLS_OBFS_REPLY" : "FIRST_TLS_OBFS_PAYLOAD");
            auto second = bytes(server ? "SERVER_MORE" : "SECOND_RECORD");
            Bytes wire(capture.size());
            auto size = snell::wrap_first(source.cfg, first, wire);
            check(size && *size == (server ? 107u : 217u + source.cfg.host.size()) + first.size() &&
                  snell::get16(wire, server ? 105 : 140) == first.size(), "hello layout");
            auto tail = snell::wrap_application(second, std::span(wire).subspan(*size));
            check(tail && *size + *tail == capture.size() && wire == capture, "exact Go TLS envelope");
            check(!snell::wrap_first(source.cfg, first, std::span(wire).first(*size - 1)), "short hello buffer");
        }
    }

    auto round_trip(std::string_view mode) -> void {
        Credentials creds;
        auto group = resources();
        auto inbound = creds.prepare(true, mode, group.get());
        auto outbound = creds.prepare(false, mode, nullptr, true);
        Peer client(outbound, target()), server(inbound);
        for (bool first : {true, false}) {
            auto request = client.start();
            if (first && mode == "http")
                check(std::ranges::starts_with(request, bytes("GET /test HTTP/1.1\r\nHost: cdn.example.net\r\n")),
                      "configured HTTP URI and host");
            if (mode == "tls")
                check(request[0] == (first ? 0x16 : 0x17), "emit a single ClientHello per carrier");
            View wire = request;
            check(client.step() == NX_READY && server.consume(wire, 1) == NX_READY && wire.empty(),
                  "fragmented handshake");
            auto response = server.reply();
            auto payload = sequence(snell::legacy_limit * 3 + 145);
            auto upload = client.encode(payload);
            if (mode == "tls")
                check(upload.front() == 0x17 && snell::get16(upload, 3) == 16384 && upload[16389] == 0x17,
                      "split an oversized encrypted legacy record");
            upload.append_range(client.encode({}, true));
            Bytes received;
            check(server.decode(upload, received, 3, 37) == NX_STREAM_EOF && received == payload,
                  "fragmented request body");
            response.append_range(server.encode(received));
            response.append_range(server.encode({}, true));
            Bytes returned;
            check(client.decode(response, returned, 7, 5) == NX_STREAM_EOF && returned == payload,
                  "fragmented response body");
            check(client.park() && server.park(), "reuse obfuscated carrier");
        }
    }

    auto hello_with_data() -> void {
        Credentials creds;
        auto group = resources();
        auto cfg = creds.prepare(true, "tls", group.get());
        Source source(creds.psk, "tls");
        auto early = std::string(4096, 'z');
        auto record = message(source, raw_request(5, {}, "example.org", 443, early));
        Bytes wire(record.size() + 512);
        auto n = snell::wrap_first(source.cfg, record, wire);
        check(n && snell::get16(wire, 140) == 1024, "ticket limited to 1024 bytes");
        wire.resize(*n);
        auto start = 5u + snell::get16(wire, 3);
        check(wire[start] == 0x17, "send excess payload as application data");
        Peer server(cfg);
        View in = wire;
        check(server.consume(in) == NX_READY && in.empty() && server.data() == bytes(early),
              "restore ticket and application records before delivery");
    }

    auto malformed() -> void {
        Credentials creds;
        auto group = resources();
        auto cfg = creds.prepare(true, "tls", group.get());
        auto out = creds.prepare(false, "tls");
        Peer client(out, target());
        auto valid = client.start();
        auto sni = std::size_t{142} + snell::get16(valid, 140);
        auto reject = [&](View b, bool truncated = false) {
            Peer peer(cfg);
            auto result = peer.consume(b);
            check((truncated ? result == NX_READ : result < 0) && !peer.destination.length && peer.principal().empty(),
                  "do not release inner data before validation of the entire ClientHello");
        };
        for (auto size : {std::size_t{50}, sni, valid.size() - 4}) reject(View(valid).first(size), true);
        for (auto offset : std::array<std::size_t, 6>{0, 1, 4, 8, sni + 8, valid.size() - 1}) {
            auto corrupted = valid;
            corrupted[offset] ^= 1;
            reject(corrupted);
        }
        auto bad = valid;
        bad[140] = bad[141] = 0;
        reject(bad);
        bad = valid;
        bad[sni + 9] = 0;
        reject(bad);
        Peer server(cfg);
        View greeting = valid;
        check(server.consume(greeting) == NX_READY, "malformed hello never admitted the underlying salt");
        auto response = server.reply();
        for (auto offset : {0, 96, 105}) {
            Peer peer(out, target());
            (void)peer.start();
            check(peer.step() == NX_READY, "initialize client");
            auto corrupted = response;
            if (offset == 105) corrupted[105] = corrupted[106] = 0;
            else corrupted[offset] ^= 1;
            Bytes data;
            check(peer.decode(corrupted, data, 1) < 0 && data.empty(), "reject malformed ServerHello");
        }
        for (auto header : {Bytes{0x16, 3, 3, 0, 1}, Bytes{0x17, 3, 3, 0, 0}, Bytes{0x17, 3, 3, 0x40, 1}}) {
            Peer sender(out, target()), receiver(cfg);
            auto initial = sender.start();
            View in = initial;
            check(receiver.consume(in) == NX_READY, "establish before invalid application record");
            (void)receiver.reply();
            Bytes data;
            check(receiver.decode(header, data, 1) < 0 && data.empty(), "reject invalid TLS application record");
        }
    }

    struct FaultCarrier {
        using Deadline = relay::plugin::Deadline;
        bool delay = false, cancelled = false;
        int writes = 0;
        Deadline seen;
        auto read(std::span<Byte>, Deadline until) -> capy::task<std::expected<std::size_t, std::error_code>> {
            seen = until;
            co_return std::unexpected(std::make_error_code(std::errc::timed_out));
        }
        auto send(View, Deadline until) -> capy::task<bool> {
            seen = until;
            if (++writes == 1) co_return true;
            if (delay) (void)co_await corosio::delay(20ms);
            cancelled = true;
            co_return false;
        }
        auto close_output() -> capy::task<bool> { co_return false; }
        auto cancel() noexcept -> void { cancelled = true; }
    };

    auto carrier_faults(bool& done) -> capy::task<> {
        Credentials creds;
        auto config = creds.prepare(false, "tls", nullptr, true);
        check(bool(config), "prepare fault injection profile");
        auto& api = descriptor();
        relay::plugin::Profile profile(&api, config.release(), api.handshake_capacity, api.result_capacity);
        profile.pool = nx_protocol_stream_pool(&api);
        profile.transport = api.transport;
        profile.cache = profile.pool->policy(profile.configuration);
        auto payload = bytes("hello-world");
        for (bool timeout : {false, true}) {
            FaultCarrier raw{.delay = timeout};
            relay::plugin::Stream stream(profile, raw);
            auto end = Clock::now() + 1s;
            check(co_await stream.connect({corosio::ipv4_address::loopback(), 443}, {}, false, end, {}),
                  "TLS greeting delivered");
            auto limit = timeout ? Clock::now() + 10ms : end;
            check(!co_await stream.send(payload, limit) && raw.seen == limit && raw.cancelled &&
                  (!timeout || Clock::now() >= limit) && !stream.park(), "write failure and timeout invalidate reuse");
        }
        FaultCarrier raw;
        relay::plugin::Stream stream(profile, raw);
        auto end = Clock::now() + 1s;
        check(co_await stream.connect({corosio::ipv4_address::loopback(), 443}, {}, false, end, {}, nullptr, 100),
              "connect before ACK");
        auto read = co_await stream.read(payload, end, true);
        check(!read && read.error() == relay::plugin::read_timeout && raw.seen && *raw.seen < end &&
              !stream.park(), "apply ACK deadline when waiting for a peer");
        stream.cancel();
        check(raw.cancelled && !co_await stream.send(payload), "cancel prevents further output");
        done = true;
    }
}

auto main() -> int {
    golden_vectors();
    for (auto mode : {"none", "tls", "http"}) round_trip(mode);
    hello_with_data();
    malformed();
    auto ctx = corosio::make_io_context(false);
    bool done = false;
    capy::run_async(ctx.get_executor())(carrier_faults(done));
    (void)ctx.run_for(std::chrono::seconds(5));
    check(done, "carrier fault checks completed");
    std::println("Snell TLS and HTTP compatibility, fragmented records and carrier failures passed");
}
