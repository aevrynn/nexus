#include "../include/nexus/protocol_secure_stream.h"
#include "../include/nexus/protocol_keyed.h"
import std;
import config;
import relay.plugin;
import relay.plugin_options;
import relay.module_loader;
import plugin.shadowtls.records;
import plugin.shadowtls.hello;
import plugin.shadowtls.config;
#include "support/shadowtls_fixture.hpp"

using namespace shadowtls_test;

namespace {
    using State = std::unique_ptr<void, void (*)(void*)>;

    auto blocked4(std::array<std::uint8_t, 4> bytes) -> bool {
        nx_ip_address address{.family = 4};
        std::ranges::copy(bytes, address.bytes);
        return !st::public_address(address);
    }

    auto blocked6(std::array<std::uint8_t, 16> bytes) -> bool {
        nx_ip_address address{.family = 6};
        std::ranges::copy(bytes, address.bytes);
        return !st::public_address(address);
    }

    auto hello(st::Input input) -> std::optional<st::ServerHello> {
        st::Records reader;
        auto record = reader.take(input);
        if (!record || record->size() < st::header + 4 || record->front() != st::handshake) return {};
        auto payload = record->subspan(st::header);
        auto size = 4 + st::u24(payload.subspan(1));
        if (size > payload.size()) return {};
        auto result = st::parse_server(payload.first(size));
        if (!result) return {};
        return *result;
    }
    auto tls13(st::Input input) -> bool {
        auto result = hello(input);
        return result && result->tls13;
    }
    auto extract(st::Input input) -> std::optional<st::Random> {
        auto result = hello(input);
        if (!result || result->retry) return {};
        return result->random;
    }

    struct TempFiles {
        std::filesystem::path dir = std::filesystem::temp_directory_path() /
            std::format("nexus-stls-v3-{}", std::chrono::steady_clock::now().time_since_epoch().count());
        std::string first = (dir / "first").string();
        std::string second = (dir / "second").string();
        explicit TempFiles(std::string_view password) {
            std::filesystem::create_directories(dir);
            std::ofstream(first) << "wrong-user\n";
            std::ofstream(second) << password << '\n';
        }
        ~TempFiles() { std::error_code error; std::filesystem::remove_all(dir, error); }
    };
}

auto main() -> int {
    constexpr std::string_view pass = "shadowtls-v3-secret";
    TempFiles files(pass);
    auto descriptor = relay::module_descriptor("shadowtls", NX_INBOUND | NX_OUTBOUND);
    if (!descriptor) {
        std::println("ShadowTLS descriptor failed with {}", descriptor.error());
        return 90;
    }
    auto const& api = **descriptor;
    auto* exchange = nx_protocol_exchange(&api);
    if (!nx_exchange_valid(exchange, NX_INBOUND) || !nx_exchange_valid(exchange, NX_OUTBOUND) ||
        !nx_stream_valid(api.stream) || !api.stream->encode_block || !nx_stream_has_encode_into(api.stream) ||
        !api.decode || !api.principal) return 91;
    relay::plugin::ListenerResources listeners;
    auto listener = [&](std::string_view wildcard, std::uint16_t port) {
        auto opts = std::format(R"(handshake host="default.test" port={}
target host="target.test" port=1234
handshake-for-server-name {{
    server "API.Example.COM" host="127.0.0.1" port=9444
    "cdn.example.com" "127.0.0.1:9445"
}}
wildcard-sni "{}"
authentication {{
    user "wrong" password-file="{}"
    user "alice" password-file="{}"
}}
)", port, wildcard, files.first, files.second);
        return relay::plugin::load(plugin_spec(opts), true, false, false, nullptr, &listeners);
    };
    auto authed = listener("authed", 443);
    auto all = listener("all", 8443);
    if (!authed || !all) {
        std::println("ShadowTLS listener failed with {}", !authed ? authed.error() : all.error());
        return 64;
    }
    if (!(*authed)->resource || (*authed)->resource != (*all)->resource) return 64;
    auto accept = [&](relay::plugin::Handle const& profile, st::Input wire, nx_exchange_plan& plan, int expected) {
        State session{api.open(profile->configuration), api.close};
        if (!session || exchange->probe(session.get(), wire.data(), wire.size(), &plan) != expected)
            return State{nullptr, api.close};
        return session;
    };
    std::array<std::uint8_t, 28> random28;
    std::iota(random28.begin(), random28.end(), 1);
    auto ch = make_client_hello(pass, random28);
    nx_exchange_plan plan{};
    auto server = accept(*authed, ch, plan, NX_EXCHANGE_HANDOFF);
    if (!server || plan.prefix != ch.size() || plan.target.port != 1234) return 1;
    std::size_t length = 0;
    auto* name = api.principal(server.get(), &length);
    if (!name || std::string_view(name, length) != "alice") return 67;
    auto tampered = ch;
    tampered.back() ^= 0xff;
    if (!accept(*authed, tampered, plan, NX_EXCHANGE_RELAY)) return 2;
    {
        st::Records reader;
        st::Input bytes = ch;
        auto direct = reader.take(bytes);
        if (!direct || direct->data() != ch.data() || !bytes.empty()) return 60;
        auto head = st::Input(ch).first(4);
        auto first = reader.take(head);
        if (!first || !first->empty() || !reader.pending()) return 61;
        auto tail = st::Input(ch).subspan(4);
        auto last = reader.take(tail);
        if (!last || !std::ranges::equal(*last, ch) || reader.pending()) return 62;
    }
    relay::plugin::Options options;
    if (!options.assign(outbound(files.second))) return 68;
    State client_config{exchange->prepare(relay::plugin::host_services(), NX_OUTBOUND, options.get(), nullptr),
                        api.release};
    if (!client_config) return 69;
    auto client = State{api.open(client_config.get()), api.close};
    if (!client) return 70;
    for (std::size_t split : {0u, 1u, 3u, 4u, 24u, 39u, 67u, 69u}) {
        auto body = st::Input(ch).subspan(st::header);
        st::Buffer wire;
        if (split) wire = wrap(body.first(split));
        auto first = wire.size();
        wire.append_range(wrap(body.subspan(split)));
        st::Random session_id;
        nx_exchange_frame stamped{};
        if (exchange->client_hello(client.get(), wire.data(), wire.size(), session_id.data(), &stamped) ||
            stamped.data != wire.data() || stamped.size != wire.size()) return 56;
        st::ClientHello parser;
        State incoming{api.open((*authed)->configuration), api.close};
        if (!incoming) return 71;
        if (first) {
            auto partial = parser.probe(st::Input(wire).first(first));
            if (!partial || *partial || exchange->probe(incoming.get(), wire.data(), first, &plan) != NX_READ_PREFIX)
                return 57;
        }
        auto assembled = parser.probe(wire);
        if (!assembled || !*assembled || !std::ranges::equal((**assembled).subspan(39, 32), session_id)) return 58;
        if (exchange->probe(incoming.get(), wire.data(), wire.size(), &plan) != NX_EXCHANGE_HANDOFF ||
            plan.prefix != wire.size()) return 59;
    }

    st::Random server_random;
    std::iota(server_random.begin(), server_random.end(), 0xa0);
    auto sh13 = make_server_hello(server_random, true);
    auto sh12 = make_server_hello(server_random, false);
    if (!tls13(sh13) || tls13(sh12)) return 3;
    if (extract(sh13) != server_random) return 4;
    auto transfer = [&](State const& state, unsigned sender, st::Input data, nx_exchange_frame& frame) {
        std::size_t used = 0;
        auto rc = exchange->transfer(state.get(), sender, data.data(), data.size(), &used, &frame);
        return used == data.size() ? rc : -1;
    };
    nx_exchange_frame frame{}, masked{};
    if (transfer(server, NX_EXCHANGE_SERVER, sh13, frame) ||
        transfer(client, NX_EXCHANGE_SERVER, sh13, frame)) return 5;
    st::Buffer real_server{st::application, 3, 3, 0, 5, 10, 20, 30, 40, 50};
    if (transfer(server, NX_EXCHANGE_SERVER, real_server, masked) ||
        masked.size != real_server.size() + st::tag_size) return 6;
    if (transfer(client, NX_EXCHANGE_SERVER, {masked.data, masked.size}, frame) ||
        !std::ranges::equal(st::Input(frame.data, frame.size), real_server)) return 7;
    auto previous = masked.data;
    if (transfer(server, NX_EXCHANGE_SERVER, real_server, masked) || masked.data != previous) return 9;
    if (transfer(server, NX_EXCHANGE_SERVER, {}, frame) != NX_WAIT) return 78;
    if (exchange->verified(client.get(), masked.data, masked.size)) return 8;
    std::array<st::Byte, 257> decoded;
    nx_io io{.output = decoded.data(), .capacity = decoded.size()};
    if (api.decode(client.get(), &io, 0) || io.produced) return 10;
    st::Buffer real_client{st::application, 3, 3, 0, 8, 1, 2, 3, 4, 5, 6, 7, 8};
    if (transfer(server, NX_EXCHANGE_CLIENT, real_client, frame) ||
        !std::ranges::equal(st::Input(frame.data, frame.size), real_client)) return 11;

    auto encode = [&](State const& state, st::Input data) {
        st::Buffer wire;
        do {
            auto chunk = data.first(std::min(data.size(), st::plaintext_limit));
            auto offset = wire.size();
            auto capacity = api.stream->headroom + chunk.size() + api.stream->tailroom;
            wire.resize(offset + capacity);
            std::size_t written = 0;
            if (api.stream->encode_into(state.get(), chunk.data(), chunk.size(), wire.data() + offset,
                                        capacity, &written, chunk.empty()) || written > capacity) return st::Buffer{};
            wire.resize(offset + written);
            data = data.subspan(chunk.size());
        } while (!data.empty());
        return wire;
    };
    st::Buffer request(20000);
    for (std::size_t i = 0; i < request.size(); ++i) request[i] = static_cast<st::Byte>(i * 7 + 3);
    auto wire = encode(client, request);
    if (wire.size() != request.size() + 2 * st::overhead) return 12;
    st::Records reader;
    unsigned records = 0;
    for (auto input = st::Input(wire); !input.empty();) {
        auto piece = input.first(std::min<std::size_t>(7, input.size()));
        auto length = piece.size();
        auto record = reader.take(piece);
        if (!record) return 13;
        if (!record->empty()) ++records;
        input = input.subspan(length - piece.size());
    }
    if (records != 2 || reader.pending()) return 72;
    auto invalid = st::Buffer(wire.begin(), wire.begin() + st::overhead + st::plaintext_limit);
    invalid[5] ^= 1;
    if (transfer(server, NX_EXCHANGE_CLIENT, invalid, frame)) return 73;
    if (transfer(server, NX_EXCHANGE_CLIENT, wire, frame) != NX_FINISH) return 14;
    st::Buffer delivered;
    for (;;) {
        io = {.output = decoded.data(), .capacity = decoded.size()};
        auto rc = api.decode(server.get(), &io, 0);
        if (io.consumed || !io.produced || io.produced > decoded.size()) return 15;
        delivered.append_range(std::span(decoded).first(io.produced));
        if (rc == NX_READY) break;
        if (rc != NX_MORE || delivered.size() > request.size()) return 74;
    }
    if (delivered != request) return 16;
    auto closed = encode(client, {});
    if (closed.size() != st::alert_size || closed[0] != st::alert || !encode(client, {}).empty()) return 21;
    io = {closed.data(), closed.size(), 0, decoded.data(), decoded.size(), 0};
    if (api.decode(server.get(), &io, 0) != NX_STREAM_EOF || io.produced || io.consumed != closed.size()) return 75;
    st::Buffer response{0x48, 0x54, 0x54, 0x50, 0x2f, 0x31};
    st::Buffer reply(api.stream->headroom + response.size() + api.stream->tailroom);
    nx_buffer block{reply.data(), reply.size(), api.stream->headroom, response.size()};
    std::ranges::copy(response, nx_buffer_data(&block));
    if (api.stream->encode_block(server.get(), &block, 0) || !nx_buffer_valid(&block) ||
        block.base != reply.data() || block.offset || block.length != response.size() + st::overhead ||
        !std::ranges::equal(st::Input(reply).subspan(st::overhead, response.size()), response)) return 17;
    reply.resize(block.length);
    for (std::size_t index = 0; index < reply.size(); ++index) {
        io = {reply.data() + index, 1, 0, decoded.data(), decoded.size(), 0};
        if (api.decode(client.get(), &io, 0) || io.consumed != 1 || io.produced > decoded.size()) return 18;
        auto last = index + 1 == reply.size();
        if (last ? !std::ranges::equal(std::span(decoded).first(io.produced), response) : io.produced != 0)
            return 19;
    }
    auto bad = encode(server, response);
    if (bad.empty()) return 76;
    {
        // The stream can wait for a split record, but EOF during its declared
        // body must fail even after a successful handoff.
        State truncated_client{api.open(client_config.get()), api.close};
        auto hello = ch;
        st::Random id;
        if (!truncated_client || exchange->client_hello(truncated_client.get(), hello.data(), hello.size(),
                                                        id.data(), &frame) ||
            transfer(truncated_client, NX_EXCHANGE_SERVER, sh13, frame) ||
            exchange->verified(truncated_client.get(), nullptr, 0)) return 79;
        auto short_body = bad;
        ++short_body[4];
        io = {short_body.data(), short_body.size(), 0, decoded.data(), decoded.size(), 0};
        if (api.decode(truncated_client.get(), &io, 0) || io.consumed != short_body.size() || io.produced)
            return 80;
        io = {.output = decoded.data(), .capacity = decoded.size()};
        if (api.decode(truncated_client.get(), &io, 1) >= 0 || io.produced) return 81;
    }
    bad.back() ^= 1;
    io = {bad.data(), bad.size(), 0, decoded.data(), decoded.size(), 0};
    if (api.decode(client.get(), &io, 0) >= 0) return 20;

    if (!st::server_name(st::Input(ch).subspan(st::header)).empty()) return 22;
    auto ch_sni = make_client_hello(pass, random28, "API.Example.COM");
    if (st::lower_name(st::server_name(st::Input(ch_sni).subspan(st::header))) != "api.example.com") return 23;
    auto truncated = ch_sni;
    truncated.pop_back();
    if (!accept(*authed, truncated, plan, NX_READ_PREFIX)) return 24;
    if (!st::public_name("www.example.com") || !st::public_name("sub-1.cdn.example.org")) return 25;
    for (std::string_view bad_host : {
        "", "localhost", "foo.localhost", "printer.local", "box.localdomain", "meta.internal",
        "gw.home.arpa", "1.0.0.127.in-addr.arpa", "127.0.0.1", "169.254.169.254", "10.0.0.1",
        "0177.0.0.1", "::1", "[::1]", ".example.com", "example.com.", "a..b.com", "-a.com", "a-.com",
        "bad_host.com", "singlelabel"
    }) if (st::public_name(bad_host)) return 26;
    auto selected = [&](std::string_view host, std::uint16_t port, bool wildcard) {
        return std::string_view(plan.backend.host, plan.backend.length) == host &&
               plan.backend.port == port && plan.dial_timeout_ms == (wildcard ? 5000u : 0u);
    };
    if (!accept(*authed, make_client_hello("invalid", random28, "API.Example.COM"), plan, NX_EXCHANGE_RELAY) ||
        !selected("127.0.0.1", 9444, false)) return 27;
    if (!accept(*authed, make_client_hello(pass, random28, "cdn.example.com"), plan, NX_EXCHANGE_HANDOFF) ||
        !selected("127.0.0.1", 9445, false)) return 82;
    auto good = make_client_hello(pass, random28, "other.example.com");
    auto dynamic = accept(*authed, good, plan, NX_EXCHANGE_HANDOFF);
    if (!dynamic || !selected("other.example.com", 443, true)) return 28;
    nx_ip_address private_ip{4, {10,0,0,1}}, public_ip{4, {1,1,1,1}};
    if (exchange->allow(dynamic.get(), &private_ip) || !exchange->allow(dynamic.get(), &public_ip)) return 77;
    if (!accept(*authed, make_client_hello("invalid", random28, "other.example.com"), plan, NX_EXCHANGE_RELAY) ||
        !selected("default.test", 443, false)) return 29;
    // A replacement listener keeps the identity's replay history.
    if (!accept(*all, good, plan, NX_EXCHANGE_RELAY) || !selected("other.example.com", 8443, true)) return 30;
    if (!accept(*all, make_client_hello(pass, random28, "169.254.169.254"), plan, NX_EXCHANGE_HANDOFF) ||
        !selected("default.test", 8443, false)) return 31;
    if (!accept(*all, make_client_hello(pass, random28, "redis.local"), plan, NX_EXCHANGE_HANDOFF) ||
        !selected("default.test", 8443, false)) return 32;
    // 6. IP-level SSRF checks (IPv4 + IPv6 incl. fec0::/10 site-local & 64:ff9b::/96 NAT64 embedded private IPv4).
    if (!blocked4({127, 0, 0, 1}) || !blocked4({169, 254, 169, 254}) ||
        !blocked4({10, 0, 0, 1}) || !blocked4({100, 64, 0, 1}) ||
        blocked4({1, 1, 1, 1}) || blocked4({93, 184, 216, 34}))
        return 33;
    if (!blocked6({0,0,0,0, 0,0,0,0, 0,0,0,0, 0,0,0,0}) ||       // ::
        !blocked6({0,0,0,0, 0,0,0,0, 0,0,0,0, 0,0,0,1}) ||       // ::1
        !blocked6({0xfe,0x80,0,0, 0,0,0,0, 0,0,0,0, 0,0,0,1}) || // fe80::1
        !blocked6({0xfe,0xc0,0,0, 0,0,0,0, 0,0,0,0, 0,0,0,1}) || // fec0::1 (site-local)
        !blocked6({0xfe,0xff,0,0, 0,0,0,0, 0,0,0,0, 0,0,0,1}) || // fec0::/10 upper bound
        !blocked6({0xfd,0,0,0, 0,0,0,0, 0,0,0,0, 0,0,0,1}) ||    // fc00::/7 ULA
        !blocked6({0,0,0,0, 0,0,0,0, 0,0,0xff,0xff, 127,0,0,1}) ||          // ::ffff:127.0.0.1
        !blocked6({0,0x64,0xff,0x9b, 0,0,0,0, 0,0,0,0, 127,0,0,1}) ||       // 64:ff9b::127.0.0.1
        !blocked6({0,0x64,0xff,0x9b, 0,0,0,0, 0,0,0,0, 169,254,169,254}) || // 64:ff9b::169.254.169.254
        !blocked6({0,0x64,0xff,0x9b, 0,0,0,0, 0,0,0,0, 10,0,0,1}) ||        // 64:ff9b::10.0.0.1
        !blocked6({0,0x64,0xff,0x9b, 0,1,0,0, 0,0,0,0, 1,1,1,1}))           // 64:ff9b:1::/48 local NAT64
        return 34;
    if (blocked6({0x26,0x06,0x47,0x00, 0x47,0x00,0,0, 0,0,0,0, 0,0,0x11,0x11}) ||
        blocked6({0,0,0,0, 0,0,0,0, 0,0,0xff,0xff, 1,1,1,1}) ||
        blocked6({0,0x64,0xff,0x9b, 0,0,0,0, 0,0,0,0, 1,1,1,1}))            // 64:ff9b::1.1.1.1 (public)
        return 35;

    // 7. ServerHello record-length & handshake-length bounds (coalesced handshake messages & malformed lengths).
    {
        // TLS 1.2 ServerHello with NO extensions coalesced with a trailing handshake message whose bytes mimic ext 43=0x0304.
        std::vector<std::uint8_t> sh12_body{2, 0, 0, 0, 0x03, 0x03};
        sh12_body.insert(sh12_body.end(), server_random.begin(), server_random.end());
        sh12_body.push_back(4);
        sh12_body.insert(sh12_body.end(), {0xaa, 0xbb, 0xcc, 0xdd, 0x00, 0x2f, 0x00});
        std::size_t const sh12_hs_len = sh12_body.size() - 4;
        sh12_body[1] = static_cast<std::uint8_t>(sh12_hs_len >> 16);
        sh12_body[2] = static_cast<std::uint8_t>(sh12_hs_len >> 8);
        sh12_body[3] = static_cast<std::uint8_t>(sh12_hs_len);
        std::vector<std::uint8_t> fake_tail{0x00, 0x06, 0x00, 43, 0x00, 0x02, 0x03, 0x04};
        std::size_t const total_len = sh12_body.size() + fake_tail.size();
        std::vector<std::uint8_t> coalesced12{st::handshake, 0x03, 0x03,
            static_cast<std::uint8_t>(total_len >> 8), static_cast<std::uint8_t>(total_len)};
        coalesced12.insert(coalesced12.end(), sh12_body.begin(), sh12_body.end());
        coalesced12.insert(coalesced12.end(), fake_tail.begin(), fake_tail.end());
        if (tls13(coalesced12)) return 36;
        auto got_rnd = extract(coalesced12);
        if (!got_rnd || *got_rnd != server_random) return 37;

        // TLS 1.3 ServerHello coalesced with a trailing handshake message in the same TLS record.
        auto coalesced13 = sh13;
        coalesced13.insert(coalesced13.end(), {0x0b, 0x00, 0x00, 0x02, 0x00, 0x00});
        std::size_t const c13_len = coalesced13.size() - st::header;
        coalesced13[3] = static_cast<std::uint8_t>(c13_len >> 8);
        coalesced13[4] = static_cast<std::uint8_t>(c13_len);
        if (!tls13(coalesced13) || extract(coalesced13) != server_random) return 38;

        // Oversized TLS record length or handshake length must be rejected.
        auto bad_rec_len = sh13; bad_rec_len[4] += 1;
        if (extract(bad_rec_len).has_value() || tls13(bad_rec_len)) return 39;
        auto bad_hs_len = sh13; bad_hs_len[8] += 1;
        if (extract(bad_hs_len).has_value() || tls13(bad_hs_len)) return 40;
        auto short_hs = sh13; short_hs[6] = 0; short_hs[7] = 0; short_hs[8] = 20;
        if (extract(short_hs).has_value() || tls13(short_hs)) return 41;
    }

    // 8. Fragmented ServerHello reassembly, HRR skipping, and strict full-extension validation.
    {
        auto sh13_body = std::span(sh13).subspan(st::header);
        st::ServerFlight state;
        auto feed = [&](st::Input part) { return state.hello(part, true); };
        auto first = feed(wrap(sh13_body.first(2)));
        auto middle = feed(wrap(sh13_body.subspan(2, 20)));
        auto last = feed(wrap(sh13_body.subspan(22)));
        if (!first || *first || !middle || *middle || !last || *last != server_random) return 42;

        // HelloRetryRequest reports distinct hello_retry_request status, then ServerHello2 returns complete.
        static constexpr std::array<std::uint8_t, 32> kHrr{
            0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
            0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
        };
        auto hrr_no_change = make_server_hello(kHrr, true, false); // only supported_versions, no cookie or key_share -> malformed!
        if (st::parse_server(std::span(hrr_no_change).subspan(st::header)).has_value()) return 49;
        // Final TLS 1.3 ServerHello without key_share or pre_shared_key must be rejected per RFC 8446 §4.1.3.
        auto sh13_no_key = make_server_hello(server_random, true, false);
        if (st::parse_server(std::span(sh13_no_key).subspan(st::header)).has_value()) return 55;
        // Valid RFC 8446 HRR with supported_versions + key_share(secp256r1).
        std::vector<std::uint8_t> hrr_body(hrr_no_change.begin() + st::header, hrr_no_change.end());
        hrr_body.insert(hrr_body.end(), {0x00, 51, 0x00, 0x02, 0x00, 0x17});
        hrr_body[hrr_body.size() - 14] = 0; hrr_body[hrr_body.size() - 13] = 12;
        std::size_t const hrr_hs_len = hrr_body.size() - 4;
        hrr_body[1] = static_cast<std::uint8_t>(hrr_hs_len >> 16);
        hrr_body[2] = static_cast<std::uint8_t>(hrr_hs_len >> 8);
        hrr_body[3] = static_cast<std::uint8_t>(hrr_hs_len);
        state = {};
        auto retry = feed(wrap(hrr_body));
        auto final = feed(sh13);
        if (!retry || *retry || !final || *final != server_random) return 43;

        // TLS 1.3 ServerHello with non-zero legacy_compression_method or bad legacy_version must be rejected.
        std::vector<std::uint8_t> bad_comp(sh13_body.begin(), sh13_body.end());
        bad_comp[39 + 4 + 2] = 0x01; // legacy_compression_method != 0
        if (st::parse_server(bad_comp).has_value()) return 50;
        std::vector<std::uint8_t> bad_ver(sh13_body.begin(), sh13_body.end());
        bad_ver[5] = 0x01; // legacy_version = 0x0301 != 0x0303
        if (st::parse_server(bad_ver).has_value()) return 51;

        // Valid TLS 1.2 ServerHello returns complete with is_tls13=false (distinct from malformed).
        state = {};
        auto legacy = state.hello(sh12, false);
        if (!legacy || *legacy != server_random || state.hello(sh12, true)) return 46;

        // Duplicate supported_versions (ext 43), duplicate key_share (ext 51), and truncated trailing extension all rejected.
        auto append_exts_to = [&](std::span<std::uint8_t const> base, std::initializer_list<std::uint8_t> extra) {
            std::vector<std::uint8_t> out(base.begin(), base.end());
            out.insert(out.end(), extra.begin(), extra.end());
            std::size_t const ext_len_off = 4 + 2 + 32 + 1 + 4 + 2 + 1;
            std::size_t const orig_ext_len = (static_cast<std::size_t>(out[ext_len_off]) << 8) | out[ext_len_off + 1];
            std::size_t const new_ext_len = orig_ext_len + extra.size();
            out[ext_len_off] = static_cast<std::uint8_t>(new_ext_len >> 8);
            out[ext_len_off + 1] = static_cast<std::uint8_t>(new_ext_len);
            std::size_t const hs_len = out.size() - 4;
            out[1] = static_cast<std::uint8_t>(hs_len >> 16);
            out[2] = static_cast<std::uint8_t>(hs_len >> 8);
            out[3] = static_cast<std::uint8_t>(hs_len);
            return out;
        };
        auto append_exts = [&](std::initializer_list<std::uint8_t> extra) { return append_exts_to(sh13_body, extra); };
        auto dup_sv = append_exts({0x00, 43, 0x00, 0x02, 0x03, 0x04});
        if (st::parse_server(dup_sv).has_value()) return 44;

        auto dup_ks = append_exts({0x00, 51, 0x00, 0x06, 0x00, 0x1d, 0x00, 0x02, 0xaa, 0xbb});
        if (st::parse_server(dup_ks).has_value()) return 47;
        state = {};
        if (feed(wrap(dup_ks))) return 48;

        auto trunc_ext = append_exts({0x00, 41, 0x00, 0x08, 0xaa, 0xbb});
        if (st::parse_server(trunc_ext).has_value()) return 45;

        // Final TLS 1.3 ServerHello containing HRR-only cookie (ext 44) or 2-byte HRR key_share (ext 51) must be rejected.
        auto sh13_cookie = append_exts({0x00, 44, 0x00, 0x04, 0x00, 0x02, 0xab, 0xcd});
        if (st::parse_server(sh13_cookie).has_value()) return 52;
        auto sh13_hrr_ks = append_exts_to(std::span(sh13_no_key).subspan(st::header), {0x00, 51, 0x00, 0x02, 0x00, 0x1d});
        if (st::parse_server(sh13_hrr_ks).has_value()) return 54;

        // Valid fragmented HRR with a 20 KiB cookie (>16 KiB handshake message split across two TLS records) must be accepted.
        std::vector<std::uint8_t> big_hrr{2, 0, 0, 0, 0x03, 0x03};
        big_hrr.insert(big_hrr.end(), kHrr.begin(), kHrr.end());
        big_hrr.insert(big_hrr.end(), {0x00, 0x13, 0x01, 0x00});
        std::size_t const big_ext_len = 6 + 4 + 2 + 20000;
        big_hrr.insert(big_hrr.end(), {static_cast<std::uint8_t>(big_ext_len >> 8), static_cast<std::uint8_t>(big_ext_len),
            0x00, 43, 0x00, 0x02, 0x03, 0x04, 0x00, 44, static_cast<std::uint8_t>(20002 >> 8), static_cast<std::uint8_t>(20002),
            static_cast<std::uint8_t>(20000 >> 8), static_cast<std::uint8_t>(20000)});
        big_hrr.resize(big_hrr.size() + 20000, 0x5a);
        std::size_t const bh_len = big_hrr.size() - 4;
        big_hrr[1] = static_cast<std::uint8_t>(bh_len >> 16); big_hrr[2] = static_cast<std::uint8_t>(bh_len >> 8); big_hrr[3] = static_cast<std::uint8_t>(bh_len);
        state = {};
        auto part = feed(wrap(std::span(big_hrr).first(16000)));
        if (!part || *part) return 53;
        auto retry_cookie = feed(wrap(std::span(big_hrr).subspan(16000)));
        if (!retry_cookie || *retry_cookie) return 55;
        if (feed(wrap(hrr_body))) return 66;
    }

    std::println("ShadowTLS v3 ClientHello HMAC/SNI, wildcard-sni SSRF validation, handshake routing and chained verified records passed");
}
