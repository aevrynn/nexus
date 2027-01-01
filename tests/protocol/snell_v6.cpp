import std;
import relay.module_loader;
import relay.plugin_keys;
import plugin.snell.crypto;
import plugin.snell.config;
import plugin.snell.identity;
import plugin.snell.replay;
import plugin.snell.record;
import plugin.snell.wire;
#include "snell_records.hpp"

namespace {
    using namespace snell_test;

    auto validation() -> void {
        Credentials creds;
        auto listeners = resources();
        for (bool inbound : {true, false}) {
            for (auto n : {0, 1, 11, 256}) {
                creds.psk = std::string(n, 'k');
                check(!creds.prepare(inbound, "default", listeners.get()) && creds.field == "psk-file", "reject invalid PSK");
            }
            for (auto n : {12, 32, 255}) {
                creds.psk = std::string(n, 'k');
                check(bool(creds.prepare(inbound, "default", listeners.get())), "accept valid PSK");
            }
            check(!creds.prepare(inbound, "bogus", listeners.get()) && creds.field == "mode", "unknown v6 mode");
            for (auto field : {"obfs", "userkey-file", "unknown"}) {
                check(!creds.prepare(inbound, "default", listeners.get(), false, 16, 60, field) && creds.field == field,
                      "reject old spellings and unknown fields");
            }
        }
        creds.users = {{"a", ""}};
        check(!creds.prepare(true, "default", listeners.get()), "reject empty key");
        creds.users = {{"a", std::string(256, 'x')}};
        check(!creds.prepare(true, "default", listeners.get()), "reject long key");
        creds.users = {{"a", "same"}, {"b", "same"}};
        check(!creds.prepare(true, "default", listeners.get()), "reject duplicate keys");
        creds.users = {{"a", "one"}, {"a", "two"}};
        check(!creds.prepare(true, "default", listeners.get()), "reject duplicate names");
        creds.users = {{"a", "one"}, {"b", "two"}};
        creds.user = "one";
        check(!creds.prepare(true, "default", listeners.get()), "reject mixed single and multi-user credentials");

        snell::Directory directory(*relay::plugin::key_services());
        check(!directory.allocate(0) && directory.allocate(2000), "directory capacity");
        for (int i = 0; i < 2000; ++i) {
            auto id = bytes(std::format("k{:04d}-0123456789abcdef", i));
            check(bool(directory.add(std::format("u{:04d}", i), id)), "insert credential");
        }
        for (int i : {0, 1500, 1999}) {
            auto hit = directory.authenticate(bytes(std::format("k{:04d}-0123456789abcdef", i)));
            check(hit && hit->slot == static_cast<std::size_t>(i) && hit->name == std::format("u{:04d}", i),
                  "look up retained name and original index");
        }
        check(!directory.authenticate({}) && !directory.authenticate(bytes("k0000-0123456789abcde")) &&
              !directory.authenticate(bytes("k0000-0123456789abcdefx")), "reject empty, short or long credential");
    }

    auto golden_vectors() -> void {
        // Original Go sing-snell captures. Decode, extract the sender salt and
        // reproduce the complete records, including all v6 padding and AAD.
        constexpr std::string_view go_default_hex =
            "9242c690d2131a5473d79423f9c32777101751a00514502495e7a77335a041d1"
            "35431871f69cc93619b871d1f054e26ea27061c472c9278853b5c8e511a519f5"
            "007240b52279d6b6d4c991f93232914921f277177163c7104988256334b0e2a7"
            "596485c124573173a742e12237b2787906b1115582c5b5db79526761d59f106f"
            "2b63656a972f03dbd7d982b03772c15014a25902e9895210e70829a73352f939"
            "52c15623592552c871b241037011f7a2a9f4e210f150931190e4c998e9c24979"
            "38e818602980a9f34229075039a1b0f1572330b2d2b215098159c748998019b8"
            "e425b77789e9638376f1d8958642a74764225128b166e7931493558407f0e764"
            "b14330b35278c06072b369c340485994f67911f291771592629179d088d17033"
            "81f70985a582135479d1a1772521c1116092d0a52011b2922638c19079b0c248"
            "881783c21362a5d1015128010831d966c624d3a058f646d347e93858e90608d8"
            "60521049f634b9e162b8c0998882a9738203b333037069d8b9b2c8f2e6391152"
            "77b0f048117216f6a9b3a3b8e23948617148a312c221b923500091a950d610b4"
            "b1c1c973868781979892c436c305109992b106038702f5f2b32805597511c0a8"
            "b9e1c5702550b58757904628e1f135e8d2d17943f1c956a0e992f1556915c063"
            "c7b071f091a2622070e55885e97919d3198872e34112a7e428685633f7c792c8"
            "35c67784d7287802876169782823b1b802f8f79981d8a6e84073a003396372f0"
            "e8390046b110e27390f0c25515e667c2c808822821d1a01962d3e921d2b5a3b6"
            "981014f517069270692897c338e0562221a7f207f7a996c7e955b259d5180868"
            "e2c7b1e31722d7d045a588c9d76247a27108b03766f04000e257c588e28739c7"
            "d245040460b34649387627378041f95031d031e544a501852527e0f58223a046"
            "767838b07381745030b135c099918948225450f6b7e6e251130084b299784243"
            "0416f0631039e76917113239c7219423e773d944d0334139c688e2b211825657"
            "910502e0b04447d1388684c232a34233f841755247225789295407a1b8d11996"
            "177162532027f6a667c14351205319f153706980e160d7e337e220f679c19129"
            "110797e88391c210986522e0b239f902b0a2960640b7d891e0f488b3e3b2f0e2"
            "79e64889d38974b9d152b6b0b7732521c8943350224386d9b245c6d250f06250"
            "1290427752a0406642534712d17747f50913d2c1811749f33978c489a803b212"
            "78d39879f7405230f111c85950e30200a0295924320033251710230345c019e9"
            "c5a34714c0c2e83904c1e2a231d2778507a82842d99361f1369895282772f403"
            "58e2d9b14813617043402540e4817427e1a1375309f6312655e3e12269440260"
            "d5e516e9e2824380902828c8a482a1c7a0006211f93131d22272f4718287b3f2"
            "37082078f3729039a513b1c93144516088d939a0a961a2c907b352f2502545a4"
            "45a676e07901b9491eaea3992de32bc87c813c928330999e731769d2d0201ae6"
            "0445c9f498c8ba431c71894576904c03c7c9e58e";
        constexpr std::string_view go_unshaped_hex =
            "3ffc773bf7898be0807fb8f2c8c69984f575c246aaab29b32bf1a54c130a4bd1"
            "1b67279f299bd2009d06841641f8f06fd468ddac223018b035ecf5d5ee626914"
            "26c0a5dab05bb9fe15b7cfbbfc59ae37800872a7baa8f4bbf0e04a4cbc89e0f7"
            "e489d79745120fcb0f17eba6f433b95030db5e221a2daf62ec70a7d1395f3685"
            "937ac7c091d72526c727db9818a9e76bf716ef9c57ce00ed0c698b";
        constexpr std::string_view go_raw_hex =
            "04000000000021010509616c6963652d6b65790b6578616d706c652e636f6d01"
            "bb70696e672d7636040000000000052d6d6f726504000000000000";
        using Vector = std::pair<std::string_view, std::string_view>;
        for (auto [mode, hex] : std::array<Vector, 3>{{
                {"default", go_default_hex}, {"unshaped", go_unshaped_hex}, {"unsafe-raw", go_raw_hex}}}) {
            Credentials creds{.psk = "snell-v6-vec-psk-00", .users = {{"alice", "alice-key"}}};
            auto capture = from_hex(hex);
            Source source(creds.psk, mode);
            snell::Reader reader(source.cfg);
            auto wire = View(capture);
            auto header = read_record(reader, wire);
            auto early = mode == "default" ? "hi-v6" : "ping-v6";
            auto expected = raw_request(5, "alice-key", "example.com", 443, early);
            check(header == expected, "Go request bytes");
            auto request = snell::parse_request(header);
            check(request && request->user.data() == header.data() + 3 &&
                  std::ranges::equal(request->user, bytes("alice-key")), "borrow original identity");
            if (mode != "unsafe-raw") source.salt(reader.salt());
            snell::Writer writer(source.cfg);
            auto encoded = records(writer, expected);
            if (mode != "default") {
                check(read_record(reader, wire) == bytes("-more") && read_record(reader, wire).empty(),
                      "Go continuation and EOF");
                encoded.append_range(records(writer, bytes("-more")));
                encoded.append_range(records(writer, {}));
            }
            check(wire.empty() && encoded == capture, "reproduce Go capture byte for byte");
            auto group = resources();
            auto cfg = creds.prepare(true, mode, group.get());
            check(bool(cfg), "prepare Go vector listener");
            Peer peer(cfg);
            wire = capture;
            check(peer.consume(wire) == NX_READY && peer.principal() == "alice" && peer.data() == bytes(early),
                  "public handshake and early data");
            check(peer.destination.family == 0 && peer.destination.port == 443 &&
                  std::string_view(reinterpret_cast<char const*>(peer.destination.host), peer.destination.length) == "example.com",
                  "route decoded destination");
            if (mode != "default") {
                (void)peer.reply();
                Bytes data;
                check(peer.decode(wire, data, 13, 2) == NX_STREAM_EOF && data == bytes("-more"), "fragmented Go continuation");
            }
        }
    }

    auto profiles_and_tampering() -> void {
        for (int i = 0; i < 64; ++i) {
            Source source("snell-v6-profile-coverage-" + std::to_string(i), "default");
            auto const& shape = *source.cfg.shape;
            snell::Salt salt, recovered;
            for (std::size_t k = 0; k < salt.size(); ++k) salt[k] = static_cast<Byte>(i + k * 13);
            Bytes block(shape.salt_size());
            shape.insert(salt, block);
            shape.extract(block, recovered);
            check(recovered == salt, "salt permutation is reversible");
            auto payload = sequence(4096);
            auto encoded = message(source, payload);
            snell::Reader reader(source.cfg);
            View input = encoded;
            Bytes decoded;
            while (!input.empty()) decoded.append_range(read_record(reader, input));
            check(payload == decoded, "profile generators and mixing round trip");
        }

        Source source("snell-v6-sec-psk-abcdefghijkl", "default");
        auto const& shape = *source.cfg.shape;
        auto record = message(source, bytes("authentic-payload-data"));
        auto salt_size = shape.salt_size();
        auto header = salt_size + shape.prefix_size(0);
        snell::Salt original, changed;
        shape.extract(record, original);
        std::size_t flip = 0;
        for (; flip < salt_size; ++flip) {
            record[flip] ^= 1;
            shape.extract(record, changed);
            record[flip] ^= 1;
            if (original != changed) break;
        }
        check(flip < salt_size, "find a salt position");
        for (auto pos : {flip, salt_size, header, header + 23, record.size() - 1}) {
            auto corrupted = record;
            corrupted[pos] ^= 1;
            View wire = corrupted;
            snell::Reader reader(source.cfg);
            auto result = reader.next(wire);
            check(!result && result.error() == snell::Error::authentication, "reject tampered authenticated record");
        }
    }

    auto replay_window() -> void {
        static std::int64_t clock = 0;
        auto services = *relay::plugin::key_services();
        services.monotonic_ns = [] { return clock; };
        snell::ReplayWindow history(0), limited(16);
        auto publish = [&](snell::ReplayWindow& window, std::uint32_t i) {
            snell::Salt salt{};
            std::memcpy(salt.data(), &i, sizeof(i));
            return window.admit(services, salt, i % 11, 10);
        };
        for (std::uint32_t i = 0; i < 5000; ++i)
            check(bool(publish(history, i)), "grow unbounded replay index");
        clock = 1;
        auto duplicate = publish(history, 42);
        check(!duplicate && duplicate.error() == snell::Error::replay, "detect replay with hash collisions");
        clock = 10;
        check(bool(publish(history, 42)), "expire at the exact deadline");
        for (std::uint32_t i = 0; i < 16; ++i) {
            clock += 1;
            check(bool(limited.admit(services, snell::Salt{static_cast<Byte>(i)}, 0, 32)), "fill bounded replay window");
        }
        auto full = publish(limited, 16);
        check(!full && full.error() == snell::Error::full, "full window never evicts live salts");
        clock = 43;
        check(bool(limited.admit(services, snell::Salt{16}, 0, 32)), "reuse one expired ring slot");
        check(!limited.admit(services, snell::Salt{1}, 0, 32), "retain next live salt after wrap");
    }
}

auto main() -> int {
    validation();
    golden_vectors();
    profiles_and_tampering();
    replay_window();
    std::println("Snell validation, multi-user, golden vectors, replay and tampering passed");
}
