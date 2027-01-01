#include "../../include/nexus/protocol_plugin.h"
import std;
import plugin.vless.wire;
import plugin.vless.vision;

namespace v = nexus::vless;
namespace vision = v::vision;
using Bytes = std::vector<std::uint8_t>;

namespace {
    unsigned samples = 0;
    enum class Source { zero, fail, retry, exhausted };
    Source source = Source::zero;
    auto random_bytes(std::uint8_t* data, std::size_t n) -> int {
        ++samples;
        if (n != 2 || source == Source::fail) return -1;
        if (source == Source::exhausted || (source == Source::retry && samples == 1)) data[0] = data[1] = 255;
        else { data[0] = 0; data[1] = source == Source::retry ? 123 : 0; }
        return 0;
    }
    constexpr v::UserId id{0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15};
    constexpr nx_host_v1 host{.secure_random = random_bytes};

    auto feed(v::Bytes input, std::size_t chunk, std::size_t capacity, v::Bytes expected,
              vision::Action action, std::size_t tail = 0) -> bool {
        vision::Reader reader;
        vision::Observation observed;
        Bytes got, buffer(capacity);
        auto limit = input.size() + expected.size() + 16;
        for (std::size_t steps = 0; steps < limit; ++steps) {
            auto result = reader.receive(observed, id, input.first(std::min(input.size(),chunk)), buffer, input.empty());
            if (!result || result->consumed > input.size() || result->produced > capacity) return false;
            input = input.subspan(result->consumed);
            got.append_range(std::span(buffer).first(result->produced));
            if (result->action == vision::Action::plain) {
                got.append_range(input);
                return action == result->action && std::ranges::equal(got, expected);
            }
            if (result->action == vision::Action::direct)
                return action == result->action && input.size() == tail && std::ranges::equal(got, expected);
            if (!result->consumed && !result->produced) return false;
        }
        return false;
    }

    auto round_trip(v::Bytes input, v::Bytes hello, vision::Action expected, std::size_t split) -> bool {
        vision::Filter filter;
        filter.observation.observe(hello);
        std::array<std::uint8_t,16384> storage;
        Bytes wire;
        for (auto part : {input.first(split), input.subspan(split)}) {
            if (part.empty()) continue;
            auto packet = filter.writer.send(filter.observation, host, id, part, storage);
            if (!packet || part.size() != packet->consumed ||
                packet->action != (wire.empty() && split < input.size() ? vision::Action::more : expected)) return false;
            wire.append_range(std::span(storage).first(packet->produced));
        }
        return feed(wire, 37, 17, input, expected);
    }

    auto reused_input() -> bool {
        // Recycle the same wire storage after every read. No complete or
        // fragmented header may be borrowed across callbacks.
        constexpr std::array<std::uint8_t,5> header{2,0,3,0,2};
        for (std::size_t split=0; split<=header.size(); ++split) {
            vision::Filter filter;
            Bytes wire(id.begin(),id.end());
            wire.insert(wire.end(),{0,0,1,0,1,'a',0});
            wire.append_range(std::span(header).first(split));
            std::array<std::uint8_t,4> output{};
            auto read = [&](std::size_t size, std::size_t offset) {
                return filter.reader.receive(filter.observation,id,std::span(wire).first(size),
                                             std::span(output).subspan(offset),false);
            };
            auto first = read(wire.size(),0);
            if (!first || first->consumed!=wire.size() || first->produced!=1 ||
                first->action!=vision::Action::more || output[0]!='a') return false;
            std::ranges::fill(wire,0xff);
            auto end = std::ranges::copy(std::span(header).subspan(split),wire.begin()).out;
            *end = 'b';
            auto count = header.size()-split+1;
            auto middle = read(count,1);
            if (!middle || middle->consumed!=count || middle->produced!=1 ||
                middle->action!=vision::Action::more || output[1]!='b') return false;
            std::ranges::fill(wire,0xff);
            wire[0]='c'; wire[1]='d'; wire[2]=0;
            auto partial = read(3,2);
            if (!partial || partial->consumed!=3 || partial->produced!=2 ||
                partial->action!=vision::Action::more || v::text(output)!="abcd") return false;
            wire[0]=0; wire[1]='!';
            auto last = read(2,4);
            if (!last || last->consumed!=1 || last->produced || last->action!=vision::Action::direct) return false;
        }
        return true;
    }
}

auto main() -> int {
    Bytes hello(85);
    hello[0] = 0x16; hello[1] = hello[2] = 3; hello[4] = 80; hello[5] = 2;
    hello[43] = 32; hello[76] = 0x13; hello[77] = 1;
    std::ranges::copy(std::array{0,0x2b,0,2,3,4}, hello.begin() + 79);
    for (unsigned suite = 1; suite <= 5; ++suite) {
        auto candidate = hello;
        candidate[77] = static_cast<std::uint8_t>(suite);
        vision::Observation split;
        split.observe(std::span(candidate).first(79));
        split.observe(std::span(candidate).subspan(79));
        if (!split.tls() || !split.done() || split.direct() != (suite != 5)) return 1;
    }
    auto invalid = hello;
    invalid[43] = 255;
    vision::Observation malformed, exhausted, client, boundary;
    malformed.observe(invalid);
    if (!malformed.tls() || malformed.direct()) return 2;
    for (int i = 0; i < 8; ++i) exhausted.observe(v::bytes("x"));
    exhausted.observe(hello);
    if (!exhausted.done() || exhausted.tls()) return 3;
    client.observe(Bytes{0x16,3,1,0,1,1});
    if (!client.tls() || client.direct() || client.done()) return 4;
    boundary.observe(std::span(hello).first(82));
    boundary.observe(std::span(hello).subspan(82));
    if (!boundary.tls() || boundary.direct()) return 5;

    std::array<std::uint8_t, 16384> scratch;
    for (auto mode : {Source::retry, Source::fail, Source::exhausted}) {
        samples = 0;
        source = mode;
        vision::Writer writer;
        auto out = writer.send(client, host, id, v::bytes("x"), scratch);
        if (mode == Source::retry) {
            if (!out || samples != 2 || out->produced != 921 + 123) return 6;
        } else if (out || out.error() != v::Error::random || samples != (mode == Source::fail ? 1u : 128u)) return 7;
    }
    source = Source::zero;
    Bytes record{0x17,3,3,0,1,42};
    for (std::size_t cut = 1; cut <= record.size(); ++cut)
        if (!round_trip(record, hello, vision::Action::direct, cut)) return 8;
    auto pair = record;
    pair.append_range(record);
    for (std::size_t cut = 1; cut < record.size(); ++cut)
        if (!round_trip(pair, hello, vision::Action::direct, record.size() + cut)) return 9;
    auto complete = [](std::span<std::uint8_t const> frames) {
        vision::Records records;
        return records.complete(frames);
    };
    if (!complete(pair)) return 10;
    pair[8] = 2;
    if (complete(pair) || complete(Bytes{0x17,3,3,0,0})) return 11;
    auto ccm = hello;
    ccm[77] = 5;
    if (!round_trip(record, ccm, vision::Action::plain, 5)) return 12;
    for (std::size_t length : {8171u,8192u,8196u,10005u}) {
        Bytes data(length,0x55);
        data[0] = 0x17; data[1] = data[2] = 3;
        v::put(std::span(data).subspan(3), length - 5);
        auto cut = length == 10005 ? 6000 : length == 8196 ? 4 : length;
        if (!round_trip(data,hello,vision::Action::direct,cut)) return 13;
    }
    Bytes large(8192,0x55);
    large[100] = 0x17; large[101] = large[102] = 3;
    vision::Filter filter;
    filter.observation.observe(hello);
    auto batch = filter.writer.send(filter.observation, host, id, large, scratch);
    if (!batch || batch->action != vision::Action::more || v::word(std::span(scratch).subspan(17)) != 100 ||
        !feed(std::span(scratch).first(batch->produced), 107, 100, large, vision::Action::plain)) return 14;
    vision::Writer ending;
    auto last = ending.send(exhausted, host, id, large, scratch);
    if (!last || last->action != vision::Action::plain ||
        !feed(std::span(scratch).first(last->produced), 107, 100, large, vision::Action::plain)) return 15;
    auto passthrough = ending.send(exhausted, host, id, record, scratch);
    if (!passthrough || passthrough->consumed || passthrough->produced ||
        passthrough->action != vision::Action::plain) return 16;

    Bytes vector(id.begin(), id.end());
    vector.insert(vector.end(),{0,0,5,0,0,'h','e','l','l','o',1,0,5,0,0,'w','o','r','l','d'});
    vision::Filter sender;
    auto a = sender.writer.send(sender.observation, host, id, v::bytes("hello"), scratch);
    if (!a || a->produced != 26 || !std::ranges::equal(std::span(scratch).first(26), std::span(vector).first(26))) return 17;
    for (int i = 0; i < 5; ++i) sender.observation.observe(v::bytes("x"));
    auto b = sender.writer.send(sender.observation, host, id, v::bytes("world"), scratch);
    if (!b || b->action != vision::Action::plain || !std::ranges::equal(std::span(scratch).first(b->produced),
                                                                       std::span(vector).subspan(26))) return 18;
    for (std::size_t n = 16; n < vector.size(); ++n) {
        vision::Filter partial;
        auto step = partial.reader.receive(partial.observation,id,std::span(vector).first(n),scratch,false);
        if (!step || step->consumed != n) return 19;
        auto eof = partial.reader.receive(partial.observation,id,{},scratch,true);
        if (bool(eof) != (n == 26)) return 20;
    }
    auto bad = vector;
    bad[16] = 3;
    vision::Filter rejected;
    if (rejected.reader.receive(rejected.observation,id,bad,scratch,false)) return 21;
    vector.push_back('!'); vector.push_back('?');
    for (std::size_t n = 1; n <= vector.size(); ++n)
        if (!feed(vector,n,2,v::bytes("helloworld!?"),vision::Action::plain)) return 22;
    Bytes direct(id.begin(),id.end());
    direct.insert(direct.end(),{2,0,5,0,3,'h','e','l','l','o',1,2,3,99});
    for (std::size_t n = 1; n <= direct.size(); ++n)
        if (!feed(direct,n,2,v::bytes("hello"),vision::Action::direct,1)) return 23;
    for (std::size_t mismatch = 0; mismatch < id.size(); ++mismatch) {
        Bytes plain(id.begin(), id.end());
        plain[mismatch] ^= 128;
        plain.push_back(42);
        for (std::size_t chunk = 1; chunk <= plain.size(); ++chunk)
            if (!feed(plain,chunk,1,plain,vision::Action::plain)) return 24;
        auto prefix = std::span(id).first(mismatch);
        if (!feed(prefix,1,1,prefix,vision::Action::plain)) return 25;
    }
    Bytes empty(id.begin(),id.end());
    empty.insert(empty.end(),{1,0,0,0,0});
    if (!feed(empty,1,1,{},vision::Action::plain)) return 26;
    if (!reused_input()) return 27;
    std::println("Vision record boundaries, padding, prefix fallback and direct switch passed");
}
