#include "../../include/nexus/protocol_keyed.h"
#include "../../include/nexus/protocol_multiplex.h"
import std;
import relay.module_loader;
import relay.plugin;
import plugin.anytls.streams;
import plugin.anytls.wire;
#include "../support/anytls_fixture.hpp"

namespace {
    using namespace anytls_test;

    auto streams() -> void {
        anytls::Streams table;
        require(table.open() == 1 && table.open() == 2 && !table.open(1));
        auto* a = table.get(1);
        auto* b = table.get(2);
        require(a && b && !table.get(0) && !table.get(99));
        std::array<Byte, 4> data{1, 2, 3, 4}, buffer{};
        auto& total = table.total;
        require(a->push(data, total) == NX_READY && total.bytes == 4 && total.frames == 1);
        std::size_t n = 0;
        require(a->read(std::span(buffer).first(2), total, n) == NX_READY && n == 2 && buffer[0] == 1 &&
                buffer[1] == 2 && total.bytes == 2 && total.frames == 1);
        require(b->push(data, total) == NX_READY && total.bytes == 6 && total.frames == 2);
        table.end(*a, false);
        require(a->push(data, total) == NX_READY && total.bytes == 6 && a->ended);
        require(a->read(buffer, total, n) == NX_READY && n == 2 && buffer[0] == 3 && buffer[1] == 4);
        require(a->read(buffer, total, n) == NX_READY && !n && total.bytes == 4);
        table.end(*b, true);
        require(b->rejected && b->read(buffer, total, n) < 0 && !total.bytes && !total.frames);
        table.release(1);
        table.release(2);
        require(!table.receiving() && table.open() == 3 && !table.open(2));
        auto* third = table.get(3);
        require(third && third->read(buffer, total, n) == NX_WAIT);
        nx_multiplex_reader reader{buffer.data(), buffer.size(), 0};
        third->reader = &reader;
        for (unsigned i = 4; i <= 256; ++i) require(table.open() == i);
        third = table.get(3);
        require(third && third->push(data, total) == NX_READY && reader.filled == 4 && data == buffer && !total.bytes);
        require(third->push(data, total) == NX_READY && total.bytes == 4);
        third->reader = nullptr;
        for (unsigned i = 4; i <= 256; i += 2) table.release(i);
        for (unsigned i = 3; i <= 255; i += 2) {
            auto* stream = table.get(i);
            require(stream && stream->id == i);
            table.release(i);
        }
        require(!table.receiving() && !total.bytes && !total.frames);
        require(table.open(UINT32_MAX) == UINT32_MAX && !table.available() && !table.open());
        require(table.accept() == UINT32_MAX && !table.accept());
        table.release(UINT32_MAX);
        require(!table.open());
    }

    auto promotion() -> void {
        anytls::Streams table;
        auto& total = table.total;
        require(table.open(3) == 3 && table.accept() == 3 && !table.pending());
        auto* first = table.get(3);
        nx_destination dest{};
        require(first && first->push(Wire{1, 127}, total) == NX_READY);
        require(first->request(dest, total) == NX_WAIT && !total.frames);
        require(first->push(Wire{0, 0, 1, 1, 187, 'x'}, total) == NX_READY);

        // The second SYN moves both the unfinished address and queued bytes
        // out of the single-stream slot. Reacquire the stream after growth.
        require(table.open(9) == 9 && table.open(11) == 11 && table.accept() == 9);
        require(table.open(15) == 15 && table.accept() == 11 && table.accept() == 15 && !table.pending());
        first = table.get(3);
        require(first && first->request(dest, total) == NX_READY && dest.network == NX_TCP &&
                dest.family == 4 && dest.length == 4 && dest.port == 443 &&
                std::ranges::equal(std::span(dest.host).first(4), std::span(target.host).first(4)));
        std::array<Byte, 1> out{};
        std::size_t n = 0;
        require(first->read(out, total, n) == NX_READY && n == 1 && out[0] == 'x');
        for (auto id : {11u, 3u, 15u, 9u}) table.release(id);
        require(!table.receiving() && !total.frames && !total.bytes);

        anytls::Streams direct;
        require(direct.open() == 1);
        nx_multiplex_reader reader{out.data(), out.size(), 0};
        auto* stream = direct.get(1);
        require(stream != nullptr);
        stream->reader = &reader;
        require(direct.open() == 2);
        stream = direct.get(1);
        require(stream && stream->push(Wire{0xfe}, direct.total) == NX_READY &&
                reader.filled == 1 && out[0] == 0xfe && !direct.total.bytes);
        stream->reader = nullptr;
        direct.release(1);
        direct.release(2);
    }

    auto datagram_target() -> void {
        std::array<Byte, 259> wire;
        auto size = anytls::encode_target({.network = NX_UDP}, wire.data());
        require(size == anytls::udp_destination.size() + 4 && wire[size - 2] == 0 && wire[size - 1] == 0);
        anytls::Target target;
        anytls::Input input = std::span(wire).first(size);
        nx_destination destination{};
        require(target.parse(input, destination) == NX_READY && input.empty() &&
                destination.network == NX_UDP && destination.port == 0);
    }

    auto budgets() -> void {
        // Splitting a frame releases bytes immediately. Its slot stays in
        // use until the final byte has been consumed.
        anytls::Streams table;
        for (unsigned i = 1; i <= 9; ++i) require(table.open(i) == i);
        auto& total = table.total;
        auto* first = table.get(1);
        auto* ninth = table.get(9);
        require(first && ninth);
        Wire data(8192, 0x7d);
        for (unsigned i = 1; i <= 8; ++i) {
            auto* stream = table.get(i);
            require(stream != nullptr);
            for (unsigned j = 0; j < 64; ++j) require(stream->push(data, total) == NX_READY);
            require(stream->push(data, total) == NX_WAIT);
        }
        require(total.frames == 512 && total.bytes == 4194304 && ninth->push(data, total) == NX_WAIT);
        std::array<Byte, 2> prefix{0xe0, 0xe1};
        nx_multiplex_reader reader{prefix.data(), prefix.size(), 1};
        ninth->reader = &reader;
        // Once an 8192-byte slot opens, this entire 8193-byte frame fits
        // because the waiting reader can take exactly one byte.
        data.push_back(0x7d);
        require(ninth->push(data, total) == NX_WAIT && !ninth->queue);
        require(reader.filled == 1 && prefix[0] == 0xe0 && prefix[1] == 0xe1);
        std::array<Byte, 4096> small{};
        std::size_t n = 0;
        require(first->read(small, total, n) == NX_READY && n == 4096 && total.frames == 512);
        require(ninth->push(small, total) == NX_WAIT && reader.filled == 1 && !ninth->queue);
        require(first->read(small, total, n) == NX_READY && n == 4096 && total.frames == 511);
        require(ninth->push(data, total) == NX_READY && total.bytes == 4194304 && total.frames == 512);
        require(reader.filled == 2 && prefix[0] == 0xe0 && prefix[1] == 0x7d);
        ninth->reader = nullptr;
        for (unsigned i = 1; i <= 9; ++i) {
            require(table.accept() == i);
            table.release(i);
        }
        require(!total.frames && !total.bytes && !table.pending());

        anytls::Stream bytes;
        Wire chunk(32768, 0x19);
        for (int i = 0; i < 16; ++i) require(bytes.push(chunk, total) == NX_READY);
        require(bytes.push(small, total) == NX_WAIT && total.frames == 16);
        require(bytes.read(small, total, n) == NX_READY && n == small.size());
        std::ranges::fill(small, 0xa1);
        require(bytes.push(small, total) == NX_READY);
        Wire drained(total.bytes);
        require(bytes.read(drained, total, n) == NX_READY && n == drained.size());
        require(std::ranges::all_of(std::span(drained).first(n - small.size()), [](Byte b) { return b == 0x19; }));
        require(std::ranges::equal(std::span(drained).last(small.size()), small));
        require(!total.frames && !total.bytes);
    }

    auto retained_input(std::size_t split) -> void {
        Endpoint client(NX_OUTBOUND);
        (void)client.take();
        auto id = client.open();
        (void)client.drain();
        auto data = frame(2, 1, "x");
        for (int i = 0; i < 64; ++i) client.receive(data);
        auto pending = frame(2, 1, "yz");
        auto length = pending.size();
        auto fin = frame(3, 1);
        pending.insert(pending.end(), fin.begin(), fin.end());
        std::size_t used = 0;
        client.receive(std::span(pending).first(split));
        auto rest = std::span(pending).subspan(split);
        require(api().feed(client.get(), rest.data(), rest.size(), &used) == NX_WAIT);
        require(used == (split ? length - split : 0));
        require(!api().closed(client.get(), id));
        rest = rest.subspan(used);
        std::array<Byte, 65> read{};
        require(api().read(client.get(), id, read.data(), 1, &used) == NX_READY && used == 1 && read[0] == 'x');
        client.receive(rest);
        require(api().closed(client.get(), id));
        require(api().read(client.get(), id, read.data(), read.size(), &used) == NX_READY && used == read.size());
        require(std::ranges::count(read, 'x') == 63 && anytls::text(std::span(read).last(2)) == "yz");
        require(api().read(client.get(), id, read.data(), read.size(), &used) == NX_READY && !used);
        client.release(id);
    }

    auto fragmented_delivery(std::size_t capacity) -> void {
        Endpoint client(NX_OUTBOUND);
        (void)client.take();
        auto id = client.open();
        (void)client.drain();
        Wire payload(UINT16_MAX);
        std::iota(payload.begin(), payload.end(), 0);
        auto message = frame(2, 1, payload);
        Wire prefix(capacity);
        nx_multiplex_reader reader{prefix.data(), prefix.size(), 0};
        require(api().attach(client.get(), id, &reader) == NX_READY);
        auto fragments = std::span(message);
        for (auto count : {3u, 32u, 16384u, 8192u}) {
            client.receive(fragments.first(count));
            fragments = fragments.subspan(count);
            require(!reader.filled);
        }
        client.receive(fragments);
        require(reader.filled == capacity && std::ranges::equal(prefix, std::span(payload).first(capacity)));
        require(api().attach(client.get(), id, nullptr) == NX_READY);
        std::ranges::fill(message, 0x55);

        // A 33-byte prefix leaves room to wrap the transferred ring, then
        // grow it with both spans occupied. Shorter tails exercise copying
        // into a smaller allocation or into the inline queue.
        Wire expected(payload.begin() + capacity, payload.end());
        for (auto n : {17u, 100u}) {
            Wire extra(n, static_cast<Byte>(n));
            auto next = frame(2, 1, extra);
            client.receive(std::span(next).first(10));
            client.receive(std::span(next).subspan(10));
            expected.append_range(extra);
        }
        auto fin = frame(3, 1);
        client.receive(fin);
        Wire output(expected.size());
        std::size_t count = 0;
        require(api().read(client.get(), id, output.data(), output.size(), &count) == NX_READY &&
                count == expected.size() && output == expected);
        require(api().read(client.get(), id, output.data(), output.size(), &count) == NX_READY && !count);
        client.release(id);
    }

    auto transfer_on_retry() -> void {
        anytls::Decoder decoder;
        anytls::Stream stream;
        anytls::Budget total{.bytes = 512, .frames = 512};
        Wire payload(4097, 0x2a);
        auto bytes = frame(2, 1, payload);
        auto push = [&](anytls::Frame f) {
            require(f.assembly && f.assembly->data.get() == f.payload.data());
            auto result = stream.push(f.payload, total, f.assembly);
            if (result == NX_WAIT) require(f.assembly->data && !stream.queue);
            else require(result == NX_READY && !f.assembly->data && !f.assembly->capacity);
            return result;
        };
        auto part = anytls::Input(bytes).first(90);
        require(decoder.feed(part, push) == NX_READY && part.empty());
        part = anytls::Input(bytes).subspan(90);
        require(decoder.feed(part, push) == NX_WAIT && part.empty() && total.frames == 512);
        --total.frames;
        --total.bytes;
        require(decoder.feed(part, push) == NX_READY && total.frames == 512 && total.bytes == 511 + payload.size());
        Wire output(payload.size());
        std::size_t n = 0;
        require(stream.read(output, total, n) == NX_READY && n == output.size() && output == payload);
        require(total.frames == 511 && total.bytes == 511 && !stream.queue);
    }

    auto attached() -> void {
        Endpoint client(NX_OUTBOUND);
        (void)client.take();
        auto id = client.open();
        (void)client.drain();
        std::array<Byte, 4> bytes{};
        nx_multiplex_reader r{bytes.data(), bytes.size(), 0};
        require(api().attach(client.get(), id, &r) == NX_READY);
        require(api().attach(client.get(), id, &r) < 0);
        auto first = frame(2, 1, "head");
        auto tail = frame(2, 1, "tail");
        client.receive(first);
        client.receive(tail);
        require(r.filled == 4 && anytls::text(bytes) == "head");
        require(api().attach(client.get(), id, nullptr) == NX_READY);
        std::size_t n = 0;
        require(api().read(client.get(), id, bytes.data(), bytes.size(), &n) == NX_READY && n == 4 &&
                anytls::text(bytes) == "tail");
        client.release(id);
    }
}

auto main() -> int {
    streams();
    promotion();
    datagram_target();
    budgets();
    attached();
    transfer_on_retry();
    for (auto capacity : {33u, 64511u, 65534u, 65535u}) fragmented_delivery(capacity);
    for (auto split : {0u, 3u, 7u, 8u}) retained_input(split);
    std::println("AnyTLS stream IDs, ring wraparound, byte and frame budgets, direct delivery and FIN passed");
}
