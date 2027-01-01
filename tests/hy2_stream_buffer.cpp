#include "../include/nexus/protocol_quic_profile.h"
import std;
import relay.quic_application_stream;
import relay.quic_application_buffer;
import plugin.hysteria2.wire;
import quic.stream_output;
import nghttp3;
import ngtcp2;
import quic.connection;
import quic.stream_slots;

#include "support/hy2_wire.hpp"
namespace qa = relay::quic_app;
namespace h = hy2_plugin;
template<std::size_t Capacity>
using StreamBuffer = quic::StreamOutput<Capacity,4096,16384,65536,262144,524288>;

namespace {
    template<std::size_t Limit>
    auto reuse_slots() -> bool {
        struct State { std::uint32_t slot{}, active_pos{}; std::int64_t id = -1; };
        quic::StreamSlots<Limit> slots;
        using Owner = std::unique_ptr<State>;
        std::conditional_t<Limit == 0, std::vector<Owner>, std::array<Owner, Limit>> streams{};
        auto insert = [&] { return slots.insert(streams, std::make_unique<State>()); };
        auto const count = Limit ? Limit : 513;
        auto* first = insert();
        for (std::size_t i = 1; i < count; ++i) if (!insert()) return false;
        if (first != streams.front().get() || slots.size() != count) return false;
        if constexpr (Limit) if (insert()) return false;
        streams[1]->id = 73;
        if (slots.find(streams, 73) != streams[1].get() || slots.find(streams, 73) != streams[1].get()) return false;
        slots.erase(streams, 1);
        if (slots.find(streams, 73)) return false;
        if (streams[1] || streams.back()->active_pos != 1 || slots[1] != count - 1) return false;
        auto* reused = insert();
        if (!reused || reused->slot != 1 || streams.size() != count) return false;
        if (slots.find(streams, 73)) return false;
        streams[2]->id = 82;
        if (slots.find(streams, 82) != streams[2].get()) return false;
        // TUIC early rejection may leave holes without going through erase().
        for (std::size_t i = 0; i < count; i += 2) streams[i].reset();
        slots.rebuild(streams);
        if (slots.find(streams, 82)) return false;
        if (slots.size() != count / 2) return false;
        while (slots.size() < count) if (!insert()) return false;
        for (std::size_t i = 0; i < count; ++i)
            if (!streams[i] || streams[i]->slot != i || slots[streams[i]->active_pos] != i) return false;
        while (slots.size()) slots.erase(streams, slots[0]);
        return streams.size() == count && std::ranges::none_of(streams, [](auto const& s) { return bool(s); });
    }

    auto stream_prefix() -> bool {
        std::string address(h::max_text,'a');
        std::vector<std::uint8_t> padding(h::max_padding,0x7b);
        auto bytes = hy2_test::header(h::connect_type,address,padding);
        if (!bytes) return false;
        StreamBuffer<8192> output;
        auto encode = [&](auto out) noexcept {
            return h::encode_header(out,h::connect_type,address,padding) == out.size();
        };
        auto n = bytes->size();
        if (output.write_prefix(8193,encode) || output.write_prefix(n-1,encode) || !output.empty()) return false;
        if (!output.write_prefix(n,encode) || output.write_prefix(n,encode)) return false;
        if (!std::ranges::equal(output.view()[0],*bytes)) return false;
        if (!output.accept(n) || !output.acknowledge(0,n)) return false;
        return !output.write_prefix(n,encode) && output.empty();
    }

    auto stream_queues() -> bool {
        struct Entry {
            enum Queue : std::size_t { pending, tx, queue_count };
            std::array<quic::StreamLink, queue_count> links{};
        };
        std::array<std::unique_ptr<Entry>, 5> streams;
        for (auto& stream : streams) stream = std::make_unique<Entry>();
        quic::StreamQueue<Entry::pending> requests, masquerades;
        quic::StreamQueue<Entry::tx> tx;
        for (auto i : {3u, 1u, 4u, 2u}) {
            requests.push(streams, i);
            tx.push(streams, i);
            requests.push(streams, i);
        }
        for (auto i : {3u, 1u, 4u, 2u}) {
            if (tx.rotate(streams) != i || tx.tail != i || tx.count != 4) return false;
            tx.push(streams, i);
        }
        requests.remove(streams, 1);
        requests.remove(streams, 1);
        requests.remove(streams, 2);
        masquerades.push(streams, 1);
        if (requests.count != 2 || requests.pop(streams) != 3 || requests.pop(streams) != 4) return false;
        if (masquerades.pop(streams) != 1 || requests.count || masquerades.count) return false;
        for (auto i : {3u, 1u, 4u, 2u}) if (tx.pop(streams) != i) return false;
        requests.push(streams, 1);
        return !tx.count && requests.pop(streams) == 1 && !requests.count;
    }

    auto stream_headers() -> bool {
        auto memory = *nghttp3_abi::nghttp3_mem_default();
        qa::Stream incoming(0,1,memory,262144);
        qa::Stream outgoing(4,2,memory,262144);
        auto encoded = hy2_test::header(h::connect_type,"example.org:443");
        if (!encoded || incoming.http || outgoing.http) return false;
        h::Header decoder;
        for (std::size_t i = 0; i < encoded->size(); ++i) {
            auto bytes = h::Bytes(*encoded).subspan(i,1);
            auto expected = i + 1 == encoded->size() ? h::Parse::request : h::Parse::more;
            if (decoder.feed(bytes,true,true,false) != expected || !bytes.empty()) return false;
        }
        auto name = decoder.address();
        auto peer = qa::destination({nullptr,name.data(),name.size()},NX_TCP);
        if (!peer) return false;
        incoming.target = std::make_unique<nx_destination>(*peer);
        outgoing.http = std::make_unique<qa::HttpStream>();
        outgoing.http->headers.clear();
        std::array<char,256> address{};
        auto n = qa::authority(incoming.target.get(),address.data(),address.size());
        return !incoming.http && !outgoing.target && !outgoing.http->headers.size() &&
               std::string_view(address.data(),n) == "example.org:443";
    }

    auto response_body() -> bool {
        qa::HttpStream body;
        body.body.resize(16385);
        body.end = true;
        std::uint32_t flags = 0;
        std::array<nghttp3::nghttp3_vec, 1> vectors{};
        if (body.read({}, flags) != nghttp3::err_wouldblock || body.sent || flags) return false;
        if (body.read(vectors, flags) != 1 || vectors[0].base != body.body.data() ||
            vectors[0].len != 16384 || flags) return false;
        if (body.read(vectors, flags) != 1 || vectors[0].base != body.body.data() + 16384 ||
            vectors[0].len != 1 || !(flags & nghttp3::data_flag_eof)) return false;
        flags = 0;
        return body.read({}, flags) == 0 && (flags & nghttp3::data_flag_eof);
    }

    struct Writer {
        std::size_t limit;
        std::vector<std::uint8_t> received;
        bool fin = false;
        bool over_report = false;
        std::int64_t blocked = -1;
        bool credit = true;
        auto max_data_left() const noexcept -> unsigned { return credit; }
        auto write_stream(std::span<std::uint8_t>, ngtcp2::ngtcp2_path*, ngtcp2::ngtcp2_pkt_info*,
                          std::int64_t id, std::span<ngtcp2::ngtcp2_vec const> data, bool end,
                          std::uint64_t, quic::StreamStorage storage) -> std::expected<quic::StreamWrite, int> {
            if (id == blocked) return std::unexpected(ngtcp2::err_stream_data_blocked);
            if (storage != quic::StreamStorage::stable_tail) return std::unexpected(ngtcp2::err_invalid_argument);
            std::size_t taken = 0;
            for (auto part : data) {
                auto n = std::min(part.len, limit - taken);
                received.insert(received.end(), part.base, part.base + n);
                taken += n;
            }
            fin = end;
            return quic::StreamWrite{1, static_cast<std::ptrdiff_t>(taken + over_report)};
        }
    };

    template<unsigned Classes>
    auto output_turns() -> bool {
        quic::OutputTurns<Classes> turns;
        std::array<unsigned, Classes> served{};
        auto busy = [&](unsigned kind) -> std::expected<std::size_t, int> {
            // Exercise two congested classes with or without an idle HTTP/3 queue.
            if (kind + 2 < Classes) return 0;
            ++served[kind];
            return 1;
        };
        for (unsigned n = 0; n < 1024; ++n) {
            if (turns.write(busy) != 1) return false;
            if (served[Classes - 2] != (n + 2) / 2 || served[Classes - 1] != (n + 1) / 2) return false;
        }
        unsigned calls = 0;
        if (turns.write([&](unsigned) -> std::expected<std::size_t, int> { ++calls; return 0; }) != 0 ||
            calls != Classes) return false;
        auto failure = turns.write([&](unsigned) -> std::expected<std::size_t, int> {
            ++calls;
            return std::unexpected(-1);
        });
        return !failure && failure.error() == -1 && calls == Classes + 1 &&
               turns.write(busy) == 1 && served[Classes - 2] == 513;
    }

    auto ready_turns() -> bool {
        using State = qa::Stream;
        std::array<std::unique_ptr<State>, 3> streams;
        quic::StreamQueue<State::tx> ready;
        quic::StreamQueue<State::shutdown> resets;
        for (std::uint32_t i = 0; i < streams.size(); ++i) {
            auto& s = streams[i];
            s = std::make_unique<State>(4 * i, 1, *nghttp3_abi::nghttp3_mem_default(), 8192);
            s->phase = qa::Phase::ready;
            s->output_fin = true;
            std::array<std::uint8_t, 2> bytes{std::uint8_t(i), std::uint8_t(i+10)};
            if (i < 2 && !s->output.append(bytes)) return false;
            ready.push(streams, i);
            resets.push(streams, i);
        }
        resets.remove(streams, 1);
        if (resets.pop(streams) != 0 || resets.pop(streams) != 2 || resets.count || ready.count != 3) return false;
        Writer writer{1, {}};
        auto send = [&](std::uint32_t slot) {
            auto& s = *streams[slot];
            if (!s.pending_output()) return false;
            auto result = s.output.write_to(writer,{},nullptr,s.id,s.output_fin,1,writer.max_data_left());
            if (!result) return false;
            if (!s.output.pending()) s.fin_accepted = true;
            if (!s.pending_output()) ready.remove(streams,slot);
            return true;
        };
        writer.credit = false;
        if (ready.rotate(streams) != 0 || ready.rotate(streams) != 1 ||
            !send(ready.rotate(streams)) || !streams[2]->fin_accepted || ready.count != 2 || ready.head != 0) return false;
        writer.credit = true;
        writer.blocked = 0;
        if (send(ready.rotate(streams))) return false;
        ready.remove(streams,0);
        if (!send(ready.rotate(streams)) || ready.count != 1 || ready.head != 1 || ready.tail != 1) return false;
        writer.blocked = -1;
        ready.push(streams,0);
        if (!send(ready.rotate(streams)) || !streams[1]->fin_accepted || ready.count != 1) return false;
        return send(ready.rotate(streams)) && send(ready.rotate(streams)) && !ready.count && streams[0]->fin_accepted &&
               writer.received == std::vector<std::uint8_t>{1,11,0,10};
    }

    auto wrapped_next_ring() -> bool {
        StreamBuffer<65536> output;
        std::vector<std::uint8_t> payload(12024);
        for (std::size_t i = 0; i < payload.size(); ++i) payload[i] = static_cast<std::uint8_t>(i % 251);
        auto bytes = std::span(payload);
        for (unsigned i = 0; i < 3; ++i) {
            if (!output.append(bytes.first(4096)) || !output.accept(4096) || !output.acknowledge(i * 4096, 4096))
                return false;
        }
        // The new 16 KiB ring starts at offset 13312. Its wrap needs a third vector.
        if (!output.append(bytes.first(1024)) || !output.append(bytes.subspan(1024))) return false;
        Writer writer{payload.size(), {}};
        if (!output.write_to(writer, {}, nullptr, 0, true, 1) || writer.fin || writer.received.size() != 4096)
            return false;
        return output.write_to(writer, {}, nullptr, 0, true, 2) && writer.fin && writer.received == payload;
    }

    auto growth_and_fin() -> bool {
        StreamBuffer<65536> output;
        std::vector<std::uint8_t> payload(32900);
        for (std::size_t i = 0; i < payload.size(); ++i) payload[i] = static_cast<std::uint8_t>(i % 251);
        auto bytes = std::span(payload);
        if (!output.append(bytes.first(3900))) return false;
        auto const* tail = output.view()[0].data() + 2500;
        Writer writer{2500, {}};
        if (!output.write_to(writer, {}, nullptr, 0, false, 1) || !output.acknowledge(0, 2500)) return false;
        // Even when the entire submitted prefix is ACKed, growth must preserve the split vector.
        if (!output.append(bytes.subspan(3900, 12000)) || !output.append(bytes.subspan(15900))) return false;
        if (output.view()[0].data() != tail || output.accept(output.pending() + 1)) return false;
        auto const clipped = output.view(1500);
        if (clipped[0].size() != 1400 || clipped[1].size() != 100 || clipped[1][99] != payload[3999]) return false;
        Writer invalid{100, {}, false, true};
        auto const result = output.write_to(invalid, {}, nullptr, 0, true, 1, 100);
        if (result || result.error() != ngtcp2::err_callback_failure || output.offset() != 2500) return false;
        writer.limit = payload.size();
        // Two vectors cannot include all three rings. The next write is clipped by flow control.
        if (!output.write_to(writer, {}, nullptr, 0, true, 2) || writer.fin || output.offset() != 15900) return false;
        if (!output.write_to(writer, {}, nullptr, 0, true, 3, 1700) || writer.fin || output.offset() != 17600) return false;
        if (!output.acknowledge(2500, 15100) || output.acknowledge(17600, 1)) return false;
        if (!output.write_to(writer, {}, nullptr, 0, true, 4) || !writer.fin || writer.received != payload) return false;
        auto held = output.reserved_bytes();
        output.release_if_drained();
        if (!held || output.reserved_bytes() != held) return false;
        if (!output.acknowledge(17600, 15300) || !output.empty()) return false;
        if (!output.reserved_bytes()) return false;
        output.release_if_drained();
        if (output.reserved_bytes() || !output.acknowledge(32900, 0) || output.offset() != 32900) return false;
        writer.fin = false;
        return output.write_to(writer, {}, nullptr, 0, true, 5) && writer.fin && writer.received == payload;
    }
}

auto main() -> int {
    if (!reuse_slots<0>() || !reuse_slots<5>()) return 19;
    if (!stream_prefix()) return 20;
    if (!stream_queues()) return 21;
    if (!ready_turns()) return 22;
    if (!output_turns<2>() || !output_turns<3>()) return 23;
    if (!stream_headers()) return 18;
    if (!response_body()) return 17;
    if (!growth_and_fin()) return 14;
    if (!wrapped_next_ring()) return 16;
    StreamBuffer<11> output;
    std::array<std::uint8_t,9> first{1,2,3,4,5,6,7,8,9};
    if (!output.append(first)) return 1;
    auto retained=output.view()[0].subspan(5,2);
    if (!output.accept(7) || output.available()!=2) return 1;
    auto pending=output.view(); if (pending[0].size()!=2 || pending[0][0]!=8) return 2;
    if (!output.acknowledge(0,5) || output.acknowledge(4,1) || output.available()!=7) return 3;
    std::array<std::uint8_t,6> second{10,11,12,13,14,15};
    if (!output.append(second) || output.append(second)) return 4;
    if (retained[0]!=6 || retained[1]!=7 || retained.data()+2!=output.view()[0].data()) return 13;
    pending=output.view(); if (pending[0].size()!=4 || pending[1].size()!=4) return 5;
    auto const zero = output.view(0);
    auto const prefix = output.view(6);
    if (!zero[0].empty() || !zero[1].empty() || prefix[0].size()!=4 || prefix[1].size()!=2 || prefix[1][1]!=13) return 15;
    std::array<std::uint8_t,8> expected{8,9,10,11,12,13,14,15};
    std::vector<std::uint8_t> joined; joined.insert(joined.end(),pending[0].begin(),pending[0].end()); joined.insert(joined.end(),pending[1].begin(),pending[1].end());
    if (!std::ranges::equal(joined,expected) || !output.accept(8) || !output.acknowledge(5,10) || output.size()) return 6;
    qa::ReceiveBuffer input(*nghttp3_abi::nghttp3_mem_default(),11); if (!input.append(first)) return 7;
    std::array<std::uint8_t,6> pulled{}; if (input.pull(pulled)!=6 || !input.append(second)) return 8;
    std::array<std::uint8_t,9> all{}; if (input.pull(all)!=9) return 9;
    if (all!=std::array<std::uint8_t,9>{7,8,9,10,11,12,13,14,15}) return 10;
    // Every wrap keeps QUIC-retained prefix bytes unchanged until its ACK.
    StreamBuffer<13> ring; std::uint64_t offset=0;
    for (unsigned i=0;i<100000;++i) {
        std::array<std::uint8_t,10> bytes{}; for (std::size_t j=0;j<10;++j) bytes[j]=static_cast<std::uint8_t>(i+j);
        if (!ring.append(bytes) || !ring.accept(10) || ring.available()!=3 || ring.offset()!=offset+10) return 11;
        if (!ring.acknowledge(offset,10)) return 12; offset+=10;
    }
    std::println("Hy2 stream buffers: retained ACK prefix, split ring wrap, backpressure, receive pull, 100000 wraps passed");
}
