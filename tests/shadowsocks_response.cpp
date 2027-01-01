#include "../include/nexus/protocol_listener.h"
import std;
import net.record_reader;
import relay.plugin_keys;
import relay.plugin_options;
import plugin.shadowsocks.wire;
import plugin.shadowsocks.channel;
import plugin.shadowsocks.crypto;
import plugin.shadowsocks.profile;
import plugin.shadowsocks.records;
import plugin.shadowsocks.stream;

namespace {
namespace ss = ss2022;
using Bytes = std::vector<std::uint8_t>;
using Session = std::unique_ptr<void, decltype(&ss::destroy_stream)>;
using Profile = std::unique_ptr<void, decltype(&ss::release)>;

auto hex(std::string_view text) -> std::vector<std::uint8_t> {
    auto digit=[](char c) { return c<='9' ? c-'0' : c-'a'+10; };
    std::vector<std::uint8_t> result;
    for (std::size_t i=0;i<text.size();i+=2) result.push_back(static_cast<std::uint8_t>(digit(text[i])*16+digit(text[i+1])));
    return result;
}

// The vector fixes both salts and time. The host still supplies all the
// cryptographic operations used by the public stream callbacks.
struct Fixture {
    static inline std::int64_t wall = 42;
    static inline ss::Bytes salt;
    nx_host_v1 host = relay::plugin::base_services();
    nx_key_services_v1 api = *host.keys;
    Profile client{nullptr, ss::release}, server{nullptr, ss::release};
    std::size_t width;
    nx_record_v1 const* first;

    explicit Fixture(ss::Bytes key) : width(key.size()) {
        api.host = &host;
        host.keys = &api;
        api.wall_seconds = [] { return wall; };
        host.secure_random = [](std::uint8_t* out, std::size_t n) {
            if (n < salt.size()) return -1;
            std::ranges::copy(salt, out);
            std::fill(out + salt.size(), out + n, 0);
            return 0;
        };
        auto k = ss::view(key);
        std::string_view method = width == 16 ? "2022-blake3-aes-128-gcm" : "2022-blake3-aes-256-gcm";
        relay::plugin::Options options;
        options.assign_scalar(method);
        auto prepare = [&](auto role) { return ss::configure(&api, role, 0, options.get(), nullptr, &k, 1); };
        client.reset(prepare(NX_OUTBOUND));
        server.reset(prepare(NX_INBOUND));
        first = ss::initial_record(client.get());
        if (!client || !server || !first || first->header_bytes != width*2+27)
            throw std::runtime_error("failed to prepare stream profiles");
    }

    auto outgoing(ss::Bytes request_salt) -> Session {
        salt = request_salt;
        nx_destination d{NX_TCP, 4, 4, {127,0,0,1}, 80};
        Session state{ss::open_stream(client.get(), NX_OUTBOUND, &d, 0), ss::destroy_stream};
        std::array<std::uint8_t,1364> request{};
        std::size_t n = 0;
        if (!state || ss::handshake(state.get(), &d, request.data(), request.size(), 0, &n) != NX_WRITE ||
            n <= width + 27 || !std::ranges::equal(request_salt, std::span{request}.first(width)) ||
            ss::handshake(state.get(), &d, request.data(), request.size(), 0, &n) != NX_READY)
            throw std::runtime_error("client handshake");
        return state;
    }

    auto accept(ss::Bytes request, ss::Bytes early) -> Session {
        nx_destination d{};
        Session state{ss::open_stream(server.get(), NX_INBOUND, nullptr, 0), ss::destroy_stream};
        Bytes buffer(request.begin(), request.end());
        auto run = [&](std::size_t received, std::size_t& n) {
            return ss::handshake(state.get(), &d, buffer.data(), buffer.size(), received, &n);
        };
        std::size_t head = 0, body = 0, n = 0;
        if (!state || run(0, head) != NX_READ || head != width+27) throw std::runtime_error("request prefix");
        if (run(head, body) != NX_READ) { state.reset(); return state; }
        if (body != buffer.size()-head) throw std::runtime_error("request body length");
        std::memmove(buffer.data(), buffer.data()+head, body);
        if (run(body, n) != NX_READY || d.family != 4 || d.length != 4 || d.host[0] != 127 ||
            d.host[3] != 1 || d.port != 80 || d.network != NX_TCP ||
            !std::ranges::equal(std::span{buffer}.first(n), early))
            throw std::runtime_error("request destination or early payload");
        return state;
    }
};

auto record(Session const& writer, ss::Bytes payload) -> Bytes {
    Bytes wire(payload.size()+ss::stream.tailroom, 0xff);
    std::size_t n = 0;
    if (ss::send_record(writer.get(), payload.data(), payload.size(), wire.data(), wire.size(), &n, 0) ||
        n > wire.size()) return {};
    wire.resize(n);
    return wire;
}

auto initial(ss::Channel& channel, ss::Bytes salt, ss::Bytes binding, ss::Bytes payload) -> Bytes {
    Bytes wire(salt.begin(),salt.end());
    auto offset = salt.size();
    auto prefix = ss::fixed_size + binding.size();
    wire.resize(offset + prefix + payload.size() + ss::tag_size);
    if (!channel.prefix(42, binding, payload.size(), std::span{wire}.subspan(offset,prefix)) ||
        !channel.seal(payload, std::span{wire}.subspan(offset+prefix))) return {};
    return wire;
}
}

int main() {
    std::array<std::uint8_t,3> payload{1,2,3};
    for (std::size_t size : {16u,32u}) {
        Bytes key(size),salt(size),request(size);
        for (std::size_t i=0;i<size;++i) { key[i]=i; request[i]=i+size; salt[i]=i+2*size; }
        Fixture setup(key);
        auto crypto = ss::Crypto::resolve(setup.api, size == 16 ?
            "2022-blake3-aes-128-gcm" : "2022-blake3-aes-256-gcm").value();
        std::array<std::uint8_t,7> address{1,127,0,0,1,0,80};
        Bytes body(address.size() + 2 + payload.size());
        ss::Channel sending(crypto);
        if (!sending.start(key, request) || !ss::write_request(body, address, {}, payload)) return 19;
        auto req = initial(sending, request, {}, body);
        if (req.empty()) return 20;
        auto invalid = req;
        invalid[size] ^= 1;
        if (setup.accept(invalid, payload)) return 32;
        Fixture::wall = 73;
        if (setup.accept(req, payload)) return 33;
        Fixture::wall = 42;
        auto server = setup.accept(req, payload);
        if (!server || setup.accept(req, payload)) return 34;
        Fixture::salt = salt;
        auto encoded = record(server, payload);
        auto vector=hex(size==16 ? "202122232425262728292a2b2c2d2e2fcfd439ccd5ae0bf118874d1521cc11d623310888444d4ba6dd1ab8510d804230fbc66b6e181eecc277da4f1fdf91cfb5bad2b83f5e5d619f652490cf99e9" : "404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f6874e6d351a6d63ef4e5455e54edf8f6c233ea6c714db7b18bc0a4e65b4840528dd5be3b89a9e7f3a8a03547bc41a7954a4ff3d69c6209f17d800def3dffdad31c02d7aa67841d8ca0d6f239f170");
        if (encoded != vector) return 1;
        auto receive = [&](ss::Bytes wire, ss::Bytes expected) {
            auto client = setup.outgoing(request);
            net::RecordReader reader;
            Bytes plain(expected.size()), overflow;
            auto step = reader.feed(*setup.first, client.get(), wire, plain, overflow);
            return step && step->has_frame && !step->has_overflow && step->consumed == wire.size() &&
                step->direct_written == plain.size() && std::ranges::equal(plain, expected) && reader.finish();
        };
        if (receive(ss::Bytes{vector}.first(2*size+26), payload)) return 2;
        Fixture::wall = 73;
        if (receive(vector, payload)) return 3;
        Fixture::wall = 42;
        request[0] ^= 1;
        if (receive(vector, payload)) return 4;
        request[0] ^= 1;
        auto bad = vector;
        bad[size] ^= 1;
        if (receive(bad,payload)) return 5;
        bad = vector;
        bad.back() ^= 1;
        if (receive(bad,payload)) return 9;
        auto client = setup.outgoing(request);
        net::RecordReader reader;
        Bytes overflow;
        std::array<std::uint8_t,3> plain{};
        auto first = reader.feed(*setup.first, client.get(), vector, plain, overflow);
        if (!first || !first->has_frame || first->direct_written != 3 || plain != payload) return 7;
        auto next = record(server,payload);
        auto step = reader.feed(ss::records, client.get(), next, plain, overflow);
        if (!step || !step->has_frame || plain != payload) return 8;
        for (std::size_t n : {4096u,16384u,16385u,65535u}) {
            Bytes data(n,0x29), wire(n+35,0xff), out(n);
            std::size_t written = 0;
            if (ss::send_record(server.get(), data.data(), n, wire.data(), wire.size(), &written, 0) ||
                written != n+34 || wire.back()!=0xff) return 22;
            auto direct = reader.feed(ss::records, client.get(), ss::Bytes{wire}.first(written), out, overflow);
            if (!direct || direct->direct_written != n || out != data) return 23;
            auto buffered = record(server, data);
            auto spilled = reader.feed(ss::records, client.get(), buffered, plain, overflow);
            if (!spilled || !spilled->has_overflow || overflow != data) return 25;
            overflow.clear();
        }
        for (std::size_t split=1; split<payload.size()+34; ++split) {
            auto frame = record(server,payload);
            if (frame.size()!=payload.size()+34) return 27;
            std::array<std::uint8_t,2> tiny{};
            auto a=reader.feed(ss::records,client.get(),ss::Bytes{frame}.first(split),tiny,overflow);
            if (!a || a->consumed!=split || a->has_frame || !overflow.empty()) return 28;
            auto b=reader.feed(ss::records,client.get(),ss::Bytes{frame}.subspan(split),tiny,overflow);
            if (!b || !b->has_overflow || b->direct_written || b->consumed!=frame.size()-split ||
                !std::ranges::equal(overflow,payload)) return 29;
            overflow.clear();
        }
        std::array<std::uint8_t,36> short_output{};
        std::size_t written = 0;
        if (!reader.finish() || !ss::send_record(server.get(), payload.data(), payload.size(),
                short_output.data(),short_output.size(),&written,0) || written) return 26;
        if (ss::send_record(server.get(), nullptr, 0, short_output.data(), short_output.size(), &written, 0) == NX_READY)
            return 10;
        Bytes large(65535,0x42);
        ss::Channel max_writer(crypto);
        salt[0] ^= 1;
        if (!max_writer.start(key,salt)) return 11;
        if (!receive(initial(max_writer,salt,request,large),large)) return 12;
        large.push_back(0);
        if (!record(server,large).empty()) return 13;

        // A zero-length first record is authenticated and consumed without
        // signaling EOF. The following record starts at the next nonce.
        ss::Channel zero(crypto);
        salt[0] ^= 2;
        if (!zero.start(key,salt)) return 14;
        Bytes short_header(ss::fixed_size+size-1);
        if (zero.prefix(42,request,0,short_header)) return 18;
        auto empty = initial(zero,salt,request,{});
        if (!receive(empty,{})) return 15;
        Bytes subsequent(payload.size()+ss::frame_overhead);
        if (!zero.frame(payload,subsequent)) return 16;
        empty.append_range(subsequent);
        auto resumed = setup.outgoing(request);
        net::RecordDrain drain;
        auto input = ss::Bytes{empty};
        auto special = setup.first;
        auto got = drain.drain(ss::records,resumed.get(),input,plain,&special);
        if (!got || *got != 3 || plain != payload || special || !input.empty()) return 17;
        if (!zero.frame(payload,subsequent)) return 30;
        subsequent.back() ^= 1;
        input = subsequent;
        if (drain.drain(ss::records,resumed.get(),input,plain,&special) ||
            drain.drain(ss::records,resumed.get(),input,plain,&special) || drain.finish()) return 31;
    }
    std::println("Shadowsocks 2022 response vectors passed");
}
