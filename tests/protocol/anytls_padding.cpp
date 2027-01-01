#include "../../include/nexus/protocol_keyed.h"
#include "../../include/nexus/protocol_multiplex.h"
import std;
import relay.module_loader;
import relay.plugin;
import plugin.anytls.padding;
import plugin.anytls.wire;
#include "../support/anytls_fixture.hpp"

namespace {
    using namespace anytls_test;
    unsigned calls = 0;
    std::uint32_t sample = 0;
    auto random_word(Byte* out, std::size_t size) noexcept -> int {
        if (size != sizeof(sample)) return -1;
        std::uint32_t word = calls++ ? 196 : sample;
        std::memcpy(out, &word, sizeof(word));
        return 0;
    }

    auto plans() -> void {
        using anytls::Padding;
        auto host = *relay::plugin::host_services();
        auto scheme = Padding::parse(anytls::default_padding, host);
        require(scheme && scheme->stop() == 8 && scheme->steps(0).size() == 1 &&
                scheme->steps(2).size() == 9 && scheme->steps(2)[1].minimum == 0 && scheme->steps(8).empty());
        require(scheme->steps(0)[0].sample(host) == 30);
        host.secure_random = random_word;
        for (auto word : {0u, 1u, 195u, 196u, 299u, 300u, 1000u, 0xffffffffu}) {
            sample = word;
            calls = 0;
            auto n = anytls::Step{100, 400}.sample(host);
            require(calls == (word < 196 ? 2u : 1u));
            require(n && *n == 100 + std::max(word, 196u) % 300);
        }
        host.secure_random = [](Byte*, std::size_t) noexcept -> int { return -1; };
        require(!anytls::Step{100, 400}.sample(host));
        auto reverse = Padding::parse("stop=2\r\n1=200-100,c\r\n", host);
        require(reverse && reverse->steps(1).size() == 2 && reverse->steps(1)[0].minimum == 100 &&
                reverse->steps(1)[0].maximum == 200);
        for (auto text : {"", "1=1-2", "stop=-1", "stop=1\nstop=2", "stop=1\n1=2-3\n1=3-4",
                          "stop=1\n01=2-3", "stop=1\n1=0-1", "stop=1\n1=1-1048577", "stop=1\n0=65535-65536",
                          "stop=1\n1=1-2,", "stop=1\n1=bad", "stop=1\n1=1--2"})
            require(!Padding::parse(text, host));
        std::string many = "stop=2\n1=c";
        for (int i = 1; i < 256; ++i) many += ",c";
        require(Padding::parse(many, host).has_value() && !Padding::parse(many + ",c", host));
    }

    auto waste(std::span<Byte const> data) -> void {
        while (!data.empty()) {
            require(data.size() >= 7 && data[0] == 0 && anytls::read16(data.data() + 1) == 0 &&
                    anytls::read16(data.data() + 3) == 0);
            auto n = anytls::read16(data.data() + 5);
            require(n && n + 7u <= data.size());
            require(std::ranges::all_of(data.subspan(7, n), [](Byte b) { return b == 0; }));
            data = data.subspan(n + 7);
        }
    }

    auto leased_padding() -> void {
        static unsigned hashes = 0;
        auto host = *relay::plugin::host_services();
        auto keys = *host.keys;
        keys.md5_fingerprint = [](nx_key_view input, Byte* out) noexcept -> int {
            ++hashes;
            return relay::plugin::host_services()->keys->md5_fingerprint(input, out);
        };
        host.keys = &keys;
        Endpoint client(NX_OUTBOUND, {"password"}, host);
        require(hashes == 1 && client.take().size() == 64);
        auto custom = frame(6, 0, "stop=5\n0=3-3\n1=128-128\n2=32-32\n3=48-48\n4=64-64");
        client.receive(custom);
        client.restart();
        require(hashes == 2 && client.take().size() == 37);
        auto first = client.open();
        require(client.take().size() == 128);
        auto fin = client.finish(first);
        require(client.take().size() == 32 && client.poll().committed == fin);
        client.release(first);

        // A padded SYN precedes another record in the same writer. Its
        // padding must leave the following destination intact.
        auto second = client.open();
        auto syn = client.take();
        require(second == 2 && syn.size() == 48 && std::ranges::equal(std::span(syn).first(7), frame(1, 2)));
        waste(std::span(syn).subspan(7));
        auto leased = client.poll();
        require(leased.committed == fin && leased.length == 64);
        Wire saved(leased.wire, leased.wire + leased.length);
        require(std::ranges::equal(std::span(saved).first(14), frame(2, 2, Wire{1, 127, 0, 0, 1, 1, 187})));
        waste(std::span(saved).subspan(14));

        // Changing the next packet's scheme never reshapes a leased write.
        auto reset = frame(6, 0, anytls::default_padding);
        client.receive(reset);
        auto repeated = client.poll();
        require(hashes == 2 && repeated.wire == leased.wire && repeated.length == leased.length &&
                repeated.committed == fin && client.take() == saved);
        require(client.poll().committed > fin && !client.poll().length);
        client.release(second);
        client.restart();
        require(client.take().size() == 64);
    }

    auto padding() -> void {
        Endpoint client(NX_OUTBOUND);
        Wire payload{0, 1, 2, 255};
        auto prefix = frame(2, 1, payload);
        for (std::size_t n : {11u, 12u, 18u, 19u, 30u, 65535u, 65536u, 1048576u}) {
            client.restart();
            (void)client.take();
            auto update = frame(6, 0, std::format("stop=4\n2={0}-{0}\n3=11-11,{0}-{0}", n));
            client.receive(update);
            auto id = client.open();
            (void)client.drain();
            auto ticket = client.write(id, payload);
            auto output = client.take();
            require(output.size() <= n && output.size() >= prefix.size() && n - output.size() <= 7);
            require(std::ranges::equal(std::span(output).first(prefix.size()), prefix));
            waste(std::span(output).subspan(prefix.size()));
            require(client.poll().committed == ticket);
            auto pending = client.write(id, payload);
            require(client.take() == prefix && client.poll().committed < pending);
            auto standalone = client.take();
            require(standalone.size() == n + ((n + 65534) / 65535) * 7);
            waste(standalone);
            require(client.poll().committed == pending);
            client.release(id);
        }
        auto stopped = frame(6, 0, "stop=0\n0=30-30\n1=999-999");
        client.receive(stopped);
        client.restart();
        require(client.take().size() == 64);
        auto id = client.open();
        require(client.take().size() == 84 && !client.poll().length);
        client.release(id);
    }
}

auto main() -> int {
    plans();
    padding();
    leased_padding();
    std::println("AnyTLS bounded padding, unbiased sampling, split writes and exact waste framing passed");
}
