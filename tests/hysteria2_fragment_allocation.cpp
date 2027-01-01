#include "../include/nexus/protocol_quic_profile.h"
import std;
import plugin.hysteria2.wire;
import plugin.hysteria2.sessions;
namespace h = hy2_plugin;
namespace {
    std::ptrdiff_t allowance=-1;
    std::size_t live=0,last_size=0;
    auto allocate(std::size_t size,std::size_t alignment=0) -> void* {
        if (!allowance) throw std::bad_alloc();
        if (allowance>0) --allowance;
        size=std::max<std::size_t>(size,1);
        if (alignment && size>std::numeric_limits<std::size_t>::max()-(alignment-1)) throw std::bad_alloc();
        auto* result=alignment ? std::aligned_alloc(alignment,((size+alignment-1)/alignment)*alignment) : std::malloc(size);
        if (!result) throw std::bad_alloc();
        ++live;last_size=size;return result;
    }
    auto release(void* pointer) noexcept -> void { if (pointer) { --live; std::free(pointer); } }
}
auto operator new(std::size_t size) -> void* { return allocate(size); }
auto operator new[](std::size_t size) -> void* { return allocate(size); }
auto operator new(std::size_t size,std::align_val_t alignment) -> void* { return allocate(size,static_cast<std::size_t>(alignment)); }
auto operator new[](std::size_t size,std::align_val_t alignment) -> void* { return allocate(size,static_cast<std::size_t>(alignment)); }
auto operator delete(void* value) noexcept -> void { release(value); }
auto operator delete[](void* value) noexcept -> void { release(value); }
auto operator delete(void* value,std::size_t) noexcept -> void { release(value); }
auto operator delete[](void* value,std::size_t) noexcept -> void { release(value); }
auto operator delete(void* value,std::align_val_t) noexcept -> void { release(value); }
auto operator delete[](void* value,std::align_val_t) noexcept -> void { release(value); }
auto operator delete(void* value,std::size_t,std::align_val_t) noexcept -> void { release(value); }
auto operator delete[](void* value,std::size_t,std::align_val_t) noexcept -> void { release(value); }

namespace {
    constexpr std::size_t capacity = 32u << 20;
    constexpr auto admit = [](nx_quic_flow) { return true; };
    constexpr nx_quic_flow owner{1,1};
    constexpr std::array<std::uint8_t,2> head{1,2}, tail{3,4};
    constexpr std::array<std::uint8_t,4> all{1,2,3,4};
    constexpr std::string_view address = "long-address-outside-small-string.test:443";

    auto fails_after(std::ptrdiff_t allocations, auto&& operation) -> bool {
        struct Limit {
            ~Limit() { allowance = -1; }
        } reset;
        allowance = allocations;
        try {
            operation();
            return false;
        } catch (std::bad_alloc const&) {
            return true;
        }
    }
    auto retained(std::size_t bytes) -> bool {
        if (!h::Fragments::reserve(capacity - bytes)) return false;
        auto extra = h::Fragments::reserve(1);
        h::Fragments::release(capacity - bytes + extra);
        return !extra;
    }

    auto fragment_rollback() -> bool {
        // Exhaust every allocation point during insertion, including vector
        // growth and copying a long address, with another partial in flight.
        auto before = live;
        for (int n = 0; n < 16; ++n) {
            if (live != before || !retained(0)) return false;
            h::Fragments assembly;
            unsigned delivered{};
            auto feed = [&](std::uint16_t id, std::uint8_t index) {
                assembly.feed(owner,{1,id,index,2,address,index ? tail : head},1,true,[&](h::Bytes bytes) {
                    delivered += std::ranges::equal(bytes,all) ? 1 : 100;
                });
            };
            feed(1,0);
            auto baseline = live;
            auto failed = fails_after(n,[&] { feed(2,0); });
            if (failed) {
                if (live != baseline || !retained(head.size())) return false;
                feed(2,0);
            }
            if (!retained(head.size() * 2) || delivered) return false;
            feed(1,1);
            if (!retained(head.size()) || delivered != 1) return false;
            feed(2,1);
            if (!retained(0) || delivered != 2 || assembly.expiry()) return false;
            if (!failed) return n > 1;
        }
        return false;
    }

    auto completion_retry() -> bool {
        h::Fragments assembly;
        static_assert(sizeof(assembly) < 100 * 1024);
        unsigned delivered{};
        auto feed = [&](std::uint8_t index, h::Bytes bytes) {
            assembly.feed(owner,{1,1,index,3,"x:1",bytes},1,true,[&](h::Bytes result) {
                delivered += std::ranges::equal(result,all) ? 1 : 100;
            });
        };
        feed(0,head);
        auto before = live;
        if (!fails_after(0,[&] { feed(1,std::span(tail).first(1)); }) ||
            !retained(2) || delivered || live != before) return false;
        feed(1,std::span(tail).first(1));
        before = live;
        auto finish = [&] { feed(2,std::span(tail).last(1)); };
        if (!fails_after(0,finish) || !retained(3) || delivered || live != before) return false;
        return !fails_after(1,finish) && last_size == all.size() && delivered == 1 &&
            !assembly.expiry() && retained(0);
    }

    auto inline_packets() -> bool {
        h::Fragments assembly;
        std::vector<std::uint8_t> maximum(65535,42);
        auto before = live;
        unsigned delivered{};
        auto submit = [&](h::Bytes bytes) {
            for (unsigned n = 0; n < 16; ++n)
                assembly.feed(owner,{1,1,0,1,"a:1",bytes},1,true,[&](h::Bytes result) {
                    delivered += result.data() == bytes.data() && result.size() == bytes.size() ? 1 : 100;
                });
        };
        auto failed = fails_after(0,[&] { submit({}); submit(head); submit(maximum); });
        return !failed && delivered == 48 && live == before && retained(0);
    }

    auto transmitter() -> bool {
        h::Transmitter sender;
        std::vector<std::uint8_t> maximum(65535,42);
        auto remaining = maximum.size();
        auto failed = fails_after(0,[&] {
            if (sender.submit(1,address,maximum,1200) != NX_QUIC_PENDING) return;
            nx_quic_bytes header{}, bytes{};
            while (sender.pending(header,bytes) == NX_QUIC_OK) {
                if (!bytes.size || bytes.data != maximum.data() + maximum.size() - remaining ||
                    bytes.size > remaining || header.size + bytes.size > 1200) return;
                remaining -= bytes.size;
                if (sender.accepted() != NX_QUIC_PENDING) break;
            }
        });
        return !failed && !remaining;
    }

    auto shared_budget() -> bool {
        if (!h::Fragments::reserve(capacity - head.size())) return false;
        h::Fragments first, second;
        auto feed = [](h::Fragments& assembly) {
            assembly.feed(owner,{1,1,0,2,"x:1",head},1,true,[](h::Bytes) {});
        };
        feed(first);
        if (fails_after(0,[&] { feed(second); }) || second.expiry() || !first.expiry()) return false;
        first.expire(1,owner);
        feed(second);
        if (!second.expiry()) return false;
        second.expire(5'000'000'001);
        h::Fragments::release(capacity - head.size());
        return retained(0);
    }

    auto session_growth() -> bool {
        h::Sessions sessions;
        std::array<nx_quic_flow,8> flows;
        for (std::uint32_t i = 0; i < flows.size(); ++i) {
            auto flow = sessions.acquire(i,1,true,admit);
            if (!flow) return false;
            flows[i] = *flow;
        }
        for (int n = 0; n < 2; ++n) {
            if (!fails_after(n,[&] { (void)sessions.acquire(8,1,true,admit); })) return false;
            for (auto flow : flows) {
                auto found = sessions.acquire(flow.id,1,false,admit);
                if (!found || !h::same(*found,flow)) return false;
            }
        }
        if (!sessions.acquire(8,1,true,admit)) return false;
        std::optional<nx_quic_flow> next;
        auto failed = fails_after(0,[&] {
            sessions.release(flows.front());
            next = sessions.acquire(0,2,true,admit);
        });
        return !failed && next && !h::same(*next,flows.front()) &&
            !sessions.acquire(0,2,false,admit,flows.front().generation);
    }
}

auto main() -> int {
    auto before = live;
    if (!fragment_rollback() || live != before) return 1;
    if (!completion_retry() || live != before) return 2;
    if (!inline_packets() || live != before) return 3;
    if (!transmitter() || live != before) return 4;
    if (!shared_budget() || live != before) return 5;
    if (!session_growth() || live != before) return 6;
    std::println("Hy2 allocation failure rollback, completion retry, inline delivery and shared budget passed");
}
