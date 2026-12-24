import std;
import quic.native_memory;
struct Heap {
    static inline bool fail=false;static inline std::size_t blocks=0;
    static auto allocate(std::size_t bytes) noexcept -> void* {if(fail)return nullptr;auto* p=std::malloc(bytes);if(p)++blocks;return p;}
    static auto release(void* p) noexcept -> void {--blocks;std::free(p);}
};
namespace {
    constexpr std::size_t block = 16384;
    constexpr std::size_t payload = quic::NativeMemory<>::receive_block_bytes;

    auto native_resize() -> bool {
        quic::NativeMemory<> memory(4096);
        auto api=memory.transport();
        auto* ptr=api.malloc(32,api.user_data);
        if (!ptr) return false;
        auto header=memory.used()-32;
        std::memset(ptr,0x35,32);
        for (auto bytes : {512u,16u}) {
            auto* next=api.realloc(ptr,bytes,api.user_data);
            if (!next) { api.free(ptr,api.user_data); return false; }
            ptr=next;
            if (memory.used()!=header+bytes || static_cast<unsigned char*>(ptr)[15]!=0x35) {
                api.free(ptr,api.user_data);
                return false;
            }
        }
        api.free(ptr,api.user_data);
        return memory.reserved()==0;
    }

    auto resize_with_spare() -> bool {
        quic::NativeMemory<> memory(2 * block);
        auto api = memory.transport();
        auto* ptr = api.malloc(128, api.user_data);
        auto* spare = api.malloc(payload, api.user_data);
        if (!ptr || !spare) return false;
        api.free(spare, api.user_data);
        std::memset(ptr, 0x56, 128);
        for (auto size : {512u, 64u}) {
            ptr = api.realloc(ptr, size, api.user_data);
            if (!ptr || memory.used() != size + block - payload ||
                memory.reserved() != memory.used() + block || static_cast<unsigned char*>(ptr)[63] != 0x56) return false;
        }
        ptr = api.realloc(ptr, payload, api.user_data);
        if (ptr != spare || memory.used() != block || memory.reserved() != block) return false;
        ptr = api.realloc(ptr, 64, api.user_data);
        if (!ptr || static_cast<unsigned char*>(ptr)[63] != 0x56) return false;
        auto* cached = api.malloc(payload, api.user_data);
        if (!cached) return false;
        api.free(cached, api.user_data);
        auto remaining = memory.limit() - memory.used() - (block - payload);
        if (api.realloc(ptr, remaining + 1, api.user_data) || memory.reserved() != memory.used() + block) return false;
        ptr = api.realloc(ptr, remaining, api.user_data);
        if (!ptr || memory.reserved() != memory.used() || static_cast<unsigned char*>(ptr)[63] != 0x56) return false;
        api.free(ptr, api.user_data);
        return memory.reserved() == 0;
    }

    auto shared_cache() -> bool {
        quic::NativeMemory<> memory(2 * block);
        auto h3 = memory.http3();
        auto transport = memory.transport();
        auto* anchor = transport.malloc(128, transport.user_data);
        auto const live = memory.used();
        auto* first = h3.malloc(payload, h3.user_data);
        if (!anchor || !first || memory.used() != live + block) return false;
        std::memset(first, 0xab, payload);
        h3.free(first, h3.user_data);
        if (memory.used() != live || memory.reserved() != live + block) return false;
        for (unsigned i = 0; i < 10000; ++i) {
            auto* reused = transport.malloc(payload, transport.user_data);
            if (reused != first || memory.reserved() != memory.used()) return false;
            h3.free(reused, h3.user_data);
        }
        auto* clean = h3.calloc(payload, 1, h3.user_data);
        if (clean != first || !std::ranges::all_of(std::span(static_cast<unsigned char*>(clean), payload),
                                                  [](auto b) { return b == 0; })) return false;
        transport.free(clean, transport.user_data);
        // An incompatible request can consume the entire remaining budget.
        auto const remaining = memory.limit() - live - (block - payload);
        auto* large = h3.malloc(remaining, h3.user_data);
        if (!large || memory.reserved() != memory.limit() || memory.used() != memory.limit()) return false;
        if (h3.realloc(large, remaining, h3.user_data) != large ||
            h3.realloc(large, remaining + 1, h3.user_data)) return false;
        h3.free(large, h3.user_data);
        auto* last = h3.malloc(payload, h3.user_data);
        h3.free(last, h3.user_data);
        transport.free(anchor, transport.user_data);
        return last && !memory.used() && !memory.reserved();
    }

    auto bounded_cache() -> bool {
        quic::NativeMemory<> memory(3 * block);
        auto h3 = memory.http3();
        auto* anchor = h3.malloc(1, h3.user_data);
        auto* a = h3.malloc(payload, h3.user_data);
        auto* b = h3.malloc(payload, h3.user_data);
        if (!anchor || !a || !b) return false;
        h3.free(a, h3.user_data);
        h3.free(b, h3.user_data);
        if (memory.reserved() != memory.used() + block) return false;
        h3.free(anchor, h3.user_data);
        quic::NativeMemory<Heap> custom(3 * block);
        auto api = custom.http3();
        anchor = api.malloc(1, api.user_data);
        a = api.malloc(payload, api.user_data);
        api.free(a, api.user_data);
        if (Heap::blocks != 1 || custom.used() != custom.reserved()) return false;
        api.free(anchor, api.user_data);
        return !Heap::blocks && !memory.reserved();
    }
}

auto main()->int {
    if (!native_resize() || !resize_with_spare() || !shared_cache() || !bounded_cache()) return 12;
    using Memory=quic::NativeMemory<Heap>;Memory memory(4096);auto transport=memory.transport();auto h3=memory.http3();
    auto* first=transport.malloc(64,transport.user_data);if(!first || reinterpret_cast<std::uintptr_t>(first)%alignof(std::max_align_t))return 1;
    auto old=memory.used();std::memset(first,0x5a,64);
    if(h3.malloc(4096,h3.user_data) || memory.used()!=old)return 2;
    if(h3.calloc(std::numeric_limits<std::size_t>::max(),2,h3.user_data) || transport.malloc(std::numeric_limits<std::size_t>::max(),transport.user_data))return 3;
    Heap::fail=true;if(transport.realloc(first,128,transport.user_data) || memory.used()!=old || *static_cast<unsigned char*>(first)!=0x5a)return 4;Heap::fail=false;
    auto* second=h3.realloc(first,128,h3.user_data);if(!second || memory.used()<=old || Heap::blocks!=1)return 5;
    for(std::size_t i=0;i<64;++i)if(static_cast<unsigned char*>(second)[i]!=0x5a)return 6;
    if(transport.realloc(second,0,transport.user_data) || memory.used() || Heap::blocks)return 7;
    auto* zero=h3.calloc(16,8,h3.user_data);if(!zero)return 8;
    for(std::size_t i=0;i<128;++i)if(static_cast<unsigned char*>(zero)[i])return 9;
    h3.free(zero,h3.user_data);transport.free(nullptr,transport.user_data);
    auto* empty=transport.malloc(0,transport.user_data);if(!empty || !memory.used())return 10;transport.free(empty,transport.user_data);
    if(memory.used() || Heap::blocks)return 11;
    std::println("Production shared native memory={} alignment/overflow/calloc/realloc-denial-preserve/overlap-budget/empty/null-free/pass, outstanding0",sizeof(Memory));
}
