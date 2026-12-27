import std;
import dns.message;
import dns.reverse;

namespace {
    std::atomic<bool> fail{false};
    std::atomic<std::size_t> attempts{0};
    std::atomic<std::size_t> fail_at{std::numeric_limits<std::size_t>::max()};
}
void* operator new(std::size_t size) {
    auto attempt=attempts.fetch_add(1,std::memory_order_relaxed);
    if (fail.load(std::memory_order_relaxed) || attempt==fail_at.load(std::memory_order_relaxed)) throw std::bad_alloc{};
    if (auto* p=std::malloc(size ? size : 1)) return p;
    throw std::bad_alloc{};
}
void* operator new[](std::size_t size) { return ::operator new(size); }
void operator delete(void* p) noexcept { std::free(p); }
void operator delete[](void* p) noexcept { std::free(p); }
void operator delete(void* p,std::size_t) noexcept { std::free(p); }
void operator delete[](void* p,std::size_t) noexcept { std::free(p); }

int main() {
    using namespace dns;
    auto a0 = attempts.load();
    ReverseCache huge(65536, 1, {1, 2});
    if (attempts.load() != a0 || huge.storage_bytes() != 0) return 1;
    auto htok = huge.token();
    Address a{{192,0,2,1},4};
    fail.store(true);
    if (huge.record(1,"oom.test",std::span(&a,1),10,1000,htok) != ReverseRecord::unavailable) return 1;
    fail.store(false);
    if (huge.lookup(1,a,1000).has_value()) return 1;
    if (huge.record(1,"recovered.test",std::span(&a,1),10,12000,htok) != ReverseRecord::stored) return 1;

    ReverseCache cache(8,2,{3,4});
    auto token=cache.token();
    AddressAnswer answer{"example.test",{"example.test"},{a},20};
    std::array<Address,8> warm{};
    for (std::size_t i=0;i<warm.size();++i) warm[i]={{10,0,0,static_cast<std::uint8_t>(i+1)},4};
    if (cache.record(1,"warm.test",warm,1,0,token) != ReverseRecord::stored) return 1;
    if (!cache.clear()) return 1; token=cache.token();
    auto before=attempts.load();
    fail.store(true);
    bool ok=true;
    try {
        for (unsigned i=1;i<=2000;++i) {
            Address current{{10,0,static_cast<std::uint8_t>(i>>8),static_cast<std::uint8_t>(i)},4};
            auto now=std::uint64_t(i)*2000;
            ok &= cache.record(1,"example.test",std::span(&current,1),1,now,token)==ReverseRecord::stored;
            ok &= cache.lookup(1,current,now).has_value();
        }
        ok &= cache.clear(); token=cache.token();
        ReverseTransaction transaction(cache,token,1,"example.test");
        ok &= transaction.stage(answer,true,4'000'500);
        ok &= transaction.finish(true,4'000'500)==ReverseCommit::published;
        ok &= cache.lookup(1,a,4'000'500).has_value();
    } catch (...) { ok=false; }
    fail.store(false);
    auto after=attempts.load();
    if (!ok || before!=after) {
        std::cerr << "reverse operations allocated or failed: " << before << " -> " << after << '\n';
        return 2;
    }
    answer.addresses.resize(129,a);
    ReverseTransaction spill(cache,token,1,"example.test");
    fail.store(true);
    auto staged=spill.stage(answer,true,4'000'501);
    fail.store(false);
    if (staged || spill.finish(true,4'000'501)!=ReverseCommit::invalid) return 3;
    std::cout << "reverse construction failure and allocation-free operations passed\n";
}
