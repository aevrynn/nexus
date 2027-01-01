import std;
import plugin.shadowsocks.wire;
import plugin.shadowsocks.clock;
import plugin.shadowsocks.salts;
namespace s = ss2022;
using Steady = std::chrono::steady_clock;
auto stamp(Steady::time_point now, std::uint64_t wall) -> s::Stamp {
    return {std::chrono::duration_cast<std::chrono::nanoseconds>(now.time_since_epoch()).count(), wall};
}

template<std::size_t capacity>
struct Replay {
    s::SaltTable<capacity> salts;

    auto admit(s::Bytes salt, Steady::time_point time, std::uint64_t wall) {
        auto now = stamp(time, wall);
        return salts.admit(salt, now, wall, [=] -> s::Result<s::Stamp> { return now; });
    }
    auto admit_current(s::Bytes salt, std::uint64_t timestamp) {
        auto sample = [] -> s::Result<s::Stamp> {
            auto seconds = std::chrono::duration_cast<std::chrono::seconds>(
                std::chrono::system_clock::now().time_since_epoch()).count();
            return stamp(Steady::now(), static_cast<std::uint64_t>(seconds));
        };
        return salts.admit(salt, *sample(), timestamp, sample);
    }
    auto size() { return salts.size(); }
};
using namespace std::chrono_literals;
int main() {
    auto start=std::chrono::steady_clock::time_point{};
    std::array<std::uint8_t,16> a{},b{}; b[0]=1;
    std::array<std::uint8_t,32> c{};
    Replay<2> table;
    if (!table.admit(a,start,1000) || table.admit(a,start+60s,1060).error()!=s::Error::duplicate) return 1;
    if (table.admit(b,start+59s,1059).error()!=s::Error::reversed || table.size()!=1) return 2;
    if (!table.admit(b,start+60s,1060) || table.admit(c,start+60s,1060).error()!=s::Error::full) return 3;
    if (table.admit(a,start+61s+999ms,1061).error()!=s::Error::duplicate) return 4;
    if (!table.admit(c,start+62s,1062) || table.size()!=2) return 5;
    if (table.admit(a,start+62s,1062).error()!=s::Error::full) return 6;
    if (table.admit(std::span{a}.first(15),start+200s,1200).error()!=s::Error::length || table.size()!=2) return 7;
    if (table.admit(c,start+60s,1060).error()!=s::Error::reversed || table.size()!=2) return 8;
    if (table.admit(a,start+123s,1000).error()!=s::Error::reversed || table.size()!=2) return 9;
    if (!table.admit(a,start+124s,1124) || table.size()!=1) return 10;
    Replay<0> empty; if (empty.admit(a,start,1000).error()!=s::Error::full) return 11;
    Replay<4> clock; if (!clock.admit(a,start,1000)) return 12;
    if (!clock.admit(b,start+10s,1009)) return 13; // whole-second sampling tolerance
    if (clock.admit(c,start+20s,1018).error()!=s::Error::reversed) return 14;
    if (!clock.admit(c,start+20s,1100)) return 15; // forward jump raises the watermark
    if (clock.admit(a,start+21s,1021).error()!=s::Error::reversed) return 16;
    if (clock.admit(a,start+82s,1100).error()!=s::Error::reversed) return 17;
    {
        constexpr std::size_t workers=32;
        Replay<workers> shared; std::latch gate(workers); std::atomic<unsigned> accepted=0, duplicate=0;
        std::vector<std::jthread> threads;
        for (std::size_t i=0;i<workers;++i) threads.emplace_back([&] {
            gate.arrive_and_wait(); auto result=shared.admit(a,start,1000);
            if (result) ++accepted; else if (result.error()==s::Error::duplicate) ++duplicate;
        });
        threads.clear();
        if (accepted!=1 || duplicate!=workers-1 || shared.size()!=1) return 18;
    }
    {
        constexpr std::size_t workers=32, capacity=8;
        Replay<capacity> shared; std::latch gate(workers); std::atomic<unsigned> accepted=0, full=0;
        std::vector<std::jthread> threads;
        for (std::size_t i=0;i<workers;++i) threads.emplace_back([&,i] {
            std::array<std::uint8_t,16> salt{}; salt[0]=static_cast<std::uint8_t>(i);
            gate.arrive_and_wait(); auto result=shared.admit(salt,start,1000);
            if (result) ++accepted; else if (result.error()==s::Error::full) ++full;
        });
        threads.clear();
        if (accepted!=capacity || full!=workers-capacity || shared.size()!=capacity) return 19;
    }
    {
        Replay<2> current;
        auto wall=static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::seconds>(
            std::chrono::system_clock::now().time_since_epoch()).count());
        if (current.admit_current(a,wall-31).error()!=s::Error::timestamp || current.size()!=0) return 20;
        if (!current.admit_current(a,wall) || current.admit_current(a,wall).error()!=s::Error::duplicate) return 21;
    }
    {
        // Exercise the production capacity and verify both indexing and expiry.
        constexpr std::size_t capacity=65536;
        Replay<capacity> large;
        auto salt_for=[](std::size_t value) {
            std::array<std::uint8_t,16> salt{};
            salt[0]=static_cast<std::uint8_t>(value>>8);
            salt[1]=static_cast<std::uint8_t>(value);
            return salt;
        };
        for (std::size_t i=0;i<capacity;++i)
            if (!large.admit(salt_for(i),start,1000)) return 22;
        for (std::size_t i : {std::size_t{0},capacity/2,capacity-1})
            if (large.admit(salt_for(i),start+61s,1061).error()!=s::Error::duplicate) return 23;
        std::array<std::uint8_t,32> same_prefix{};
        if (large.admit(same_prefix,start+61s,1061).error()!=s::Error::full) return 24;
        if (!large.admit(same_prefix,start+62s,1062) || large.size()!=1) return 25;
        if (!large.admit(salt_for(0),start+62s,1062) || large.size()!=2) return 26;
        if (large.admit(same_prefix,start+62s,1062).error()!=s::Error::duplicate) return 27;
    }
    {
        // Wall-clock rollback must fail closed during cooldown, then recover safely.
        Replay<4> rb;
        if (!rb.admit(a, start, 5000)) return 28;
        if (rb.admit(b, start + 10s, 4995).error() != s::Error::reversed) return 29;
        if (rb.admit(c, start + 71s, 5061).error() != s::Error::reversed) return 30;
        if (!rb.admit(c, start + 72s, 5062)) return 31;

        Replay<4> large_rb;
        if (!large_rb.admit(a, start, 5000)) return 32;
        if (large_rb.admit(b, start + 10s, 1400).error() != s::Error::reversed) return 33;
        if (large_rb.admit(c, start + 72s, 1462).error() != s::Error::reversed) return 34;
        if (large_rb.admit(c, start + 73s, 5061).error() != s::Error::reversed) return 35;
        if (!large_rb.admit(c, start + 74s, 5062)) return 36;
    }
    {
        // Fast-path clock boundary: (10s, 1009) is at the exact 1s tolerance edge;
        // (10.999s, 1009) must pass while (11s, 1009) MUST fail as time_reversed!
        Replay<8> edge;
        std::array<std::uint8_t,16> s0{}, s1{}, s2{}, s3{};
        s1[0] = 1; s2[0] = 2; s3[0] = 3;
        if (!edge.admit(s0, start, 1000)) return 37;
        if (!edge.admit(s1, start + 10s, 1009)) return 38;
        if (!edge.admit(s2, start + 10s + 999ms, 1009)) return 39;
        if (edge.admit(s3, start + 11s, 1009).error() != s::Error::reversed) return 40;
    }
    {
        // Fast-path expiry exactness: admit at start + 61s, then fast-path admit at start + 62s
        // within the same wall second (1061) must still expire start + 0s entry in size().
        Replay<512> exp_tbl;
        std::array<std::uint8_t,16> s0{}, s1{}, s2{};
        s1[0] = 1; s2[0] = 2;
        if (!exp_tbl.admit(s0, start, 1000)) return 41;
        if (!exp_tbl.admit(s1, start + 61s, 1061)) return 42;
        if (!exp_tbl.admit(s2, start + 62s, 1061)) return 43;
        if (exp_tbl.size() != 2) return 44;
    }
    {
        // Exact-capacity multi-worker stress on sharded batch threshold (capacity = 512 >= 256).
        constexpr std::size_t kWorkers = 8, kPerWorker = 128, kCapacity = 512;
        Replay<kCapacity> shared;
        std::latch gate(kWorkers);
        std::atomic<std::size_t> accepted{0}, full{0}, other_err{0};
        std::vector<std::jthread> threads;
        for (std::size_t t = 0; t < kWorkers; ++t) {
            threads.emplace_back([&, t] {
                gate.arrive_and_wait();
                for (std::size_t i = 0; i < kPerWorker; ++i) {
                    std::array<std::uint8_t,16> salt{};
                    salt[0] = static_cast<std::uint8_t>((t * 3 + i) & 0xff);
                    salt[1] = static_cast<std::uint8_t>(t);
                    salt[2] = static_cast<std::uint8_t>(i);
                    auto res = shared.admit(salt, start, 1000);
                    if (res) accepted.fetch_add(1, std::memory_order_relaxed);
                    else if (res.error() == s::Error::full) full.fetch_add(1, std::memory_order_relaxed);
                    else other_err.fetch_add(1, std::memory_order_relaxed);
                }
            });
        }
        threads.clear();
        if (other_err.load() != 0 || accepted.load() != kCapacity ||
            full.load() != kWorkers * kPerWorker - kCapacity || shared.size() != kCapacity) return 45;
    }
    {
        // 8-worker high-throughput admit_current stress (lock-free fast clock + sharded local_reserved).
        constexpr std::size_t kWorkers = 8, kPerWorker = 8000;
        Replay<kWorkers * kPerWorker + 1024> fast;
        auto wall = static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::seconds>(
            std::chrono::system_clock::now().time_since_epoch()).count());
        std::latch gate(kWorkers);
        std::atomic<std::size_t> accepted{0}, dup{0}, failed{0};
        std::vector<std::jthread> threads;
        for (std::size_t t = 0; t < kWorkers; ++t) {
            threads.emplace_back([&, t] {
                gate.arrive_and_wait();
                for (std::size_t i = 0; i < kPerWorker; ++i) {
                    std::array<std::uint8_t,16> salt{};
                    salt[0] = static_cast<std::uint8_t>(i & 0xff);
                    salt[1] = static_cast<std::uint8_t>((i >> 8) & 0xff);
                    salt[2] = static_cast<std::uint8_t>(t);
                    salt[3] = 0x5a;
                    auto res = fast.admit_current(salt, wall);
                    if (res) accepted.fetch_add(1, std::memory_order_relaxed);
                    else failed.fetch_add(1, std::memory_order_relaxed);
                }
                // Replay first 16 salts from this worker; every one must reject as duplicate!
                for (std::size_t i = 0; i < 16; ++i) {
                    std::array<std::uint8_t,16> salt{};
                    salt[0] = static_cast<std::uint8_t>(i & 0xff);
                    salt[1] = static_cast<std::uint8_t>((i >> 8) & 0xff);
                    salt[2] = static_cast<std::uint8_t>(t);
                    salt[3] = 0x5a;
                    auto res = fast.admit_current(salt, wall);
                    if (!res && res.error() == s::Error::duplicate) dup.fetch_add(1, std::memory_order_relaxed);
                    else failed.fetch_add(1, std::memory_order_relaxed);
                }
            });
        }
        threads.clear();
        if (failed.load() != 0 || accepted.load() != kWorkers * kPerWorker ||
            dup.load() != kWorkers * 16 || fast.size() != kWorkers * kPerWorker) return 46;
    }
    {
        // P4B-M2: Backward steady_clock samples inside a published fast-clock window MUST be rejected
        // on BOTH fast path (same wall second) and slow path (advanced wall second).
        Replay<16> mono;
        auto mk = [](std::uint8_t tag) { std::array<std::uint8_t, 16> x{}; x[0] = tag; x[15] = 0x77; return x; };
        if (!mono.admit(mk(1), start + 10s, 2000)) return 47;
        // Advances fast-clock HWM without taking clock_mutex_.
        if (!mono.admit(mk(2), start + 10s + 500ms, 2000)) return 48;
        // Same wall second, earlier steady_clock inside [10s, 12s) window -> MUST reject as time_reversed!
        if (mono.admit(mk(3), start + 10s + 400ms, 2000).error() != s::Error::reversed) return 49;
        if (mono.admit(mk(4), start + 10s, 2000).error() != s::Error::reversed) return 50;
        // Different wall second (slow path) with steady_clock behind fast-path HWM -> MUST also reject!
        if (mono.admit(mk(5), start + 10s + 450ms, 2001).error() != s::Error::reversed) return 51;
        // Equal or greater steady_clock still succeeds cleanly.
        if (!mono.admit(mk(6), start + 10s + 500ms, 2000)) return 52;
        if (!mono.admit(mk(7), start + 10s + 600ms, 2000)) return 53;
        if (mono.size() != 4) return 54;
    }
    {
        // P4B-M3: Shard-local batch reservations must drain across all shards with zero false Error::full.
        constexpr std::size_t kCap = 256;
        Replay<kCap> table;
        auto mk = [](std::uint8_t shard, std::uint16_t seq) {
            std::array<std::uint8_t, 16> x{};
            x[0] = shard; x[1] = static_cast<std::uint8_t>(seq >> 8); x[2] = static_cast<std::uint8_t>(seq);
            return x;
        };
        // Repeatedly fill across single-shard then cross-shard patterns + concurrent refill/drain races.
        for (int round = 0; round < 3; ++round) {
            auto const t = start + std::chrono::seconds(round * 70);
            auto const w = static_cast<std::uint64_t>(3000 + round * 70);
            // Warm batch reservations on shard 0, then fill remaining capacity on shards 1..15.
            if (!table.admit(mk(0, static_cast<std::uint16_t>(round * 1000)), t, w)) return 55;
            std::atomic<std::size_t> ok{0}, full{0}, other{0};
            std::latch gate(8);
            std::vector<std::jthread> workers;
            for (std::size_t tid = 0; tid < 8; ++tid) {
                workers.emplace_back([&, tid] {
                    gate.arrive_and_wait();
                    for (std::size_t i = 0; i < 40; ++i) {
                        auto shard = static_cast<std::uint8_t>(1 + ((tid * 7 + i) % 15));
                        auto res = table.admit(mk(shard, static_cast<std::uint16_t>(round * 1000 + tid * 64 + i)), t, w);
                        if (res) ok.fetch_add(1, std::memory_order_relaxed);
                        else if (res.error() == s::Error::full) full.fetch_add(1, std::memory_order_relaxed);
                        else other.fetch_add(1, std::memory_order_relaxed);
                    }
                });
            }
            workers.clear();
            if (other.load() != 0 || ok.load() != kCap - 1 || full.load() != 8 * 40 - (kCap - 1) || table.size() != kCap)
                return 56;
        }
    }
    std::cout << "Shadowsocks 2022 replay table passed\n";
}
