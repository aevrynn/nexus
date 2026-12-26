#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

import std;
import containers.inplace_vector;
import containers.ring_queue;
import functional;
import utility;
import platform.ip_address;
import platform.os_fs;
import platform.process_owner;

template <class T>
inline auto require(T const& cond, std::source_location loc = std::source_location::current()) -> void {
    if (!static_cast<bool>(cond)) { std::cerr << "FAIL " << loc.file_name() << ":" << loc.line() << "\n"; std::exit(1); }
}

// Check the type from the project's std BMI, not just a macro on this translation unit.
static_assert(__can_pass_in_regs(std::unique_ptr<int>));
static_assert(__can_pass_in_regs(std::unique_ptr<int[]>));
static_assert(sizeof(functional::function_ref<void()>) == 2 * sizeof(void*));
static_assert(std::is_trivially_copyable_v<functional::function_ref<int(int)>>);
static_assert(std::is_trivially_destructible_v<functional::function_ref<int(int)>>);
static_assert(std::default_initializable<containers::inplace_vector<int, 4>>);
static_assert(std::default_initializable<utility::atomic_shared_ptr<int>>);

namespace {
    struct Tracked {
        inline static int live = 0;
        std::string label;
        explicit Tracked(std::string s = "default") : label(std::move(s)) { ++live; }
        Tracked(Tracked const& o) : label(o.label) { ++live; }
        Tracked(Tracked&& o) noexcept : label(std::move(o.label)) { ++live; }
        auto operator=(Tracked const& o) -> Tracked& { label = o.label; return *this; }
        auto operator=(Tracked&& o) noexcept -> Tracked& { label = std::move(o.label); return *this; }
        ~Tracked() { --live; }
        auto operator==(Tracked const& o) const -> bool { return label == o.label; }
    };

    auto sum_via_ref(int a, int b) noexcept -> int { return a + b; }
}

template<std::size_t N>
auto check_ring() -> void {
    containers::BoundedRing<Tracked, N> queue;
    for (std::size_t i = 0; i < N; ++i) require(queue.emplace_back(std::to_string(i)));
    require(queue.full() && !queue.emplace_back("overflow"));
    for (std::size_t i = 0; i < N / 2; ++i) {
        require(queue.front().label == std::to_string(i));
        queue.pop_front();
        require(queue.emplace_back(std::to_string(i + N)));
    }
    auto next = std::move(queue);
    require(queue.empty() && std::size_t(Tracked::live) == N);
    require(queue.emplace_back("overwrite"));
    queue = std::move(next);
    require(next.empty() && std::size_t(Tracked::live) == N);
    auto const& view = queue;
    for (std::size_t i = 0; i < N; ++i) require(view[i].label == std::to_string(i + N / 2));
    while (!queue.empty()) queue.pop_front();
    require(Tracked::live == 0 && queue.emplace_back("single"));
    queue.clear();
    require(Tracked::live == 0 && queue.empty());
    require(queue.emplace_back("again") && queue.emplace_back("again2"));
}

int main() {
    check_ring<4>();
    check_ring<64>();
    check_ring<129>();
    check_ring<2048>();
    require(Tracked::live == 0);
    {
        containers::inplace_vector<Tracked, 4> vec;
        require(vec.empty() && vec.max_size() == 4 && vec.capacity() == 4);
        require(vec.try_emplace_back("a") != nullptr);
        require(vec.try_emplace_back("b") != nullptr);
        require(vec.try_emplace_back("c") != nullptr);
        require(vec.try_emplace_back("d") != nullptr);
        require(vec.try_emplace_back("overflow") == nullptr);
        require(vec.size() == 4);

        auto copy = vec;
        require(copy == vec && Tracked::live == 8);
        containers::erase_if(copy, [](Tracked const& t) { return t.label == "b" || t.label == "c"; });
        require(copy.size() == 2 && copy[0].label == "a" && copy[1].label == "d");
        copy.resize(3);
        require(copy.size() == 3 && copy[2].label == "default");
        auto moved = std::move(copy);
        require(moved.size() == 3);
    }
    require(Tracked::live == 0);

    {
        int factor = 3;
        auto multiply = [&](int x) noexcept { return x * factor; };
        functional::function_ref<int(int)> mul = multiply;
        require(mul(7) == 21);
        functional::function_ref<int(int) const> cmul = multiply;
        require(cmul(5) == 15);
        functional::function_ref<int(int) const noexcept> safe_mul = multiply;
        static_assert(noexcept(safe_mul(1)));
        factor = 4;
        require(safe_mul(5) == 20);
        int accum = 10;
        auto increment = [&](int x) mutable { accum += x; return accum; };
        static_assert(!std::constructible_from<functional::function_ref<int(int) const>, decltype(increment)&>);
        static_assert(!std::constructible_from<functional::function_ref<int(int) noexcept>, decltype(increment)&>);
        functional::function_ref<int(int)> mut = increment;
        require(mut(4) == 14 && accum == 14);
        functional::function_ref<int(int, int) noexcept> add = &sum_via_ref;
        require(add(19, 23) == 42);
    }

    {
        functional::move_only_function<int(int)> empty_mv;
        require(!empty_mv && empty_mv == nullptr);

        auto up = std::make_unique<int>(10);
        functional::move_only_function<int(int) const> sbo_mv = [p = std::move(up)](int x) { return *p + x; };
        require(static_cast<bool>(sbo_mv) && sbo_mv(5) == 15);
        auto moved_sbo = std::move(sbo_mv);
        require(!sbo_mv && moved_sbo(7) == 17);

        struct BigMove {
            std::array<std::uint64_t, 8> pad{};
            std::unique_ptr<int> ptr;
            auto operator()(int x) const noexcept -> int { return *ptr + x; }
        };
        functional::move_only_function<int(int) const noexcept> big_mv = BigMove{{}, std::make_unique<int>(30)};
        require(big_mv(12) == 42);
        big_mv.reset();
        require(big_mv == nullptr);

        functional::copyable_function<int(int)> empty_cp = nullptr;
        require(!empty_cp);
        int (*null_fn)(int) = nullptr;
        functional::copyable_function<int(int)> null_target_cp = null_fn;
        require(!null_target_cp);

        functional::copyable_function<int(int) const> sbo_cp = [base = 100](int x) { return base + x; };
        auto sbo_cp2 = sbo_cp;
        require(sbo_cp(1) == 101 && sbo_cp2(2) == 102);

        struct BigCopy {
            std::array<std::uint64_t, 8> pad{};
            int acc = 0;
            auto operator()(int delta) -> int { acc += delta; return acc; }
        };
        functional::copyable_function<int(int)> big_cp = BigCopy{{}, 50};
        auto big_cp2 = big_cp;
        require(big_cp(5) == 55);
        require(big_cp2(10) == 60);
        require(big_cp(1) == 56);

        auto twice = [](int x) noexcept { return 2 * x; };
        functional::move_only_function<int(int) noexcept> move_cb;
        functional::copyable_function<int(int) noexcept> copy_cb;
        functional::copyable_function<int(int) const noexcept> const_cb;
        static_assert(!std::copy_constructible<decltype(move_cb)>);
        static_assert(noexcept(move_cb(0)) && noexcept(copy_cb(0)) && noexcept(std::as_const(const_cb)(0)));
        static_assert(!std::is_assignable_v<decltype(move_cb)&, BigCopy>);
        static_assert(!std::is_assignable_v<decltype(const_cb)&, BigCopy>);
        move_cb = twice;
        copy_cb = twice;
        const_cb = twice;
        auto saved = const_cb;
        const_cb = nullptr;
        require(!const_cb && saved(2) == 4 && copy_cb(3) == 6 && move_cb(4) == 8);
    }

    {
        utility::atomic_shared_ptr<int> ptr(std::make_shared<int>(42));
        auto loaded = ptr.load();
        require(loaded && *loaded == 42 && ptr.version() == 1);
        auto prev = ptr.exchange(std::make_shared<int>(99));
        require(prev && *prev == 42);
        require(*ptr.load() == 99);

        auto expected = std::make_shared<int>(10);
        auto desired = std::make_shared<int>(77);
        require(!ptr.compare_exchange_strong(expected, desired));
        require(expected && *expected == 99 && ptr.version() == 2);
        require(ptr.compare_exchange_strong(expected, desired));
        require(*ptr.load() == 77 && ptr.version() == 3);
        ptr.store(nullptr);
        require(!ptr.load() && ptr.version() == 4);
    }

    {
        int calls = 0;
        {
            utility::scope_exit guard([&]() { ++calls; });
            auto moved = std::move(guard);
            (void)moved;
        }
        require(calls == 1);
        {
            utility::scope_exit dismissed([&]() { ++calls; });
            dismissed.release();
        }
        require(calls == 1);
    }

    {
        std::array<std::uint8_t, 32> secret{};
        secret.fill(0xA5);
        utility::secure_zero(std::span(secret));
        require(std::ranges::all_of(secret, [](std::uint8_t b) { return b == 0; }));
        std::string pw = "super-secret-password";
        utility::secure_zero(pw.data(), pw.size());
        require(std::ranges::all_of(pw, [](char c) { return c == '\0'; }));
    }

    require(platform::normalize_windows_pipe_name("nexus-ctrl") == "\\\\.\\pipe\\nexus-ctrl");
    require(platform::normalize_windows_pipe_name("\\\\.\\PIPE\\my_pipe") == "\\\\.\\pipe\\my_pipe");
    require(!platform::normalize_windows_pipe_name("bad/name").has_value());
    require(!platform::normalize_windows_pipe_name("\\\\server\\pipe\\x").has_value());

    int fd = ::socket(AF_INET, SOCK_STREAM, 0);
    require(fd >= 0);
    sockaddr_in sin{};
    sin.sin_family = AF_INET;
    sin.sin_addr.s_addr = ::htonl(INADDR_LOOPBACK);
    sin.sin_port = 0;
    require(::bind(fd, reinterpret_cast<sockaddr*>(&sin), sizeof(sin)) == 0);
    require(::listen(fd, 1) == 0);
    socklen_t slen = sizeof(sin);
    require(::getsockname(fd, reinterpret_cast<sockaddr*>(&sin), &slen) == 0);
    auto port = ntohs(sin.sin_port);
    auto ip = *platform::parse_ip_address("127.0.0.1");
    auto owner = platform::lookup_socket_owner({.is_udp = false, .local_ip = ip, .local_port = port});
    ::close(fd);
    require(owner.has_value());
    require(owner->pid == static_cast<std::uint32_t>(::getpid()));
    require(owner->uid == static_cast<std::uint32_t>(::geteuid()));
    require(!owner->executable.empty());

    std::println("containers-utility-process-owner-unit passed (pid={}, exe={})", owner->pid, owner->executable);
    return 0;
}
