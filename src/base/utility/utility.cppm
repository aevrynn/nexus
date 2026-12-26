export module utility;
import std;

export namespace utility {
    inline auto secure_zero(void* ptr, std::size_t size) noexcept -> void {
        if (!ptr || size == 0) return;
        using MemsetFn = void* (*)(void*, int, std::size_t);
        static MemsetFn const volatile memset_fn = &std::memset;
        memset_fn(ptr, 0, size);
        asm volatile("" : : "r"(ptr) : "memory");
    }

    template<class T, std::size_t Extent>
    inline auto secure_zero(std::span<T, Extent> buffer) noexcept -> void {
        if (!buffer.empty()) secure_zero(buffer.data(), buffer.size_bytes());
    }

    template<class T>
    class atomic_shared_ptr {
        mutable std::atomic_flag lock_{};
        std::shared_ptr<T> value_{};
        std::atomic<std::uint64_t> version_{0};

        static auto cpu_pause() noexcept -> void {
#if defined(__x86_64__) || defined(_M_X64) || defined(__i386__)
            __builtin_ia32_pause();
#elif defined(__aarch64__)
            asm volatile("yield" ::: "memory");
#endif
        }
        auto acquire() const noexcept -> void {
            unsigned spins = 0;
            while (lock_.test_and_set(std::memory_order_acquire)) {
                while (lock_.test(std::memory_order_relaxed)) {
                    if (++spins < 32) cpu_pause();
                    else { std::this_thread::yield(); spins = 0; }
                }
            }
        }
        auto release() const noexcept -> void {
            lock_.clear(std::memory_order_release);
        }
        [[nodiscard]] static auto same_ptr(std::shared_ptr<T> const& a, std::shared_ptr<T> const& b) noexcept -> bool {
            return a.get() == b.get() && !a.owner_before(b) && !b.owner_before(a);
        }

    public:
        constexpr atomic_shared_ptr() noexcept = default;
        atomic_shared_ptr(std::shared_ptr<T> desired) noexcept
            : value_(std::move(desired)), version_(value_ ? 1 : 0) {}
        atomic_shared_ptr(atomic_shared_ptr const&) = delete;
        auto operator=(atomic_shared_ptr const&) -> atomic_shared_ptr& = delete;

        [[nodiscard]] auto version(std::memory_order order = std::memory_order_acquire) const noexcept -> std::uint64_t {
            return version_.load(order);
        }
        [[nodiscard]] auto load(std::memory_order = std::memory_order_seq_cst) const noexcept -> std::shared_ptr<T> {
            acquire();
            auto copy = value_;
            release();
            return copy;
        }
        auto store(std::shared_ptr<T> desired, std::memory_order = std::memory_order_seq_cst) noexcept -> void {
            acquire();
            auto old = std::exchange(value_, std::move(desired));
            version_.fetch_add(1, std::memory_order_release);
            release();
        }
        [[nodiscard]] auto exchange(std::shared_ptr<T> desired,
                                    std::memory_order = std::memory_order_seq_cst) noexcept -> std::shared_ptr<T> {
            acquire();
            auto old = std::exchange(value_, std::move(desired));
            version_.fetch_add(1, std::memory_order_release);
            release();
            return old;
        }
        auto compare_exchange_strong(std::shared_ptr<T>& expected, std::shared_ptr<T> desired,
                                     std::memory_order = std::memory_order_seq_cst,
                                     std::memory_order = std::memory_order_seq_cst) noexcept -> bool {
            std::shared_ptr<T> dropped;
            acquire();
            if (same_ptr(value_, expected)) {
                dropped = std::exchange(value_, std::move(desired));
                version_.fetch_add(1, std::memory_order_release);
                release();
                return true;
            }
            dropped = value_;
            release();
            expected = std::move(dropped);
            return false;
        }
        auto compare_exchange_weak(std::shared_ptr<T>& expected, std::shared_ptr<T> desired,
                                   std::memory_order success = std::memory_order_seq_cst,
                                   std::memory_order failure = std::memory_order_seq_cst) noexcept -> bool {
            return compare_exchange_strong(expected, std::move(desired), success, failure);
        }
    };

    template<class Fn>
    class scope_exit {
        Fn fn_;
        bool active_ = true;
    public:
        template<class F>
            requires (!std::same_as<std::remove_cvref_t<F>, scope_exit>) && std::constructible_from<Fn, F>
        constexpr explicit scope_exit(F&& fn) noexcept(std::is_nothrow_constructible_v<Fn, F>)
            : fn_(std::forward<F>(fn)) {}
        constexpr scope_exit(scope_exit&& other) noexcept(std::is_nothrow_move_constructible_v<Fn>)
            : fn_(std::move(other.fn_)), active_(std::exchange(other.active_, false)) {}
        scope_exit(scope_exit const&) = delete;
        auto operator=(scope_exit const&) -> scope_exit& = delete;
        auto operator=(scope_exit&&) -> scope_exit& = delete;
        constexpr ~scope_exit() noexcept {
            if (active_) fn_();
        }
        constexpr auto release() noexcept -> void { active_ = false; }
    };
    template<class F>
    scope_exit(F) -> scope_exit<std::decay_t<F>>;

    [[nodiscard]] constexpr auto splitmix64_mix(std::uint64_t x) noexcept -> std::uint64_t {
        x = (x ^ (x >> 30)) * 0xbf58476d1ce4e5b9ull;
        x = (x ^ (x >> 27)) * 0x94d049bb133111ebull;
        return x ^ (x >> 31);
    }

    [[nodiscard]] constexpr auto splitmix64(std::uint64_t x) noexcept -> std::uint64_t {
        return splitmix64_mix(x + 0x9e3779b97f4a7c15ull);
    }

    [[nodiscard]] constexpr auto next_splitmix64(std::uint64_t& state) noexcept -> std::uint64_t {
        return splitmix64_mix(state += 0x9e3779b97f4a7c15ull);
    }

    struct SipHash24 {
        std::uint64_t v0, v1, v2, v3;

        constexpr SipHash24(std::uint64_t k0, std::uint64_t k1) noexcept
            : v0(k0 ^ 0x736f6d6570736575ull), v1(k1 ^ 0x646f72616e646f6dull),
              v2(k0 ^ 0x6c7967656e657261ull), v3(k1 ^ 0x7465646279746573ull) {}

        explicit SipHash24(std::span<std::uint8_t const, 16> key) noexcept {
            std::uint64_t k0 = 0, k1 = 0;
            std::memcpy(&k0, key.data(), 8);
            std::memcpy(&k1, key.data() + 8, 8);
            v0 = k0 ^ 0x736f6d6570736575ull; v1 = k1 ^ 0x646f72616e646f6dull;
            v2 = k0 ^ 0x6c7967656e657261ull; v3 = k1 ^ 0x7465646279746573ull;
        }

        constexpr auto round() noexcept -> void {
            v0 += v1; v1 = std::rotl(v1, 13); v1 ^= v0; v0 = std::rotl(v0, 32);
            v2 += v3; v3 = std::rotl(v3, 16); v3 ^= v2;
            v0 += v3; v3 = std::rotl(v3, 21); v3 ^= v0;
            v2 += v1; v1 = std::rotl(v1, 17); v1 ^= v2; v2 = std::rotl(v2, 32);
        }

        constexpr auto mix(std::uint64_t m) noexcept -> void {
            v3 ^= m; round(); round(); v0 ^= m;
        }

        auto mix_bytes(std::span<std::uint8_t const> bytes) noexcept -> void {
            std::size_t off = 0;
            for (; off + 8 <= bytes.size(); off += 8) {
                std::uint64_t w = 0;
                std::memcpy(&w, bytes.data() + off, 8);
                mix(w);
            }
            std::uint64_t tail = static_cast<std::uint64_t>(bytes.size() & 0xffu) << 56;
            for (std::size_t i = 0; off + i < bytes.size(); ++i)
                tail |= static_cast<std::uint64_t>(bytes[off + i]) << (i * 8);
            mix(tail);
        }

        auto mix_bytes(std::string_view sv) noexcept -> void {
            mix_bytes({reinterpret_cast<std::uint8_t const*>(sv.data()), sv.size()});
        }

        [[nodiscard]] constexpr auto finish() noexcept -> std::uint64_t {
            v2 ^= 0xff; round(); round(); round(); round();
            return v0 ^ v1 ^ v2 ^ v3;
        }
    };

    struct TransparentStringHash {
        using is_transparent = void;
        using is_avalanching = void;

        [[nodiscard]] static auto mul_mix64(std::uint64_t a, std::uint64_t b) noexcept -> std::uint64_t {
#if defined(__SIZEOF_INT128__)
            __extension__ unsigned __int128 r = static_cast<unsigned __int128>(a) * b;
            return static_cast<std::uint64_t>(r) ^ static_cast<std::uint64_t>(r >> 64);
#else
            a = (a ^ (a >> 30)) * 0xbf58476d1ce4e5b9ull;
            b = (b ^ (b >> 27)) * 0x94d049bb133111ebull;
            auto const x = a ^ b;
            return x ^ (x >> 31);
#endif
        }

        [[nodiscard]] static auto hash_bytes(std::string_view sv) noexcept -> std::size_t {
            constexpr std::uint64_t kS0 = 0xa0761d6478bd642full;
            constexpr std::uint64_t kS1 = 0xe7037ed1a0b428dbull;
            constexpr std::uint64_t kS2 = 0x8ebc6af09c88c6e3ull;
            auto const* p = reinterpret_cast<std::uint8_t const*>(sv.data());
            std::size_t const n = sv.size();
            std::uint64_t seed = kS0 ^ static_cast<std::uint64_t>(n), a = 0, b = 0;
            auto read8 = [](std::uint8_t const* q) noexcept { std::uint64_t v = 0; std::memcpy(&v, q, 8); return v; };
            auto read4 = [](std::uint8_t const* q) noexcept { std::uint32_t v = 0; std::memcpy(&v, q, 4); return v; };
            if (n <= 16) {
                if (n >= 8) { a = read8(p); b = read8(p + n - 8); }
                else if (n >= 4) { a = read4(p); b = read4(p + n - 4); }
                else if (n > 0) {
                    a = (static_cast<std::uint64_t>(p[0]) << 16) |
                        (static_cast<std::uint64_t>(p[n >> 1]) << 8) | static_cast<std::uint64_t>(p[n - 1]);
                }
            } else {
                auto const* cur = p;
                for (std::size_t rem = n; rem > 16; cur += 16, rem -= 16) {
                    auto const w0 = read8(cur), w1 = read8(cur + 8);
                    seed = mul_mix64(w0 ^ kS1, w1 ^ seed) ^ w0 ^ w1 ^ seed;
                }
                a = read8(p + n - 16);
                b = read8(p + n - 8);
            }
            return static_cast<std::size_t>(splitmix64(
                mul_mix64(a ^ kS1, b ^ seed ^ kS2) ^ a ^ b ^ seed ^ static_cast<std::uint64_t>(n)));
        }

        [[nodiscard]] auto operator()(std::string_view sv) const noexcept -> std::size_t { return hash_bytes(sv); }
        [[nodiscard]] auto operator()(std::string const& s) const noexcept -> std::size_t { return hash_bytes(s); }
        [[nodiscard]] auto operator()(char const* s) const noexcept -> std::size_t { return hash_bytes(s); }
    };

    // Value-semantic optional that stores cold objects on the heap (8 bytes when empty).
    template<class T>
    class IndirectOptional {
        std::unique_ptr<T> value_{};
    public:
        using value_type = T;
        constexpr IndirectOptional() noexcept = default;
        constexpr IndirectOptional(std::nullopt_t) noexcept {}
        IndirectOptional(T const& value) requires std::copy_constructible<T>
            : value_(std::make_unique<T>(value)) {}
        IndirectOptional(T&& value)
            : value_(std::make_unique<T>(std::move(value))) {}
        IndirectOptional(std::optional<T> const& value) requires std::copy_constructible<T> {
            if (value) value_ = std::make_unique<T>(*value);
        }
        IndirectOptional(std::optional<T>&& value) {
            if (value) value_ = std::make_unique<T>(std::move(*value));
        }
        IndirectOptional(IndirectOptional const& other) requires std::copy_constructible<T> {
            if (other.value_) value_ = std::make_unique<T>(*other.value_);
        }
        IndirectOptional(IndirectOptional&&) noexcept = default;
        auto operator=(IndirectOptional const& other) -> IndirectOptional& requires std::copy_constructible<T> {
            if (this != &other) {
                if (other.value_) {
                    if (value_) *value_ = *other.value_;
                    else value_ = std::make_unique<T>(*other.value_);
                } else {
                    value_.reset();
                }
            }
            return *this;
        }
        auto operator=(IndirectOptional&&) noexcept -> IndirectOptional& = default;
        auto operator=(std::nullopt_t) noexcept -> IndirectOptional& { value_.reset(); return *this; }
        auto operator=(T const& value) -> IndirectOptional& requires std::copy_constructible<T> {
            if (value_) *value_ = value;
            else value_ = std::make_unique<T>(value);
            return *this;
        }
        auto operator=(T&& value) -> IndirectOptional& {
            if (value_) *value_ = std::move(value);
            else value_ = std::make_unique<T>(std::move(value));
            return *this;
        }
        auto operator=(std::optional<T> const& value) -> IndirectOptional& requires std::copy_constructible<T> {
            if (value) *this = *value;
            else value_.reset();
            return *this;
        }
        auto operator=(std::optional<T>&& value) -> IndirectOptional& {
            if (value) *this = std::move(*value);
            else value_.reset();
            return *this;
        }
        template<class... Args>
        auto emplace(Args&&... args) -> T& {
            value_ = std::make_unique<T>(std::forward<Args>(args)...);
            return *value_;
        }
        auto reset() noexcept -> void { value_.reset(); }
        [[nodiscard]] auto has_value() const noexcept -> bool { return static_cast<bool>(value_); }
        [[nodiscard]] explicit operator bool() const noexcept { return static_cast<bool>(value_); }
        template<class Self>
        [[nodiscard]] auto operator*(this Self&& self) noexcept -> decltype(auto) {
            return std::forward_like<Self>(*self.value_);
        }
        template<class Self>
        [[nodiscard]] auto operator->(this Self& self) noexcept
            -> std::conditional_t<std::is_const_v<Self>, T const*, T*> {
            return self.value_.get();
        }
        template<class Self>
        [[nodiscard]] auto value(this Self&& self) -> decltype(auto) {
            if (!self.value_) throw std::bad_optional_access();
            return std::forward_like<Self>(*self.value_);
        }
        template<class U>
        [[nodiscard]] auto value_or(U&& fallback) const& -> T requires std::copy_constructible<T> {
            return value_ ? *value_ : static_cast<T>(std::forward<U>(fallback));
        }
        [[nodiscard]] auto to_optional() const -> std::optional<T> requires std::copy_constructible<T> {
            return value_ ? std::optional<T>(*value_) : std::nullopt;
        }
        operator std::optional<T>() const requires std::copy_constructible<T> { return to_optional(); }
        [[nodiscard]] friend auto operator==(IndirectOptional const& a, IndirectOptional const& b) -> bool
            requires requires(T const& x, T const& y) { x == y; } {
            if (static_cast<bool>(a.value_) != static_cast<bool>(b.value_)) return false;
            return !a.value_ || (*a.value_ == *b.value_);
        }
        [[nodiscard]] friend auto operator==(IndirectOptional const& a, std::nullopt_t) noexcept -> bool {
            return !a.value_;
        }
        [[nodiscard]] friend auto operator==(IndirectOptional const& a, T const& b) -> bool
            requires requires(T const& x, T const& y) { x == y; } {
            return a.value_ && (*a.value_ == b);
        }
    };

    // Compact 16-byte immutable shared string for deduplicating repeated config
    // paths (e.g. ca-file, uuid-file) across large multi-node outbound tables.
    class SharedString {
        std::shared_ptr<std::string const> ptr_{};
    public:
        SharedString() noexcept = default;
        SharedString(std::string_view sv) {
            if (!sv.empty()) ptr_ = std::make_shared<std::string const>(sv);
        }
        SharedString(std::string const& s) : SharedString(std::string_view(s)) {}
        SharedString(std::string&& s) {
            if (!s.empty()) ptr_ = std::make_shared<std::string const>(std::move(s));
        }
        SharedString(char const* s) : SharedString(s ? std::string_view(s) : std::string_view{}) {}
        [[nodiscard]] auto view() const noexcept -> std::string_view {
            return ptr_ ? std::string_view(*ptr_) : std::string_view{};
        }
        operator std::string_view() const noexcept { return view(); }
        [[nodiscard]] auto str() const -> std::string { return std::string(view()); }
        [[nodiscard]] auto empty() const noexcept -> bool { return !ptr_ || ptr_->empty(); }
        [[nodiscard]] auto size() const noexcept -> std::size_t { return ptr_ ? ptr_->size() : 0; }
        [[nodiscard]] auto data() const noexcept -> char const* { return ptr_ ? ptr_->data() : ""; }
        [[nodiscard]] auto c_str() const noexcept -> char const* { return data(); }
        [[nodiscard]] auto front() const noexcept -> char { return (*ptr_)[0]; }
        [[nodiscard]] auto find(char c, std::size_t pos = 0) const noexcept -> std::size_t { return view().find(c, pos); }
        [[nodiscard]] auto shared_ptr() const noexcept -> std::shared_ptr<std::string const> const& { return ptr_; }
        [[nodiscard]] friend auto operator==(SharedString const& a, SharedString const& b) noexcept -> bool {
            return a.ptr_ == b.ptr_ || a.view() == b.view();
        }
        [[nodiscard]] friend auto operator==(SharedString const& a, std::string_view b) noexcept -> bool {
            return a.view() == b;
        }
        [[nodiscard]] friend auto operator==(SharedString const& a, char const* b) noexcept -> bool {
            return a.view() == (b ? std::string_view(b) : std::string_view{});
        }
    };
}
