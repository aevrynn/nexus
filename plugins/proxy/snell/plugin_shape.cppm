export module plugin.snell.shape;
import std;

export namespace snell {
    using Byte = std::uint8_t;
    using View = std::span<Byte const>;
    using Buffer = std::span<Byte>;
    using Salt = std::array<Byte, 16>;
    inline constexpr std::array<Byte, 24> profile_seed{
        0x8d, 0x41, 0xa7, 0x13, 0x5c, 0xe2, 0x09, 0xbb, 0x70, 0x2f, 0xd6, 0x94,
        0x33, 0x18, 0xc0, 0x6e, 0x4a, 0x91, 0x25, 0xfd, 0xb8, 0x03, 0x77, 0xac
    };

    struct Layout {
        std::size_t payload = 0, padding = 0, salt = 0, prefix = 0;
    };

    struct Cursor {
        std::int64_t last_write = 0;
        int chunk = 0;
    };

    // Configuration owns one immutable profile derived from BLAKE2b-256(seed || PSK).
    // Each direction advances its own sequence and send cursor across logical streams.
    class Profile {
        using Word = std::uint32_t;
        using Wide = std::uint64_t;
        enum class Label : Word {
            padding = 0, bit_percent = 1, motif = 2, mix_offset = 3, salt = 3,
            profile_id = 5, generator = 6, pad_min = 7, pad_max = 8, pad_count = 9,
            pad_interval = 10, small_limit = 11, bit_min = 12, bit_max = 13,
            prefix_min = 14, prefix_max = 15, mix_mode = 16, mix_rounds = 17,
            mix_stride = 18, mix_offset_base = 19, mix_block = 20, chunk_policy = 21,
            chunk_initial = 22, chunk_max = 23, chunk_step = 24, chunk_jitter = 25,
            chunk_bucket = 26, idle_reset = 27, write_policy = 28, write_first = 29,
            write_bucket = 30, write_seq = 31, write_jitter = 32, record_prefix = 33,
            payload_pad = 34, write_target = 35, write_jitter_v = 36, write_next = 37,
            chunk_size = 38, chunk_jitter_v = 39
        };

        static constexpr Wide gamma = 0x9e3779b97f4a7c15ULL;
        static constexpr Wide domain_mul = 0xd6e8feb86659fd93ULL;
        static constexpr int max_extra_padding = 0x02da;

        static constexpr auto mix64(Wide x) noexcept -> Wide {
            x = (x ^ (x >> 30)) * 0xbf58476d1ce4e5b9ULL;
            x = (x ^ (x >> 27)) * 0x94d049bb133111ebULL;
            return x ^ (x >> 31);
        }

        static constexpr auto pick(Word raw, int lo, int hi) noexcept -> int {
            return lo + static_cast<int>(raw % static_cast<Word>(hi - lo + 1));
        }

        struct Domain {
            Wide value;
            constexpr auto operator()(this Domain self, Label label, Word a = 0, Word b = 0) noexcept -> Word {
                auto y = mix64(self.value ^ (b * 0x589965cc75374cc3ULL + 0x33a213ec50ffe2e9ULL)
                    ^ (std::to_underlying(label) * gamma) ^ (a * 0xe7037ed1a0b428dbULL + 0x8f3907f7b2b80c35ULL));
                return static_cast<Word>(y ^ (y >> 32));
            }
            constexpr auto range(this Domain self, Label label, int lo, int hi, Word domain = 0) noexcept -> int {
                return pick(self(label, 0, domain), lo, hi);
            }
            auto fill(this Domain self, Label label, Word sequence, Buffer bytes) noexcept -> void;
        };

        Domain prefix_, motif_, mix_, chunk_, write_;
        Word generator_, pad_count_, pad_interval_, mix_mode_, mix_rounds_;
        Word chunk_policy_, write_policy_, write_first_;
        int pad_min_, pad_max_, small_limit_, prefix_min_, prefix_max_;
        int bit_min_, bit_max_, mix_stride_, mix_offset_, mix_block_;
        int chunk_initial_, first_cap_, chunk_max_, chunk_step_, chunk_jitter_;
        int idle_reset_, write_jitter_, write_jitter_percent_;
        int g1_, g2_, g3_, g4_, g5_, g6_;
        std::array<int, 8> chunks_, targets_, initial_;
        Byte salt_size_;
        Salt positions_, masks_;

        auto target(this Profile const& self, Word seq, int frame) noexcept -> int;
        auto padding(this Profile const& self, Word seq, int payload, int prefix, int salt) noexcept -> int;
        auto limit(this Profile const& self, Word seq, int chunk) noexcept -> int;
    public:
        explicit Profile(std::span<Byte const, 32> digest) noexcept;
        Profile(Profile const&) = delete;
        auto operator=(Profile const&) -> Profile& = delete;

        [[nodiscard]] auto salt_size(this Profile const& self) noexcept -> std::size_t { return self.salt_size_; }

        [[nodiscard]] auto prefix_size(this Profile const& self, Word seq) noexcept -> int {
            return pick(self.prefix_(Label::record_prefix, seq), self.prefix_min_, self.prefix_max_);
        }

        auto insert(this Profile const& self, Salt const& salt, Buffer block) noexcept -> void {
            self.fill(0xffffffffu, block);
            for (std::size_t i = 0; i < salt.size(); ++i) block[self.positions_[i]] = self.masks_[i] ^ salt[i];
        }
        auto extract(this Profile const& self, View block, Salt& salt) noexcept -> void {
            for (std::size_t i = 0; i < salt.size(); ++i) salt[i] = self.masks_[i] ^ block[self.positions_[i]];
        }

        [[nodiscard]] auto next(this Profile const& self, Cursor& cursor, Word seq, bool first,
                                std::int64_t now, std::size_t remaining, bool packet) noexcept -> Layout;
        auto fill(this Profile const& self, Word seq, Buffer data) noexcept -> void;
        auto mix(this Profile const& self, Word seq, Buffer padding, Buffer payload) noexcept -> void;
    };
}

namespace snell {
    Profile::Profile(std::span<Byte const, 32> digest) noexcept {
        auto read = [digest](std::size_t at) {
            Wide value;
            std::memcpy(&value, digest.data() + at, sizeof(value));
            if constexpr (std::endian::native == std::endian::big) return std::byteswap(value);
            return value;
        };
        auto const secret = read(0) ^ (read(8) + gamma) ^ std::rotl(read(16), 17) ^ std::rotr(read(24), 11);
        auto derive = [secret](Label label, Wide seed) {
            return Domain{mix64((std::to_underlying(label) * domain_mul) ^ (seed + 0xa0761d6478bd642fULL) ^ secret)};
        };
        auto const profile = derive(Label::profile_id, 0xb46c2e7d9a1538f1ULL);
        auto const salt = derive(Label::salt, 0x3e8a91b52740f6cdULL);
        prefix_ = derive(Label::padding, 0x5d9217c083e64ab9ULL);
        motif_ = derive(Label::motif, 0xa71f0c54d8396e2bULL);
        mix_ = derive(Label::mix_mode, 0xc9f4260b7d1e835aULL);
        chunk_ = derive(Label::chunk_policy, 0x62d0b5e19c4a783fULL);
        write_ = derive(Label::write_policy, 0x917b3c48e6a205d4ULL);

        pad_min_ = profile.range(Label::pad_min, 0x18, 0xa0);
        pad_max_ = std::min(pad_min_ + profile.range(Label::pad_max, 0xa0, 0x3c0), max_extra_padding);
        prefix_min_ = prefix_.range(Label::prefix_min, 0x08, 0x50);
        prefix_max_ = std::min(prefix_min_ + prefix_.range(Label::prefix_max, 0x10, 0xa0), 0x80);
        chunk_initial_ = chunk_.range(Label::chunk_initial, 0x200, 0x5b4);
        first_cap_ = std::min(chunk_.range(Label::chunk_initial, 0x100, 0x300, 0xf17c), chunk_initial_);
        chunk_max_ = chunk_.range(Label::chunk_max, 0x2000, 0x3fff);

        generator_ = profile(Label::generator) & 3;
        pad_count_ = profile.range(Label::pad_count, 2, 8);
        pad_interval_ = profile.range(Label::pad_interval, 2, 0x0b);
        small_limit_ = profile.range(Label::small_limit, 0x60, 0x300);
        bit_min_ = profile.range(Label::bit_min, 0x18, 0x29);
        bit_max_ = profile.range(Label::bit_max, 0x3a, 0x4c);
        mix_mode_ = mix_(Label::mix_mode) % 3;
        mix_rounds_ = mix_.range(Label::mix_rounds, 1, 3);
        mix_stride_ = mix_.range(Label::mix_stride, 2, 13);
        mix_offset_ = mix_.range(Label::mix_offset_base, 0, 15);
        mix_block_ = mix_.range(Label::mix_block, 8, 0x40);
        chunk_policy_ = chunk_(Label::chunk_policy) % 3;
        chunk_step_ = std::min(chunk_.range(Label::chunk_step, 0x400, 0x1000), 0xb68);
        chunk_jitter_ = std::min(chunk_.range(Label::chunk_jitter, 0x10, 0xc0), 0xb6);
        idle_reset_ = profile.range(Label::idle_reset, 0x0c, 0x5a);
        write_policy_ = write_(Label::write_policy) % 3;
        write_first_ = write_.range(Label::write_first, 4, 8);
        write_jitter_ = write_.range(Label::write_jitter, 8, 0x60);
        write_jitter_percent_ = write_.range(Label::write_policy, 8, 0x30, 0x504c);
        g1_ = profile.range(Label::generator, 0x18, 0x80, 1);
        g2_ = profile.range(Label::generator, 0x10, 0x60, 2);
        g3_ = profile.range(Label::generator, 0x10, 0x60, 3);
        g4_ = profile.range(Label::generator, 0, 9, 4);
        g5_ = profile.range(Label::generator, 1, 8, 5);
        g6_ = profile.range(Label::generator, 7, 0x17, 6);

        for (Word i = 0; i < chunks_.size(); ++i) {
            chunks_[i] = chunk_.range(Label::chunk_bucket, 0x1000, chunk_max_, i);
            targets_[i] = write_.range(Label::write_bucket, 0x140, 0x5b4, i);
            initial_[i] = write_.range(Label::write_seq, 0x168, 0x5b4, i);
        }

        constexpr Word handshake = 0x7053, handshake_mix = 0x51a7;
        auto const low = prefix_.range(Label::prefix_min, 0x10, 0x60, handshake);
        auto const high = std::min(low + prefix_.range(Label::prefix_max, 0x10, 0xa0, handshake), 0x80);
        salt_size_ = static_cast<Byte>(16 + prefix_.range(Label::record_prefix, low, high, handshake));
        auto const rounds = mix_.range(Label::mix_rounds, 1, 4, handshake_mix);
        auto const stride = mix_.range(Label::mix_stride, 0x11, 0xfb, handshake_mix);
        std::array<Byte, 144> permutation;
        std::iota(permutation.begin(), permutation.begin() + salt_size_, Byte{0});
        for (int round = 0; round < rounds; ++round) {
            for (Word i = 0; i < salt_size_; ++i) {
                auto raw = salt(Label::salt, handshake_mix + round, i);
                std::swap(permutation[i], permutation[i + raw % (salt_size_ - i)]);
            }
        }
        for (Word i = 0; i < positions_.size(); ++i) {
            positions_[i] = permutation[i];
            masks_[i] = static_cast<Byte>((i * stride) ^ salt(Label::motif, handshake_mix, i));
        }
    }
}
