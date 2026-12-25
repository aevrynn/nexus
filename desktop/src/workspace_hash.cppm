export module desktop.workspace_hash;
import std;

export namespace desktop::ws_hash {
    [[nodiscard]] auto sha256_hex(std::string_view input) -> std::string;
    [[nodiscard]] auto file_sha256_hex(std::filesystem::path const& path) -> std::expected<std::string, std::string>;
    [[nodiscard]] auto is_clean_tag(std::string_view tag) noexcept -> bool;
    [[nodiscard]] auto make_collision_free_tag(std::string_view prefix, std::string_view id) -> std::string;
}

module :private;

namespace desktop::ws_hash {
    constexpr auto is_ascii_alnum(unsigned char c) noexcept -> bool {
        return (c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z');
    }

    class Sha256State {
        static constexpr std::array<std::uint32_t, 64> kK = {
            0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
            0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u, 0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
            0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
            0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
            0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u, 0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
            0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
            0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
            0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u, 0x90befffaU, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u,
        };
        std::array<std::uint32_t, 8> h_{
            0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
            0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u,
        };
        std::array<std::uint8_t, 64> block_{};
        std::size_t block_len_ = 0;
        std::uint64_t total_bits_ = 0;

        auto compress(std::uint8_t const* p) noexcept -> void {
            std::array<std::uint32_t, 64> w{};
            for (std::size_t i = 0; i < 16; ++i) {
                w[i] = (static_cast<std::uint32_t>(p[i * 4]) << 24)
                     | (static_cast<std::uint32_t>(p[i * 4 + 1]) << 16)
                     | (static_cast<std::uint32_t>(p[i * 4 + 2]) << 8)
                     | static_cast<std::uint32_t>(p[i * 4 + 3]);
            }
            for (std::size_t i = 16; i < 64; ++i) {
                std::uint32_t s0 = std::rotr(w[i - 15], 7) ^ std::rotr(w[i - 15], 18) ^ (w[i - 15] >> 3);
                std::uint32_t s1 = std::rotr(w[i - 2], 17) ^ std::rotr(w[i - 2], 19) ^ (w[i - 2] >> 10);
                w[i] = w[i - 16] + s0 + w[i - 7] + s1;
            }
            auto [a, b, c, d, e, f, g, h] = h_;
            for (std::size_t i = 0; i < 64; ++i) {
                std::uint32_t s1 = std::rotr(e, 6) ^ std::rotr(e, 11) ^ std::rotr(e, 25);
                std::uint32_t ch = (e & f) ^ ((~e) & g);
                std::uint32_t t1 = h + s1 + ch + kK[i] + w[i];
                std::uint32_t s0 = std::rotr(a, 2) ^ std::rotr(a, 13) ^ std::rotr(a, 22);
                std::uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
                std::uint32_t t2 = s0 + maj;
                h = g; g = f; f = e; e = d + t1;
                d = c; c = b; b = a; a = t1 + t2;
            }
            h_[0] += a; h_[1] += b; h_[2] += c; h_[3] += d;
            h_[4] += e; h_[5] += f; h_[6] += g; h_[7] += h;
        }

    public:
        auto update(std::uint8_t const* data, std::size_t len) noexcept -> void {
            total_bits_ += static_cast<std::uint64_t>(len) * 8ULL;
            std::size_t pos = 0;
            if (block_len_ > 0) {
                std::size_t take = std::min(64 - block_len_, len);
                for (std::size_t i = 0; i < take; ++i) block_[block_len_ + i] = data[i];
                block_len_ += take;
                pos += take;
                if (block_len_ == 64) { compress(block_.data()); block_len_ = 0; }
            }
            while (len - pos >= 64) { compress(data + pos); pos += 64; }
            if (pos < len) {
                std::size_t rem = len - pos;
                for (std::size_t i = 0; i < rem; ++i) block_[i] = data[pos + i];
                block_len_ = rem;
            }
        }

        auto finalize_bytes() noexcept -> std::array<std::uint8_t, 32> {
            block_[block_len_++] = 0x80u;
            if (block_len_ > 56) {
                std::ranges::fill(std::span{block_}.subspan(block_len_), std::uint8_t{0});
                compress(block_.data());
                block_len_ = 0;
            }
            std::ranges::fill(std::span{block_}.subspan(block_len_, 56 - block_len_), std::uint8_t{0});
            for (int i = 0; i < 8; ++i) {
                block_[56 + static_cast<std::size_t>(i)] = static_cast<std::uint8_t>((total_bits_ >> (56 - i * 8)) & 0xFFu);
            }
            compress(block_.data());
            std::array<std::uint8_t, 32> out{};
            for (std::size_t i = 0; i < 8; ++i) {
                out[i * 4 + 0] = static_cast<std::uint8_t>((h_[i] >> 24) & 0xffu);
                out[i * 4 + 1] = static_cast<std::uint8_t>((h_[i] >> 16) & 0xffu);
                out[i * 4 + 2] = static_cast<std::uint8_t>((h_[i] >> 8) & 0xffu);
                out[i * 4 + 3] = static_cast<std::uint8_t>(h_[i] & 0xffu);
            }
            return out;
        }

        auto finalize_hex() -> std::string {
            static constexpr char kHex[] = "0123456789abcdef";
            auto bytes = finalize_bytes();
            std::string out;
            out.reserve(64);
            for (auto b : bytes) {
                out.push_back(kHex[(b >> 4) & 0xfu]);
                out.push_back(kHex[b & 0xfu]);
            }
            return out;
        }
    };

    auto sha256_hex(std::string_view input) -> std::string {
        Sha256State st;
        if (!input.empty()) st.update(reinterpret_cast<std::uint8_t const*>(input.data()), input.size());
        return st.finalize_hex();
    }

    auto file_sha256_hex(std::filesystem::path const& path) -> std::expected<std::string, std::string> {
        std::error_code ec;
        if (path.empty() || !std::filesystem::is_regular_file(path, ec)) {
            return std::unexpected("target file does not exist or is not a regular file");
        }
        std::ifstream in(path, std::ios::binary);
        if (!in) return std::unexpected("failed to open target file for SHA-256 verification");
        Sha256State st;
        std::array<std::uint8_t, 65536> buf{};
        while (in.read(reinterpret_cast<char*>(buf.data()), static_cast<std::streamsize>(buf.size())) || in.gcount() > 0) {
            st.update(buf.data(), static_cast<std::size_t>(in.gcount()));
            if (in.eof()) break;
        }
        if (in.bad()) return std::unexpected("I/O error reading target file for SHA-256");
        return st.finalize_hex();
    }

    auto is_clean_tag(std::string_view tag) noexcept -> bool {
        if (tag.empty() || tag.size() > 64u) return false;
        for (unsigned char c : tag) {
            if (!(is_ascii_alnum(c) || c == '-' || c == '_')) return false;
        }
        return true;
    }

    // Collision-free immutable tag: "<prefix>" + slug(id, 44) + "_" + sha256(id)[:8]
    auto make_collision_free_tag(std::string_view prefix, std::string_view id) -> std::string {
        std::string slug;
        slug.reserve(std::min<std::size_t>(id.size(), 44u));
        for (unsigned char c : id) {
            if (slug.size() >= 44u) break;
            if (is_ascii_alnum(c) || c == '-' || c == '_') slug.push_back(static_cast<char>(c));
            else if ((c == ' ' || c == '.' || c == '+' || c == '/') && !slug.empty() && slug.back() != '-') slug.push_back('-');
        }
        while (!slug.empty() && slug.front() == '-') slug.erase(slug.begin());
        while (!slug.empty() && slug.back() == '-') slug.pop_back();
        if (slug.empty()) slug = "item";
        return std::string(prefix) + slug + "_" + sha256_hex(id).substr(0, 8u);
    }
}
