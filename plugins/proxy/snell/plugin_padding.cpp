module plugin.snell.shape;
import std;

namespace snell {
    auto Profile::target(this Profile const& self, Word seq, int frame) noexcept -> int {
        if (frame > 0x5b3) return frame;
        auto target = seq < self.write_first_ ? self.initial_[seq] :
            self.targets_[self.write_(Label::write_target, seq, frame) % self.targets_.size()];
        if (self.write_policy_ == 2) {
            auto raw = self.write_(Label::write_jitter_v, seq);
            target = std::max(target + pick(raw, -self.write_jitter_, self.write_jitter_), 1);
        }
        auto spread = std::min(max_extra_padding, frame * self.write_jitter_percent_ / 100);
        if (!(self.write_(Label::write_target, seq, spread) & 1)) target += spread;
        else if (target > spread / 2) target -= spread / 2;
        while (frame > target) {
            auto next = self.targets_[self.write_(Label::write_next, seq, target) % self.targets_.size()];
            target = next <= target ? target + self.pad_max_ : next;
        }
        return target;
    }

    auto Profile::padding(this Profile const& self, Word seq, int payload, int prefix, int salt) noexcept -> int {
        int pad = 0;
        if (seq < self.pad_count_ || (payload && payload <= self.small_limit_) || seq % self.pad_interval_ == 0)
            pad = pick(self.prefix_(Label::payload_pad, seq, payload), self.pad_min_, self.pad_max_);
        auto frame = salt + prefix + 23 + pad + payload + (payload ? 16 : 0);
        pad += std::min(self.target(seq, frame) - frame, max_extra_padding);
        if (salt) {
            auto threshold = std::max(((payload + (payload ? 0x37 : 0x27)) * 25 + 0x4a) / 75, 0xc0);
            auto target = threshold - (salt - 16) - prefix;
            pad = std::max(pad, std::min(target, self.pad_max_ + max_extra_padding));
        }
        return pad;
    }

    auto Profile::limit(this Profile const& self, Word seq, int chunk) noexcept -> int {
        int limit = chunk;
        if (self.chunk_policy_ == 1) {
            limit = self.chunks_[self.chunk_(Label::chunk_size, seq, chunk) % self.chunks_.size()];
        } else if (self.chunk_policy_ == 2) {
            auto raw = self.chunk_(Label::chunk_jitter_v, seq, chunk);
            limit += pick(raw, -self.chunk_jitter_, self.chunk_jitter_);
        }
        limit = std::clamp(limit, 64, self.chunk_max_);
        return seq ? limit : std::min(limit, self.first_cap_);
    }

    auto Profile::next(this Profile const& self, Cursor& cursor, Word seq, bool first,
                       std::int64_t now, std::size_t remaining, bool packet) noexcept -> Layout {
        if (!cursor.last_write || !now || (now > cursor.last_write && now - cursor.last_write > self.idle_reset_))
            cursor.chunk = self.chunk_initial_;
        auto payload = packet ? remaining : std::min<std::size_t>(remaining, self.limit(seq, cursor.chunk));
        auto prefix = self.prefix_size(seq);
        auto salt = first ? self.salt_size_ : 0;
        auto pad = self.padding(seq, static_cast<int>(payload), prefix, salt);
        cursor.chunk = std::min(cursor.chunk + self.chunk_step_, self.chunk_max_);
        cursor.last_write = now;
        return {payload, static_cast<std::size_t>(pad), static_cast<std::size_t>(salt), static_cast<std::size_t>(prefix)};
    }

    auto Profile::Domain::fill(this Domain self, Label label, Word seq, Buffer data) noexcept -> void {
        auto seed = self.value ^ (seq * domain_mul + 0xb57de1f3f82cb33fULL)
            ^ (std::to_underlying(label) * 0xa24baed4963ee407ULL)
            ^ (data.size() * 0x165667b19e3779f9ULL + 0x0d4cd3e7b14a36d7ULL);
        while (!data.empty()) {
            seed += gamma;
            auto word = mix64(seed);
            if constexpr (std::endian::native == std::endian::big) word = std::byteswap(word);
            auto n = std::min(data.size(), sizeof(word));
            std::memcpy(data.data(), &word, n);
            data = data.subspan(n);
        }
    }

    namespace {
        constexpr std::array<Byte, 128> bit_rotation{
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80,
            0x03, 0x05, 0x09, 0x11, 0x21, 0x41, 0x81, 0x06, 0x0a, 0x12, 0x22, 0x42, 0x82, 0x0c, 0x18, 0x24,
            0x07, 0x0b, 0x13, 0x23, 0x43, 0x83, 0x0d, 0x19, 0x31, 0x61, 0xc1, 0x0e, 0x1c, 0x38, 0x70, 0xe0,
            0x0f, 0x17, 0x27, 0x47, 0x87, 0x1b, 0x33, 0x63, 0xc3, 0x1d, 0x39, 0x71, 0xe1, 0x3c, 0x78, 0xf0,
            0xf8, 0xf4, 0xec, 0xdc, 0xbc, 0x7c, 0xf2, 0xe6, 0xce, 0x9e, 0x3e, 0xf1, 0xe3, 0xc7, 0x8f, 0x1f,
            0xfc, 0xfa, 0xf6, 0xee, 0xde, 0xbe, 0x7e, 0xf9, 0xf5, 0xed, 0xdd, 0xbd, 0x7d, 0xf3, 0xe7, 0xdb,
            0xfe, 0xfd, 0xfb, 0xf7, 0xef, 0xdf, 0xbf, 0x7f, 0xfe, 0xfd, 0xfb, 0xf7, 0xef, 0xdf, 0xbf, 0x7f
        };
    }

    auto Profile::fill(this Profile const& self, Word seq, Buffer data) noexcept -> void {
        if (data.empty()) return;
        self.prefix_.fill(Label::padding, seq, data);
        switch (self.generator_) {
        case 0: {
            auto bits = pick(self.prefix_(Label::bit_percent, seq), self.bit_min_, self.bit_max_);
            auto const* row = bit_rotation.data() + 16 * ((bits * 8 + 50) / 100);
            for (std::size_t i = 0; i < data.size(); ++i) {
                auto v = data[i];
                auto raw = static_cast<Byte>(v + i);
                data[i] = std::rotl(row[(raw ^ v) & 15], (raw ^ (v >> 4)) & 7);
            }
            break;
        }
        case 1: {
            auto total = self.g1_ + self.g2_ + self.g3_;
            for (std::size_t i = 0; i < data.size(); ++i) {
                auto v = data[i];
                auto bucket = v % total;
                if (bucket < self.g1_) data[i] = static_cast<Byte>(pick(static_cast<Byte>(v + i), 0x20, 0x7e));
                else if (bucket < self.g1_ + self.g2_) data[i] = static_cast<Byte>(0x80 | ((v ^ i) & 63));
                else data[i] = static_cast<Byte>(0xc0 | ((v + i * 7) & 63));
            }
            break;
        }
        case 2:
            for (std::size_t i = 0; i < data.size(); ++i) {
                auto low = ((data[i] & 15) + self.g4_ + static_cast<int>(i & 1)) % 10;
                auto high = (data[i] + static_cast<int>((i & 3) << 4) + 0x30) & 0xf0;
                data[i] = static_cast<Byte>(high | low);
            }
            break;
        case 3: {
            std::array<Byte, 32> motif;
            self.motif_.fill(Label::motif, seq, motif);
            int pos = 0, off = 0;
            for (std::size_t i = 0; i < data.size(); ++i) {
                if (pos < self.g6_ - 3) data[i] = static_cast<Byte>(((self.g5_ + 3) * i) ^ motif[off]);
                else if (pos < self.g6_ - 1) data[i] = static_cast<Byte>(0x30 | (data[i] % 10));
                if (++pos == self.g6_) pos = 0;
                if (++off == self.g5_ * 4) off = 0;
            }
            break;
        }
        }
    }

    // Every permutation swaps corresponding byte positions. Applying it a second
    // time recovers the exact AAD and ciphertext, including the authentication tag.
    auto Profile::mix(this Profile const& self, Word seq, Buffer padding, Buffer payload) noexcept -> void {
        auto n = std::min(padding.size(), payload.size());
        for (Word round = 0; round < self.mix_rounds_; ++round) {
            if (self.mix_mode_ == 1) {
                auto block = static_cast<std::size_t>(self.mix_block_);
                for (auto i = (round & 1) * block; i + block <= n; i += block * 2)
                    std::swap_ranges(padding.data() + i, padding.data() + i + block, payload.data() + i);
            } else {
                auto stride = self.mix_stride_ + round % 3;
                auto start = static_cast<Wide>(self.mix_offset_);
                if (self.mix_mode_ == 2) start += self.mix_(Label::mix_offset, seq, round);
                for (auto i = start % stride; i < n; i += stride) std::swap(padding[i], payload[i]);
            }
        }
    }
}
