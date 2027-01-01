module;
#include <nexus/protocol_ip.h>

export module plugin.openconnect.records;
import std;
import plugin.openconnect.types;

export namespace openconnect {
    enum class RecordType : std::uint8_t { change_cipher = 20, handshake = 22, application = 23 };

    [[nodiscard]] constexpr auto read16(View data, std::size_t offset) noexcept -> std::uint16_t {
        return static_cast<std::uint16_t>((data[offset] << 8) | data[offset + 1]);
    }

    constexpr auto put16(std::uint8_t* dest, std::size_t value) noexcept -> void {
        dest[0] = static_cast<std::uint8_t>(value >> 8);
        dest[1] = static_cast<std::uint8_t>(value);
    }

    struct Record {
        View wire;
        [[nodiscard]] auto type(this Record const& self) noexcept -> RecordType {
            return static_cast<RecordType>(self.wire[0]);
        }
        [[nodiscard]] auto epoch(this Record const& self) noexcept -> std::uint16_t { return read16(self.wire, 3); }
        [[nodiscard]] auto data(this Record const& self) noexcept -> View { return self.wire.subspan(13); }

        [[nodiscard]] static auto next(View& datagram) noexcept -> Result<Record> {
            if (datagram.size() < 13) return std::unexpected(Error::incomplete);
            if (read16(datagram, 1) != 0xfefd) return std::unexpected(Error::malformed);
            auto const size = 13u + read16(datagram, 11);
            if (datagram.size() < size) return std::unexpected(Error::incomplete);
            auto const wire = datagram.first(size);
            datagram = datagram.subspan(size);
            return Record{wire};
        }
    };

    struct ReplayWindow {
        std::uint64_t highest{}, bitmap{};

        [[nodiscard]] auto accept(this ReplayWindow& self, std::uint64_t seq) noexcept -> bool {
            if (seq > self.highest) {
                auto const delta = seq - self.highest;
                self.bitmap = (delta >= 64 ? 0 : self.bitmap << delta) | 1u;
                self.highest = seq;
                return true;
            }
            auto const delta = self.highest - seq;
            if (delta >= 64) return false;
            auto const bit = std::uint64_t{1} << delta;
            if (self.bitmap & bit) return false;
            self.bitmap |= bit;
            return true;
        }
    };

    // Each view borrows the exclusive receive buffer until the next read.
    struct Slice {
        CstpType type;
        View payload;
    };

    using Plaintext = std::vector<Slice>;
}

namespace openconnect {
    [[nodiscard]] auto algorithm(DtlsCipher cipher) noexcept -> std::uint32_t {
        switch (cipher) {
        case DtlsCipher::aes_128_gcm: return NX_AES_128_GCM;
        case DtlsCipher::aes_256_gcm: return NX_AES_256_GCM;
        case DtlsCipher::chacha20_poly1305: return NX_CHACHA20_POLY1305;
        }
        std::unreachable();
    }

    using Nonce = std::array<std::uint8_t, 12>;
    using Aad = std::array<std::uint8_t, 13>;

    [[nodiscard]] auto nonce(Nonce iv, View sequence, View explicit_nonce) noexcept -> Nonce {
        if (!explicit_nonce.empty()) std::ranges::copy(explicit_nonce, iv.begin() + 4);
        else for (std::size_t i = 0; i < 8; ++i) iv[4 + i] ^= sequence[i];
        return iv;
    }

    [[nodiscard]] auto additional_data(View header, std::size_t plain_size) noexcept -> Aad {
        Aad aad{};
        std::copy_n(header.begin() + 3, 8, aad.begin());
        std::copy_n(header.begin(), 3, aad.begin() + 8);
        put16(aad.data() + 11, plain_size);
        return aad;
    }
}

export namespace openconnect {
    class Traffic {
        using Context = std::unique_ptr<nx_aead, void (*)(nx_aead*)>;
        Keys const& keys_;
        Context tx_, rx_;
        Nonce tx_iv_{}, rx_iv_{};
        std::size_t explicit_size_{};
        std::uint64_t sequence_{};

        explicit Traffic(Keys const& keys)
            : keys_(keys), tx_(nullptr, keys.host->crypto->destroy), rx_(nullptr, keys.host->crypto->destroy) {}

        [[nodiscard]] auto open(this Traffic const& self, Record record, ReplayWindow& window,
                                std::span<std::uint8_t> out) -> Result<View> {
            auto const data = record.data();
            if (record.epoch() != 1 || data.size() <= self.explicit_size_ + NX_AEAD_TAG_BYTES)
                return std::unexpected(Error::malformed);
            auto const ciphertext = data.subspan(self.explicit_size_);
            auto const length = ciphertext.size() - NX_AEAD_TAG_BYTES;
            if (length > 16384 || length > out.size()) return std::unexpected(Error::oversized);
            auto const seq = record.wire.subspan(3, 8);
            auto const iv = nonce(self.rx_iv_, seq, data.first(self.explicit_size_));
            auto const aad = additional_data(record.wire, length);
            if (self.keys_.open_to(self.rx_.get(), key_view(iv), key_view(ciphertext), key_view(aad),
                                   out.data(), length))
                return std::unexpected(Error::crypto);
            std::uint64_t number{};
            for (auto byte : seq.subspan(2)) number = (number << 8) | byte;
            if (!window.accept(number)) return std::unexpected(Error::replay);
            return View(out).first(length);
        }

    public:
        ReplayWindow rx_window;
        Traffic(Traffic const&) = delete;
        auto operator=(Traffic const&) -> Traffic& = delete;
        ~Traffic() {
            cleanse(keys_, tx_iv_);
            cleanse(keys_, rx_iv_);
        }

        [[nodiscard]] static auto create(Keys const& keys, DtlsCipher cipher, View block, bool server)
            -> Result<std::unique_ptr<Traffic>> {
            auto const key_size = cipher == DtlsCipher::aes_128_gcm ? 16u : 32u;
            auto const iv_size = cipher == DtlsCipher::chacha20_poly1305 ? 12u : 4u;
            auto context = [&](bool outbound) {
                auto const key = block.subspan(server == outbound ? key_size : 0u, key_size);
                return keys.host->crypto->create(algorithm(cipher), key.data(), key.size());
            };
            auto fresh = std::unique_ptr<Traffic>(new Traffic(keys));
            fresh->tx_.reset(context(true));
            fresh->rx_.reset(context(false));
            if (!fresh->tx_ || !fresh->rx_) return std::unexpected(Error::crypto);
            auto const iv = block.subspan(2 * key_size, 2 * iv_size);
            std::ranges::copy(iv.first(iv_size), (server ? fresh->rx_iv_ : fresh->tx_iv_).begin());
            std::ranges::copy(iv.last(iv_size), (server ? fresh->tx_iv_ : fresh->rx_iv_).begin());
            fresh->explicit_size_ = 12u - iv_size;
            return fresh;
        }

        [[nodiscard]] auto seal(this Traffic& self, Bytes& out, View payload, std::optional<CstpType> type = {})
            -> Result<void> {
            auto const length = payload.size() + type.has_value();
            if (length > 16384) return std::unexpected(Error::oversized);
            if (self.sequence_ >= (std::uint64_t{1} << 48)) return std::unexpected(Error::closed);
            auto sequence = self.sequence_++;
            auto const offset = 13u + self.explicit_size_;
            out.resize(offset + length + NX_AEAD_TAG_BYTES);
            out[0] = static_cast<std::uint8_t>(type ? RecordType::application : RecordType::handshake);
            put16(out.data() + 1, 0xfefd);
            put16(out.data() + 3, 1);
            for (auto& byte : std::views::reverse(std::span(out).subspan<5, 6>())) {
                byte = static_cast<std::uint8_t>(sequence);
                sequence >>= 8;
            }
            put16(out.data() + 11, out.size() - 13);
            auto const seq = View(out).subspan<3, 8>();
            if (self.explicit_size_) std::ranges::copy(seq, out.begin() + 13);
            auto const iv = nonce(self.tx_iv_, seq, seq.first(self.explicit_size_));
            auto const aad = additional_data(out, length);
            auto body = std::span(out).subspan(offset);
            if (type) body[0] = static_cast<std::uint8_t>(*type);
            if (!payload.empty()) std::memcpy(body.data() + type.has_value(), payload.data(), payload.size());
            if (self.keys_.seal_to(self.tx_.get(), key_view(iv), key_view(body.first(length)),
                                   key_view(aad), body.data(), body.size())) {
                cleanse(self.keys_, body);
                out.clear();
                return std::unexpected(Error::crypto);
            }
            return {};
        }

        [[nodiscard]] auto finished(this Traffic const& self, Record record, ReplayWindow& window)
            -> Result<std::array<std::uint8_t, 24>> {
            if (record.type() != RecordType::handshake) return std::unexpected(Error::malformed);
            std::array<std::uint8_t, 24> result{};
            if (auto r = self.open(record, window, result); !r || r->size() != result.size()) {
                cleanse(self.keys_, result);
                return std::unexpected(Error::rejected);
            }
            return result;
        }

        [[nodiscard]] auto frames(this Traffic& self, std::span<std::uint8_t> wire, Plaintext& out) -> Result<void> {
            out.clear();
            View datagram(wire);
            if (datagram.empty()) return std::unexpected(Error::incomplete);
            auto window = self.rx_window;
            auto fail = [&](Error error) -> Result<void> {
                cleanse(self.keys_, wire);
                out.clear();
                return std::unexpected(error);
            };
            while (!datagram.empty()) {
                auto const offset = wire.size() - datagram.size() + 13 + self.explicit_size_;
                auto record = Record::next(datagram);
                if (!record) return fail(record.error());
                if (record->type() != RecordType::application || offset >= wire.size()) return fail(Error::malformed);
                auto body = self.open(*record, window, wire.subspan(offset));
                if (!body) return fail(body.error());
                if (!valid_type(body->front())) return fail(Error::unknown_frame);
                out.push_back({static_cast<CstpType>(body->front()), body->subspan(1)});
            }
            self.rx_window = window;
            return {};
        }
    };
}
