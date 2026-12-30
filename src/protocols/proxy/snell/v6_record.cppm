export module snell.v6_record;
import std;
import crypto;
import crypto.aead_context;
import snell.record;
import snell.kdf;
import snell.v6_profile;

export namespace snell::v6 {
    // Stable AES-128-GCM context per stream direction; zero per-record heap allocation.
    // Keeps unique_ptr because crypto::AeadContext is intentionally non-movable (stable address for EVP_AEAD_CTX)
    // while AeadCipher / RecordWriter / RecordReader are moved by value across Snell v6 stream/packet state machines.
    class AeadCipher {
        std::unique_ptr<crypto::AeadContext> ctx_;
        explicit AeadCipher(std::unique_ptr<crypto::AeadContext> ctx) noexcept : ctx_(std::move(ctx)) {}

    public:
        AeadCipher() = default;
        ~AeadCipher() = default;
        AeadCipher(AeadCipher const&) = delete;
        auto operator=(AeadCipher const&) -> AeadCipher& = delete;
        AeadCipher(AeadCipher&&) noexcept = default;
        auto operator=(AeadCipher&&) noexcept -> AeadCipher& = default;

        [[nodiscard]] static auto derive(View psk, std::span<std::uint8_t const, salt_len> salt)
            -> std::expected<AeadCipher, Error> {
            auto key = Key::derive(psk, salt);
            if (!key) return std::unexpected(Error::crypto_failure);
            auto ctx = std::make_unique<crypto::AeadContext>();
            if (!ctx->reset(crypto::Aead::aes_128_gcm, key->view()))
                return std::unexpected(Error::crypto_failure);
            return AeadCipher(std::move(ctx));
        }

        [[nodiscard]] auto seal_to(
            std::span<std::uint8_t> out, std::span<std::uint8_t const, nonce_len> nonce,
            View plain, View aad = {}) const noexcept -> std::expected<std::size_t, Error> {
            if (!ctx_) return std::unexpected(Error::crypto_failure);
            auto res = ctx_->seal_to(out, nonce, plain, aad);
            if (!res) return std::unexpected(Error::crypto_failure);
            return *res;
        }

        [[nodiscard]] auto open_to(
            std::span<std::uint8_t> out, std::span<std::uint8_t const, nonce_len> nonce,
            View cipher, View aad = {}) const noexcept -> std::expected<std::size_t, Error> {
            if (!ctx_) return std::unexpected(Error::crypto_failure);
            auto res = ctx_->open_to(out, nonce, cipher, aad);
            if (!res) {
                return std::unexpected(
                    res.error() == crypto::Error::authentication_failed ? Error::authentication : Error::crypto_failure);
            }
            return *res;
        }
    };

    inline auto framing(Mode mode) noexcept -> Framing {
        if (mode == Mode::default_shaped) return Framing::shaped;
        return mode == Mode::unshaped ? Framing::unshaped : Framing::raw;
    }

    inline auto current_unix_seconds() noexcept -> std::int64_t {
        auto const now = std::chrono::system_clock::now().time_since_epoch();
        return std::chrono::duration_cast<std::chrono::seconds>(now).count();
    }

    // Unified Snell v6 record writer supporting default (traffic-shaped), unshaped, and unsafe-raw modes.
    class RecordWriter {
        Mode mode_ = Mode::default_shaped;
        Profile const* profile_ = nullptr;
        std::optional<AeadCipher> cipher_;
        std::array<std::uint8_t, salt_len> salt_{};
        Nonce nonce_{};
        RecordState state_;
        bool salt_sent_ = false;
        int chunk_size_ = 0;
        std::int64_t last_write_unix_ = 0;

        auto payload_limit_for(std::int64_t now_unix) noexcept -> std::size_t {
            if (last_write_unix_ == 0 ||
                now_unix - last_write_unix_ > static_cast<std::int64_t>(profile_->idle_reset_sec())) {
                chunk_size_ = profile_->chunk_initial();
            }
            if (chunk_size_ == 0) chunk_size_ = profile_->chunk_initial();
            int limit = profile_->chunk_payload_limit(state_.sequence(), chunk_size_);
            if (state_.sequence() == 0) limit = std::min(limit, profile_->first_record_cap());
            chunk_size_ = profile_->next_chunk_size(chunk_size_);
            last_write_unix_ = now_unix;
            return static_cast<std::size_t>(std::max(1, std::min(limit, static_cast<int>(max_payload))));
        }

        auto seal_in_place(std::span<std::uint8_t> region, std::size_t plain_len, View aad) noexcept
            -> std::expected<void, Error> {
            if (nonce_.exhausted) {
                state_.fail();
                return std::unexpected(Error::nonce_exhausted);
            }
            auto sealed = cipher_->seal_to(region, nonce_.bytes, region.first(plain_len), aad);
            if (!sealed || *sealed != plain_len + tag_len) {
                state_.fail();
                return std::unexpected(sealed ? Error::crypto_failure : sealed.error());
            }
            nonce_.advance();
            return {};
        }

        auto append_record(View payload, Bytes& out) -> std::expected<void, Error> {
            if (payload.size() > max_payload) return std::unexpected(Error::invalid_length);
            auto const seq = state_.sequence();

            if (mode_ == Mode::unsafe_raw) {
                auto const start = out.size();
                out.resize(start + header_plain_len + payload.size());
                if (auto r = state_.write(Framing::raw, out.data() + start, 0, payload.size()); !r) return r;
                if (!payload.empty()) std::ranges::copy(payload, out.begin() + static_cast<std::ptrdiff_t>(start + header_plain_len));
                return {};
            }

            if (mode_ == Mode::unshaped) {
                auto const emit_salt = !salt_sent_ ? salt_len : std::size_t{0};
                auto const body_len = payload.empty() ? std::size_t{0} : payload.size() + tag_len;
                auto const start = out.size();
                out.resize(start + emit_salt + header_cipher_len + body_len);
                std::size_t pos = start;
                if (emit_salt) {
                    std::ranges::copy(salt_, out.begin() + static_cast<std::ptrdiff_t>(pos));
                    pos += salt_len;
                    salt_sent_ = true;
                }
                auto header = std::span(out).subspan(pos, header_cipher_len);
                if (auto r = state_.write(Framing::unshaped, header.data(), 0, payload.size()); !r) return r;
                if (auto r = seal_in_place(header, header_plain_len, {}); !r) return r;
                pos += header_cipher_len;
                if (!payload.empty()) {
                    auto region = std::span(out).subspan(pos, body_len);
                    std::ranges::copy(payload, region.begin());
                    if (auto r = seal_in_place(region, payload.size(), {}); !r) return r;
                }
                return {};
            }

            // Mode::default_shaped
            auto const prefix_len = profile_->record_prefix_len(seq);
            auto const salt_block_len = salt_sent_ ? std::size_t{0} : profile_->salt_block_len();
            auto const salt_prefix_len = salt_block_len ? (salt_block_len - salt_len) : std::size_t{0};
            auto const pad_len = profile_->padding_len(seq, payload.size(), prefix_len, salt_prefix_len, salt_block_len);
            auto const body_len = payload.empty() ? std::size_t{0} : payload.size() + tag_len;

            auto const start = out.size();
            out.resize(start + salt_block_len + prefix_len + header_cipher_len + pad_len + body_len);
            std::size_t pos = start;
            if (salt_block_len > 0) {
                auto block = std::span(out).subspan(pos, salt_block_len);
                profile_->fill_padding(0xffffffffu, block);
                profile_->write_salt_block(salt_, block);
                salt_sent_ = true;
                pos += salt_block_len;
            }
            auto prefix = std::span(out).subspan(pos, prefix_len);
            profile_->fill_padding(seq, prefix);
            pos += prefix_len;

            auto header = std::span(out).subspan(pos, header_cipher_len);
            if (auto r = state_.write(Framing::shaped, header.data(), pad_len, payload.size()); !r) return r;
            if (auto r = seal_in_place(header, header_plain_len, prefix); !r) return r;
            pos += header_cipher_len;

            auto padding = std::span(out).subspan(pos, pad_len);
            profile_->fill_padding(seq, padding);
            pos += pad_len;

            if (!payload.empty()) {
                auto region = std::span(out).subspan(pos, body_len);
                std::ranges::copy(payload, region.begin());
                if (auto r = seal_in_place(region, payload.size(), padding); !r) return r;
                profile_->mix_padding_payload(seq, padding, region);
            }
            return {};
        }

    public:
        RecordWriter() = default;
        ~RecordWriter() { crypto::cleanse(salt_); }
        RecordWriter(RecordWriter const&) = delete;
        auto operator=(RecordWriter const&) -> RecordWriter& = delete;
        RecordWriter(RecordWriter&&) noexcept = default;
        auto operator=(RecordWriter&&) noexcept -> RecordWriter& = default;

        [[nodiscard]] static auto create_with_salt(
            Mode mode, View psk, Profile const* profile, std::span<std::uint8_t const, salt_len> salt)
            -> std::expected<RecordWriter, Error> {
            if (!valid_psk(psk)) return std::unexpected(Error::invalid_length);
            if (mode == Mode::default_shaped && !profile) return std::unexpected(Error::invalid_request);
            RecordWriter w;
            w.mode_ = mode;
            w.profile_ = profile;
            if (mode != Mode::unsafe_raw) {
                std::ranges::copy(salt, w.salt_.begin());
                auto cipher = AeadCipher::derive(psk, w.salt_);
                if (!cipher) return std::unexpected(cipher.error());
                w.cipher_.emplace(std::move(*cipher));
            }
            return w;
        }

        [[nodiscard]] static auto create(Mode mode, View psk, Profile const* profile)
            -> std::expected<RecordWriter, Error> {
            std::array<std::uint8_t, salt_len> salt{};
            if (mode != Mode::unsafe_raw && !crypto::random_bytes(salt))
                return std::unexpected(Error::crypto_failure);
            return create_with_salt(mode, psk, profile, salt);
        }

        [[nodiscard]] auto mode() const noexcept -> Mode { return mode_; }
        [[nodiscard]] auto salt() const noexcept -> std::array<std::uint8_t, salt_len> { return salt_; }

        [[nodiscard]] auto estimate_stream_wire_size(std::size_t payload_size, std::int64_t now_unix) const noexcept -> std::size_t {
            if (payload_size == 0) return 0;
            if (mode_ == Mode::unsafe_raw) return payload_size + ((payload_size - 1u) / max_payload + 1u) * header_plain_len;
            if (mode_ == Mode::unshaped)
                return (salt_sent_ ? std::size_t{0} : salt_len) + payload_size + ((payload_size - 1u) / max_payload + 1u) * (header_cipher_len + tag_len);
            std::size_t rem = payload_size, total = 0;
            std::uint32_t seq = state_.sequence();
            bool salt_done = salt_sent_;
            int cs = (last_write_unix_ == 0 || now_unix - last_write_unix_ > static_cast<std::int64_t>(profile_->idle_reset_sec()))
                ? profile_->chunk_initial() : chunk_size_;
            if (cs == 0) cs = profile_->chunk_initial();
            while (rem > 0) {
                int lim = profile_->chunk_payload_limit(seq, cs);
                if (seq == 0) lim = std::min(lim, profile_->first_record_cap());
                cs = profile_->next_chunk_size(cs);
                auto const ch = std::min(rem, static_cast<std::size_t>(std::max(1, std::min(lim, static_cast<int>(max_payload)))));
                auto const pfx = profile_->record_prefix_len(seq), sb = salt_done ? std::size_t{0} : profile_->salt_block_len();
                auto const pad = profile_->padding_len(seq, ch, pfx, sb ? (sb - salt_len) : std::size_t{0}, sb);
                total += sb + pfx + header_cipher_len + pad + ch + tag_len;
                salt_done = true; rem -= ch; ++seq;
            }
            return total;
        }

        [[nodiscard]] auto encode_stream(View payload, std::int64_t now_unix, Bytes& out)
            -> std::expected<void, Error> {
            out.clear();
            if (!state_.ready()) return std::unexpected(Error::terminal);
            if (payload.empty()) return {};
            out.reserve(out.size() + estimate_stream_wire_size(payload.size(), now_unix));
            while (!payload.empty()) {
                auto const limit = mode_ == Mode::default_shaped ? payload_limit_for(now_unix) : max_payload;
                auto const chunk = payload.first(std::min(payload.size(), limit));
                if (auto r = append_record(chunk, out); !r) { out.clear(); return r; }
                payload = payload.subspan(chunk.size());
            }
            return {};
        }

        [[nodiscard]] auto encode_packet(View datagram, std::int64_t now_unix, Bytes& out)
            -> std::expected<void, Error> {
            out.clear();
            if (!state_.ready()) return std::unexpected(Error::terminal);
            if (datagram.empty() || datagram.size() > max_payload) return std::unexpected(Error::invalid_length);
            if (mode_ == Mode::default_shaped) (void)payload_limit_for(now_unix);
            if (auto r = append_record(datagram, out); !r) { out.clear(); return r; }
            return {};
        }

        [[nodiscard]] auto encode_eof(std::int64_t now_unix, Bytes& out) -> std::expected<void, Error> {
            out.clear();
            if (!state_.ready()) return std::unexpected(Error::terminal);
            if (mode_ == Mode::default_shaped) (void)payload_limit_for(now_unix);
            if (auto r = append_record({}, out); !r) { out.clear(); return r; }
            return {};
        }

        [[nodiscard]] auto resume() noexcept -> bool {
            return !nonce_.exhausted && state_.resume();
        }
    };

    class RecordReader {
        Mode mode_ = Mode::default_shaped;
        Profile const* profile_ = nullptr;
        std::optional<AeadCipher> cipher_;
        std::optional<std::array<std::uint8_t, salt_len>> salt_;
        Nonce nonce_{};
        RecordState state_;
        bool initialized_ = false;

        auto open_to(std::span<std::uint8_t> out, View cipher, View aad) noexcept -> std::expected<std::size_t, Error> {
            if (nonce_.exhausted) {
                state_.fail();
                return std::unexpected(Error::nonce_exhausted);
            }
            auto opened = cipher_->open_to(out, nonce_.bytes, cipher, aad);
            if (!opened) {
                state_.fail();
                return std::unexpected(opened.error());
            }
            nonce_.advance();
            return *opened;
        }

    public:
        using Lengths = RecordState::Lengths;

        RecordReader() = default;
        ~RecordReader() { if (salt_) crypto::cleanse(*salt_); }
        RecordReader(RecordReader const&) = delete;
        auto operator=(RecordReader const&) -> RecordReader& = delete;
        RecordReader(RecordReader&&) noexcept = default;
        auto operator=(RecordReader&&) noexcept -> RecordReader& = default;

        [[nodiscard]] static auto create(Mode mode, Profile const* profile) -> std::expected<RecordReader, Error> {
            if (mode == Mode::default_shaped && !profile) return std::unexpected(Error::invalid_request);
            RecordReader r;
            r.mode_ = mode;
            r.profile_ = profile;
            r.initialized_ = (mode == Mode::unsafe_raw);
            return r;
        }

        [[nodiscard]] auto mode() const noexcept -> Mode { return mode_; }
        [[nodiscard]] auto initialized() const noexcept -> bool { return initialized_; }
        [[nodiscard]] auto salt() const noexcept -> std::optional<std::array<std::uint8_t, salt_len>> const& { return salt_; }

        [[nodiscard]] auto salt_wire_size() const noexcept -> std::size_t {
            switch (mode_) {
                case Mode::unsafe_raw: return 0;
                case Mode::unshaped: return salt_len;
                case Mode::default_shaped: return profile_ ? profile_->salt_block_len() : 0;
            }
            return 0;
        }

        [[nodiscard]] auto init_salt_block(View block, View psk)
            -> std::expected<std::array<std::uint8_t, salt_len>, Error> {
            if (initialized_ || !state_.ready()) return std::unexpected(Error::terminal);
            if (!valid_psk(psk) || block.size() != salt_wire_size()) return std::unexpected(Error::invalid_length);
            std::array<std::uint8_t, salt_len> extracted{};
            if (mode_ == Mode::unshaped) {
                std::ranges::copy(block, extracted.begin());
            } else {
                extracted = profile_->extract_salt(block);
            }
            auto cipher = AeadCipher::derive(psk, extracted);
            if (!cipher) {
                state_.fail();
                return std::unexpected(cipher.error());
            }
            cipher_.emplace(std::move(*cipher));
            salt_ = extracted;
            initialized_ = true;
            return extracted;
        }

        [[nodiscard]] auto header_wire_size() const noexcept -> std::size_t {
            switch (mode_) {
                case Mode::unsafe_raw: return header_plain_len;
                case Mode::unshaped: return header_cipher_len;
                case Mode::default_shaped: return (profile_ ? profile_->record_prefix_len(state_.sequence()) : 0) + header_cipher_len;
            }
            return 0;
        }

        [[nodiscard]] auto read_header(View head) -> std::expected<Lengths, Error> {
            if (!initialized_ || !state_.ready()) return std::unexpected(Error::terminal);
            if (head.size() != header_wire_size()) return std::unexpected(Error::invalid_length);

            std::array<std::uint8_t, header_plain_len> plain{};
            if (mode_ == Mode::unsafe_raw) {
                std::ranges::copy(head, plain.begin());
            } else {
                auto const prefix_len = head.size() - header_cipher_len;
                auto opened = open_to(plain, head.subspan(prefix_len), head.first(prefix_len));
                if (!opened || *opened != header_plain_len) {
                    state_.fail();
                    return std::unexpected(opened ? Error::authentication : opened.error());
                }
            }
            return state_.read(framing(mode_), plain.data());
        }

        [[nodiscard]] auto body_wire_size() const noexcept -> std::size_t { return state_.body_size(); }
        [[nodiscard]] auto has_pending_body() const noexcept -> bool { return state_.pending(); }

        [[nodiscard]] auto read_body(std::span<std::uint8_t> wire) -> std::expected<View, Error> {
            if (!state_.pending()) return std::unexpected(Error::terminal);
            if (wire.size() != body_wire_size()) return std::unexpected(Error::invalid_length);
            auto const p = state_.lengths();
            auto padding = wire.first(p.padding);
            auto body = wire.subspan(p.padding);
            if (p.payload && mode_ != Mode::unsafe_raw) {
                if (mode_ == Mode::default_shaped)
                    profile_->mix_padding_payload(state_.sequence() - 1u, padding, body);
                auto opened = open_to(body.first(p.payload), body, padding);
                if (!opened || *opened != p.payload) {
                    crypto::cleanse(wire);
                    state_.fail();
                    return std::unexpected(opened ? Error::authentication : opened.error());
                }
            }
            if (!state_.finish(wire.size())) return std::unexpected(Error::terminal);
            return View(body.first(p.payload));
        }

        [[nodiscard]] auto resume() noexcept -> bool {
            return !nonce_.exhausted && state_.resume();
        }
    };
}
