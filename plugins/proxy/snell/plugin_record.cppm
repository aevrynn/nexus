module;
#include <nexus/protocol_keyed.h>
export module plugin.snell.record;
import std;
import plugin.snell.crypto;
import plugin.snell.config;

export namespace snell {
    inline constexpr std::size_t tag_size = 16, plain_header = 7, encrypted_header = 23;
    inline constexpr std::size_t legacy_limit = 0x3fff, packet_limit = 0xffff;

    [[nodiscard]] inline auto get16(View data, std::size_t offset) noexcept -> std::uint16_t {
        return static_cast<std::uint16_t>((data[offset] << 8) | data[offset + 1]);
    }
    inline auto put16(Buffer data, std::size_t offset, std::size_t value) noexcept -> void {
        data[offset] = static_cast<Byte>(value >> 8);
        data[offset + 1] = static_cast<Byte>(value);
    }
    inline auto permute(Config const& cfg, std::uint32_t seq, Buffer pad, Buffer body) noexcept -> void {
        if (cfg.shape) cfg.shape->mix(seq, pad, body);
        else {
            auto n = std::min(pad.size(), body.size());
            for (std::size_t i = 0; i < n; i += 2) std::swap(pad[i], body[i]);
        }
    }

    class Writer {
        Config const& cfg_;
        Cipher cipher_;
        Cursor cursor_;
        std::uint32_t seq_ = 0;
        bool first_ = true, eof_ = false;

        [[nodiscard]] auto initialize(this Writer& self, Salt& salt, Layout& layout) -> Result<void> {
            std::array<Byte, 17> sample;
            auto random = Buffer(sample).first(self.cfg_.format == Format::legacy ? 17 : 16);
            if (auto result = random_bytes(self.cfg_.services, random); !result) return result;
            std::copy_n(sample.begin(), salt.size(), salt.begin());
            if (!self.cfg_.shape) layout.salt = salt.size();
            if (self.cfg_.format == Format::legacy) layout.padding = 256u + sample.back();
            return self.cipher_.derive(self.cfg_.psk, salt);
        }
    public:
        explicit Writer(Config const& cfg) noexcept : cfg_(cfg), cipher_(cfg.services) {}

        [[nodiscard]] auto resumable(this Writer const& self) noexcept -> bool {
            return self.eof_ && !self.cipher_.exhausted();
        }
        auto resume(this Writer& self) noexcept -> void { self.eof_ = false; }

        // A nonempty packet is indivisible. Empty payload denotes logical
        // EOF. A stream may consume a shorter prefix for shaping.
        struct Frame {
            std::size_t consumed, written;
        };
        [[nodiscard]] auto emit(this Writer& self, View data, Buffer out, bool packet, std::int64_t now)
            -> Result<Frame> {
            if (self.eof_) return std::unexpected(Error::malformed);
            auto const& cfg = self.cfg_;
            auto const raw = cfg.format == Format::raw;
            auto const limit = cfg.format == Format::legacy ? legacy_limit : packet_limit;
            if (packet && data.size() > limit) return std::unexpected(Error::size);
            auto cursor = self.cursor_;
            Layout plan{std::min(data.size(), limit)};
            if (cfg.shape) plan = cfg.shape->next(cursor, self.seq_, self.first_, now, data.size(), packet || data.empty());
            Salt salt;
            if (self.first_ && !raw) {
                if (auto result = self.initialize(salt, plan); !result) return std::unexpected(result.error());
            }
            auto const header = raw ? plain_header : encrypted_header;
            auto const size = plan.salt + plan.prefix + header + plan.padding + plan.payload +
                              (!raw && plan.payload ? tag_size : 0);
            if (size > out.size()) return std::unexpected(Error::size);
            out = out.first(size);
            if (plan.salt) {
                if (cfg.shape) cfg.shape->insert(salt, out.first(plan.salt));
                else std::ranges::copy(salt, out.begin());
                out = out.subspan(plan.salt);
            }
            auto prefix = out.first(plan.prefix);
            if (!prefix.empty()) cfg.shape->fill(self.seq_, prefix);
            auto head = out.subspan(plan.prefix, header);
            head[0] = 4;
            head[1] = head[2] = 0;
            put16(head, 3, plan.padding);
            put16(head, 5, plan.payload);
            auto payload = data.first(plan.payload);
            if (raw) {
                std::ranges::copy(payload, out.begin() + plain_header);
            } else {
                if (auto r = self.cipher_.seal(head.first(plain_header), prefix, head); !r) return std::unexpected(r.error());
                auto pad = out.subspan(plan.prefix + header, plan.padding);
                if (!pad.empty()) {
                    if (cfg.shape) cfg.shape->fill(self.seq_, pad);
                    else if (auto r = random_bytes(cfg.services, pad); !r) return std::unexpected(r.error());
                }
                if (!payload.empty()) {
                    auto body = out.last(plan.payload + tag_size);
                    if (auto r = self.cipher_.seal(payload, cfg.shape ? View(pad) : View{}, body); !r)
                        return std::unexpected(r.error());
                    if (!pad.empty()) permute(cfg, self.seq_, pad, body);
                }
            }
            self.cursor_ = cursor;
            ++self.seq_;
            self.first_ = false;
            self.eof_ = payload.empty();
            return Frame{payload.size(), size};
        }
    };

    // Return a borrowed plaintext view. Fast path opens a contiguous,
    // unpadded record directly into the caller's buffer. Fragments and
    // mixed ciphertext share one growable, connection-owned staging block.
    class Reader {
        Config const& cfg_;
        Cipher cipher_;
        Salt salt_;
        std::uint32_t seq_ = 0;
        Scratch scratch_;
        std::size_t used_ = 0, needed_ = 0;
        std::size_t padding_ = 0, payload_ = 0;
        bool first_ = true, body_ = false, eof_ = false;

        [[nodiscard]] auto salt_size(this Reader const& self) noexcept -> std::size_t {
            if (!self.first_ || self.cfg_.format == Format::raw) return 0;
            return self.cfg_.shape ? self.cfg_.shape->salt_size() : 16;
        }
        [[nodiscard]] auto header_size(this Reader const& self) noexcept -> std::size_t {
            if (self.cfg_.format == Format::raw) return plain_header;
            auto prefix = self.cfg_.shape ? self.cfg_.shape->prefix_size(self.seq_) : 0;
            return self.salt_size() + prefix + encrypted_header;
        }
        [[nodiscard]] auto begin(this Reader& self, View bytes) -> Result<void> {
            auto const& cfg = self.cfg_;
            auto raw = cfg.format == Format::raw;
            if (auto count = self.salt_size()) {
                auto block = bytes.first(count);
                if (cfg.shape) cfg.shape->extract(block, self.salt_);
                else std::ranges::copy(block, self.salt_.begin());
                auto r = self.cipher_.derive(cfg.psk, self.salt_);
                if (!r) return r;
                bytes = bytes.subspan(count);
            }
            self.first_ = false;
            std::array<Byte, plain_header> header;
            if (!raw) {
                auto prefix = bytes.first(bytes.size() - encrypted_header);
                auto r = self.cipher_.open(bytes.last(encrypted_header), prefix, header);
                if (!r) return r;
                bytes = header;
            }
            if (bytes[0] != 4) return std::unexpected(Error::malformed);
            self.padding_ = get16(bytes, 3);
            self.payload_ = get16(bytes, 5);
            if (cfg.format == Format::legacy) {
                if (self.payload_ > legacy_limit || (!self.payload_ && self.padding_)) return std::unexpected(Error::size);
            } else if (!cfg.shape && (self.padding_ || bytes[1] || bytes[2])) return std::unexpected(Error::malformed);
            self.needed_ = self.padding_ + self.payload_ + (raw || !self.payload_ ? 0 : tag_size);
            self.body_ = true;
            return {};
        }

        [[nodiscard]] auto finish(this Reader& self, View wire, Buffer dst, Buffer staged) -> Result<View> {
            auto const& cfg = self.cfg_;
            auto result = dst.size() >= self.payload_ ? dst.first(self.payload_) :
                          self.scratch_.space(wire.size()).subspan(self.padding_, self.payload_);
            if (cfg.format == Format::raw) {
                if (wire.data() != result.data()) std::ranges::copy(wire, result.begin());
            } else if (self.payload_) {
                auto body = wire.subspan(self.padding_);
                if (self.padding_) permute(cfg, self.seq_, staged.first(self.padding_), staged.subspan(self.padding_));
                auto aad = cfg.shape ? wire.first(self.padding_) : View{};
                if (auto r = self.cipher_.open(body, aad, result); !r) {
                    cleanse(cfg.services, result);
                    return std::unexpected(r.error());
                }
            }
            self.body_ = false;
            self.eof_ = self.payload_ == 0;
            ++self.seq_;
            self.needed_ = self.eof_ ? 0 : self.header_size();
            return View(result);
        }
    public:
        explicit Reader(Config const& cfg) noexcept : cfg_(cfg), cipher_(cfg.services) { needed_ = header_size(); }
        ~Reader() {
            if (cfg_.format == Format::raw && used_) cleanse(cfg_.services, scratch_.prefix(used_));
            if (cfg_.format != Format::raw && !first_) cleanse(cfg_.services, salt_);
        }
        [[nodiscard]] auto salt(this Reader const& self) noexcept -> Salt const& { return self.salt_; }
        [[nodiscard]] auto resumable(this Reader const& self) noexcept -> bool {
            return self.eof_ && !self.cipher_.exhausted();
        }
        auto resume(this Reader& self) noexcept -> void {
            self.eof_ = false;
            self.needed_ = self.header_size();
            self.scratch_.reset();
        }
        [[nodiscard]] auto remaining(this Reader const& self) noexcept -> std::size_t { return self.needed_ - self.used_; }
        [[nodiscard]] auto next(this Reader& self, View& bytes, Buffer dst = {}) -> Result<std::optional<View>> {
            if (self.eof_) return std::unexpected(Error::malformed);
            for (;;) {
                auto n = std::min(bytes.size(), self.remaining());
                if (!n && self.needed_) return std::nullopt;
                View wire = bytes.first(n);
                Buffer staged;
                bytes = bytes.subspan(n);
                if (self.used_ || n < self.needed_ || (self.body_ && self.padding_)) {
                    staged = self.scratch_.space(self.needed_);
                    if (n) std::memcpy(staged.data() + self.used_, wire.data(), n);
                    self.used_ += n;
                    if (self.used_ != self.needed_) return std::nullopt;
                    self.used_ = 0;
                    wire = staged;
                }
                if (!self.body_) {
                    if (auto r = self.begin(wire); !r) return std::unexpected(r.error());
                    continue;
                }
                auto decoded = self.finish(wire, dst, staged);
                if (!decoded) return std::unexpected(decoded.error());
                return *decoded;
            }
        }
        auto wipe_plain(this Reader& self) noexcept -> void {
            if (self.payload_) cleanse(self.cfg_.services, self.scratch_.prefix(self.padding_ + self.payload_).subspan(self.padding_));
        }
    };
}
