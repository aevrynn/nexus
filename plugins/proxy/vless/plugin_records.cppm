module;
#include <nexus/protocol_keyed.h>
export module plugin.vless.records;
import std;
import plugin.vless.wire;
import plugin.vless.encryption;

export namespace nexus::vless::encryption {
    inline constexpr std::size_t max_body = 16640;
    inline constexpr std::size_t overhead = 5 + NX_AEAD_TAG_BYTES;
    [[nodiscard]] inline auto body_size(Bytes header) noexcept -> std::optional<std::size_t> {
        if (header[0] != 23 || header[1] != 3 || header[2] != 3) return {};
        auto size = word(header.subspan(3));
        if (size <= NX_AEAD_TAG_BYTES || size > max_body) return {};
        return size;
    }

    class Records {
        std::array<Byte, 5> header_{};
        std::vector<Byte> fragment_, plaintext_;
        std::size_t filled_{}, body_{}, read_{};
        bool awaiting_random_{}, first_{};

        [[nodiscard]] auto invalidate(this Records& self) noexcept -> std::unexpected<Error> {
            if (self.first_) self.config.tickets.invalidate(self.key.data);
            return std::unexpected(Error::auth);
        }

        [[nodiscard]] auto open_record(this Records& self, Buffer block) -> bool {
            auto plain = block.first(block.size() - NX_AEAD_TAG_BYTES);
            if (self.padding) {
                self.padding = 0;
                return self.reader.open(plain, block);
            }
            if (self.reader.rekey()) {
                std::vector<Byte> context;
                context.reserve(self.header_.size() + block.size());
                context.append_range(self.header_);
                context.append_range(block);
                if (!self.reader.open(plain, block, self.header_) ||
                    !self.reader.reset(context, self.key.data, self.algorithm)) return false;
            } else if (!self.reader.open(plain, block, self.header_)) return false;
            self.first_ = false;
            self.plaintext_.swap(self.fragment_);
            self.plaintext_.resize(plain.size());
            self.read_ = 0;
            return true;
        }

    public:
        Config const& config;
        Secret<96> key;
        Cipher reader, writer;
        Counter input, output;
        std::uint32_t algorithm = NX_AES_256_GCM;
        std::size_t padding{};
        std::optional<Ticket> prefix;

        explicit Records(Config const& cfg)
            : config(cfg), key(cfg.services), reader(cfg.services), writer(cfg.services),
              input(cfg.services), output(cfg.services) {}
        auto resume(this Records& self) noexcept -> void { self.awaiting_random_ = self.first_ = true; }
        [[nodiscard]] auto at_boundary(this Records const& self) noexcept -> bool {
            return !self.awaiting_random_ && !self.padding && !self.filled_ && !self.body_ &&
                   self.read_ == self.plaintext_.size();
        }
        [[nodiscard]] auto required(this Records const& self) noexcept -> std::size_t {
            if (self.awaiting_random_) return 16 - self.fragment_.size();
            if (self.padding) return self.padding - self.fragment_.size();
            if (self.body_) return self.body_ - self.fragment_.size();
            return self.header_.size() - self.filled_;
        }
        [[nodiscard]] auto send(this Records& self, Bytes data, Buffer output)
            -> std::expected<std::size_t, Error> {
            auto size = data.size() + overhead + (self.prefix ? self.prefix->size() : 0);
            if (data.empty() || data.size() > 8192 || output.size() < size) return std::unexpected(Error::size);
            if (self.prefix) {
                std::ranges::copy(*self.prefix, output.begin());
                output = output.subspan(self.prefix->size());
                self.prefix.reset();
            }
            auto record = output.first(data.size() + overhead);
            auto header = record.first(5);
            header[0] = 23;
            header[1] = header[2] = 3;
            put(header.subspan(3), data.size() + NX_AEAD_TAG_BYTES);
            auto rekey = self.writer.rekey();
            if (!self.writer.seal(record.subspan(5), data, header) ||
                (rekey && !self.writer.reset(record, self.key.data, self.algorithm)) ||
                !self.output.apply(header)) return std::unexpected(Error::auth);
            return size;
        }

        // Consume exactly one authenticated record. The returned plaintext
        // belongs to the session until consume(), never to an ABI argument.
        [[nodiscard]] auto receive(this Records& self, Bytes& bytes, bool eof)
            -> std::expected<Bytes, Error> {
            while (self.plaintext_.empty()) {
                if (bytes.empty()) {
                    if (eof && !self.at_boundary()) return self.invalidate();
                    return Bytes{};
                }
                auto take = std::min(self.required(), bytes.size());
                auto part = bytes.first(take);
                bytes = bytes.subspan(take);
                if (!self.awaiting_random_ && !self.padding && !self.body_) {
                    std::ranges::copy(part, self.header_.begin() + self.filled_);
                    self.filled_ += take;
                    if (self.filled_ < self.header_.size()) continue;
                    if (!self.input.apply(self.header_)) return self.invalidate();
                    auto size = body_size(self.header_);
                    if (!size) return self.invalidate();
                    self.body_ = *size;
                    self.filled_ = 0;
                    continue;
                }
                auto expected = self.required();
                if (self.fragment_.empty() && self.fragment_.capacity() < expected) self.fragment_.reserve(expected);
                self.fragment_.append_range(part);
                if (take < expected) continue;
                if (self.awaiting_random_) {
                    if (!self.reader.reset(self.fragment_, self.key.data, self.algorithm) ||
                        (self.config.mode == Mode::random && !self.input.start(self.key.data, self.fragment_)))
                        return self.invalidate();
                    self.awaiting_random_ = false;
                } else {
                    if (!self.open_record(self.fragment_)) return self.invalidate();
                    self.body_ = 0;
                }
                self.fragment_.clear();
            }
            return Bytes(self.plaintext_).subspan(self.read_);
        }

        auto consume(this Records& self, std::size_t size) noexcept -> void {
            if (!size) return;
            self.read_ += size;
            if (self.read_ == self.plaintext_.size()) {
                self.plaintext_.clear();
                self.plaintext_.swap(self.fragment_);
                self.read_ = 0;
            }
        }
    };
}
