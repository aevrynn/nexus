module;
#include <nexus/protocol_keyed.h>
export module plugin.shadowtls.records;
import std;

export namespace shadowtls {
    using Byte = std::uint8_t;
    using Input = std::span<Byte const>;
    using Output = std::span<Byte>;
    using Buffer = std::vector<Byte>;
    using Random = std::array<Byte, 32>;
    using Services = nx_key_services_v1;

    inline constexpr Byte handshake = 22;
    inline constexpr Byte application = 23;
    inline constexpr Byte alert = 21;
    inline constexpr std::size_t header = 5;
    inline constexpr std::size_t tag_size = 4;
    inline constexpr std::size_t overhead = header + tag_size;
    inline constexpr std::size_t record_limit = 18432;
    inline constexpr std::size_t plaintext_limit = 16384;
    inline constexpr std::size_t alert_size = 31;

    [[nodiscard]] inline auto view(Input bytes) noexcept -> nx_key_view {
        return {bytes.data(), bytes.size()};
    }
    [[nodiscard]] inline auto u16(Input bytes) noexcept -> std::size_t {
        return (std::size_t{bytes[0]} << 8) | bytes[1];
    }
    [[nodiscard]] inline auto u24(Input bytes) noexcept -> std::size_t {
        return (std::size_t{bytes[0]} << 16) | u16(bytes.subspan(1));
    }
    inline auto record_header(Output data, Byte type, std::size_t length) noexcept -> void {
        data[0] = type;
        data[1] = data[2] = 3;
        data[3] = static_cast<Byte>(length >> 8);
        data[4] = static_cast<Byte>(length);
    }

    enum class Error { length, authentication, backend, state };

    class Records {
        Buffer fragments_;
        std::size_t retained_ = 0;
        bool complete_ = false;
    public:
        [[nodiscard]] auto pending(this Records const& self) noexcept -> bool {
            return !self.fragments_.empty() && !self.complete_;
        }

        // The authenticated payload always ends at the record boundary.
        // A split record already owns these bytes. A contiguous one borrows
        // host input, so only its undelivered suffix must be copied.
        auto retain_suffix(this Records& self, Input suffix) -> void {
            if (!self.complete_) {
                self.fragments_.assign_range(suffix);
                self.complete_ = true;
            }
            self.retained_ = suffix.size();
        }

        [[nodiscard]] auto retained(this Records const& self) noexcept -> bool { return self.retained_ != 0; }

        auto drain(this Records& self, Output& out) noexcept -> void {
            if (!self.retained_) return;
            auto tail = Input(self.fragments_).last(self.retained_);
            auto n = std::min(tail.size(), out.size());
            std::copy_n(tail.data(), n, out.data());
            self.retained_ -= n;
            out = out.subspan(n);
        }

        // A complete contiguous record borrows input. For split records the
        // returned view is valid until the next take on this same direction.
        [[nodiscard]] auto take(this Records& self, Input& bytes) -> std::expected<Input, Error> {
            auto& fragments = self.fragments_;
            if (self.complete_) {
                if (self.retained_) return std::unexpected(Error::state);
                fragments.clear();
                self.complete_ = false;
            }
            if (fragments.empty() && bytes.size() >= header) {
                auto size = header + u16(bytes.subspan(3));
                if (size > header + record_limit) return std::unexpected(Error::length);
                if (bytes.size() >= size) {
                    auto record = bytes.first(size);
                    bytes = bytes.subspan(size);
                    return record;
                }
                fragments.reserve(size);
                fragments.append_range(bytes);
                bytes = {};
                return Input{};
            }
            auto append_to = [&](std::size_t total) {
                auto n = std::min(total - fragments.size(), bytes.size());
                fragments.append_range(bytes.first(n));
                bytes = bytes.subspan(n);
            };
            if (fragments.size() < header) append_to(header);
            if (fragments.size() < header) return Input{};
            auto size = header + u16(Input(fragments).subspan(3));
            if (size > header + record_limit) return std::unexpected(Error::length);
            fragments.reserve(size);
            append_to(size);
            if (fragments.size() < size) return Input{};
            self.complete_ = true;
            return Input(fragments);
        }
    };

    class Mac {
        Services const* api_;
        std::unique_ptr<nx_hmac_sha1, decltype(Services::hmac_sha1_destroy)> state_;

        Mac(Services const& services, nx_hmac_sha1* state) noexcept
            : api_(&services), state_(state, services.hmac_sha1_destroy) {}
    public:
        [[nodiscard]] static auto create(Services const& api, Input password, Input random = {}, Byte label = 0)
            -> std::expected<Mac, Error> {
            Mac mac(api, api.hmac_sha1(view(password)));
            if (!mac.state_ || (!random.empty() && !mac.update(random)) ||
                (label && !mac.update({&label, 1}))) return std::unexpected(Error::backend);
            return mac;
        }
        [[nodiscard]] auto clone(this Mac const& self) -> std::expected<Mac, Error> {
            auto* next = self.api_->hmac_sha1_clone(self.state_.get());
            if (!next) return std::unexpected(Error::backend);
            return Mac(*self.api_, next);
        }
        [[nodiscard]] auto update(this Mac& self, Input bytes, Byte* digest = nullptr) -> bool {
            return !self.api_->hmac_sha1_update(self.state_.get(), view(bytes), digest);
        }
        [[nodiscard]] auto check(this Mac& self, Input bytes, Input tag, bool chain)
            -> std::expected<bool, Error> {
            std::array<Byte, 20> digest;
            if (!self.update(bytes, digest.data())) return std::unexpected(Error::backend);
            if (!self.api_->equal(digest.data(), tag.data(), tag_size)) return false;
            if (chain && !self.update(tag)) return std::unexpected(Error::backend);
            return true;
        }
        [[nodiscard]] auto sign(this Mac& self, Input bytes, Output tag, bool chain) -> bool {
            std::array<Byte, 20> digest;
            if (!self.update(bytes, digest.data())) return false;
            std::copy_n(digest.begin(), tag_size, tag.begin());
            return !chain || self.update(tag);
        }
    };

    class HandshakeMask {
        Services const* api_;
        Random key_;
        Mac mac_;
        Buffer output_;

        HandshakeMask(Services const& api, Mac mac) noexcept : api_(&api), mac_(std::move(mac)) {}
    public:
        HandshakeMask(HandshakeMask&&) noexcept = default;
        ~HandshakeMask() { api_->host->crypto->cleanse(key_.data(), key_.size()); }

        [[nodiscard]] static auto create(Services const& api, Input password, Random const& random)
            -> std::expected<HandshakeMask, Error> {
            auto mac = Mac::create(api, password, random);
            if (!mac) return std::unexpected(mac.error());
            HandshakeMask mask(api, std::move(*mac));
            if (api.digest(NX_SHA256, view(password), view(random), mask.key_.data(), mask.key_.size()))
                return std::unexpected(Error::backend);
            return mask;
        }

        [[nodiscard]] auto take_mac(this HandshakeMask&& self) noexcept -> Mac { return std::move(self.mac_); }

        [[nodiscard]] auto transform(this HandshakeMask& self, Input record, bool decode)
            -> std::expected<Input, Error> {
            if (decode && record.size() <= overhead) return std::unexpected(Error::length);
            auto input = record.subspan(decode ? overhead : header);
            if (decode) {
                auto match = self.mac_.check(input, record.subspan(header, tag_size), false);
                if (!match) return std::unexpected(match.error());
                if (!*match) return std::unexpected(Error::authentication);
            }
            self.output_.resize(input.size() + (decode ? header : overhead));
            auto frame = Output(self.output_);
            record_header(frame, application, frame.size() - header);
            std::copy_n(record.begin(), 3, frame.begin());
            auto payload = frame.last(input.size());
            for (std::size_t i = 0; i < input.size(); ++i) payload[i] = input[i] ^ self.key_[i & 31];
            if (!decode && !self.mac_.sign(payload, frame.subspan(header, tag_size), false))
                return std::unexpected(Error::backend);
            return frame;
        }
    };

    class VerifiedStream {
        Mac send_, receive_;
        std::optional<Mac> leftover_;

        VerifiedStream(Mac send, Mac receive) noexcept : send_(std::move(send)), receive_(std::move(receive)) {}
    public:
        [[nodiscard]] static auto create(Services const& api, Input password, Random const& random, bool client)
            -> std::expected<VerifiedStream, Error> {
            auto outgoing = Mac::create(api, password, random, client ? 'C' : 'S');
            auto incoming = Mac::create(api, password, random, client ? 'S' : 'C');
            if (!outgoing || !incoming) return std::unexpected(Error::backend);
            return VerifiedStream(std::move(*outgoing), std::move(*incoming));
        }

        auto ignore_handshake(this VerifiedStream& self, Mac mac) -> void {
            self.leftover_.emplace(std::move(mac));
        }

        [[nodiscard]] auto encode(this VerifiedStream& self, Input data, Output wire) -> bool {
            record_header(wire, application, tag_size + data.size());
            return self.send_.sign(data, wire.subspan(header, tag_size), true);
        }

        // A failed probe must not advance the receive MAC. Commit its copy
        // only after the first authenticated nonempty application record.
        [[nodiscard]] auto probe(this VerifiedStream& self, Input record) -> std::expected<bool, Error> {
            if (record.size() <= overhead || record[0] != application || record[1] != 3 || record[2] != 3)
                return false;
            auto probe = self.receive_.clone();
            if (!probe) return std::unexpected(probe.error());
            auto match = probe->check(record.subspan(overhead), record.subspan(header, tag_size), true);
            if (match && *match) self.receive_ = std::move(*probe);
            return match;
        }

        [[nodiscard]] auto decode(this VerifiedStream& self, Input record) -> std::expected<Input, Error> {
            if (record.size() < overhead || record[0] != application || record[1] != 3 || record[2] != 3)
                return std::unexpected(Error::length);
            auto tag = record.subspan(header, tag_size);
            auto payload = record.subspan(overhead);
            if (self.leftover_) {
                auto match = self.leftover_->check(payload, tag, false);
                if (!match) return std::unexpected(match.error());
                if (*match) return Input{};
                self.leftover_.reset();
            }
            auto verified = self.receive_.check(payload, tag, true);
            if (!verified) return std::unexpected(verified.error());
            if (!*verified) return std::unexpected(Error::authentication);
            return payload;
        }
    };
}
