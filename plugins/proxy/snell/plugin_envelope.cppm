module;
#include <nexus/protocol_keyed.h>
export module plugin.snell.envelope;
import std;
import plugin.snell.crypto;
import plugin.snell.record;
import plugin.snell.config;

export namespace snell {
    // These are legacy Snell wire envelopes. They never negotiate TLS
    // or WebSocket, which the host may independently use as a carrier.
    class Envelope {
        enum class Phase : Byte { http, plain, hello, client_tail, application, data };
        Phase phase_;
        bool server_;
        std::size_t matched_ = 0, used_ = 0, count_ = 0, payload_ = 0;
        Scratch header_;
        View hello_data_;

        [[nodiscard]] auto read_header(this Envelope& self, View bytes) -> Result<void>;
    public:
        explicit Envelope(Config const& cfg) noexcept
            : phase_(cfg.obfs == Obfs::http ? Phase::http : cfg.obfs == Obfs::tls ? Phase::hello : Phase::plain),
              server_(cfg.server), count_(cfg.server ? 142 : 107) {}

        [[nodiscard]] auto http_pending(this Envelope const& self) noexcept -> bool { return self.phase_ == Phase::http; }
        [[nodiscard]] auto buffered(this Envelope const& self) noexcept -> bool { return !self.hello_data_.empty(); }
        [[nodiscard]] auto remaining(this Envelope const& self, Reader const& reader) noexcept -> std::size_t {
            if (self.phase_ == Phase::plain) return reader.remaining();
            if (self.phase_ == Phase::data) return std::min(self.count_, reader.remaining());
            return self.count_ - self.used_;
        }
        [[nodiscard]] auto next(this Envelope& self, Reader& reader, View& wire, Buffer dst = {})
            -> Result<std::optional<View>> {
            for (;;) {
                if (!self.hello_data_.empty()) {
                    auto result = reader.next(self.hello_data_, dst);
                    if (self.hello_data_.empty()) self.header_.reset();
                    if (!result || *result) return result;
                }
                if (wire.empty()) return std::nullopt;
                if (self.phase_ == Phase::plain) return reader.next(wire, dst);
                if (self.phase_ == Phase::http) {
                    constexpr std::string_view end = "\r\n\r\n";
                    while (!wire.empty()) {
                        if (++self.used_ > 16384) return std::unexpected(Error::size);
                        auto b = wire.front();
                        wire = wire.subspan(1);
                        if (b == end[self.matched_]) ++self.matched_;
                        else self.matched_ = b == '\r';
                        if (self.matched_ == end.size()) {
                            self.phase_ = Phase::plain;
                            self.used_ = 0;
                            break;
                        }
                    }
                    continue;
                }
                if (self.phase_ == Phase::data) {
                    auto bytes = wire.first(std::min(self.count_, wire.size()));
                    auto size = bytes.size();
                    auto result = reader.next(bytes, dst);
                    auto consumed = size - bytes.size();
                    self.count_ -= consumed;
                    wire = wire.subspan(consumed);
                    if (!self.count_) {
                        self.phase_ = Phase::application;
                        self.count_ = 5;
                    }
                    if (!result || *result) return result;
                    continue;
                }
                auto n = std::min(self.count_ - self.used_, wire.size());
                View header = wire.first(n);
                wire = wire.subspan(n);
                if (self.used_ || n < self.count_ || self.phase_ == Phase::client_tail) {
                    auto data = self.header_.space(self.count_);
                    std::memcpy(data.data() + self.used_, header.data(), n);
                    self.used_ += n;
                    if (self.used_ < self.count_) return std::nullopt;
                    self.used_ = 0;
                    header = data;
                }
                if (auto result = self.read_header(header); !result) return std::unexpected(result.error());
            }
        }
    };

    [[nodiscard]] auto wrap_first(Config const& cfg, View record, Buffer out) -> Result<std::size_t>;
    [[nodiscard]] auto wrap_application(View record, Buffer out) noexcept -> Result<std::size_t>;
}
