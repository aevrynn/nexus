module;
#include <nexus/protocol_keyed.h>
#include <nexus/protocol_pool.h>
export module plugin.snell.stream;
import std;
import plugin.snell.crypto;
import plugin.snell.config;
import plugin.snell.record;
import plugin.snell.envelope;
import plugin.snell.wire;

export namespace snell {
    class Output {
        Config const& cfg_;
        Writer writer_;
        Scratch packet_;
        bool first_ = true;

        // Keep the bounded first request and padding on the stack.
        // Subsequent TLS envelopes are written directly around the record.
        [[nodiscard]] auto legacy(this Output& self, View data, Buffer out, bool packet) -> Result<Writer::Frame> {
            if (self.first_ && self.cfg_.obfs != Obfs::none) {
                std::array<Byte, max_request + 16 + 511 + encrypted_header + tag_size> first;
                auto frame = self.writer_.emit(data, first, false, 0);
                if (!frame) return std::unexpected(frame.error());
                auto n = wrap_first(self.cfg_, View(first).first(frame->written), out);
                if (!n) return std::unexpected(n.error());
                return Writer::Frame{frame->consumed, *n};
            }
            if (self.cfg_.obfs != Obfs::tls) return self.writer_.emit(data, out, packet, 0);
            if (out.size() < 5) return std::unexpected(Error::size);
            auto frame = self.writer_.emit(data, out.subspan(5), packet, 0);
            if (!frame) return std::unexpected(frame.error());
            auto size = frame->written;
            if (size > 16384) {
                // At most 38 trailing bytes need to move to insert the
                // second application header around a maximum legacy frame.
                if (out.size() < size + 10) return std::unexpected(Error::size);
                auto tail = out.subspan(5 + 16384);
                std::memmove(tail.data() + 5, tail.data(), size - 16384);
                tail[0] = 0x17;
                tail[1] = tail[2] = 3;
                put16(tail, 3, size - 16384);
                frame->written += 5;
            }
            out[0] = 0x17;
            out[1] = out[2] = 3;
            put16(out, 3, std::min<std::size_t>(size, 16384));
            frame->written += 5;
            return *frame;
        }
    public:
        explicit Output(Config const& cfg) noexcept : cfg_(cfg), writer_(cfg) {}
        [[nodiscard]] auto resumable(this Output const& self) noexcept -> bool { return self.writer_.resumable(); }
        auto resume(this Output& self) noexcept -> void { self.writer_.resume(); }

        [[nodiscard]] auto send(this Output& self, View input, Buffer out, bool packet) -> Result<Writer::Frame> {
            auto data = input;
            if (packet) {
                auto limit = self.cfg_.format == Format::legacy ? legacy_limit : packet_limit;
                auto plain = write_packet(input, !self.cfg_.server, self.packet_, limit);
                if (!plain) return std::unexpected(plain.error());
                data = *plain;
            }
            auto now = self.cfg_.shape ? nx_key_wall_seconds(&self.cfg_.services) : 0;
            if (now < 0) return std::unexpected(Error::policy);
            auto before = out.size();
            do {
                auto frame = self.cfg_.format == Format::legacy ? self.legacy(data, out, packet)
                    : self.writer_.emit(data, out, packet, now);
                if (!frame) {
                    // emit checks capacity before touching a subsequent
                    // record or advancing its cursor. Commit the prefix.
                    if (frame.error() == Error::size && out.size() < before && self.cfg_.shape) break;
                    return std::unexpected(frame.error());
                }
                self.first_ = false;
                data = data.subspan(frame->consumed);
                out = out.subspan(frame->written);
            } while (!data.empty() && self.cfg_.shape && !out.empty());
            return Writer::Frame{input.size() - data.size(), before - out.size()};
        }
        [[nodiscard]] auto control(this Output& self, View plain, Buffer out) -> Result<std::size_t> {
            auto frame = self.send(plain, out, false);
            if (!frame) return std::unexpected(frame.error());
            if (frame->consumed != plain.size()) return std::unexpected(Error::size);
            return frame->written;
        }
    };

    // Existing carrier reads can cross a logical EOF. Save only that suffix
    // and feed it before the next handshake. Most streams never allocate it.
    class Input {
        Config const& cfg_;
        Envelope envelope_;
        Reader reader_;
        std::vector<Byte> saved_;
        std::size_t offset_ = 0;
        Scratch packet_;
        View pending_;
        Byte error_code_ = 0;
        std::string message_;

        [[nodiscard]] auto packet(this Input& self, View plain, Buffer dst) -> Result<View> {
            auto parsed = read_packet(plain, self.cfg_.server);
            if (!parsed) return std::unexpected(parsed.error());
            auto size = nx_uot_size(&*parsed);
            if (!size) return std::unexpected(Error::malformed);
            auto out = dst.size() >= size ? dst.first(size) : self.packet_.space(size);
            if (!nx_uot_write(&*parsed, out.data(), out.size())) return std::unexpected(Error::malformed);
            return View(out);
        }
    public:
        explicit Input(Config const& cfg) noexcept : cfg_(cfg), envelope_(cfg), reader_(cfg) {}
        [[nodiscard]] auto remote_error(this Input const& self, Byte& code) noexcept -> std::string_view {
            code = self.error_code_;
            return self.message_;
        }
        [[nodiscard]] auto salt(this Input const& self) noexcept -> Salt const& { return self.reader_.salt(); }
        [[nodiscard]] auto resumable(this Input const& self) noexcept -> bool {
            return self.reader_.resumable() && self.pending_.empty();
        }
        auto resume(this Input& self) noexcept -> void { self.reader_.resume(); }
        auto wipe_plain(this Input& self) noexcept -> void { self.reader_.wipe_plain(); }
        [[nodiscard]] auto remaining(this Input const& self) noexcept -> std::size_t {
            return self.envelope_.remaining(self.reader_);
        }
        [[nodiscard]] auto http_pending(this Input const& self) noexcept -> bool { return self.envelope_.http_pending(); }
        auto retain(this Input& self, View bytes) -> void {
            if (bytes.empty()) return;
            self.saved_.insert(self.saved_.end(), bytes.begin(), bytes.end());
        }

        [[nodiscard]] auto next(this Input& self, View& wire, Buffer dst = {}) -> Result<std::optional<View>> {
            if (!self.saved_.empty()) {
                auto prefix = View(self.saved_).subspan(self.offset_);
                auto result = self.envelope_.next(self.reader_, prefix, dst);
                self.offset_ = self.saved_.size() - prefix.size();
                if (prefix.empty()) {
                    std::vector<Byte>{}.swap(self.saved_);
                    self.offset_ = 0;
                }
                if (!result || *result) return result;
            }
            return self.envelope_.next(self.reader_, wire, dst);
        }

        [[nodiscard]] auto decode(this Input& self, nx_io& io, bool packet, bool& reply) -> int {
            auto wire = View(io.input, io.available);
            auto out = Buffer(io.output, io.capacity);
            if (out.empty()) return -1;
            auto status = [&] {
                return wire.empty() && self.pending_.empty() && self.saved_.empty() && !self.envelope_.buffered()
                    ? NX_READY : NX_MORE;
            };
            if (!self.pending_.empty()) {
                auto n = std::min(self.pending_.size(), out.size());
                std::memcpy(out.data(), self.pending_.data(), n);
                self.pending_ = self.pending_.subspan(n);
                io.produced = n;
                io.consumed = 0;
                return status();
            }
            for (;;) {
                auto result = self.next(wire, packet ? Buffer{} : out);
                if (!result) return -1;
                io.consumed = io.available - wire.size();
                io.produced = 0;
                if (!*result) return NX_READY;
                View plain = **result;
                if (plain.empty()) {
                    if (reply || packet) return -1;
                    self.retain(wire);
                    io.consumed = io.available;
                    return NX_STREAM_EOF;
                }
                if (reply) {
                    if (plain[0] == 2 && plain.size() >= 3 && plain.size() == 3u + plain[2]) {
                        self.error_code_ = plain[1];
                        self.message_.assign(reinterpret_cast<char const*>(plain.data() + 3), plain[2]);
                        return NX_STREAM_REMOTE_ERROR;
                    }
                    if (plain[0] != 0) return -1;
                    reply = false;
                    plain = plain.subspan(1);
                    if (plain.empty()) continue;
                }
                if (packet) {
                    auto framed = self.packet(plain, out);
                    if (!framed) return -1;
                    plain = *framed;
                }
                auto n = std::min(plain.size(), out.size());
                if (plain.data() != out.data()) std::memmove(out.data(), plain.data(), n);
                if (n < plain.size()) self.pending_ = plain.subspan(n);
                io.produced = n;
                return status();
            }
        }
    };
}
