module;
#include <nexus/protocol_multiplex.h>

export module plugin.anytls.writer;
import std;
import plugin.anytls.wire;
import plugin.anytls.config;
import plugin.anytls.padding;

export namespace anytls {
    class Writer {
        struct Control {
            Command command;
            Id id;
            std::string_view message;
            std::uint64_t ticket;
        };
        Worker& worker_;
        std::vector<Control> pending_;
        std::size_t next_ = 0;
        std::vector<Byte> output_;
        struct Piece {
            std::size_t begin, length, padding;
        };
        std::vector<Piece> pieces_;
        std::vector<Byte> padded_;
        std::size_t current_ = 0;
        std::uint64_t issued_ = 0, active_ = 0, committed_ = 0;
        std::uint32_t packet_ = 0;
        std::array<char, 32> fingerprint_;
        bool stopped_, authenticating_ = false, settings_ = true, data_ = false;

        auto append(this Writer& self, Command command, Id id, Input payload) -> void {
            auto pos = self.output_.size();
            self.output_.resize(pos + header_size);
            header(self.output_.data() + pos, command, id, payload.size());
            self.output_.insert(self.output_.end(), payload.begin(), payload.end());
        }

        // Pin the sampled lengths for this packet. Materialize at most one
        // padded carrier write even if a remote plan contains 256 steps.
        [[nodiscard]] auto shape(this Writer& self, std::size_t start = 0) -> bool {
            auto left = self.output_.size() - start;
            if (self.stopped_) {
                if (start) self.pieces_.emplace_back(start, left, 0);
                return true;
            }
            auto const& scheme = self.worker_.padding();
            if (++self.packet_ >= scheme.stop()) {
                self.stopped_ = true;
                self.pieces_.emplace_back(start, left, 0);
                return true;
            }
            for (auto const& step : scheme.steps(self.packet_)) {
                if (!step.minimum) {
                    if (!left) break;
                    continue;
                }
                auto sample = step.sample(self.worker_.config.host);
                if (!sample) return false;
                auto n = std::min(left, *sample);
                self.pieces_.emplace_back(start, n, *sample - n);
                start += n;
                left -= n;
            }
            if (left) self.pieces_.emplace_back(start, left, 0);
            return true;
        }

        auto current(this Writer& self) -> Input {
            if (self.pieces_.empty()) return self.output_;
            if (!self.padded_.empty()) return self.padded_;
            auto& piece = self.pieces_[self.current_];
            auto [start, length, remaining] = piece;
            auto overhead = length ? header_size : 0;
            if (remaining <= overhead) return Input(self.output_).subspan(start, length);

            // Extend the last payload directly. Never relocate an already
            // sent prefix or overwrite a subsequent record (e.g. after SYN).
            auto extend = length && start + length == self.output_.size() &&
                          (!start || remaining <= self.output_.capacity() - self.output_.size());
            auto& out = extend ? self.output_ : self.padded_;
            if (!extend) {
                auto extra = length ? 0 : header_size * ((remaining + max_payload - 1) / max_payload);
                out.reserve(length + remaining + extra);
                auto input = Input(self.output_).subspan(start, length);
                out.insert(out.end(), input.begin(), input.end());
            } else out.reserve(out.size() + remaining);
            while (remaining > overhead) {
                auto n = std::min(max_payload, remaining - overhead);
                auto pos = out.size();
                out.resize(pos + header_size + n);
                header(out.data() + pos, Command::waste, 0, n);
                remaining -= n + overhead;
            }
            if (!extend) return out;
            piece = {start, out.size() - start, 0};
            return Input(out).subspan(start);
        }

        auto clear(this Writer& self) noexcept -> void {
            if (self.authenticating_) {
                self.worker_.config.host.crypto->cleanse(self.output_.data(), self.output_.size());
                self.authenticating_ = false;
            }
            self.output_.clear();
            self.pieces_.clear();
            self.padded_.clear();
            self.current_ = 0;
            self.data_ = false;
        }

    public:
        explicit Writer(Worker& worker) : worker_(worker), stopped_(!worker.config.client) {}
        Writer(Writer const&) = delete;
        ~Writer() { clear(); }

        [[nodiscard]] auto authenticate(this Writer& self) -> bool {
            auto const& p = self.worker_.padding();
            auto steps = p.steps(0);
            std::size_t n = 0;
            if (!steps.empty()) {
                auto sample = steps.front().sample(self.worker_.config.host);
                if (!sample) return false;
                n = *sample;
            }
            std::ranges::copy(p.hash(), self.fingerprint_.begin());
            self.output_.resize(34 + n);
            self.authenticating_ = true;
            std::ranges::copy(self.worker_.config.key(), self.output_.begin());
            write16(self.output_.data() + 32, static_cast<std::uint16_t>(n));
            self.active_ = ++self.issued_;
            return true;
        }

        auto data(this Writer const& self) noexcept -> bool { return self.data_; }
        auto authenticated(this Writer const& self) noexcept -> bool { return !self.authenticating_; }
        auto busy(this Writer const& self) noexcept -> bool {
            return !self.output_.empty() || !self.pending_.empty();
        }
        auto full(this Writer const& self) noexcept -> bool { return self.pending_.size() - self.next_ >= 512; }
        auto committed(this Writer const& self) noexcept -> std::uint64_t { return self.committed_; }

        auto control(this Writer& self, Command command, Id id, std::string_view message = {}) -> std::uint64_t {
            if (self.next_ > 64 && self.next_ * 2 >= self.pending_.size()) {
                self.pending_.erase(self.pending_.begin(), self.pending_.begin() + self.next_);
                self.next_ = 0;
            }
            self.pending_.emplace_back(command, id, message, ++self.issued_);
            return self.issued_;
        }

        [[nodiscard]] auto poll(this Writer& self) -> std::optional<Input> {
            if (self.output_.empty()) {
                if (self.pending_.empty()) return Input{};
                auto item = self.pending_[self.next_++];
                if (self.next_ == self.pending_.size()) {
                    self.pending_.clear();
                    self.next_ = 0;
                }
                self.active_ = item.ticket;
                self.append(item.command, item.id, bytes(item.message));
                if (!self.shape()) return {};
            }
            return self.current();
        }

        auto commit(this Writer& self) noexcept -> void {
            self.padded_.clear();
            if (++self.current_ < self.pieces_.size()) return;
            self.committed_ = self.active_;
            self.clear();
        }

        auto trim(this Writer& self) noexcept -> void {
            if (self.output_.empty() && self.output_.capacity() > 4096) std::vector<Byte>{}.swap(self.output_);
            if (self.padded_.empty() && self.padded_.capacity() > 4096) std::vector<Byte>{}.swap(self.padded_);
        }

        [[nodiscard]] auto open(this Writer& self, Id id, nx_destination const& target) -> std::uint64_t {
            std::array<Byte, 259> encoded;
            auto size = encode_target(target, encoded.data());
            if (!size) return 0;
            constexpr std::string_view prefix = "v=2\nclient=\npadding-md5=";
            self.output_.reserve(3 * header_size + prefix.size() + self.fingerprint_.size() + size);
            if (self.settings_) {
                self.append(Command::settings, 0, bytes(prefix));
                self.output_.insert(self.output_.end(), self.fingerprint_.begin(), self.fingerprint_.end());
                write16(self.output_.data() + 5, prefix.size() + 32);
            }
            self.append(Command::syn, id, {});
            if (!self.settings_) {
                if (self.stopped_) self.pieces_.emplace_back(0, header_size, 0);
                else if (!self.shape()) return 0;
            }
            auto split = self.settings_ ? 0 : self.output_.size();
            self.append(Command::push, id, Input(encoded).first(size));
            if (!self.shape(split)) return 0;
            self.settings_ = false;
            return self.active_ = ++self.issued_;
        }

        [[nodiscard]] auto write(this Writer& self, Id id, Input data, std::size_t& used) -> std::uint64_t {
            self.data_ = true;
            auto count = std::min<std::size_t>(data.size(), self.stopped_ ? 131072 : max_payload);
            data = data.first(count);
            self.output_.reserve(count + header_size * ((count + max_payload - 1) / max_payload));
            while (!data.empty()) {
                auto payload = data.first(std::min(data.size(), max_payload));
                self.append(Command::push, id, payload);
                data = data.subspan(payload.size());
            }
            if (!self.shape()) return 0;
            used = count;
            return self.active_ = ++self.issued_;
        }
    };
}
