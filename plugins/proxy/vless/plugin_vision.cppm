module;
#include <nexus/protocol_plugin.h>
export module plugin.vless.vision;
import std;
import plugin.vless.wire;

export namespace nexus::vless::vision {
    enum class Action : Byte { more, plain, direct };
    struct Result {
        std::size_t consumed{}, produced{};
        Action action{};
        bool pending{};
    };

    class Observation {
        std::size_t remaining_{};
        unsigned count_{};
        std::uint16_t cipher_{};
        bool tls_{}, server_{}, direct_{};

    public:
        [[nodiscard]] auto tls(this Observation const& self) noexcept -> bool { return self.tls_; }
        [[nodiscard]] auto done(this Observation const& self) noexcept -> bool { return self.count_ >= 8; }
        [[nodiscard]] auto direct(this Observation const& self) noexcept -> bool { return self.direct_; }
        [[nodiscard]] auto end_padding(this Observation const& self) noexcept -> bool {
            return !self.server_ && self.count_ >= 7;
        }

        // Vision observes at most eight plaintext chunks in executor order.
        // This traffic heuristic is independent of outer TLS authentication.
        auto observe(this Observation& self, Bytes input) noexcept -> void {
            if (self.done() || input.empty()) return;
            ++self.count_;
            if (input.size() >= 6 && input[0] == 0x16 && input[1] == 3) {
                if (input[2] == 3 && input[5] == 2) {
                    self.remaining_ = word(input.subspan(3)) + 5;
                    self.tls_ = self.server_ = true;
                    if (std::min(input.size(), self.remaining_) >= 79) {
                        std::size_t pos = 44 + input[43];
                        if (pos + 2 <= std::min(input.size(), self.remaining_)) self.cipher_ = word(input.subspan(pos));
                    }
                } else if (input[5] == 1) self.tls_ = true;
            }
            if (!self.remaining_) return;
            auto hello = input.first(std::min(self.remaining_, input.size()));
            self.remaining_ -= hello.size();
            constexpr std::array<Byte, 6> tls13{0, 0x2b, 0, 2, 3, 4};
            if (std::ranges::contains_subrange(hello, tls13)) {
                self.direct_ = self.cipher_ >= 0x1301 && self.cipher_ <= 0x1304;
                self.count_ = 8;
            }
            if (!self.remaining_) self.count_ = 8;
        }
    };

    class Records {
        static constexpr std::array<Byte, 3> prefix{0x17, 3, 3};
        std::size_t remaining_{}, filled_{};
        Byte high_{};
    public:
        [[nodiscard]] auto complete(this Records& self, Bytes bytes) noexcept -> bool {
            while (!bytes.empty()) {
                if (self.remaining_) {
                    auto count = std::min(bytes.size(), self.remaining_);
                    bytes = bytes.subspan(count);
                    self.remaining_ -= count;
                    continue;
                }
                auto byte = bytes.front();
                bytes = bytes.subspan(1);
                if (self.filled_ < prefix.size()) {
                    if (byte != prefix[self.filled_++]) { self = {}; return false; }
                } else if (self.filled_ == 3) {
                    ++self.filled_;
                    self.high_ = byte;
                } else {
                    self.remaining_ = (self.high_ << 8) | byte;
                    self.filled_ = 0;
                    if (!self.remaining_ || self.remaining_ > 16640) { self = {}; return false; }
                }
            }
            return !self.remaining_ && !self.filled_;
        }
    };

    class Writer {
        Records records_;
        Action action_{};
        bool sent_{};

        [[nodiscard]] static auto padding(nx_host_v1 const& host, bool tls, std::size_t length)
            -> std::expected<std::size_t, Error> {
            auto long_pad = tls && length < 900;
            unsigned bound = long_pad ? 500 : 256;
            auto limit = 65536u - (65536u % bound);
            for (unsigned i = 0; i < 128; ++i) {
                std::array<Byte, 2> random;
                if (host.secure_random(random.data(), random.size())) return std::unexpected(Error::random);
                auto value = word(random);
                if (value < limit)
                    return std::min(8171 - length, value % bound + (long_pad ? 900 - length : 0));
            }
            return std::unexpected(Error::random);
        }

        [[nodiscard]] static auto split(Bytes data) noexcept -> std::size_t {
            if (data.size() < 8171) return data.size();
            for (auto i = data.size() - 3; i >= 21; --i) {
                if (data[i] == 0x17 && data[i + 1] == 3 && data[i + 2] == 3) return i <= 8171 ? i : 4096;
            }
            return 4096;
        }

        [[nodiscard]] auto block(this Writer& self, nx_host_v1 const& host, UserId const& user,
                                 Action command, Bytes input, bool tls, Buffer output)
            -> std::expected<std::size_t, Error> {
            auto pad = padding(host, tls, input.size());
            if (!pad) return std::unexpected(pad.error());
            auto total = input.size() + 5 + *pad + (self.sent_ ? 0 : user.size());
            if (total > output.size()) return std::unexpected(Error::size);
            if (!self.sent_) {
                std::ranges::copy(user, output.begin());
                output = output.subspan(user.size());
                self.sent_ = true;
            }
            output[0] = std::to_underlying(command);
            put(output.subspan(1), input.size());
            put(output.subspan(3), *pad);
            auto end = std::ranges::copy(input, output.begin() + 5).out;
            std::fill_n(end, *pad, Byte{});
            return total;
        }

    public:
        // The host consumes exactly the completed write prefix. A failure
        // terminates this direction and the same state can never be retried.
        [[nodiscard]] auto send(this Writer& self, Observation& filter, nx_host_v1 const& host,
                                UserId const& user, Bytes input, Buffer output)
            -> std::expected<Result, Error> {
            if (self.action_ != Action::more || input.empty()) return Result{.action = self.action_};
            auto data = input.first(std::min<std::size_t>(8192, input.size()));
            filter.observe(data);
            bool switching = filter.tls() && self.records_.complete(data);
            bool ending = !switching && filter.end_padding();
            auto action = switching ? (filter.direct() ? Action::direct : Action::plain) :
                          ending ? Action::plain : Action::more;
            auto first = data.first(split(data));
            auto rest = data.subspan(first.size());
            auto written = self.block(host, user, rest.empty() || ending ? action : Action::more,
                                      first, filter.tls(), output);
            if (!written) return std::unexpected(written.error());
            if (!rest.empty()) {
                auto avail = output.subspan(*written);
                if (ending) {
                    if (rest.size() > avail.size()) return std::unexpected(Error::size);
                    std::ranges::copy(rest, avail.begin());
                    *written += rest.size();
                } else {
                    auto record = rest.size() >= 6 && rest[0] == 0x17 && rest[1] == 3 && rest[2] == 3;
                    auto n = self.block(host, user, action, rest, filter.tls() && (!switching || record), avail);
                    if (!n) return std::unexpected(n.error());
                    *written += *n;
                }
            }
            self.action_ = action;
            return Result{data.size(), *written, action};
        }
    };

    class Reader {
        enum class Mode { detect, padded, plain, direct };
        Mode mode_{};
        std::array<Byte, 16> prefix_{};
        std::array<Byte, 5> header_{};
        std::size_t used_{}, offset_{}, filled_{}, content_{}, padding_{};
        bool completed_{};

    public:
        [[nodiscard]] auto receive(this Reader& self, Observation& filter, UserId const& user,
                                   Bytes input, Buffer output, bool final) noexcept
            -> std::expected<Result, Error> {
            auto bytes = input;
            auto space = output;
            // A complete matching prefix needs no replay storage. Preserve
            // the incremental fallback for split or mismatched prefixes.
            if (self.mode_ == Mode::detect && !self.used_ && bytes.size() >= user.size() &&
                std::ranges::equal(bytes.first(user.size()), user)) {
                bytes = bytes.subspan(user.size());
                self.mode_ = Mode::padded;
            }
            while (self.mode_ == Mode::detect && !bytes.empty()) {
                auto byte = bytes.front();
                bytes = bytes.subspan(1);
                self.prefix_[self.used_] = byte;
                if (user[self.used_++] != byte) self.mode_ = Mode::plain;
                else if (self.used_ == user.size()) {
                    self.mode_ = Mode::padded;
                    self.offset_ = self.used_;
                }
            }
            if (final && self.mode_ == Mode::detect) self.mode_ = Mode::plain;
            if (final && self.mode_ == Mode::padded) {
                if (!self.completed_ || self.filled_) return std::unexpected(Error::incomplete);
                self.mode_ = Mode::plain;
            }
            while (self.mode_ == Mode::padded && !bytes.empty()) {
                if (self.filled_ < self.header_.size()) {
                    Bytes header;
                    if (!self.filled_ && bytes.size() >= self.header_.size()) {
                        header = bytes.first(self.header_.size());
                        bytes = bytes.subspan(header.size());
                        // Only the command survives a partial payload.
                        self.header_[0] = header[0];
                        self.filled_ = header.size();
                    } else {
                        auto n = std::min(self.header_.size() - self.filled_, bytes.size());
                        std::copy_n(bytes.begin(), n, self.header_.begin() + self.filled_);
                        bytes = bytes.subspan(n);
                        self.filled_ += n;
                        if (self.filled_ < self.header_.size()) break;
                        header = self.header_;
                    }
                    if (header[0] > 2) return std::unexpected(Error::malformed);
                    self.content_ = word(header.subspan(1));
                    self.padding_ = word(header.subspan(3));
                }
                auto count = std::min({bytes.size(), space.size(), self.content_});
                std::copy_n(bytes.begin(), count, space.begin());
                bytes = bytes.subspan(count);
                space = space.subspan(count);
                self.content_ -= count;
                if (self.content_) break;
                auto skip = std::min(self.padding_, bytes.size());
                bytes = bytes.subspan(skip);
                self.padding_ -= skip;
                if (self.padding_) break;
                self.completed_ = true;
                self.filled_ = 0;
                if (self.header_[0] == 1) self.mode_ = Mode::plain;
                else if (self.header_[0] == 2) self.mode_ = Mode::direct;
            }
            if (self.mode_ == Mode::plain) {
                auto n = std::min(space.size(), self.used_ - self.offset_);
                std::copy_n(self.prefix_.begin() + self.offset_, n, space.begin());
                self.offset_ += n;
                space = space.subspan(n);
                if (!filter.done()) {
                    n = std::min(space.size(), bytes.size());
                    std::copy_n(bytes.begin(), n, space.begin());
                    space = space.subspan(n);
                    bytes = bytes.subspan(n);
                }
            }
            auto written = output.size() - space.size();
            filter.observe(output.first(written));
            auto action = self.mode_ == Mode::direct ? Action::direct :
                self.mode_ == Mode::plain && self.offset_ == self.used_ && (filter.done() || final)
                    ? Action::plain : Action::more;
            return Result{input.size() - bytes.size(), written, action,
                          self.mode_ == Mode::plain && self.offset_ < self.used_};
        }
    };

    struct Filter {
        Observation observation;
        Reader reader;
        Writer writer;
    };
}
