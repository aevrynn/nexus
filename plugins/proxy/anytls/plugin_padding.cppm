module;
#include <nexus/protocol_keyed.h>

export module plugin.anytls.padding;
import std;
import plugin.anytls.wire;

export namespace anytls {
    inline constexpr std::string_view default_padding =
        "stop=8\n0=30-30\n1=100-400\n2=400-500,c,500-1000,c,500-1000,c,500-1000,c,500-1000\n"
        "3=9-9,500-1000\n4=500-1000\n5=500-1000\n6=500-1000\n7=500-1000";

    struct Step {
        std::uint32_t minimum = 0, maximum = 0;

        [[nodiscard]] auto sample(this Step const& self, nx_host_v1 const& host) -> std::optional<std::size_t> {
            auto width = self.maximum - self.minimum;
            if (!width) return self.minimum;
            // A nonconstant interval has an exclusive upper endpoint.
            auto reject = (0u - width) % width;
            std::uint32_t value;
            do {
                if (host.secure_random(reinterpret_cast<Byte*>(&value), sizeof(value))) return {};
            } while (value < reject);
            return self.minimum + value % width;
        }
    };

    class Padding {
        struct Record {
            std::uint32_t packet;
            std::size_t begin, count;
        };
        std::uint32_t stop_ = 0;
        std::vector<Record> records_;
        std::vector<Step> steps_;
        std::array<char, 32> fingerprint_{};

        [[nodiscard]] auto add(this Padding& self, std::uint32_t packet, std::string_view value) -> bool {
            if (self.records_.size() == 64 ||
                std::ranges::contains(self.records_, packet, &Record::packet)) return false;
            auto begin = self.steps_.size();
            for (;;) {
                if (self.steps_.size() == 256) return false;
                auto end = value.find(',');
                auto part = value.substr(0, end);
                if (part == "c") self.steps_.emplace_back();
                else {
                    auto dash = part.find('-');
                    if (dash == part.npos) return false;
                    auto a = decimal(part.substr(0, dash));
                    auto b = decimal(part.substr(dash + 1));
                    if (!a || !b || !*a || !*b) return false;
                    auto [lo, hi] = std::minmax(*a, *b);
                    if (hi > (packet ? 1048576u : max_payload)) return false;
                    self.steps_.emplace_back(lo, hi);
                }
                if (end == value.npos) break;
                value.remove_prefix(end + 1);
            }
            self.records_.emplace_back(packet, begin, self.steps_.size() - begin);
            return true;
        }

    public:
        [[nodiscard]] static auto parse(std::string_view raw, nx_host_v1 const& host) -> std::optional<Padding> {
            if (raw.empty() || raw.size() > max_payload) return {};
            Padding result;
            auto rest = raw;
            bool stop = false;
            for (unsigned lines = 0; !rest.empty(); ++lines) {
                if (lines == 65) return {};
                auto item = line(rest);
                if (item.ends_with('\r')) item.remove_suffix(1);
                if (item.empty()) continue;
                auto sep = item.find('=');
                if (!sep || sep == item.npos) return {};
                auto name = item.substr(0, sep);
                auto value = item.substr(sep + 1);
                if (name == "stop") {
                    auto parsed = decimal(value);
                    if (!parsed || std::exchange(stop, true)) return {};
                    result.stop_ = *parsed;
                } else {
                    auto packet = decimal(name);
                    if (!packet || (name.size() > 1 && name.front() == '0') ||
                        !result.add(*packet, value)) return {};
                }
            }
            if (!stop) return {};
            std::array<Byte, 16> digest;
            if (host.keys->md5_fingerprint({bytes(raw).data(), raw.size()}, digest.data())) return {};
            constexpr std::string_view hex = "0123456789abcdef";
            auto* p = result.fingerprint_.data();
            for (auto v : digest) {
                *p++ = hex[v >> 4];
                *p++ = hex[v & 15];
            }
            return result;
        }

        auto hash(this Padding const& self) noexcept -> std::string_view {
            return {self.fingerprint_.data(), self.fingerprint_.size()};
        }

        auto steps(this Padding const& self, std::uint32_t packet) noexcept -> std::span<Step const> {
            auto pos = std::ranges::find(self.records_, packet, &Record::packet);
            if (pos == self.records_.end()) return {};
            return std::span(self.steps_).subspan(pos->begin, pos->count);
        }

        auto stop(this Padding const& self) noexcept -> std::uint32_t { return self.stop_; }
    };
}
