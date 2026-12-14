// DNS fake-ip KDL configuration parser implementation.
module config;
import std;
import glaze;
import config.kdl_common;

namespace config {
    using namespace config::kdl;
    auto dns_ipv4(std::string_view) -> std::optional<std::array<std::uint8_t, 4>>;
    auto dns_ipv6(std::string_view) -> std::optional<std::array<std::uint8_t, 16>>;

    auto parse_fakeip(Node const& child) -> std::expected<std::pair<DnsFakeIp, std::string>, std::string> {
        auto pool = text_property(child, "ipv4-pool"), server = text_property(child, "server");
        auto ipv6_value = property(child, "ipv6-pool");
        auto ipv6 = text_property(child, "ipv6-pool");
        auto ttl_value = property(child, "ttl-seconds");
        auto ttl = ttl_value ? integer(*ttl_value) : std::optional<std::uint64_t>{60};
        if (child.tag || !child.arguments.empty() || !child.children.empty() ||
            child.properties.size() != 2 + bool(ttl_value) + bool(ipv6_value) ||
            (ipv6_value && !ipv6) || !pool || !server || !valid_name(*server) ||
            !ttl || !*ttl || *ttl > std::numeric_limits<std::uint32_t>::max())
            return error("invalid DNS fake-ip options");
        std::string_view cidr = *pool;
        auto slash = cidr.find('/');
        if (slash == cidr.npos) return error("fake-ip ipv4-pool requires a CIDR");
        auto address = dns_ipv4(cidr.substr(0, slash));
        auto suffix = cidr.substr(slash + 1);
        unsigned prefix = 0;
        auto [end, parsed] = std::from_chars(suffix.data(), suffix.data() + suffix.size(), prefix);
        if (!address || parsed != std::errc{} || end != suffix.data() + suffix.size() || prefix < 8 || prefix > 30)
            return error("fake-ip ipv4-pool must have a prefix from 8 to 30");
        std::uint32_t base = 0;
        for (auto byte : *address) base = (base << 8) | byte;
        auto mask = (std::uint32_t{1} << (32 - prefix)) - 1;
        if (base & mask) return error("fake-ip ipv4-pool has host bits");
        DnsFakeIp result{base, base | mask, static_cast<std::uint32_t>(*ttl), {}, 0, false};
        if (ipv6) {
            std::string_view range = *ipv6;
            auto separator = range.find('/');
            if (separator == range.npos) return error("fake-ip ipv6-pool requires a CIDR");
            auto network = dns_ipv6(range.substr(0, separator));
            auto width = range.substr(separator + 1);
            unsigned length = 0;
            auto [finish, status] = std::from_chars(width.data(), width.data() + width.size(), length);
            auto allowed_v6 = [](std::array<std::uint8_t, 16> const& net, unsigned len) noexcept {
                if (len > 96) return false;
                if (len >= 7 && (net[0] & 0xfe) == 0xfc) return true;
                if (len >= 48 && net[0] == 0x20 && net[1] == 0x01 && net[2] == 0x00 && net[3] == 0x02 && net[4] == 0 && net[5] == 0)
                    return true;
                return len >= 64 && net[0] == 0x01 &&
                    std::ranges::all_of(std::span(net).subspan(1, 7), [](std::uint8_t b) noexcept { return b == 0; });
            };
            if (!network || status != std::errc{} || finish != width.data() + width.size() || !allowed_v6(*network, length))
                return error("fake-ip ipv6-pool must be a unique-local (fc00::/7), RFC 5180 benchmarking (2001:2::/48), or RFC 6666 discard (100::/64) CIDR");
            for (auto bit = length; bit < 128; ++bit)
                if ((*network)[bit / 8] & (0x80u >> (bit % 8))) return error("fake-ip ipv6-pool has host bits");
            std::array<std::uint8_t, 12> high{};
            std::copy_n(network->begin(), high.size(), high.begin());
            result.ipv6 = std::pair{high, static_cast<std::uint8_t>(length)};
        }
        return std::pair{std::move(result), *server};
    }
}
