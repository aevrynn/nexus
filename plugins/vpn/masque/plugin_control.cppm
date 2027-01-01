export module plugin.masque.control;
import std;
import plugin.masque.capsule;
import plugin.masque.address;

export namespace plugin::masque {
    struct Address {
        std::uint64_t id = 0;
        Prefix prefix{};
        [[nodiscard]] auto rejection(this Address const& self) noexcept -> bool {
            return self.id && self.prefix.bits == octets(self.prefix.family) * 8 && self.prefix.ip == Ip{};
        }
    };

    [[nodiscard]] inline auto read_address(Bytes& data, bool request) noexcept -> std::optional<Address> {
        Integer integer;
        auto id = integer.read(data);
        if (!id || (request && !*id) || data.empty()) return {};
        auto bytes = octets(data.front());
        if (!bytes || data.size() < bytes + 2) return {};
        Address result{*id, {data.front(), data[bytes + 1]}};
        std::ranges::copy(data.subspan(1, bytes), result.prefix.ip.begin());
        if (!result.prefix.aligned()) return {};
        data = data.subspan(bytes + 2);
        return result;
    }

    [[nodiscard]] inline auto read_route(Bytes& data) noexcept -> std::optional<Range> {
        if (data.empty()) return {};
        auto bytes = octets(data.front());
        if (!bytes || data.size() < 2 * bytes + 2) return {};
        Range result{data.front(), data[2 * bytes + 1]};
        std::ranges::copy(data.subspan(1, bytes), result.first.begin());
        std::ranges::copy(data.subspan(1 + bytes, bytes), result.last.begin());
        if (result.first > result.last) return {};
        data = data.subspan(2 * bytes + 2);
        return result;
    }

    inline auto wildcard_overlap(std::span<Range const> routes, Range const& value) noexcept -> bool {
        if (!value.protocol) return false;
        return std::ranges::any_of(routes, [&](auto const& item) {
            return item.family == value.family && !item.protocol &&
                item.first <= value.last && value.first <= item.last;
        });
    }

    // A route snapshot is replaced atomically. The encoder merges
    // overlapping ranges only when their family and IP protocol agree.
    [[nodiscard]] inline auto normalize(std::vector<Range>& routes) -> bool {
        std::ranges::sort(routes, {}, [](Range const& item) {
            return std::tie(item.family, item.protocol, item.first);
        });
        std::size_t count = 0;
        for (auto const& item : routes) {
            if (wildcard_overlap(std::span(routes).first(count), item)) return false;
            if (count) {
                auto& previous = routes[count - 1];
                if (previous.family == item.family && previous.protocol == item.protocol &&
                    previous.last >= item.first) {
                    previous.last = std::max(previous.last, item.last);
                    continue;
                }
            }
            routes[count++] = item;
        }
        routes.resize(count);
        return true;
    }

    [[nodiscard]] inline auto decode_routes(Bytes data) -> std::optional<std::vector<Range>> {
        std::vector<Range> result;
        while (!data.empty()) {
            auto next = read_route(data);
            if (!next || result.size() == 16 || wildcard_overlap(result, *next)) return {};
            if (!result.empty()) {
                auto const& prev = result.back();
                if (std::tie(next->family, next->protocol, next->first) <=
                    std::tie(prev.family, prev.protocol, prev.last)) return {};
            }
            result.push_back(*next);
        }
        return result;
    }

    struct Addresses {
        std::array<Address, 8> entries{};
        std::size_t count = 0;
        [[nodiscard]] auto view(this Addresses const& self) noexcept -> std::span<Address const> {
            return std::span(self.entries).first(self.count);
        }
    };

    [[nodiscard]] inline auto decode_addresses(Bytes data, bool request, std::size_t limit)
        -> std::optional<Addresses> {
        if (request && data.empty()) return {};
        Addresses result;
        while (!data.empty()) {
            auto value = read_address(data, request);
            if (!value || result.count == limit) return {};
            if (request && std::ranges::contains(result.view(), value->id, &Address::id)) return {};
            result.entries[result.count++] = *value;
        }
        return result;
    }

    // Encode the bounded snapshot in a single pass. The three reserved
    // bytes cover the type and the longest length of a control capsule.
    class ControlOutput {
        std::array<std::uint8_t, 3 + 16 * 34> bytes_;
        std::size_t size_ = 3;

        auto finish(this ControlOutput& self, Capsule kind) noexcept -> Bytes {
            auto length = self.size_ - 3;
            auto start = 2 - width(length);
            self.bytes_[start] = std::to_underlying(kind);
            write_integer(Buffer(self.bytes_).subspan(start + 1), length);
            return Bytes(self.bytes_).subspan(start, self.size_ - start);
        }
    public:
        [[nodiscard]] auto addresses(this ControlOutput& self, Capsule kind, std::span<Address const> values) noexcept
            -> Bytes {
            for (auto const& entry : values) {
                self.size_ += write_integer(Buffer(self.bytes_).subspan(self.size_), entry.id);
                auto bytes = octets(entry.prefix.family);
                self.bytes_[self.size_++] = entry.prefix.family;
                std::copy_n(entry.prefix.ip.data(), bytes, self.bytes_.data() + self.size_);
                self.size_ += bytes;
                self.bytes_[self.size_++] = entry.prefix.bits;
            }
            return self.finish(kind);
        }

        [[nodiscard]] auto routes(this ControlOutput& self, std::span<Range const> routes) noexcept -> Bytes {
            for (auto const& entry : routes) {
                self.bytes_[self.size_++] = entry.family;
                auto bytes = octets(entry.family);
                std::copy_n(entry.first.data(), bytes, self.bytes_.data() + self.size_);
                self.size_ += bytes;
                std::copy_n(entry.last.data(), bytes, self.bytes_.data() + self.size_);
                self.size_ += bytes;
                self.bytes_[self.size_++] = entry.protocol;
            }
            return self.finish(Capsule::routes);
        }
    };

    // Every request id is scoped to one authenticated stream. Validate a
    // complete set before committing any reusable history or publication.
    class History {
        std::array<std::uint64_t, 8> ids_{};
        std::size_t count_ = 0;
    public:
        [[nodiscard]] auto requests(this History& self, Bytes bytes, bool server) -> std::optional<Addresses> {
            auto requests = decode_addresses(bytes, true, (server ? 8 : 4) - self.count_);
            if (!requests) return {};
            for (auto const& request : requests->view())
                if (std::ranges::contains(std::span(self.ids_).first(self.count_), request.id)) return {};
            for (auto const& request : requests->view()) self.ids_[self.count_++] = request.id;
            return requests;
        }
    };

    [[nodiscard]] inline auto answer(std::span<Prefix const> leased, std::span<Address const> requests) noexcept
        -> std::optional<Addresses> {
        Addresses next;
        for (auto const& value : leased) next.entries[next.count++] = {0, value};
        for (auto const& req : requests) {
            auto const& prefix = req.prefix;
            auto full = static_cast<std::uint8_t>(8 * octets(prefix.family));
            auto wildcard = !prefix.bits || (prefix.bits == full && prefix.ip == Ip{});
            auto configured = std::span(next.entries).first(leased.size());
            auto grant = std::ranges::find_if(configured, [&](Address const& item) {
                return !item.id && item.prefix.family == prefix.family &&
                    (wildcard || (prefix.bits <= item.prefix.bits && prefix.includes(item.prefix.ip)));
            });
            if (grant != configured.end()) grant->id = req.id;
            else {
                if (next.count == next.entries.size()) return {};
                next.entries[next.count++] = {req.id, {prefix.family, full}};
            }
        }
        return next;
    }

    class Solicitation {
        unsigned pending_ = 0;
    public:
        [[nodiscard]] auto start(this Solicitation& self, bool v4, bool v6) noexcept -> Addresses {
            Addresses result;
            if (v4) {
                self.pending_ |= 1;
                result.entries[result.count++] = {4, {4, 32}};
            }
            if (v6) {
                self.pending_ |= 2;
                result.entries[result.count++] = {6, {6, 128}};
            }
            return result;
        }

        [[nodiscard]] auto acknowledge(this Solicitation& self, std::span<Address const> entries) noexcept -> bool {
            auto next = self.pending_;
            for (auto const& item : entries) {
                if (!item.id) continue;
                auto bit = item.prefix.family == 4 ? 1u : 2u;
                if (item.id != item.prefix.family || !(next & bit)) return false;
                next &= ~bit;
            }
            self.pending_ = next;
            return true;
        }
    };
}
