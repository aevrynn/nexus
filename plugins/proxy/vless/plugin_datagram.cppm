module;
#include <nexus/protocol_packet_stream.h>
export module plugin.vless.datagram;
import std;
import plugin.vless.wire;

export namespace nexus::vless {
    [[nodiscard]] inline auto address(nx_destination const& peer) noexcept -> Address {
        return {static_cast<Family>(peer.family), peer.port, {peer.host, peer.length}};
    }

    inline auto assign(nx_destination& result, Address value, Byte network = NX_UDP) noexcept -> void {
        result.network = network;
        result.port = value.port;
        result.family = std::to_underlying(value.family);
        result.length = static_cast<Byte>(value.host.size());
        std::ranges::copy(value.host, result.host);
    }
}

export namespace nexus::vless::xudp {
    enum class Kind : Byte { open = 1, data, end, keepalive };
    enum class Role : std::uint32_t { dial = NX_ASSOC_DIAL, direct = NX_ASSOC_LISTEN, routed = NX_ASSOC_ROUTED };

    struct Packet {
        std::uint16_t id;
        Kind kind;
        bool payload;
        bool failed;
        std::optional<Address> target{};
        std::uint64_t handover{};
        std::size_t offset{}, size{};

        [[nodiscard]] static auto parse(Bytes bytes, std::size_t& required) noexcept -> std::expected<Packet, Error> {
            required = 2;
            if (bytes.size() < required) return std::unexpected(Error::incomplete);
            auto meta = word(bytes);
            if (meta < 4 || meta > 512) return std::unexpected(Error::malformed);
            required = meta + 2;
            if (bytes.size() < required) return std::unexpected(Error::incomplete);
            if (bytes[4] < 1 || bytes[4] > 4 || (bytes[5] & ~3)) return std::unexpected(Error::malformed);
            Packet result{word(bytes.subspan(2)), static_cast<Kind>(bytes[4]),
                          bool(bytes[5] & 1), bool(bytes[5] & 2)};
            auto rest = bytes.subspan(6, meta - 4);
            if (result.kind == Kind::open || (result.kind == Kind::data && !rest.empty() && rest[0] == 2)) {
                if (rest.empty() || rest[0] != 2) return std::unexpected(Error::malformed);
                auto peer = Address::parse(rest.subspan(1));
                if (!peer || !peer->port) return std::unexpected(Error::malformed);
                result.target = *peer;
                rest = rest.subspan(1 + peer->wire_size());
                if (result.kind == Kind::open && result.payload && rest.size() >= sizeof(result.handover))
                    std::memcpy(&result.handover, rest.data(), sizeof(result.handover));
            }
            if (result.payload) {
                required += 2;
                if (bytes.size() < required) return std::unexpected(Error::incomplete);
                result.size = word(bytes.subspan(required - 2));
                result.offset = required;
                required += result.size;
                if (bytes.size() < required) return std::unexpected(Error::incomplete);
            }
            return result;
        }

        [[nodiscard]] auto prepend(this Packet const& self, nx_buffer& wire) noexcept -> bool {
            if (wire.length > 65535 || (!self.payload && wire.length)) return false;
            auto meta = 4 + (self.handover ? 8 : 0) + (self.target ? 1 + self.target->wire_size() : 0);
            auto size = 2 + meta + (self.payload ? 2 : 0);
            auto length = wire.length;
            auto ptr = nx_buffer_prepend(&wire, size);
            if (!ptr) return false;
            Buffer out(ptr, size);
            put(out, meta);
            put(out.subspan(2), self.id);
            out[4] = std::to_underlying(self.kind);
            out[5] = static_cast<Byte>(self.payload | (self.failed << 1));
            out = out.subspan(6);
            if (self.target) {
                out.front() = 2;
                self.target->write(out.subspan(1));
                out = out.subspan(1 + self.target->wire_size());
            }
            if (self.handover) {
                std::memcpy(out.data(), &self.handover, sizeof(self.handover));
                out = out.subspan(sizeof(self.handover));
            }
            if (self.payload) put(out, length);
            return true;
        }
    };

    // libc++ stores both IPv4 and IPv6 inline. Domain storage grows only on
    // insertion. All lookups borrow bytes, including authorization checks.
    struct Peer {
        Family family{};
        std::uint16_t port{};
        std::string host;
        Peer() = default;
        explicit Peer(Address address) : family(address.family), port(address.port), host(text(address.host)) {}
        [[nodiscard]] auto view(this Peer const& self) noexcept -> Address {
            return {self.family, self.port, bytes(self.host)};
        }
        [[nodiscard]] auto matches(this Peer const& self, Address peer) noexcept -> bool {
            return self.port == peer.port && self.family == peer.family && self.host == text(peer.host);
        }
    };

    class Grants {
        struct Grant {
            Peer peer;
            std::uint64_t serial{};
        };
        Grant first_;
        std::vector<Grant> extra_;
        std::size_t recent_ = 0;
        std::uint64_t serial_ = 0;

        [[nodiscard]] auto at(this Grants& self, std::size_t index) noexcept -> Grant& {
            return index ? self.extra_[index - 1] : self.first_;
        }
    public:
        [[nodiscard]] auto accepts(this Grants& self, Address address) noexcept -> bool {
            if (!self.first_.serial) return false;
            if (self.at(self.recent_).peer.matches(address)) return true;
            for (std::size_t i = 0; i <= self.extra_.size(); ++i) {
                if (i != self.recent_ && self.at(i).peer.matches(address)) {
                    self.recent_ = i;
                    return true;
                }
            }
            return false;
        }
        auto add(this Grants& self, Address address) -> void {
            if (!self.accepts(address)) {
                if (!self.first_.serial) self.recent_ = 0;
                else if (self.extra_.size() < 63) {
                    self.extra_.emplace_back();
                    self.recent_ = self.extra_.size();
                } else {
                    self.recent_ = 0;
                    for (std::size_t i = 1; i <= self.extra_.size(); ++i)
                        if (self.at(i).serial < self.at(self.recent_).serial) self.recent_ = i;
                }
                self.at(self.recent_).peer = Peer(address);
            }
            self.at(self.recent_).serial = ++self.serial_;
        }
    };

    struct Entry {
        std::uint16_t id{};
        std::uint64_t generation{};
        Peer initial;
        bool mixed{};
        std::uint32_t next{};
        struct Route { Peer peer; std::uint32_t next{}; };
        std::variant<Grants, Route> state;
    };

    // Direct flow IDs and reverse address chains are independent indices.
    // The common single-flow dial needs no index allocation.
    class Flows {
        Entry first_;
        std::vector<Entry> extra_;
        std::vector<std::uint32_t> heads_, routes_;
        std::size_t count_ = 0;
        Role role_;

        [[nodiscard]] auto at(this Flows& self, std::size_t i) noexcept -> Entry& {
            return i == 0 ? self.first_ : self.extra_[i - 1];
        }
        [[nodiscard]] auto link(this Flows& self, std::uint16_t id) noexcept -> std::uint32_t& {
            auto* node = &self.heads_[id & (self.heads_.size() - 1)];
            while (*node && self.at(*node - 1).id != id) node = &self.at(*node - 1).next;
            return *node;
        }
        [[nodiscard]] auto route_head(this Flows& self, Address target) noexcept -> std::uint32_t& {
            auto hash = std::hash<std::string_view>{}(text(target.host)) ^ target.port;
            return self.routes_[hash & (self.routes_.size() - 1)];
        }
        auto index_route(this Flows& self, Entry& entry) noexcept -> void {
            if (self.routes_.empty()) return;
            auto& route = std::get<Entry::Route>(entry.state);
            if (!route.peer.port) return;
            auto& head = self.route_head(route.peer.view());
            route.next = std::exchange(head, std::uint32_t{entry.id} + 1);
        }
        auto unlink_route(this Flows& self, Entry& entry) noexcept -> void {
            auto& route = std::get<Entry::Route>(entry.state);
            if (!route.peer.port) return;
            if (!self.routes_.empty()) {
                auto* link = &self.route_head(route.peer.view());
                while (*link && *link - 1 != entry.id) {
                    auto* current = self.find(static_cast<std::uint16_t>(*link - 1));
                    link = &std::get<Entry::Route>(current->state).next;
                }
                if (*link) *link = route.next;
            }
            route = {};
        }
        auto grow(this Flows& self) -> void {
            auto capacity = std::max<std::size_t>(2, self.heads_.size() * 2);
            self.extra_.reserve(capacity - 1);
            self.heads_.assign(capacity, 0);
            if (self.role_ == Role::routed) self.routes_.assign(capacity, 0);
            for (std::uint32_t i = 0; i < self.count_; ++i) {
                auto& entry = self.at(i);
                entry.next = std::exchange(self.heads_[entry.id & (capacity - 1)], i + 1);
                self.index_route(entry);
            }
        }

    public:
        explicit Flows(Role role) : role_(role) {}
        [[nodiscard]] auto count(this Flows const& self) noexcept -> std::size_t { return self.count_; }
        [[nodiscard]] auto first(this Flows& self) noexcept -> Entry& { return self.first_; }
        [[nodiscard]] auto find(this Flows& self, std::uint16_t id) noexcept -> Entry* {
            if (self.heads_.empty()) return self.count_ && self.first_.id == id ? &self.first_ : nullptr;
            auto link = self.link(id);
            return link ? &self.at(link - 1) : nullptr;
        }
        [[nodiscard]] auto match(this Flows& self, Address target) noexcept -> Entry* {
            if (self.routes_.empty() || target.family == Family::domain) return nullptr;
            auto link = self.route_head(target);
            while (link) {
                auto* current = self.find(static_cast<std::uint16_t>(link - 1));
                auto& route = std::get<Entry::Route>(current->state);
                if (route.peer.matches(target)) return current;
                link = route.next;
            }
            return nullptr;
        }
        auto route(this Flows& self, Entry& entry, Address target) -> void {
            auto& route = std::get<Entry::Route>(entry.state);
            if (route.peer.matches(target)) return;
            self.unlink_route(entry);
            if (target.family != Family::domain) {
                if (auto* old = self.match(target)) self.unlink_route(*old);
                route.peer = Peer(target);
                self.index_route(entry);
            }
        }
        [[nodiscard]] auto open(this Flows& self, std::uint16_t id, std::uint64_t generation, Address target) -> Entry& {
            if (self.count_ && self.count_ >= self.heads_.size()) self.grow();
            auto& entry = self.count_ ? self.extra_.emplace_back() : self.first_;
            entry.id = id;
            entry.generation = generation;
            entry.initial = Peer(target);
            if (self.role_ == Role::routed) entry.state.emplace<Entry::Route>();
            ++self.count_;
            if (!self.heads_.empty()) {
                auto& head = self.heads_[id & (self.heads_.size() - 1)];
                entry.next = std::exchange(head, static_cast<std::uint32_t>(self.count_));
            }
            return entry;
        }
        auto erase(this Flows& self, Entry& entry) noexcept -> void {
            if (self.role_ == Role::routed) self.unlink_route(entry);
            auto pos = self.heads_.empty() ? 1u : std::exchange(self.link(entry.id), entry.next);
            auto& last = self.at(--self.count_);
            if (&entry != &last) {
                self.link(last.id) = pos;
                entry = std::move(last);
            }
            if (self.count_) self.extra_.pop_back();
            else self.first_ = {};
        }
    };
}
