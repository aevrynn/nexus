module;
#include <nexus/protocol_ip.h>
export module plugin.openvpn.pool;
import std;
export import plugin.openvpn.types;
export import plugin.openvpn.bytes;

export namespace ovpn {
    using V4 = std::array<std::uint8_t, 4>;
    using V6 = std::array<std::uint8_t, 16>;

    [[nodiscard]] inline auto v4_of(std::uint32_t value) noexcept -> V4 {
        V4 out;
        write_be(out, value);
        return out;
    }

    [[nodiscard]] inline auto ip_length(Packet input) noexcept -> std::size_t {
        if (input.size() < 20) return 0;
        if ((input.front() >> 4) == 4) {
            auto header = (input.front() & 15u) * 4;
            auto length = read_be<std::uint16_t>(input.subspan(2));
            return header >= 20 && length >= header && length <= input.size() ? length : 0;
        }
        if ((input.front() >> 4) != 6 || input.size() < 40) return 0;
        auto length = 40u + read_be<std::uint16_t>(input.subspan(4));
        return length <= input.size() ? length : 0;
    }

    struct Lease {
        std::uint64_t revision{};
        std::uint32_t peer_id{};
        std::uint8_t prefix4{}, prefix6{};
        V4 v4{}, mask{}, gateway4{};
        V6 v6{}, gateway6{};

        [[nodiscard]] auto verify(this Lease const& self, Packet ip) noexcept -> std::optional<std::size_t> {
            auto length = ip_length(ip);
            if (!length) return std::nullopt;
            if ((ip.front() >> 4) == 4) {
                if (!self.prefix4 || !std::ranges::equal(ip.subspan(12, 4), self.v4) ||
                    (self.v4.front() & 0xf0u) == 0xe0 || self.v4 == self.gateway4) return std::nullopt;
            } else if (!self.prefix6 || !std::ranges::equal(ip.subspan(8, 16), self.v6) ||
                       self.v6.front() == 0xff || self.v6 == self.gateway6 || self.v6 == V6{}) return std::nullopt;
            return length;
        }

        auto assign(this Lease const& self, PushConfig& push, Cipher cipher) noexcept -> void {
            push.peer_id = self.peer_id;
            push.cipher = cipher;
            push.topology_subnet = true;
            push.redirect_gateway_v6 = self.prefix6 && push.redirect_gateway;
            push.redirect_gateway = self.prefix4 && push.redirect_gateway;
            if (self.prefix4) {
                push.local_v4 = self.v4;
                push.gateway_v4 = self.gateway4;
                push.netmask_v4 = self.mask;
            }
            if (self.prefix6) {
                push.local_v6 = self.v6;
                push.gateway_v6 = self.gateway6;
                push.prefix_v6 = self.prefix6;
            }
        }
    };

    struct PoolConfig {
        struct Range {
            std::uint32_t base{}, gateway{};
            [[nodiscard]] auto address(this Range self, std::uint32_t index) noexcept -> std::uint32_t {
                auto ip = self.base + index;
                return ip + (self.gateway >= self.base && ip >= self.gateway);
            }
        };
        Range ipv4, ipv6;
        std::uint32_t limit{256};
        Lease prototype;

        [[nodiscard]] auto configure(this PoolConfig& self, std::span<nx_ip_prefix const> networks) -> bool {
            if (!self.limit || self.limit > 65535 || networks.empty()) return false;
            auto& lease = self.prototype;
            for (auto const& [ip, bits] : networks) {
                if (ip.family == 4) {
                    if (lease.prefix4 || bits < 8 || bits > 30) return false;
                    auto addr = read_be<std::uint32_t>(ip.bytes);
                    auto mask = UINT32_MAX << (32 - bits);
                    auto base = (addr & mask) + 1;
                    auto broadcast = addr | ~mask;
                    self.ipv4 = {base, addr >= base && addr < broadcast ? addr : base};
                    self.limit = std::min(self.limit, broadcast - base - 1);
                    lease.prefix4 = bits;
                    lease.mask = v4_of(mask);
                    lease.gateway4 = v4_of(self.ipv4.gateway);
                } else {
                    if (ip.family != 6 || lease.prefix6 || !bits || bits > 127) return false;
                    lease.prefix6 = bits;
                    lease.gateway6 = std::to_array(ip.bytes);
                    std::copy_n(ip.bytes, bits / 8, lease.v6.begin());
                    if (bits % 8) lease.v6[bits/8] = static_cast<std::uint8_t>(ip.bytes[bits/8] & (0xffu << (8 - bits%8)));
                    if (bits < 127 && lease.v6 == lease.gateway6) lease.gateway6.back() |= 1;
                    auto network = Packet(lease.v6), gateway = Packet(lease.gateway6);
                    self.ipv6.base = read_be<std::uint32_t>(network.last(4)) + (bits != 127);
                    if (std::ranges::equal(network.first(12), gateway.first(12)))
                        self.ipv6.gateway = read_be<std::uint32_t>(gateway.last(4));
                    if (bits >= 112)
                        self.limit = std::min(self.limit, (1u << (128 - bits)) - (bits == 127 ? 1u : 2u));
                }
            }
            return self.limit != 0;
        }
    };

    // One rank leases both address families. Wire peer IDs wrap within
    // 24 bits. The TUN revision keeps increasing across every reuse.
    class LeasePool {
        struct Slot { std::uint64_t revision{}; std::uint32_t next{}; };
        static constexpr auto vacant = std::uint64_t{1} << 63;
        static constexpr auto generation = std::uint64_t{1} << 16;
        static constexpr std::uint32_t max_peer = 0xfffffe;
        PoolConfig const& config_;
        std::vector<Slot> slots_;
        std::uint32_t free_{};
        mutable std::mutex gate_;

        [[nodiscard]] auto lookup(this LeasePool const& self, Packet input) noexcept -> std::uint64_t {
            if (!ip_length(input)) return 0;
            auto const& cfg = self.config_;
            bool v4 = (input.front() >> 4) == 4;
            if (v4 ? !cfg.prototype.prefix4 : !cfg.prototype.prefix6 ||
                !std::ranges::equal(input.subspan(24, 12), Packet(cfg.prototype.v6).first(12))) return 0;
            auto dest = read_be<std::uint32_t>(input.subspan(v4 ? 16 : 36));
            auto [base, gateway] = v4 ? cfg.ipv4 : cfg.ipv6;
            if (dest < base || dest == gateway) return 0;
            auto index = dest - base - (gateway >= base && dest > gateway);
            if (index >= self.slots_.size()) return 0;
            auto revision = self.slots_[index].revision;
            return revision & vacant ? 0 : revision;
        }

    public:
        explicit LeasePool(PoolConfig const& config) : config_(config) {}

        // The lower 16 bits hold a one-based slot, so packet delivery can
        // locate the active tunnel without division or an address search.
        [[nodiscard]] static auto rank(std::uint64_t revision) noexcept -> std::uint32_t {
            return static_cast<std::uint32_t>(revision & (generation - 1)) - 1u;
        }

        [[nodiscard]] auto allocate(this LeasePool& self) -> std::optional<Lease> {
            std::lock_guard lock(self.gate_);
            auto const& cfg = self.config_;
            auto lease = cfg.prototype;
            std::uint32_t index;
            if (self.free_) {
                index = self.free_ - 1;
                auto slot = self.slots_[index];
                self.free_ = slot.next;
                lease.revision = (slot.revision & ~vacant) + generation;
            } else {
                if (self.slots_.size() == cfg.limit) return std::nullopt;
                index = static_cast<std::uint32_t>(self.slots_.size());
                self.slots_.emplace_back();
                lease.revision = index + 1;
            }
            self.slots_[index].revision = lease.revision;
            auto epoch = (lease.revision / generation) % (max_peer / cfg.limit);
            lease.peer_id = static_cast<std::uint32_t>(epoch) * cfg.limit + index + 1;
            if (lease.prefix4) lease.v4 = v4_of(cfg.ipv4.address(index));
            if (lease.prefix6) write_be(std::span(lease.v6).last<4>(), cfg.ipv6.address(index));
            return lease;
        }

        auto release(this LeasePool& self, Lease const& lease) -> void {
            std::lock_guard lock(self.gate_);
            auto index = rank(lease.revision);
            auto& slot = self.slots_[index];
            if (slot.revision != lease.revision) return;
            slot.revision |= vacant;
            if (lease.revision < vacant - generation)
                slot.next = std::exchange(self.free_, index + 1);
        }

        auto resolve(this LeasePool const& self, std::span<nx_ip_packet const> batch, std::uint64_t* revisions) -> void {
            std::lock_guard lock(self.gate_);
            for (auto const& packet : batch)
                *revisions++ = packet.data ? self.lookup({packet.data, packet.length}) : 0;
        }

        // No concurrent writer on the worker. Only the TUN reader calls
        // resolve from another thread, and its lock serializes allocation.
        [[nodiscard]] auto destination(this LeasePool const& self, Packet input) noexcept -> std::uint64_t {
            return self.lookup(input);
        }
    };
}
