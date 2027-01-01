module;
#include <nexus/protocol_quic_profile.h>
export module plugin.hysteria2.sessions;
import std;
import plugin.hysteria2.wire;

export namespace hy2_plugin {
    [[nodiscard]] inline auto same(nx_quic_flow a, nx_quic_flow b) noexcept -> bool {
        return a.id == b.id && a.generation == b.generation;
    }

    // One table per connection. Slot numbers are internal one-based links.
    // Rehashing preserves age order and every published flow generation.
    class Sessions {
        static constexpr auto idle = 300'000'000'000ULL;
        struct Slot {
            nx_quic_flow flow{};
            std::uint64_t touched{};
            std::uint32_t prev{}, next{}, chain{};
        };
        std::vector<Slot> slots_;
        std::vector<std::uint32_t> buckets_;
        std::uint64_t generation_ = 1;
        std::uint32_t oldest_{}, newest_{}, free_{};

        auto bucket(this Sessions& self, std::uint32_t id) noexcept -> std::uint32_t& {
            id ^= id >> 16;
            id *= 0x7feb352dU;
            id ^= id >> 15;
            id *= 0x846ca68bU;
            id ^= id >> 16;
            return self.buckets_[(std::uint64_t{id} * self.slots_.size()) >> 32];
        }
        auto grow(this Sessions& self) -> bool {
            auto size = self.slots_.size();
            if (size == UINT32_MAX) return false;
            auto next = size ? std::min<std::uint64_t>(UINT32_MAX, size * 2ULL) : 8;
            // Keep the old index and its slot count paired if either allocation fails.
            std::vector<std::uint32_t> buckets(next);
            self.slots_.resize(next);
            self.buckets_.swap(buckets);
            for (std::size_t n = 0; n < size; ++n) {
                auto& slot = self.slots_[n];
                slot.chain = std::exchange(self.bucket(slot.flow.id), static_cast<std::uint32_t>(n + 1));
            }
            for (std::size_t n = next; n > size; --n)
                self.slots_[n - 1].chain = std::exchange(self.free_, static_cast<std::uint32_t>(n));
            return true;
        }

        auto unlink(this Sessions& self, Slot& slot) noexcept -> void {
            if (slot.prev) self.slots_[slot.prev - 1].next = slot.next;
            else self.oldest_ = slot.next;
            if (slot.next) self.slots_[slot.next - 1].prev = slot.prev;
            else self.newest_ = slot.prev;
        }
        auto append(this Sessions& self, std::uint32_t link, std::uint64_t now) noexcept -> void {
            auto& slot = self.slots_[link - 1];
            slot.touched = now;
            slot.next = 0;
            slot.prev = self.newest_;
            if (self.newest_) self.slots_[self.newest_ - 1].next = link;
            else self.oldest_ = link;
            self.newest_ = link;
        }
        auto erase(this Sessions& self, std::uint32_t link) noexcept -> void {
            auto& slot = self.slots_[link - 1];
            auto* index = &self.bucket(slot.flow.id);
            while (*index != link) index = &self.slots_[*index - 1].chain;
            *index = slot.chain;
            self.unlink(slot);
            slot.flow = {};
            slot.chain = std::exchange(self.free_, link);
        }

    public:
        [[nodiscard]] auto expiry(this Sessions const& self) noexcept -> std::uint64_t {
            return self.oldest_ ? self.slots_[self.oldest_ - 1].touched + idle : 0;
        }
        auto expire(this Sessions& self, std::uint64_t now, auto&& close) -> void {
            while (self.oldest_ && self.expiry() <= now) {
                auto flow = self.slots_[self.oldest_ - 1].flow;
                self.erase(self.oldest_);
                close(flow);
            }
        }
        auto release(this Sessions& self, nx_quic_flow flow) noexcept -> void {
            if (self.buckets_.empty()) return;
            for (auto link = self.bucket(flow.id); link; link = self.slots_[link - 1].chain) {
                if (same(self.slots_[link - 1].flow, flow)) {
                    self.erase(link);
                    return;
                }
            }
        }
        [[nodiscard]] auto acquire(this Sessions& self, std::uint32_t id, std::uint64_t now,
                                   bool create, auto&& admit, std::uint64_t generation = 0) -> std::optional<nx_quic_flow> {
            // The latest sender is already indexed by the age list. This
            // covers every repeat on a single-session outbound connection.
            auto current = self.newest_;
            if (current) {
                if (self.slots_[current - 1].flow.id != id) {
                    current = self.bucket(id);
                    while (current && self.slots_[current - 1].flow.id != id)
                        current = self.slots_[current - 1].chain;
                }
                if (current) {
                    auto& slot = self.slots_[current - 1];
                    if ((generation && slot.flow.generation != generation) ||
                        now < slot.touched || now - slot.touched >= idle) return {};
                    if (slot.touched != now && slot.next) {
                        self.unlink(slot);
                        self.append(current, now);
                    } else slot.touched = now;
                    return slot.flow;
                }
            }
            if (!create || !self.generation_ || (!self.free_ && !self.grow())) return {};
            nx_quic_flow flow{id, self.generation_++};
            if (!admit(flow)) return {};
            auto link = self.free_;
            auto& slot = self.slots_[link - 1];
            self.free_ = slot.chain;
            slot.flow = flow;
            slot.chain = std::exchange(self.bucket(id), link);
            self.append(link, now);
            return flow;
        }
    };

    // All workers share the retained fragment payload limit. Completed
    // packets borrow the final fragment and are handed off synchronously.
    class Fragments {
        static constexpr std::size_t budget = 32 * 1024 * 1024;
        static inline std::atomic<std::size_t> used_{};
        static constexpr std::uint64_t lifetime = 5'000'000'000;

        struct Partial {
            nx_quic_flow flow;
            std::uint16_t packet;
            std::uint64_t started;
            std::size_t size{};
            unsigned received{};
            std::string address;
            std::bitset<256> present;
            std::vector<std::vector<Byte>> fragments;

            Partial(nx_quic_flow owner, Packet const& p, std::uint64_t now)
                : flow(owner), packet(p.packet), started(now), address(p.address), fragments(p.count) {}
            [[nodiscard]] auto expiry(this Partial const& self) noexcept -> std::uint64_t {
                return self.started + (self.fragments.empty() ? 2 * lifetime : lifetime);
            }
        };
        std::vector<std::unique_ptr<Partial>> packets_;
        std::size_t buffered_{};
        std::uint64_t expiry_{};

        auto discard(this Fragments& self, Partial& p) noexcept -> void {
            self.buffered_ -= p.size;
            release(std::exchange(p.size, 0));
            p.fragments.clear();
        }
        auto remove(this Fragments& self, std::size_t i) noexcept -> void {
            self.discard(*self.packets_[i]);
            if (i + 1 != self.packets_.size()) self.packets_[i] = std::move(self.packets_.back());
            self.packets_.pop_back();
            if (self.packets_.empty()) self.expiry_ = 0;
        }
    public:
        [[nodiscard]] static auto reserve(std::size_t bytes) noexcept -> bool {
            if (!bytes) return true;
            auto current = used_.load(std::memory_order_relaxed);
            do {
                if (bytes > budget - current) return false;
            } while (!used_.compare_exchange_weak(current, current + bytes,
                         std::memory_order_acquire, std::memory_order_relaxed));
            return true;
        }

        static auto release(std::size_t bytes) noexcept -> void {
            if (bytes) used_.fetch_sub(bytes, std::memory_order_release);
        }
        Fragments() = default;
        Fragments(Fragments const&) = delete;
        auto operator=(Fragments const&) -> Fragments& = delete;
        ~Fragments() { release(buffered_); }

        [[nodiscard]] auto expiry(this Fragments const& self) noexcept -> std::uint64_t { return self.expiry_; }

        auto expire(this Fragments& self, std::uint64_t now, std::optional<nx_quic_flow> closed = {}) noexcept -> void {
            if (!closed && (!self.expiry_ || self.expiry_ > now)) return;
            self.expiry_ = 0;
            for (std::size_t i = 0; i < self.packets_.size();) {
                auto& p = *self.packets_[i];
                if ((closed && same(p.flow, *closed)) || now >= p.started + lifetime * 2) {
                    self.remove(i);
                    continue;
                }
                if (now >= p.started + lifetime) self.discard(p);
                if (!self.expiry_ || self.expiry_ > p.expiry()) self.expiry_ = p.expiry();
                ++i;
            }
        }

        auto feed(this Fragments& self, nx_quic_flow flow, Packet const& packet, std::uint64_t now,
                  bool inbound, auto&& deliver) -> void {
            if (packet.count == 1) {
                deliver(packet.payload);
                return;
            }
            auto& packets = self.packets_;
            std::size_t i{};
            while (i < packets.size() && (!same(packets[i]->flow, flow) || packets[i]->packet != packet.packet)) ++i;
            auto size = packet.payload.size();
            if (i < packets.size()) {
                auto& p = *packets[i];
                if (p.fragments.empty()) return;
                if (p.fragments.size() != packet.count || p.address != packet.address) {
                    self.discard(p);
                    return;
                }
                if (p.present.test(packet.index)) {
                    if (!std::ranges::equal(p.fragments[packet.index], packet.payload)) self.discard(p);
                    return;
                }
                if (size > 65535 - p.size) {
                    self.discard(p);
                    return;
                }
                if (p.received + 1 == packet.count) {
                    auto storage = std::make_unique_for_overwrite<Byte[]>(size + p.size);
                    auto* next = storage.get();
                    for (std::size_t n = 0; n < packet.count; ++n) {
                        auto part = n == packet.index ? packet.payload : Bytes(p.fragments[n]);
                        next = std::ranges::copy(part, next).out;
                    }
                    deliver(Bytes(storage.get(), size + p.size));
                    self.remove(i);
                    return;
                }
            } else if (i >= (inbound ? 64u : 16u)) return;
            if (self.buffered_ + size > (inbound ? 256u : 1024u) * 1024 || !reserve(size)) return;
            struct Reservation {
                std::size_t held;
                ~Reservation() { Fragments::release(held); }
            } reserved{size};
            std::vector<Byte> fragment(packet.payload.begin(), packet.payload.end());
            if (i == packets.size()) {
                auto& p = *packets.emplace_back(std::make_unique<Partial>(flow, packet, now));
                if (!self.expiry_ || self.expiry_ > p.expiry()) self.expiry_ = p.expiry();
            }
            auto& p = *packets[i];
            p.fragments[packet.index] = std::move(fragment);
            reserved.held = 0;
            p.present.set(packet.index);
            ++p.received;
            p.size += size;
            self.buffered_ += size;
        }
    };
}
