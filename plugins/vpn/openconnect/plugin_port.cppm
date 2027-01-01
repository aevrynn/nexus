module;
#include <nexus/protocol_ip.h>

export module plugin.openconnect.port;
import std;
import plugin.openconnect.types;
import plugin.openconnect.config;
import plugin.openconnect.cstp;

export namespace openconnect {
    inline constexpr std::uint64_t never = std::numeric_limits<std::uint64_t>::max();
    inline constexpr std::size_t queue_limit = 256;

    struct Port {
        Profile const& profile;
        nx_ip_host_v1 const& host;
        std::uint64_t generation, revision{};
        CstpTimers timers{};
        bool stopped{}, failed{};

        [[nodiscard]] auto now(this Port const& self) noexcept -> std::uint64_t {
            return self.profile.keys.host->monotonic_ms();
        }
        [[nodiscard]] auto active(this Port const& self) noexcept -> bool {
            return !self.stopped && !self.failed;
        }
        [[nodiscard]] auto accepts(this Port const& self, std::uint64_t generation) noexcept -> bool {
            return self.active() && generation == self.generation;
        }
        auto wake(this Port const& self) -> void {
            if (self.active()) self.host.wake(self.host.context, self.generation);
        }
        auto fail(this Port& self) -> void {
            if (!self.active()) return;
            self.failed = true;
            self.host.fail(self.host.context, self.generation);
        }
        auto cancel(this Port const& self, std::uint64_t task) -> void {
            if (task) self.host.io->cancel(self.host.context, task);
        }
        auto close(this Port const& self, std::uint64_t& channel) -> void {
            if (auto id = std::exchange(channel, 0)) self.host.io->close(self.host.context, id);
        }
        [[nodiscard]] auto emit(this Port& self, std::span<nx_ip_packet const> packets) -> std::size_t {
            auto const n = self.host.emit_ip(self.host.context, self.generation, self.revision,
                                             packets.data(), packets.size());
            if (n < 0 || std::cmp_greater(n, packets.size())) {
                self.fail();
                return 0;
            }
            return static_cast<std::size_t>(n);
        }
        [[nodiscard]] auto read(this Port const& self, std::uint64_t id, std::span<std::uint8_t> buffer,
                                nx_ip_done callback, void* context, std::uint64_t until = never) -> std::uint64_t {
            return self.host.io->read(self.host.context, self.generation, id, buffer.data(), buffer.size(),
                                      until, callback, context);
        }
        [[nodiscard]] auto write(this Port const& self, std::uint64_t id, View buffer, nx_ip_done callback,
                                 void* context, std::uint64_t until = never) -> std::uint64_t {
            return self.host.io->write(self.host.context, self.generation, id, buffer.data(), buffer.size(),
                                       until, callback, context);
        }
        [[nodiscard]] auto dial(this Port const& self, nx_destination const& destination, nx_ip_done callback,
                                void* context) -> std::uint64_t {
            auto const kind = destination.network == NX_TCP ? NX_IP_TLS : NX_IP_DATAGRAM;
            return self.host.io->dial(self.host.context, self.generation, kind, &destination,
                                      self.host.deadline_ms, callback, context);
        }
    };

    struct PacketBatch {
        std::array<nx_ip_packet, 32> packets;
        std::size_t count{};

        [[nodiscard]] auto full(this PacketBatch const& self) noexcept -> bool { return self.count == self.packets.size(); }
        [[nodiscard]] auto views(this PacketBatch const& self) noexcept -> std::span<nx_ip_packet const> {
            return std::span(self.packets).first(self.count);
        }
        [[nodiscard]] auto push(this PacketBatch& self, View payload) noexcept -> bool {
            if (payload.empty()) return false;
            auto const family = static_cast<std::uint8_t>(payload[0] >> 4);
            if (family != 4 && family != 6) return false;
            self.packets[self.count++] = nx_ip_packet{payload.data(), payload.size(), family};
            return true;
        }
    };
}
