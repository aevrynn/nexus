module;
#include "../../../../include/nexus/protocol_http_channel.h"
export module xhttp.xmux;
import std;
import xhttp.config;
import xhttp.wire;

export namespace xhttp {
    class Mux {
    public:
        using Clock = std::chrono::steady_clock;
        struct Ticket {
            std::uint16_t slot;
            std::uint64_t generation;
            auto operator==(Ticket const&) const -> bool = default;
            auto native(this Ticket self) noexcept -> nx_channel_ticket { return {self.generation, self.slot}; }
        };
        struct Selection { Ticket ticket; bool create; };
        struct Status { bool idle, reclaimable; };

    private:
        Wire const& api_;
        std::uint16_t slots_;
        std::unique_ptr<void, void (*)(void*)> pool_;
        static auto ticks(Clock::time_point now) noexcept -> std::uint64_t {
            return std::chrono::duration_cast<std::chrono::nanoseconds>(now.time_since_epoch()).count();
        }
        auto update(this Mux& self, Ticket ticket, unsigned action, Clock::time_point now = {}) noexcept -> bool {
            return !self.api_.update(self.pool_.get(), ticket.native(), ticks(now), action);
        }

    public:
        Mux(MuxLimits limits, Wire const& api)
            : api_(api), slots_(limits.connections),
              pool_(api.create_pool(limits.policy, limits.concurrency),
                    api.destroy_pool) {
            if (!pool_) throw std::runtime_error("cannot create HTTP channel pool");
        }
        Mux(Mux const&) = delete;
        auto operator=(Mux const&) -> Mux& = delete;
        auto acquire(this Mux& self, Clock::time_point now, std::uint64_t eligible = ~std::uint64_t{})
            noexcept -> std::optional<Selection> {
            nx_channel_ticket t{};
            int create = 0;
            if (self.api_.acquire(self.pool_.get(), ticks(now), eligible, &t, &create) || t.slot >= self.slots_ ||
                !t.generation || (!create && !(eligible & (std::uint64_t{1} << t.slot)))) return {};
            return Selection{{t.slot, t.generation}, create != 0};
        }
        auto inspect(this Mux& self, Ticket ticket, Clock::time_point now) noexcept -> Status {
            auto flags = self.api_.status(self.pool_.get(), ticket.native(), ticks(now));
            return {bool(flags & NX_CHANNEL_IDLE), bool(flags & NX_CHANNEL_RECLAIM)};
        }
        auto idle(this Mux& self, Ticket ticket) noexcept -> bool { return self.inspect(ticket, {}).idle; }
        auto request(this Mux& self, Ticket ticket, Clock::time_point now) noexcept -> bool {
            return self.update(ticket, NX_CHANNEL_USE, now);
        }
        auto release(this Mux& self, Ticket ticket) noexcept -> bool { return self.update(ticket, NX_CHANNEL_RELEASE); }
        auto retire(this Mux& self, Ticket ticket) noexcept -> bool { return self.update(ticket, NX_CHANNEL_RETIRE); }
        auto remove(this Mux& self, Ticket ticket) noexcept -> bool { return self.update(ticket, NX_CHANNEL_REMOVE); }
    };
}
