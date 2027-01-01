module;
#include <nexus/protocol_http_channel.h>
export module plugin.xhttp.http_state;
import std;

export namespace nexus::xhttp::channel {
    enum class Mode : unsigned { automatic, duplex, packet, split };
    enum class Kind : unsigned {
        duplex = NX_CHANNEL_BIDI, download = NX_CHANNEL_DOWNLOAD,
        upload = NX_CHANNEL_UPLOAD, packet = NX_CHANNEL_PACKET
    };
    constexpr auto last = std::numeric_limits<std::uint64_t>::max();

    struct PoolLimits {
        std::uint64_t lifetime_ns{};
        std::uint32_t reuses{}, requests{};
        std::uint16_t slots = 4, concurrency = 8;
    };
    enum class Placement : unsigned { referer, query, header };
    struct Policy {
        static constexpr std::uint16_t max_padding = 8192;
        Mode mode{};
        Placement placement{};
        std::uint16_t minimum = 100, maximum = 1000;
        std::string field = "x-padding";
        std::string upload_path, download_path;
        bool no_grpc{};
        PoolLimits pool;
        std::size_t max_body = 1000000;
    };

    [[nodiscard]] inline auto attach(nx_channel_pair* pair, unsigned kind, int expired) noexcept -> int {
        if (!pair || pair->closed || (expired && (!pair->download || !pair->upload))) return NX_CHANNEL_CLOSED;
        switch (static_cast<Kind>(kind)) {
            case Kind::download:
                if (pair->download) return NX_CHANNEL_DUPLICATE;
                pair->download = true;
                break;
            case Kind::upload:
            case Kind::packet:
                if (pair->upload && (kind != NX_CHANNEL_PACKET || pair->upload != kind)) return NX_CHANNEL_DUPLICATE;
                pair->upload = static_cast<std::uint8_t>(kind);
                break;
            default: return NX_CHANNEL_CLOSED;
        }
        return NX_READY;
    }

    [[nodiscard]] inline auto admit(nx_channel_queue* q, std::uint64_t sequence, std::size_t size, int occupied,
                                    std::size_t window, std::size_t max_body, std::size_t limit) noexcept -> int {
        if (!q || q->closed) return NX_CHANNEL_CLOSED;
        if (sequence < q->next) return NX_CHANNEL_STALE;
        if (sequence == last || sequence - q->next >= window) return NX_CHANNEL_WINDOW;
        if (occupied) return NX_CHANNEL_DUPLICATE;
        if (!size || size > max_body || size > limit || q->bytes > limit - size || q->pending >= window)
            return NX_CHANNEL_BYTES;
        ++q->pending;
        q->bytes += size;
        return NX_READY;
    }

    [[nodiscard]] inline auto consume(nx_channel_queue* q, std::size_t size) noexcept -> int {
        if (!q || q->closed || !q->pending || !size || q->bytes < size || q->next == last) return NX_CHANNEL_CLOSED;
        --q->pending;
        ++q->next;
        q->bytes -= size;
        return NX_READY;
    }

    [[nodiscard]] inline auto progress(nx_channel_pair const* pair, nx_channel_queue const* q,
                                       nx_channel_progress const* p, int upload) noexcept -> int {
        if (!pair || !q || !p || pair->closed || q->closed || q->bytes > p->byte_limit || q->pending > p->window)
            return NX_CHANNEL_CLOSED;
        if (upload) {
            if (pair->upload != NX_CHANNEL_UPLOAD || p->ended || p->bytes > p->byte_limit || !p->window)
                return NX_CHANNEL_CLOSED;
            if (!p->bytes) return NX_CHANNEL_FIN;
            if (!pair->download && p->expired) return NX_CHANNEL_CLOSED;
            if (q->pending == p->window || p->bytes > p->byte_limit - q->bytes) return NX_CHANNEL_WAIT_SPACE;
            return NX_CHANNEL_UPLOAD_BLOCK;
        }
        if (!pair->download) return NX_CHANNEL_CLOSED;
        if (p->readable) return NX_CHANNEL_READ_BLOCK;
        if (p->ended) return NX_CHANNEL_FIN;
        if (pair->upload) return NX_CHANNEL_WAIT_DATA;
        return p->expired ? NX_CHANNEL_CLOSED : NX_CHANNEL_WAIT_PAIR;
    }

    [[nodiscard]] inline auto next_open(nx_channel_client* client, int opened) noexcept -> int {
        if (!client || client->closed || !client->mode || client->mode > 3) return NX_CHANNEL_CLOSED;
        auto mode = static_cast<Mode>(client->mode);
        auto count = mode == Mode::split ? 2 : 1;
        if (client->step + bool(opened) > count) return NX_CHANNEL_CLOSED;
        if (opened) ++client->step;
        if (client->step == count) return NX_CHANNEL_DONE;
        if (mode == Mode::duplex) return NX_CHANNEL_BIDI;
        return client->step ? NX_CHANNEL_UPLOAD : NX_CHANNEL_DOWNLOAD;
    }

    [[nodiscard]] inline auto begin_post(nx_channel_client* client, nx_channel_post* plan) noexcept -> int {
        if (!client || !plan || static_cast<Mode>(client->mode) != Mode::packet || client->step != 1 ||
            client->closed || client->posting || client->sequence == last || !plan->available || !plan->maximum ||
            plan->now_ns >= plan->deadline_ns || plan->interval_ns > last - client->posted_ns)
            return NX_CHANNEL_CLOSED;
        auto start = client->sequence ? client->posted_ns + plan->interval_ns : 0;
        if (start >= plan->deadline_ns) return NX_CHANNEL_CLOSED;
        plan->wait_ns = std::max(start, plan->now_ns) - plan->now_ns;
        plan->bytes = std::min(plan->available, plan->maximum);
        client->response_left = 8192;
        client->posting = true;
        return NX_READY;
    }

    [[nodiscard]] inline auto post_reply(nx_channel_client* client, std::uint64_t started, std::size_t size)
        noexcept -> int {
        if (!client || !client->posting || client->closed || client->sequence == last || size > client->response_left)
            return NX_CHANNEL_CLOSED;
        if (size) {
            client->response_left -= size;
            return NX_CHANNEL_NEXT;
        }
        client->posting = false;
        client->posted_ns = started;
        ++client->sequence;
        return NX_CHANNEL_DONE;
    }

    class Pool {
        struct Slot {
            std::uint64_t born{}, generation{};
            std::uint32_t sessions{}, requests{};
            std::uint16_t active{};
            bool live{}, draining{};
        };
        PoolLimits limits_;
        std::vector<Slot> slots_;

        [[nodiscard]] auto find(this Pool& self, nx_channel_ticket ticket) noexcept -> Slot* {
            if (ticket.slot >= self.slots_.size() || !ticket.generation) return nullptr;
            auto& slot = self.slots_[ticket.slot];
            return slot.live && slot.generation == ticket.generation ? &slot : nullptr;
        }
        [[nodiscard]] auto exhausted(this Pool const& self, Slot& slot, std::uint64_t now) noexcept -> bool {
            auto limit = self.limits_.lifetime_ns;
            if ((limit && now >= slot.born && now - slot.born >= limit) ||
                (self.limits_.requests && slot.requests >= self.limits_.requests)) slot.draining = true;
            return slot.draining;
        }
        [[nodiscard]] auto reused(this Pool const& self, Slot const& slot) noexcept -> bool {
            return self.limits_.reuses && slot.sessions > self.limits_.reuses;
        }
        static auto increment(std::uint32_t& n) noexcept -> void {
            if (n != std::numeric_limits<std::uint32_t>::max()) ++n;
        }

    public:
        explicit Pool(PoolLimits limits) : limits_(limits), slots_(limits.slots) {}

        [[nodiscard]] auto acquire(this Pool& self, std::uint64_t now, std::uint64_t ready,
                                   nx_channel_ticket& ticket, int& created) noexcept -> int {
            auto best = self.limits_.slots, empty = best;
            auto active = self.limits_.concurrency;
            for (std::uint16_t i = 0; i < self.slots_.size(); ++i) {
                auto& slot = self.slots_[i];
                if (!slot.live) {
                    if (empty == self.limits_.slots && slot.generation != last) empty = i;
                } else if ((ready & (std::uint64_t{1} << i)) && slot.active < active &&
                           !self.reused(slot) && !self.exhausted(slot, now)) {
                    best = i;
                    active = slot.active;
                    if (!active) break;
                }
            }
            created = best == self.limits_.slots;
            if (created && empty == self.limits_.slots) return NX_CHANNEL_WINDOW;
            ticket.slot = created ? empty : best;
            auto& selected = self.slots_[ticket.slot];
            if (created) selected = {.born = now, .generation = selected.generation + 1, .live = true};
            increment(selected.sessions);
            ++selected.active;
            ticket.generation = selected.generation;
            return NX_READY;
        }

        [[nodiscard]] auto status(this Pool& self, nx_channel_ticket ticket, std::uint64_t now) noexcept -> unsigned {
            auto* slot = self.find(ticket);
            if (!slot || slot->active) return 0;
            auto reclaim = self.exhausted(*slot, now) || self.reused(*slot);
            return NX_CHANNEL_IDLE | (reclaim ? NX_CHANNEL_RECLAIM : 0u);
        }

        [[nodiscard]] auto update(this Pool& self, nx_channel_ticket ticket, std::uint64_t now, unsigned action)
            noexcept -> int {
            auto* slot = self.find(ticket);
            if (!slot) return NX_CHANNEL_STALE;
            switch (action) {
                case NX_CHANNEL_USE:
                    if (!slot->active || self.exhausted(*slot, now)) return NX_CHANNEL_CLOSED;
                    increment(slot->requests);
                    break;
                case NX_CHANNEL_RELEASE:
                    if (!slot->active) return NX_CHANNEL_STALE;
                    --slot->active;
                    break;
                case NX_CHANNEL_RETIRE: slot->draining = true; break;
                case NX_CHANNEL_REMOVE:
                    if (slot->active) return NX_CHANNEL_WINDOW;
                    slot->live = false;
                    break;
                default: return NX_CHANNEL_CLOSED;
            }
            return NX_READY;
        }
    };
}
