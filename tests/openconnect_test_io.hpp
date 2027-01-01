#pragma once

namespace oc_test {
    using namespace openconnect;

    inline auto expect(bool ok, std::string_view label, std::source_location at = std::source_location::current()) -> void {
        if (!ok) {
            std::println(std::cerr, "{}:{} OpenConnect {}", at.file_name(), at.line(), label);
            std::exit(1);
        }
    }

    inline auto concat(Flight const& records) -> Bytes {
        Bytes output;
        for (auto const& record : records) output.append_range(record);
        return output;
    }

    inline auto frame(CstpType type, View data = {}) -> Bytes {
        Bytes result;
        expect(encode_frame(result, type, data), "encode CSTP");
        return result;
    }

    // A deferred IP transport. A callback may immediately resubmit a task:
    // detach the slot first, and keep the caller's storage pinned until then.
    struct Request {
        std::uint64_t id{}, channel{};
        nx_ip_done done{};
        void* user{};
        std::span<std::uint8_t> input;
        View output;
        std::uint32_t kind{};

        auto complete(this Request& self, int status, std::size_t count = 0, nx_socket_address const* peer = nullptr) -> void {
            expect(self.done != nullptr, "completion has an outstanding task");
            auto op = std::exchange(self, Request{});
            op.done(op.user, op.id, 1, status, op.channel, count, peer);
        }

        auto deliver(this Request& self, View data) -> void {
            expect(data.size() <= self.input.size(), "read respects capacity");
            std::ranges::copy(data, self.input.begin());
            self.complete(NX_TASK_OK, data.size());
        }

        auto written(this Request& self) -> void {
            self.complete(NX_TASK_OK, self.output.size());
        }
    };

    struct Fixture {
        static inline thread_local std::uint64_t clock_ms = 1000;
        static constexpr std::uint64_t tls = 11, udp = 12;
        nx_host_v1 base = relay::plugin::base_services();
        Keys keys = *relay::plugin::key_services();
        Profile profile{keys};
        std::uint64_t next_id = 1;
        Request dial, read_tls, read_udp, write_tls, write_udp, timer;
        std::uint32_t delay{};
        Flight packets, delivered;
        nx_ip_prefix address{};
        std::uint64_t revision{};
        std::uint16_t mtu{};
        std::size_t capacity = 32;
        bool failed{}, closed_udp{}, closed_tls{}, deferred_udp{};
        std::uint64_t cancelled{};
        unsigned wakes{};

        static auto owner(void* p) -> Fixture& { return *static_cast<Fixture*>(p); }

        static auto transport() -> nx_ip_io_v1 const* {
            static constexpr nx_ip_io_v1 io{
                .version = NX_IP_IO_ABI, .size = sizeof(nx_ip_io_v1),
                .dial = [](void* ctx, std::uint64_t epoch, std::uint32_t kind, nx_destination const* dest,
                           std::uint64_t until, nx_ip_done done, void* user) -> std::uint64_t {
                    auto& f = owner(ctx);
                    expect(epoch == 1 && !f.dial.done && until == f.host.deadline_ms, "dial lifetime");
                    expect((kind == NX_IP_TLS && dest->port == 443) ||
                           (kind == NX_IP_DATAGRAM && dest->port == 444 && dest->family == 4 &&
                            dest->length == 4 && dest->host[0] == 192), "dial target");
                    f.dial = {f.next_id++, kind == NX_IP_TLS ? tls : udp, done, user, {}, {}, kind};
                    return f.dial.id;
                },
                .read = [](void* ctx, std::uint64_t epoch, std::uint64_t ch, std::uint8_t* data, std::size_t length,
                           std::uint64_t, nx_ip_done done, void* user) -> std::uint64_t {
                    auto& f = owner(ctx);
                    auto& op = ch == tls ? f.read_tls : f.read_udp;
                    expect(epoch == 1 && !op.done && length, "one read per direction");
                    op = {f.next_id++, ch, done, user, {data, length}, {}};
                    return op.id;
                },
                .write = [](void* ctx, std::uint64_t epoch, std::uint64_t ch, std::uint8_t const* data, std::size_t length,
                            std::uint64_t, nx_ip_done done, void* user) -> std::uint64_t {
                    auto& f = owner(ctx);
                    auto& op = ch == tls ? f.write_tls : f.write_udp;
                    expect(epoch == 1 && !op.done && length, "one write per direction");
                    op = {f.next_id++, ch, done, user, {}, {data, length}};
                    return op.id;
                },
                .schedule = [](void* ctx, std::uint64_t epoch, std::uint32_t delay, nx_ip_done done, void* user)
                    -> std::uint64_t {
                    auto& f = owner(ctx);
                    expect(epoch == 1 && !f.timer.done, "one outstanding timer");
                    f.delay = delay;
                    f.timer = {f.next_id++, 0, done, user, {}, {}};
                    return f.timer.id;
                },
                .cancel = [](void* ctx, std::uint64_t task) -> int { owner(ctx).cancelled = task; return 1; },
                .close = [](void* ctx, std::uint64_t channel) -> int {
                    auto& f = owner(ctx);
                    (channel == tls ? f.closed_tls : f.closed_udp) = true;
                    return 1;
                },
                .try_send = [](void* ctx, std::uint64_t channel, std::uint8_t const* data, std::size_t length) -> int {
                    auto& f = owner(ctx);
                    expect(channel == udp, "datagram fast path");
                    if (f.deferred_udp) return 0;
                    f.packets.emplace_back(data, data + length);
                    return 1;
                },
            };
            return &io;
        }

        nx_ip_host_v1 host{
            .version = NX_IP_HOST_ABI, .size = sizeof(nx_ip_host_v1), .flags = NX_IP_HAS_TLS,
            .context = this, .deadline_ms = 30000,
            .publish = [](void* ctx, std::uint64_t epoch, nx_ip_network const* network) -> int {
                auto& f = owner(ctx);
                expect(epoch == 1 && network->revision > f.revision, "lease revision increases");
                f.revision = network->revision;
                if (network->flags & NX_IP_WITHDRAWN) {
                    expect(network->address_count == 0, "withdraw has no addresses");
                    f.mtu = 0;
                } else {
                    expect(network->address_count > 0, "nonempty IP lease");
                    f.address = network->addresses[0];
                    f.mtu = network->mtu;
                }
                return 0;
            },
            .emit_ip = [](void* ctx, std::uint64_t epoch, std::uint64_t revision, nx_ip_packet const* packets,
                          std::size_t count) -> int {
                auto& f = owner(ctx);
                expect(epoch == 1 && revision == f.revision && revision != 0, "packet revision");
                auto accepted = std::min(count, f.capacity);
                for (auto const& p : std::span(packets, accepted))
                    f.delivered.emplace_back(p.data, p.data + p.length);
                return static_cast<int>(accepted);
            },
            .wake = [](void* ctx, std::uint64_t) { ++owner(ctx).wakes; },
            .fail = [](void* ctx, std::uint64_t) { owner(ctx).failed = true; },
            .io = transport(),
        };

        Fixture() {
            clock_ms = 1000;
            base.monotonic_ms = [] { return clock_ms; };
            base.keys = &keys;
            keys.host = &base;
            profile.server = {.network = NX_TCP, .family = 4, .length = 4, .host = {192, 0, 2, 1}, .port = 443};
            profile.host = "gw.example";
            profile.cookie = "unit-cookie";
        }
        Fixture(Fixture const&) = delete;
        auto operator=(Fixture const&) -> Fixture& = delete;

        auto connected(this Fixture& self) -> void {
            nx_socket_address peer{{4, {192, 0, 2, 1}}, self.dial.kind == NX_IP_TLS ? std::uint16_t{443} : std::uint16_t{444}, 0};
            self.dial.complete(NX_TASK_OK, 0, &peer);
        }

        auto drain(this Fixture& self) -> void {
            for (auto* op : {&self.dial, &self.read_tls, &self.read_udp, &self.write_tls, &self.write_udp, &self.timer})
                if (op->done) op->complete(NX_TASK_CANCELLED);
        }
    };
}
