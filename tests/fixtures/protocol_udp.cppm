module;
#include <nexus/protocol_plugin.h>
export module fixture.udp;
import std;
import fixture.worker;

namespace fixture {
    struct Udp : Worker {
        using Worker::Worker;
        nx_udp_v1 const* api{};
        Id socket{}, tx{}, rx{}, timeout{}, stale{}, shutdown{}, cancelled{}, closed{};
        Id dial{}, abandoned{}, outbound{}, other{}, foreign{}, reply{}, probe{};
        std::array<nx_udp_packet, 5> send{};
        std::array<nx_udp_packet, 4> receive{};
        nx_udp_packet extra{}, response{};
        bool connected{};
        std::size_t sent{}, received{};
        std::uint32_t gro{};
        Port port{}, client_port{};

        auto prepare(nx_host_v1 const&, Text mode) noexcept -> bool {
            api = rt.udp;
            if (!api || api->version != NX_UDP_ABI || api->size < sizeof(*api) ||
                !rt.pool || rt.pool->version != NX_POOL_ABI || rt.pool->size < sizeof(*rt.pool) ||
                !api->listen || !api->dial || api->open(nullptr, 1, 4, 0, nullptr)) return false;
            connected = mode.starts_with("dial");
            gro = mode.ends_with("gro") ? NX_UDP_GRO : 0;
            return mode == "batch" || mode == "gro" || mode == "dial" || mode == "dial-gro";
        }
        auto read_packets(std::uint32_t ms) noexcept -> Id {
            return api->receive(scope, generation, socket, receive.data(), receive.size(), ms, done, this);
        }
        auto send_packets() noexcept -> void {
            tx = api->send(scope, generation, outbound, send.data() + sent, send.size() - sent, 3000, done, this);
            check(tx && !api->release(scope, send[sent].lease));
        }
        auto start() noexcept -> void {
            nx_udp_packet packet{};
            check(!api->borrow(scope, 0, &packet) && !api->borrow(scope, 65537, &packet));
            check(api->borrow(scope, 16, &packet));
            auto old = packet.lease;
            check(api->release(scope, old) && api->borrow(scope, 16, &packet));
            check(!api->release(scope, old) && api->release(scope, packet.lease));
            check(!api->open(scope, 1, 7, 0, nullptr) && !api->open(scope, 2, 4, 0, nullptr));
            auto local = loopback();
            check(!api->listen(scope, 2, &local, 0, nullptr));
            socket = api->listen(scope, generation, &local, gro, &port);
            check(socket && port);
            for (auto& p : receive) check(api->borrow(scope, 65536, &p));

            // Empty, plain, segmented with a short tail, segmented, plain.
            static constexpr Text data[] = {"", "ok", "abcdefg", "hijk", "!"};
            for (std::size_t i = 0; i < send.size(); ++i) {
                auto& p = send[i];
                check(api->borrow(scope, 64, &p));
                if (!connected || i % 2) {
                    p.peer = local.ip;
                    p.port = port;
                }
                p.buffer.offset = 4;
                if (!data[i].empty()) std::memcpy(nx_buffer_append(&p.buffer, data[i].size()), data[i].data(), data[i].size());
            }
            send[2].segment_size = 3;
            send[3].segment_size = 2;
            std::array duplicate{send[1], send[1]};
            std::array invalid{send[1], send[3]};
            invalid[1].segment_size = 4;
            check(!api->send(scope, 1, socket, duplicate.data(), 2, 100, done, this));
            check(!api->send(scope, 1, socket, invalid.data(), 2, 100, done, this));
            check(!api->send(scope, 1, socket, duplicate.data(), NX_UDP_BATCH_MAX + 1, 100, done, this));
            cancelled = read_packets(3000);
            check(cancelled && !read_packets(3000) && !api->release(scope, receive.front().lease));
            // Grow the lease directory while the receive operation holds
            // pins. A refused batch must not consume its idle first lease.
            std::array<Id, 129> leases{};
            for (auto& id : leases) {
                check(api->borrow(scope, 16, &packet));
                id = packet.lease;
            }
            std::array busy{leases.front(), receive.back().lease};
            check(!rt.pool->release(scope, busy.data(), busy.size()));
            for (auto id : leases) check(api->release(scope, id));
            check(!api->release(scope, receive.back().lease));
            check(api->borrow(scope, 16, &packet));
            for (auto id : leases) check(!api->release(scope, id));
            check(api->release(scope, packet.lease));
            check(rt.cancel(scope, cancelled));
        }

        auto begin() noexcept -> void {
            rx = read_packets(3000);
            check(rx);
            send_packets();
        }

        static auto dialed(void* context, Id task, Id epoch, int status, Id handle, Port local) noexcept -> void {
            auto& s = *static_cast<Udp*>(context);
            check(task && epoch == 1 && !s.rt.cancel(s.scope, task));
            if (task == s.abandoned) {
                check(status == NX_TASK_CANCELLED && !handle && !local && !(s.flags & 32));
                s.flags |= 32;
                return;
            }
            check(task == s.dial && status == NX_TASK_OK && handle && handle != s.socket && local && local != s.port);
            s.outbound = handle;
            s.client_port = local;
            std::array invalid{s.send[0], s.send[1]};
            invalid.back().port = local;
            check(!s.api->send(s.scope, 1, handle, invalid.data(), 2, 3000, done, &s));
            s.begin();
        }

        auto connect() noexcept -> void {
            if (!connected) {
                outbound = socket;
                client_port = port;
                begin();
                return;
            }
            auto local = loopback(), remote = loopback(port);
            check(!api->dial(scope, 1, &local, nullptr, 0, 3000, dialed, this));
            check(!api->dial(scope, 2, &remote, nullptr, 0, 3000, dialed, this));
            abandoned = api->dial(scope, 1, &remote, nullptr, 0, 3000, dialed, this);
            check(abandoned && rt.cancel(scope, abandoned));
            dial = api->dial(scope, 1, &remote, &local, gro, 3000, dialed, this);
            check(dial);
        }

        // The first arrival uses the wrong source port. Only the reply from
        // the actual peer may be delivered to this connected UDP socket.
        auto test_peer() noexcept -> void {
            other = api->open(scope, 1, 4, 0, nullptr);
            check(other && api->borrow(scope, 16, &response));
            response.peer = loopback().ip;
            response.port = client_port;
            std::memcpy(nx_buffer_append(&response.buffer, 2), "no", 2);
            probe = api->receive(scope, 1, outbound, receive.data(), 1, 3000, done, this);
            foreign = api->send(scope, 1, other, &response, 1, 3000, done, this);
            check(probe && foreign);
        }

        auto send_complete(std::span<nx_udp_packet const> packets) noexcept -> void {
            check(!packets.empty() && packets.size() <= send.size() - sent);
            for (auto const& p : packets) {
                auto& src = send[sent];
                auto n = p.buffer.length;
                check(p.lease == src.lease && n <= src.buffer.length && p.port == port &&
                      p.peer.family == 4 && p.peer.bytes[0] == 127);
                if (n < src.buffer.length) {
                    check(&p == &packets.back() && src.segment_size && n && n % src.segment_size == 0);
                    check(nx_buffer_consume(&src.buffer, n));
                    if (src.buffer.length <= src.segment_size) src.segment_size = 0;
                } else {
                    check(api->release(scope, src.lease) && !api->release(scope, src.lease));
                    ++sent;
                }
            }
            if (sent == send.size()) flags |= 1;
            else send_packets();
        }

        auto receive_complete(std::span<nx_udp_packet const> packets) noexcept -> void {
            static constexpr Text expected[] = {"", "ok", "abc", "def", "g", "hi", "jk", "!"};
            check(!packets.empty() && packets.size() <= receive.size());
            for (std::size_t i = 0; i < packets.size(); ++i) {
                auto const& p = packets[i];
                check(p.lease == receive[i].lease && p.port == client_port && p.peer.family == 4 &&
                      p.peer.bytes[0] == 127 && !p.scope_id && nx_buffer_valid(&p.buffer));
                Text data{reinterpret_cast<char const*>(nx_buffer_data(&p.buffer)), p.buffer.length};
                do {
                    auto segment = data.substr(0, p.segment_size ? p.segment_size : data.size());
                    check(received < std::size(expected) && segment == expected[received]);
                    ++received;
                    data.remove_prefix(segment.size());
                } while (!data.empty());
            }
            if (received < std::size(expected)) {
                rx = read_packets(3000);
                check(rx);
            } else if (connected) test_peer();
            else {
                timeout = read_packets(20);
                check(timeout);
            }
        }

        static auto done(void* context, Id task, Id epoch, int status, nx_udp_packet const* packets,
                         std::size_t count) noexcept -> void {
            auto& s = *static_cast<Udp*>(context);
            check(task && !s.drained && !s.rt.cancel(s.scope, task));
            check(epoch == (task == s.shutdown ? 2u : 1u));
            if (status == NX_TASK_OK) {
                check(packets && count);
                if (task == s.tx) s.send_complete({packets, count});
                else if (task == s.rx) s.receive_complete({packets, count});
                else {
                    check(count == 1 && packets->buffer.length == 2);
                    if (task == s.foreign) {
                        check(s.api->close(s.scope, s.other));
                        std::memcpy(nx_buffer_data(&s.response.buffer), "ok", 2);
                        s.reply = s.api->send(s.scope, epoch, s.socket, &s.response, 1, 3000, done, &s);
                        check(s.reply);
                    } else if (task == s.reply) {
                        check(s.api->release(s.scope, s.response.lease));
                        s.flags |= 16;
                    } else {
                        check(task == s.probe && packets->lease == s.receive.front().lease &&
                              packets->port == s.port && !std::memcmp(nx_buffer_data(&packets->buffer), "ok", 2));
                        s.timeout = s.read_packets(20);
                        check(s.timeout);
                    }
                }
                return;
            }
            check(!packets && !count);
            if (task == s.cancelled) {
                check(status == NX_TASK_CANCELLED);
                auto temp = s.api->open(s.scope, epoch, 4, 0, nullptr);
                s.closed = s.api->receive(s.scope, epoch, temp, s.receive.data(), 1, 3000, done, &s);
                check(s.closed && s.api->close(s.scope, temp) && !s.api->close(s.scope, temp));
            } else if (task == s.closed) {
                check(status == NX_TASK_CANCELLED);
                s.connect();
            } else if (task == s.timeout) {
                check(status == NX_TASK_TIMEOUT);
                s.stale = s.read_packets(60000);
                check(s.stale);
                s.flags |= 2;
            } else if (task == s.stale) {
                check(status == NX_TASK_STALE && !(s.flags & 4));
                s.flags |= 4;
            } else {
                check(task == s.shutdown && status == NX_TASK_CANCELLED && s.stopping && !(s.flags & 8));
                s.flags |= 8;
            }
        }

        auto changed() noexcept -> void {
            check(!api->close(scope, socket) && !api->close(scope, outbound) && !read_packets(1));
            socket = api->open(scope, generation, 4, NX_UDP_GRO, nullptr);
            check(socket && api->borrow(scope, 65536, &extra));
            // Leases submitted in the old generation are still pinned until
            // the stale completion. Use a fresh lease for the shutdown case.
            check(!api->receive(scope, generation - 1, socket, &extra, 1, 60000, done, this));
            shutdown = api->receive(scope, generation, socket, &extra, 1, 60000, done, this);
            check(shutdown);
        }
        auto stop() noexcept -> void { check(!api->open(scope, generation, 4, 0, nullptr)); }
        auto finish() noexcept -> void {
            auto stats = snapshot();
            check(stats.udp_sent == (connected ? 18u : 14u) && stats.udp_received == (connected ? 16u : 14u));
            check(flags == (connected ? 63u : 15u) && api->release(scope, extra.lease));
            for (auto const& p : receive) check(api->release(scope, p.lease));
        }
    };
}

NX_PLUGIN_ENTRY(udp) {
    static constexpr auto descriptor = fixture::Runtime<fixture::Udp>::descriptor("test-udp");
    return &descriptor;
}
