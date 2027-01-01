module;
#include <nexus/protocol_plugin.h>
export module fixture.quic;
import std;
import fixture.worker;

namespace fixture {
    using Stream = std::int64_t;
    using Op = nx_quic_op;

    constexpr auto field(Text name, Text value) -> nx_h3_field {
        return {name.data(), value.data(), name.size(), value.size()};
    }
    constexpr std::array request{
        field(":method", "POST"), field(":scheme", "https"), field(":authority", "hysteria"),
        field(":path", "/auth"), field("hysteria-auth", "fixture"), field("hysteria-cc-rx", "0"),
        field("hysteria-padding", "test"),
    };
    constexpr std::array response{
        field(":status", "233"), field("hysteria-udp", "true"),
        field("hysteria-cc-rx", "auto"), field("hysteria-padding", "ok"),
    };
    constexpr std::array<Byte, 4> ping{'p', 'i', 'n', 'g'};
    constexpr std::array<Byte, 7> password{'f', 'i', 'x', 't', 'u', 'r', 'e'};

    // One UDP send or receive per side. Only the host owns QUIC connections.
    struct Path {
        Id socket{}, connection{}, task{};
        nx_udp_packet input{}, output{};
        std::uint32_t delay{};
        bool sending = false;

        auto flush() const noexcept -> Op {
            return {.kind = NX_QUIC_FLUSH, .packet = output.buffer.base, .capacity = output.buffer.capacity};
        }
        auto consume(Id id, int status, nx_udp_packet const* packets, std::size_t count) noexcept
            -> nx_udp_packet const* {
            check(id && std::exchange(task, 0) == id);
            if (!sending && status == NX_TASK_TIMEOUT) {
                check(!count && !packets);
                return nullptr;
            }
            check(status == NX_TASK_OK && count == 1 && packets);
            check(packets->lease == (sending ? output.lease : input.lease));
            if (sending) check(packets->buffer.length == output.buffer.length);
            return sending ? nullptr : packets;
        }
    };

    struct Quic : Worker {
        using Worker::Worker;
        nx_quic_v1 const* q{};
        Path client, server;
        nx_socket_address local{};
        Port port{}, target{};
        bool hy2{}, h3{}, echo{}, standalone{}, closing{};
        unsigned received{}, replied{}, headers_sent{}, headers_received{}, sent{};
        std::array<Id, 2> credit{}, acked{}, client_bytes{}, server_bytes{};
        Stream bidi{}, second{};
        std::array<Byte, 50> login{5, 0, 1};
        std::array<Byte, 13> connect{5, 1, 1, 127, 0, 0, 1, 0, 0, 'p', 'i', 'n', 'g'};

        auto prepare(nx_host_v1 const&, Text mode) noexcept -> bool {
            q = rt.quic;
            if (!q || q->version != NX_QUIC_ABI || q->size < sizeof(*q) || mode.empty() ||
                !rt.udp || rt.udp->version != NX_UDP_ABI || rt.udp->size < sizeof(*rt.udp)) return false;
            hy2 = mode.front() == 'H';
            h3 = hy2 || mode.front() == '#';
            echo = mode.front() == '+' || mode.front() == '#';
            standalone = mode.front() == '@';
            if (h3 || echo || standalone) mode.remove_prefix(1);
            if (mode.empty()) return echo;
            auto split = mode.find('/');
            auto value = parse_port(mode.substr(0, split));
            if (!value) return false;
            port = *value;
            if (split != Text::npos) {
                auto dst = parse_port(mode.substr(split + 1));
                if (!dst || !*dst || hy2 || echo || standalone) return false;
                target = *dst;
            }
            return port || (!hy2 && !echo && !standalone && !target);
        }

        auto step(Path& side, std::span<Op> operations) noexcept -> void {
            check(q->step(scope, side.connection, operations.data(), operations.size(), &side.delay));
        }
        auto step(Path& side, Op& operation) noexcept -> void { step(side, {&operation, 1}); }

        auto schedule(Path& side, std::size_t produced, nx_udp_done complete) noexcept -> void {
            check(!side.task && produced <= side.output.buffer.capacity);
            side.sending = produced != 0;
            if (produced) {
                side.output.buffer.length = produced;
                side.task = rt.udp->send(scope, 1, side.socket, &side.output, 1, 3000, complete, this);
            } else {
                auto timeout = std::min(side.delay, 2999u) + 1;
                side.task = rt.udp->receive(scope, 1, side.socket, &side.input, 1, timeout, complete, this);
            }
            check(side.task);
        }

        static auto headers(void* context, nx_h3_field const* fields, std::size_t count) noexcept -> int {
            auto& s = *static_cast<Quic*>(context);
            check(!s.q->publish(s.scope, s.client.connection, 1));
            auto expected = s.hy2 || s.headers_received ? std::span<nx_h3_field const>(response)
                                                       : std::span<nx_h3_field const>(request);
            if (s.hy2) {
                check(count > 0);
                expected = expected.first(1);
            } else check(count == expected.size());
            for (std::size_t i = 0; i < expected.size(); ++i) {
                check(Text{fields[i].name, fields[i].name_size} == Text{expected[i].name, expected[i].name_size});
                check(Text{fields[i].value, fields[i].value_size} == Text{expected[i].value, expected[i].value_size});
            }
            s.headers_received += s.hy2 ? 2 : 1;
            return 0;
        }

        auto acquire_pair() noexcept -> void {
            auto id = client.connection;
            check(q->state(scope, id) == NX_QUIC_ACTIVE);
            Op rates[] = {{.kind = NX_QUIC_RATE, .value = 10000000},
                          {.kind = NX_QUIC_RATE_NO_COMPENSATION, .value = 5000000}, {.kind = NX_QUIC_RATE}};
            step(client, rates);
            for (auto const& rate : rates) check(rate.accepted);
            check(q->publish(scope, id, 7) && !q->publish(scope, server.connection, 7));
            Stream unused;
            check(!q->publish(scope, id, 8) && !q->acquire(scope, 1, 8, &local, &unused));
            check(!q->acquire(scope, 2, 7, &local, &unused));
            auto other = local;
            other.port ^= 1;
            check(!q->acquire(scope, 1, 7, &other, &unused));
            check(q->acquire(scope, 1, 7, &local, &bidi) == id && bidi == 4);
            check(q->acquire(scope, 1, 7, &local, &second) == id && second == 8);
            check(q->publish(scope, id, 0) && !q->acquire(scope, 1, 7, &local, &unused));
            check(q->publish(scope, id, 7));
        }

        auto verify_export() noexcept -> void {
            std::array<Byte, 16> label{1, 0, 3};
            std::array<Byte, 32> a, b;
            auto derive = [&](Id id, std::size_t length, auto& output) {
                return q->export32(scope, id, label.data(), label.size(), password.data(), length, output.data());
            };
            check(derive(client.connection, 7, a) && derive(server.connection, 7, b) && a == b);
            check(derive(server.connection, 6, b) && a != b);
        }

        static auto check_ping(Byte const* bytes, std::size_t n, Id offset = 0) noexcept -> void {
            check(offset <= ping.size() && n <= ping.size() - offset);
            if (n) check(bytes && !std::memcmp(bytes, ping.data() + offset, n));
        }
        static auto event(void* context, std::uint32_t kind, Stream stream, Id offset,
                          Byte const* data, std::size_t n, Id code) noexcept -> int {
            auto& s = *static_cast<Quic*>(context);
            check(!s.q->close(s.scope, s.client.connection));
            if (kind == NX_QUIC_READY) {
                check(!s.echo || code);
                s.flags |= 1;
            } else if (kind == NX_QUIC_DATAGRAM && s.echo) {
                check(n == ping.size());
                check_ping(data, n);
                s.flags |= 4;
            } else if (kind == NX_QUIC_ACK && s.echo) {
                check(stream == s.bidi || stream == s.second);
                auto& ack = s.acked[stream != s.bidi];
                check(offset == ack && code <= ping.size() - offset);
                ack += code;
                if (s.acked[0] == 4 && s.acked[1] == 4) s.flags |= 64;
            } else if ((kind & NX_QUIC_DATA) && (s.target || s.echo)) {
                check_ping(data, n, offset);
                auto which = stream != s.bidi;
                check(!which || (s.echo && stream == (s.h3 ? 8 : 3)));
                check(s.client_bytes[which] == offset);
                s.client_bytes[which] += n;
                if (s.target) {
                    if (offset + n == ping.size()) s.flags |= 4;
                } else {
                    s.credit[which] += n;
                    if (kind & NX_QUIC_FIN) {
                        check(s.client_bytes[which] == ping.size());
                        s.flags |= which ? 16 : 8;
                    }
                }
            }
            return 0;
        }

        auto ready() noexcept -> void {
            if (!h3) {
                Op open[] = {{.kind = NX_QUIC_OPEN_BIDI}, {.kind = NX_QUIC_OPEN_UNI}};
                step(client, open);
                check(open[0].accepted && open[0].stream == 0 && open[1].accepted && open[1].stream == 2);
                bidi = open[0].stream;
                second = open[1].stream;
                flags |= 2;
            } else if (!headers_sent) {
                check(!q->publish(scope, client.connection, 7));
                check(q->submit_h3(scope, client.connection, request.data(), request.size()));
                check(!q->submit_h3(scope, client.connection, request.data(), request.size()));
                ++headers_sent;
            } else if (headers_received == 2) {
                if (hy2) check(q->publish(scope, client.connection, 7));
                else acquire_pair();
                flags |= 2;
            }
        }

        auto end_pair() noexcept -> void {
            verify_export();
            std::array<Byte, 1500> packet;
            Op end{.kind = NX_QUIC_SHUTDOWN, .value = 17, .packet = packet.data(), .capacity = packet.size()};
            step(client, end);
            check(end.accepted && end.produced && q->state(scope, client.connection) == NX_QUIC_CLOSING);
            check(!q->step(scope, client.connection, nullptr, 0, &client.delay));
            check(!q->acquire(scope, 1, 7, &local, &bidi));
            Op input{.kind = NX_QUIC_INPUT, .data = packet.data(), .length = end.produced};
            check(!q->step(scope, server.connection, &input, 1, &server.delay));
            check(q->state(scope, server.connection) == NX_QUIC_PEER_CLOSED);
            check(q->close(scope, server.connection) && !q->close(scope, server.connection));
            flags |= 128;
        }

        auto drive(nx_udp_packet const* packet) noexcept -> void {
            if (packet) {
                check(packet->port == port);
                Op input{.kind = NX_QUIC_INPUT, .data = nx_buffer_data(&packet->buffer), .length = packet->buffer.length};
                step(client, input);
                check(input.accepted);
            }
            if (flags == 1) ready();
            for (std::size_t i = 0; i < credit.size(); ++i) {
                if (!credit[i]) continue;
                Op consume{.kind = NX_QUIC_CONSUME, .stream = i ? (h3 ? 8 : 3) : bidi, .value = credit[i]};
                step(client, consume);
                check(consume.accepted);
                credit[i] = 0;
            }
            if (target && flags == 7) return;
            if (!target && flags == (echo ? 95u : 3u)) {
                if (server.connection) end_pair();
                return;
            }

            auto op = client.flush();
            if (target && (flags & 2) && sent < 2) {
                // A real loopback peer validates the exporter-derived login.
                if (!sent) {
                    check(q->export32(scope, client.connection, login.data() + 2, 16, password.data(),
                                      password.size(), login.data() + 18));
                    connect[7] = static_cast<Byte>(target >> 8);
                    connect[8] = static_cast<Byte>(target);
                }
                op.kind = sent ? NX_QUIC_SEND : NX_QUIC_SEND_FIN;
                op.stream = sent ? bidi : second;
                op.data = sent ? connect.data() : login.data();
                op.length = sent ? connect.size() : login.size();
            } else if (echo && (flags & 2) && sent < 3) {
                op.kind = sent == 2 ? NX_QUIC_SEND_DATAGRAM : NX_QUIC_SEND_FIN;
                op.stream = sent ? second : bidi;
                op.data = ping.data();
                op.length = ping.size();
            }
            step(client, op);
            if (op.length && op.accepted) {
                check(op.consumed == op.length);
                ++sent;
            }
            schedule(client, op.produced, done);
        }

        static auto done(void* context, Id task, Id epoch, int status,
                         nx_udp_packet const* p, std::size_t count) noexcept -> void {
            auto& s = *static_cast<Quic*>(context);
            check(epoch == 1);
            if (status == NX_TASK_STALE) return;
            s.drive(s.client.consume(task, status, p, count));
        }

        static auto server_event(void* context, std::uint32_t kind, Stream stream, Id offset,
                                 Byte const* data, std::size_t length, Id code) noexcept -> int {
            auto& s = *static_cast<Quic*>(context);
            check(!s.q->close(s.scope, s.server.connection));
            if (kind == NX_QUIC_READY) {
                check(code);
                s.received |= 1;
            } else if (kind == NX_QUIC_DATAGRAM) {
                check(length == ping.size());
                check_ping(data, length);
                s.received |= 8;
            } else if (kind & NX_QUIC_DATA) {
                check_ping(data, length, offset);
                auto which = stream != (s.h3 ? 4 : 0);
                check(!which || stream == (s.h3 ? 8 : 2));
                check(offset == s.server_bytes[which]);
                s.server_bytes[which] += length;
                if (kind & NX_QUIC_FIN) {
                    check(s.server_bytes[which] == ping.size());
                    s.received |= which ? 4 : 2;
                }
            }
            return 0;
        }

        auto accept(nx_udp_packet const& packet) noexcept -> void {
            nx_socket_address peer{.ip = packet.peer, .port = packet.port};
            auto* wire = nx_buffer_data(&packet.buffer);
            auto size = packet.buffer.length;
            int created = -1;
            auto id = q->accept(scope, generation, &local, &peer, wire, size, 3000, server_event, this, &created);
            check(id && (server.connection ? !created && id == server.connection : created));
            server.connection = id;
            if (created && h3) check(q->enable_h3(scope, id, headers));
            check(q->accept(scope, generation, &local, &peer, wire, size, 0, nullptr, nullptr, &created) == id && !created);
            peer.port ^= 1;
            check(!q->accept(scope, generation, &local, &peer, wire, size, 3000, server_event, this, &created));
            server.output.peer = packet.peer;
            server.output.port = packet.port;
            Op input{.kind = NX_QUIC_INPUT, .data = wire, .length = size};
            step(server, input);
            check(input.accepted);
        }

        auto respond(nx_udp_packet const* packet) noexcept -> void {
            if (packet) accept(*packet);
            check(server.connection);
            if (headers_received == 1 && headers_sent == 1) {
                check(q->submit_h3(scope, server.connection, response.data(), response.size()));
                ++headers_sent;
            }
            if (received == 15 && !replied) {
                Op ops[] = {{.kind = NX_QUIC_OPEN_UNI},
                            {.kind = NX_QUIC_CONSUME, .stream = h3 ? 4 : 0, .value = 4},
                            {.kind = NX_QUIC_CONSUME, .stream = h3 ? 8 : 2, .value = 4}};
                step(server, std::span(ops).subspan(h3 ? 1 : 0));
                if (!h3) check(ops[0].accepted && ops[0].stream == 3);
                check(ops[1].accepted && ops[2].accepted);
                ++replied;
            }
            auto op = server.flush();
            if (standalone && replied == 4 && packet) {
                op.kind = NX_QUIC_SHUTDOWN;
                op.value = 17;
                closing = true;
            } else if (replied && replied <= 3) {
                op.kind = replied == 3 ? NX_QUIC_SEND_DATAGRAM : NX_QUIC_SEND_FIN;
                op.stream = h3 ? (replied == 1 ? 4 : 8) : (replied == 1 ? 0 : 3);
                op.data = ping.data();
                op.length = ping.size();
            }
            step(server, op);
            if (op.length && op.accepted) {
                check(op.consumed == ping.size());
                ++replied;
            }
            if (closing) check(op.produced && op.accepted);
            schedule(server, op.produced, server_done);
        }

        static auto server_done(void* context, Id task, Id epoch, int status,
                                nx_udp_packet const* p, std::size_t count) noexcept -> void {
            auto& s = *static_cast<Quic*>(context);
            check(epoch == 1);
            if (status == NX_TASK_STALE || (s.flags & 128)) return;
            auto* packet = s.server.consume(task, status, p, count);
            if (!s.closing) s.respond(packet);
        }

        static auto expire(void* context, Id task, Id epoch, int status,
                           nx_ip_address const* addresses, std::size_t count) noexcept -> void {
            auto& s = *static_cast<Quic*>(context);
            check(task && epoch == 1 && status == NX_TASK_OK && !addresses && !count);
            auto id = s.client.connection;
            check(!s.q->step(s.scope, id, nullptr, 0, &s.client.delay));
            check(s.q->state(s.scope, id) == NX_QUIC_HANDSHAKE_TIMEOUT);
            check(s.q->close(s.scope, id) && s.q->state(s.scope, id) == NX_QUIC_UNKNOWN);
            auto peer = loopback(4443);
            auto fresh = s.q->create(s.scope, epoch, &s.local, &peer, 3000, event, &s);
            check(fresh && fresh != id && s.q->state(s.scope, fresh) == NX_QUIC_HANDSHAKING);
            s.client.connection = fresh;
            s.flags |= 1;
        }

        auto listen(Path& path, nx_socket_address& addr) noexcept -> void {
            path.socket = rt.udp->listen(scope, generation, &addr, 0, &addr.port);
            check(path.socket && addr.port && rt.udp->borrow(scope, 2048, &path.input) &&
                  rt.udp->borrow(scope, 2048, &path.output));
        }
        auto start() noexcept -> void {
            auto address = loopback(), peer = loopback(port);
            if (standalone || (echo && !port)) {
                local = loopback(standalone ? port : 0);
                listen(server, local);
                peer.port = local.port;
                server.delay = 3000;
                schedule(server, 0, server_done);
                if (standalone) return;
            }
            listen(client, address);
            if (!peer.port) {
                local = address;
                peer.port = 4443;
                client.connection = q->create(scope, generation, &address, &peer, 20, event, this);
                check(client.connection && rt.schedule(scope, generation, 50, expire, this));
                return;
            }
            port = client.output.port = peer.port;
            client.output.peer = peer.ip;
            check(!q->create(scope, generation + 1, &address, &peer, 3000, event, this));
            client.connection = q->create(scope, generation, &address, &peer, 3000, event, this);
            check(client.connection && q->state(scope, client.connection) == NX_QUIC_HANDSHAKING);
            std::array<Byte, 32> out;
            check(!q->export32(scope, client.connection, ping.data(), ping.size(), nullptr, 0, out.data()));
            check(!q->publish(scope, client.connection, 7));
            if (h3) check(q->enable_h3(scope, client.connection, headers) && !q->enable_h3(scope, client.connection, headers));
            drive(nullptr);
        }
        auto changed() noexcept -> void {
            check(generation == 2);
            for (auto* path : {&client, &server}) {
                if (!path->socket) continue;
                check(!q->step(scope, path->connection, nullptr, 0, &path->delay));
                check(!q->close(scope, path->connection) && q->state(scope, path->connection) == NX_QUIC_UNKNOWN);
            }
            flags |= 32;
        }
        auto stop() noexcept -> void {}
        auto finish() noexcept -> void {
            check(flags & 32);
            for (auto* path : {&client, &server}) {
                if (!path->socket) continue;
                check(rt.udp->release(scope, path->input.lease) && rt.udp->release(scope, path->output.lease));
            }
        }
    };
}

NX_PLUGIN_ENTRY(quic) {
    static constexpr auto descriptor = fixture::Runtime<fixture::Quic>::descriptor(
        "test-quic", NX_HOST_QUIC | NX_HOST_QUIC_SERVER);
    return &descriptor;
}
