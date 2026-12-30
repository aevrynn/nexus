import std;
import snell.record;
import snell.users;
import snell.replay;
import snell.packet;
import snell.async_record;
import snell.client_start;
import snell.server_start;
import snell.client_pool;
import snell.v6_profile;
import snell.v6_record;
import snell.v6_async;
import snell.v6_server;
import snell.v6_client;
import capy;
import corosio;

namespace io = ::corosio;
using namespace std::chrono_literals;

namespace {
    auto to_bytes(std::string_view s) -> snell::Bytes { return snell::Bytes(s.begin(), s.end()); }

    struct PipeHalf {
        std::deque<std::uint8_t> buf;
        capy::async_event readable;
        bool peer_closed = false, canceled = false;
    };

    struct PipeEnd {
        std::shared_ptr<PipeHalf> rx, tx;
        std::size_t max_chunk = 512;

        auto cancel() noexcept -> void { rx->canceled = true; rx->readable.set(); tx->peer_closed = true; tx->readable.set(); }
        auto close_tx() noexcept -> void { tx->peer_closed = true; tx->readable.set(); }

        auto read_some(capy::mutable_buffer out) -> capy::task<capy::results<std::size_t>> {
            for (;;) {
                if (rx->canceled) co_return capy::results<std::size_t>{std::make_error_code(std::errc::operation_canceled), 0};
                if (!rx->buf.empty()) {
                    auto const n = std::min({out.size(), max_chunk, rx->buf.size()});
                    auto* dst = static_cast<std::uint8_t*>(out.data());
                    for (std::size_t i = 0; i < n; ++i) { dst[i] = rx->buf.front(); rx->buf.pop_front(); }
                    if (rx->buf.empty() && !rx->peer_closed) rx->readable.clear();
                    co_return capy::results<std::size_t>{std::error_code{}, n};
                }
                if (rx->peer_closed) co_return capy::results<std::size_t>{std::error_code{}, 0};
                auto [ec] = co_await rx->readable.wait();
                if (ec) co_return capy::results<std::size_t>{ec, 0};
            }
        }

        auto write_some(capy::const_buffer in) -> capy::task<capy::results<std::size_t>> {
            if (rx->canceled || tx->peer_closed) co_return capy::results<std::size_t>{std::make_error_code(std::errc::broken_pipe), 0};
            auto const n = std::min(in.size(), max_chunk);
            auto const* p = static_cast<std::uint8_t const*>(in.data());
            tx->buf.insert(tx->buf.end(), p, p + n);
            tx->readable.set();
            co_return capy::results<std::size_t>{std::error_code{}, n};
        }
    };

    auto make_pipe(std::size_t chunk = 512) -> std::pair<PipeEnd, PipeEnd> {
        auto a = std::make_shared<PipeHalf>(), b = std::make_shared<PipeHalf>();
        return {PipeEnd{a, b, chunk}, PipeEnd{b, a, chunk}};
    }

    template<class F>
    auto as_unit(F&& fn) -> capy::task<capy::results<>> {
        co_await fn();
        co_return capy::results<>{};
    }

    template<class A, class B>
    auto run_pair(A&& a, B&& b) -> capy::task<> {
        (void)co_await capy::when_all(as_unit(std::forward<A>(a)), as_unit(std::forward<B>(b)));
    }

    auto test_tcp_and_reuse_mode(snell::v6::Mode mode) -> capy::task<bool> {
        auto dl = std::chrono::steady_clock::now() + 5s;
        auto const psk = to_bytes("snell-v6-e2e-psk-0123456789abcdef");
        auto const bob_key = to_bytes("bob-secret-userkey");

        auto srv_cred = snell::v6::ServerCredential::create_multi(
            psk, mode, {{"alice", to_bytes("alice-secret")}, {"bob", bob_key}});
        auto cli_cred = snell::v6::ClientCredential::create(psk, mode, bob_key);
        if (!srv_cred || !cli_cred) co_return false;

        snell::v6::ServerOwner<128> srv_owner(std::move(*srv_cred), 60s, std::make_shared<snell::ReplayCache<128>>());
        snell::v6::ClientOwner cli_owner(std::move(*cli_cred));

        // 1. Authenticated Ping/Pong (carries configured userkey).
        {
            auto [c_end, s_end] = make_pipe(64);
            bool srv_ok = false, cli_ok = false;
            auto s_task = [&]() -> capy::task<> {
                auto st = co_await srv_owner.start(s_end, dl);
                if (!st || st->request.command != 0 || srv_owner.user_name(st->user_index) != "bob") co_return;
                if (!co_await srv_owner.reply_pong(s_end, dl)) co_return;
                s_end.close_tx();
                srv_ok = true;
            };
            auto c_task = [&]() -> capy::task<> {
                if (!co_await cli_owner.ping(c_end, dl)) co_return;
                cli_ok = true;
            };
            co_await run_pair(s_task, c_task);
            if (!srv_ok || !cli_ok) co_return false;
        }

        // 2. Three sequential reused TCP streams over ONE physical connection (>20 KiB multi-chunk payload).
        {
            auto [c_end, s_end] = make_pipe(251);
            snell::Bytes big(20480);
            for (std::size_t i = 0; i < big.size(); ++i) big[i] = static_cast<std::uint8_t>((i * 29u + 11u) & 0xffu);
            std::array<snell::Bytes, 3> payloads{to_bytes("early-stream-0"), big, to_bytes("final-reused-stream-2")};
            std::array<snell::Bytes, 3> replies{to_bytes("ACK:"), snell::Bytes{}, to_bytes("REUSE:")};
            std::array<std::string, 3> hosts{"one.example", "two.example", "three.example"};

            bool srv_ok = false, cli_ok = false;
            auto s_task = [&]() -> capy::task<> {
                auto started = co_await srv_owner.start(s_end, dl);
                if (!started || started->user_index != 1 || srv_owner.user_name(started->user_index) != "bob") co_return;
                std::optional<snell::v6::RecordReader> reader(std::move(started->reader));
                std::optional<snell::v6::RecordWriter> writer;
                auto req = std::move(started->request);
                auto early = std::move(started->early);

                for (std::size_t i = 0; i < 3; ++i) {
                    if (req.command != 5 || req.host != hosts[i] || req.port != static_cast<std::uint16_t>(8000 + i))
                        co_return;
                    if (!writer) {
                        auto w = co_await srv_owner.reply_tunnel(s_end, replies[i], dl);
                        if (!w) co_return;
                        writer.emplace(std::move(*w));
                    } else if (!co_await srv_owner.reply_tunnel_reuse(s_end, *writer, replies[i], dl)) {
                        co_return;
                    }
                    snell::v6::ServerStream stream(s_end, std::move(*reader), std::move(*writer), std::move(early));
                    reader.reset();
                    writer.reset();

                    snell::Bytes received;
                    std::array<std::uint8_t, 509> buf{};
                    for (;;) {
                        auto r = co_await stream.read(buf, dl);
                        if (!r) co_return;
                        if (*r == 0) break;
                        received.insert(received.end(), buf.begin(), buf.begin() + static_cast<std::ptrdiff_t>(*r));
                    }
                    if (received != payloads[i]) co_return;
                    if (!co_await stream.send(received, dl) || !co_await stream.close_output(dl)) co_return;
                    auto resumed = stream.finish();
                    if (!resumed) co_return;
                    reader.emplace(std::move(resumed->first));
                    writer.emplace(std::move(resumed->second));
                    if (i + 1 < 3) {
                        auto next = co_await srv_owner.next_request(s_end, *reader, dl);
                        if (!next || next->user_index != 1 || srv_owner.user_name(next->user_index) != "bob") co_return;
                        req = std::move(next->request);
                        early = std::move(next->early);
                    }
                }
                srv_ok = true;
            };

            auto c_task = [&]() -> capy::task<> {
                std::optional<snell::v6::ClientReuse<PipeEnd>> reuse;
                for (std::size_t i = 0; i < 3; ++i) {
                    snell::Request req{5, hosts[i], static_cast<std::uint16_t>(8000 + i)};
                    std::unique_ptr<snell::v6::ClientStream<PipeEnd>> stream;
                    if (!reuse) {
                        auto w = co_await cli_owner.start(c_end, std::move(req), payloads[i], dl);
                        if (!w) co_return;
                        stream = std::make_unique<snell::v6::ClientStream<PipeEnd>>(c_end, cli_owner, std::move(*w));
                    } else {
                        auto r = co_await cli_owner.resume_start(c_end, std::move(*reuse), std::move(req), {}, dl);
                        reuse.reset();
                        if (!r) co_return;
                        stream = snell::v6::ClientStream<PipeEnd>::resume(c_end, cli_owner, std::move(*r));
                        if (!stream || !co_await stream->send(payloads[i], dl)) co_return;
                    }
                    if (!co_await stream->close_output(dl)) co_return;
                    if (!stream->reply_pending()) co_return;
                    std::array<std::uint8_t, 383> buf{};
                    auto first = co_await stream->read(std::span(buf).first(1), dl);
                    if (!first || *first != 1 || stream->reply_pending() || stream->finish()) co_return;
                    snell::Bytes got{buf.front()};
                    for (;;) {
                        auto r = co_await stream->read(buf, dl);
                        if (!r) co_return;
                        if (*r == 0) break;
                        got.insert(got.end(), buf.begin(), buf.begin() + static_cast<std::ptrdiff_t>(*r));
                    }
                    auto expected = replies[i];
                    expected.insert(expected.end(), payloads[i].begin(), payloads[i].end());
                    if (got != expected) co_return;
                    reuse = stream->finish();
                    if (!reuse) co_return;
                }
                reuse.reset();
                cli_ok = true;
            };
            co_await run_pair(s_task, c_task);
            if (!srv_ok || !cli_ok) co_return false;
        }

        // 3. Server error reply -> RemoteError on client.
        {
            auto [c_end, s_end] = make_pipe(64);
            bool srv_ok = false, cli_ok = false;
            auto s_task = [&]() -> capy::task<> {
                auto st = co_await srv_owner.start(s_end, dl);
                if (!st || !co_await srv_owner.reply_error(s_end, 0x06, "connection refused", dl)) co_return;
                srv_ok = true;
            };
            auto c_task = [&]() -> capy::task<> {
                auto res = co_await cli_owner.connect(c_end, snell::Request{5, "bad.example", 80}, {}, dl);
                if (res.has_value() || !std::holds_alternative<snell::RemoteError>(res.error())) co_return;
                auto const& re = std::get<snell::RemoteError>(res.error());
                if (re.code != 0x06 || re.message != "connection refused") co_return;
                cli_ok = true;
            };
            co_await run_pair(s_task, c_task);
            if (!srv_ok || !cli_ok) co_return false;
        }
        co_return true;
    }

    auto test_udp_mode(snell::v6::Mode mode) -> capy::task<bool> {
        auto dl = std::chrono::steady_clock::now() + 5s;
        auto const psk = to_bytes("snell-v6-udp-psk-9876543210");
        auto const ukey = to_bytes("udp-user");

        auto srv_cred = snell::v6::ServerCredential::create_multi(psk, mode, {{"udp", ukey}});
        auto cli_cred = snell::v6::ClientCredential::create(psk, mode, ukey);
        if (!srv_cred || !cli_cred) co_return false;

        snell::v6::ServerOwner<64> srv_owner(std::move(*srv_cred), 60s, std::make_shared<snell::ReplayCache<64>>());
        snell::v6::ClientOwner cli_owner(std::move(*cli_cred));

        auto [c_end, s_end] = make_pipe(512);
        snell::Bytes large_dgram(24000);
        for (std::size_t i = 0; i < large_dgram.size(); ++i)
            large_dgram[i] = static_cast<std::uint8_t>((i * 19u + 3u) & 0xffu);

        auto domain = to_bytes("dns.example"), query = to_bytes("query-domain"), quic = to_bytes("quic-v6");
        std::array<std::uint8_t, 4> ipv4{1,1,1,1}, reply{8,8,8,8};
        std::array<std::uint8_t, 16> ipv6{0x20,0x01,0x48,0x60,0,0,0,0,0,0,0,0,0,0,0x88,0x88};
        std::array<snell::Packet, 3> reqs{
            snell::Packet{{snell::AddressKind::domain, domain, 53}, query},
            snell::Packet{{snell::AddressKind::ipv4, ipv4, 53}, large_dgram},
            snell::Packet{{snell::AddressKind::ipv6, ipv6, 443}, quic},
        };

        bool srv_ok = false, cli_ok = false;
        auto s_task = [&]() -> capy::task<> {
            auto st = co_await srv_owner.start(s_end, dl);
            if (!st || st->request.command != 6 || !st->early.empty() || srv_owner.user_name(st->user_index) != "udp") co_return;
            auto w = co_await srv_owner.reply_tunnel(s_end, {}, dl);
            if (!w) co_return;
            snell::v6::AsyncPacket<PipeEnd> pkt(s_end, std::move(st->reader), std::move(*w), false);
            for (std::size_t i = 0; i < reqs.size(); ++i) {
                auto got = co_await pkt.receive(dl);
                if (!got || got->address.kind != reqs[i].address.kind || got->address.port != reqs[i].address.port ||
                    !std::ranges::equal(got->address.value, reqs[i].address.value) || !std::ranges::equal(got->payload, reqs[i].payload)) co_return;
                snell::Packet rep{
                    {i == 2 ? snell::AddressKind::ipv6 : snell::AddressKind::ipv4,
                     i == 2 ? reqs[2].address.value : snell::View(reply), reqs[i].address.port},
                    got->payload};
                if (!co_await pkt.send(rep, dl)) co_return;
            }
            srv_ok = true;
        };
        auto c_task = [&]() -> capy::task<> {
            auto conn = co_await cli_owner.open_udp(c_end, dl);
            if (!conn) co_return;
            snell::v6::AsyncPacket<PipeEnd> pkt(c_end, std::move(conn->reader), std::move(conn->writer), true);
            for (std::size_t i = 0; i < reqs.size(); ++i) {
                if (!co_await pkt.send(reqs[i], dl)) co_return;
                auto rep = co_await pkt.receive(dl);
                if (!rep || !std::ranges::equal(rep->payload, reqs[i].payload) || rep->address.port != reqs[i].address.port) co_return;
                if (i == 2 && rep->address.kind != snell::AddressKind::ipv6) co_return;
                if (i != 2 && (rep->address.kind != snell::AddressKind::ipv4 || !std::ranges::equal(rep->address.value, reply)))
                    co_return;
            }
            cli_ok = true;
        };
        co_await run_pair(s_task, c_task);
        co_return srv_ok && cli_ok;
    }

    auto test_pool_generation(io::io_context& ctx) -> bool {
        struct Node {
            bool stopped = false;
            auto stopping() const noexcept -> bool { return stopped; }
            auto reusable() const noexcept -> bool { return !stopped; }
            auto cancel() noexcept -> void { stopped = true; }
        };
        snell::ClientPool<Node> pool(ctx);
        auto make = [] { return std::make_shared<Node>(); };
        auto active = pool.take(make);
        auto idle = pool.take(make);
        auto old = active->hold();
        auto cached = idle->hold();
        idle.reset();
        pool.reset_network();
        if (old->stopped || !cached->stopped) return false;
        auto moved = std::move(*active);
        {
            auto draining = std::move(moved);
            if (draining.hold() != old) return false;
        }
        if (!old->stopped || !pool.drained()) return false;
        auto current = pool.take(make);
        auto next = current->hold();
        pool.reap(std::chrono::steady_clock::time_point::max());
        current.reset();
        auto reused = pool.take(make);
        return reused->hold() == next && next != old && !next->stopped;
    }

    auto test_pool_release(io::io_context& ctx) -> bool {
        struct Node {
            bool stopped = false;
            std::function<void()> on_stop;
            auto stopping() const noexcept -> bool { return stopped; }
            auto reusable() const noexcept -> bool { return false; }
            auto cancel() noexcept -> void {
                if (std::exchange(stopped, true)) std::terminate();
                if (on_stop) on_stop();
            }
        };
        using Pool = snell::ClientPool<Node>;
        Pool pool(ctx);
        auto make = [] { return std::make_shared<Node>(); };
        auto first = pool.take(make);
        auto middle = pool.take(make);
        auto last = pool.take(make);
        if (!first || !middle || !last) return false;
        std::optional<Pool::Lease> moved(std::move(*middle));
        auto node = last->hold();
        node->on_stop = [&] { last.reset(); moved.reset(); };
        pool.stop();
        if (last || moved || !node->stopped || !first->node().stopping() || pool.drained()) return false;
        std::optional<Pool::Lease> detached(std::move(*first));
        detached.reset();
        return pool.drained() && !pool.take(make);
    }

    auto test_pool_integration(io::io_context& ctx) -> capy::task<bool> {
        struct PoolNode {
            PipeEnd sock;
            std::optional<snell::v6::ClientReuse<PipeEnd>> token;
            bool stopped = false;
            explicit PoolNode(PipeEnd s) : sock(std::move(s)) {}
            [[nodiscard]] auto reusable() const noexcept -> bool { return !stopped && token.has_value(); }
            [[nodiscard]] auto stopping() const noexcept -> bool { return stopped; }
            auto cancel() noexcept -> void { stopped = true; token.reset(); sock.cancel(); }
        };

        auto dl = std::chrono::steady_clock::now() + 5s;
        auto const psk = to_bytes("snell-v6-pool-psk-1234567890");
        auto sc = snell::v6::ServerCredential::create(psk, snell::v6::Mode::default_shaped);
        auto cc = snell::v6::ClientCredential::create(psk, snell::v6::Mode::default_shaped);
        if (!sc || !cc) co_return false;
        snell::v6::ServerOwner<32> srv_owner(std::move(*sc), 60s, std::make_shared<snell::ReplayCache<32>>());
        snell::v6::ClientOwner cli_owner(std::move(*cc));

        snell::ClientPool<PoolNode> pool(ctx);
        pool.start();
        auto [c_end, s_end] = make_pipe(256);
        int created_count = 0;
        bool srv_ok = false, cli_ok = false;

        auto s_task = [&]() -> capy::task<> {
            auto st = co_await srv_owner.start(s_end, dl);
            if (!st) co_return;
            auto w = co_await srv_owner.reply_tunnel(s_end, {}, dl);
            if (!w) co_return;
            std::optional<snell::v6::RecordReader> rd(std::move(st->reader));
            std::optional<snell::v6::RecordWriter> wr(std::move(*w));
            for (int round = 0; round < 2; ++round) {
                snell::v6::ServerStream stream(s_end, std::move(*rd), std::move(*wr), round == 0 ? std::move(st->early) : snell::Bytes{});
                rd.reset(); wr.reset();
                std::array<std::uint8_t, 64> buf{};
                auto r = co_await stream.read(buf, dl);
                if (!r || *r == 0) co_return;
                auto eof = co_await stream.read(buf, dl);
                if (!eof || *eof != 0) co_return;
                if (!co_await stream.send(std::span(buf).first(*r), dl) || !co_await stream.close_output(dl)) co_return;
                auto fin = stream.finish();
                if (!fin) co_return;
                rd.emplace(std::move(fin->first)); wr.emplace(std::move(fin->second));
                if (round == 0) {
                    auto next = co_await srv_owner.next_request(s_end, *rd, dl);
                    if (!next || !co_await srv_owner.reply_tunnel_reuse(s_end, *wr, {}, dl)) co_return;
                }
            }
            srv_ok = true;
        };

        auto c_task = [&]() -> capy::task<> {
            for (int round = 0; round < 2; ++round) {
                auto lease = pool.take([&] { ++created_count; return std::make_shared<PoolNode>(c_end); });
                if (!lease) co_return;
                auto& node = lease->node();
                std::unique_ptr<snell::v6::ClientStream<PipeEnd>> stream;
                if (!node.token) {
                    auto w = co_await cli_owner.start(node.sock, snell::Request{5, "pool.test", 443}, to_bytes("r0"), dl);
                    if (!w) co_return;
                    stream = std::make_unique<snell::v6::ClientStream<PipeEnd>>(node.sock, cli_owner, std::move(*w));
                } else {
                    auto res = co_await cli_owner.resume_start(node.sock, std::move(*node.token), snell::Request{5, "pool.test", 443}, {}, dl);
                    node.token.reset();
                    if (!res) co_return;
                    stream = snell::v6::ClientStream<PipeEnd>::resume(node.sock, cli_owner, std::move(*res));
                    if (!stream || !co_await stream->send(to_bytes("r1"), dl)) co_return;
                }
                if (!co_await stream->close_output(dl)) co_return;
                std::array<std::uint8_t, 64> buf{};
                auto r = co_await stream->read(buf, dl);
                auto eof = co_await stream->read(buf, dl);
                if (!r || *r != 2 || !eof || *eof != 0) co_return;
                node.token = stream->finish();
                if (!node.token) co_return;
            }
            pool.stop();
            cli_ok = (created_count == 1);
        };
        co_await run_pair(s_task, c_task);
        co_await corosio::delay(10ms);
        co_return srv_ok && cli_ok && pool.drained();
    }

    // A-M12: Multi-user pings require valid user authentication, and ping replay tracking is isolated
    // from the main tunnel replay cache so pings cannot evict or exhaust tunnel replay capacity.
    auto test_ping_auth_and_replay_isolation() -> capy::task<bool> {
        auto dl = std::chrono::steady_clock::now() + 5s;
        auto const psk = to_bytes("snell-v6-ping-iso-psk-0123456789");
        auto const alice_key = to_bytes("alice-ping-key");
        auto const wrong_key = to_bytes("mallory-ping-key");

        auto sc = snell::v6::ServerCredential::create_multi(
            psk, snell::v6::Mode::default_shaped, {{"alice", alice_key}});
        auto cc_none = snell::v6::ClientCredential::create(psk, snell::v6::Mode::default_shaped);
        auto cc_wrong = snell::v6::ClientCredential::create(psk, snell::v6::Mode::default_shaped, wrong_key);
        auto cc_ok = snell::v6::ClientCredential::create(psk, snell::v6::Mode::default_shaped, alice_key);
        if (!sc || !cc_none || !cc_wrong || !cc_ok) co_return false;

        // Main tunnel replay capacity is tiny (4); ping replay cache is separate and dynamic.
        snell::v6::ServerOwner<4> srv_owner(std::move(*sc), 60s, std::make_shared<snell::ReplayCache<4>>());
        snell::v6::ClientOwner cli_none(std::move(*cc_none)), cli_wrong(std::move(*cc_wrong)), cli_ok(std::move(*cc_ok));

        // 1. Unauthenticated & wrong-user pings must be rejected with StartError::unauthorized.
        for (auto const* bad_cli : {&cli_none, &cli_wrong}) {
            auto [c_end, s_end] = make_pipe(64);
            std::optional<snell::StartError> err;
            auto s_task = [&]() -> capy::task<> {
                auto st = co_await srv_owner.start(s_end, dl);
                if (!st) err = st.error();
            };
            auto c_task = [&]() -> capy::task<> { (void)co_await bad_cli->ping(c_end, dl); };
            co_await run_pair(s_task, c_task);
            if (!err || *err != snell::StartError::unauthorized) co_return false;
        }

        // 2. Replayed authenticated ping rejected with StartError::replay.
        {
            std::array<std::uint8_t, snell::v6::salt_len> fixed_salt{};
            fixed_salt.fill(0x7a);
            for (int i = 0; i < 2; ++i) {
                auto [c_end, s_end] = make_pipe(64);
                bool ok_step = false;
                auto s_task = [&]() -> capy::task<> {
                    auto st = co_await srv_owner.start(s_end, dl);
                    if (i == 0) {
                        if (st && st->request.command == 0 && srv_owner.user_name(st->user_index) == "alice") {
                            (void)co_await srv_owner.reply_pong(s_end, dl);
                            ok_step = true;
                        }
                    } else {
                        ok_step = (!st && st.error() == snell::StartError::replay);
                    }
                    s_end.close_tx();
                };
                auto c_task = [&]() -> capy::task<> {
                    (void)co_await cli_ok.start_with_salt(c_end, snell::Request{0, {}, 0}, {}, fixed_salt, dl);
                    c_end.close_tx();
                };
                co_await run_pair(s_task, c_task);
                if (!ok_step) co_return false;
            }
        }

        // 3. Sending 300 distinct authenticated pings exceeds the old 256-slot cap cleanly
        // (dynamic ping replay cache) and leaves all 4 slots of the main tunnel replay cache intact!
        for (int i = 0; i < 300; ++i) {
            auto [c_end, s_end] = make_pipe(64);
            bool ok_step = false;
            auto s_task = [&]() -> capy::task<> {
                auto st = co_await srv_owner.start(s_end, dl);
                if (st && st->request.command == 0) {
                    (void)co_await srv_owner.reply_pong(s_end, dl);
                    ok_step = true;
                }
                s_end.close_tx();
            };
            auto c_task = [&]() -> capy::task<> { (void)co_await cli_ok.ping(c_end, dl); c_end.close_tx(); };
            co_await run_pair(s_task, c_task);
            if (!ok_step) co_return false;
        }
        for (int i = 0; i < 5; ++i) {
            auto [c_end, s_end] = make_pipe(64);
            bool ok_step = false;
            auto s_task = [&]() -> capy::task<> {
                auto st = co_await srv_owner.start(s_end, dl);
                if (i < 4) ok_step = (st && st->request.command == 5 && srv_owner.user_name(st->user_index) == "alice");
                else ok_step = (!st && st.error() == snell::StartError::capacity);
                s_end.close_tx();
            };
            auto c_task = [&]() -> capy::task<> {
                (void)co_await cli_ok.start(c_end, snell::Request{5, "ok.example", 443}, {}, dl);
                c_end.close_tx();
            };
            co_await run_pair(s_task, c_task);
            if (!ok_step) co_return false;
        }
        co_return true;
    }

    auto test_reply_buffer() -> bool {
        snell::Bytes record{0, 0xaa, 0xbb, 0xcc};
        auto const* payload = record.data() + 1;
        auto parsed = snell::parse_reply(std::move(record));
        if (!parsed || parsed->view().data() != payload) return false;
        std::array<std::uint8_t, 2> output{};
        if (parsed->read(output) != 2 || output[0] != 0xaa || output[1] != 0xbb) return false;
        auto moved = std::move(*parsed);
        if (moved.view().data() != payload + 2 || moved.read(output) != 1 ||
            output.front() != 0xcc || !moved.empty() || moved.read(output) != 0) return false;
        auto ack = snell::parse_reply(snell::Bytes{0});
        auto malformed = snell::parse_reply(snell::Bytes{2, 9, 1});
        if (!ack || !ack->empty() || malformed) return false;
        auto const* error = std::get_if<snell::IoError>(&malformed.error());
        return error && *error == snell::IoError::record;
    }

    auto run_all(io::io_context& ctx, bool& ok) -> capy::task<> {
        ok = false;
        if (!snell::filter_codec() || !test_reply_buffer()) co_return;
        {
            snell::Bytes payload(65535 - 9, 0x7c), wire;
            std::array<std::uint8_t, 4> ip{127,0,0,1};
            snell::Packet p{{snell::AddressKind::ipv4, ip, 53}, payload};
            if (snell::encode_packet(wire, p, true) ||
                !snell::encode_packet(wire, p, true, 65535) || wire.size() != 65535) co_return;
            auto* start = wire.data();
            auto packet = snell::parse_packet(std::move(wire), true, 65535);
            if (!packet) co_return;
            auto moved = std::move(*packet);
            if (moved.record.data() != start || moved.payload.data() != start + 9 ||
                !std::ranges::equal(moved.payload, payload)) co_return;
            payload.push_back(1);
            p.payload = payload;
            if (snell::encode_packet(wire, p, true, 65535)) co_return;
        }
        snell::RecordState state;
        std::array<std::uint8_t, 7> head{4, 0, 0, 0, 8, 0, 0};
        if (!state.read(snell::Framing::shaped, head.data()) || state.body_size() != 8 || state.resume() ||
            state.finish(7) || !state.pending() || !state.finish(8) || !state.resume() ||
            !state.ready() || state.sequence() != 1) co_return;
        if (state.read(snell::Framing::unshaped, head.data()) || state.resume() || state.ready()) co_return;
        for (auto mode : {snell::v6::Mode::default_shaped, snell::v6::Mode::unshaped, snell::v6::Mode::unsafe_raw}) {
            if (!co_await test_tcp_and_reuse_mode(mode)) co_return;
            if (!co_await test_udp_mode(mode)) co_return;
        }
        if (!test_pool_generation(ctx)) co_return;
        if (!test_pool_release(ctx)) co_return;
        if (!co_await test_pool_integration(ctx)) co_return;
        if (!co_await test_ping_auth_and_replay_isolation()) co_return;
        ok = true;
    }
}

int main() {
    auto ctx = io::make_io_context(false);
    bool ok = false, done = false;
    capy::run_async(ctx.get_executor(), [&]() noexcept { done = true; }, [&](std::exception_ptr) noexcept { done = true; })(run_all(ctx, ok));
    (void)ctx.run_for(10s);
    if (!done || !ok) return 1;
    std::println("Snell v6 TCP, reuse, pool, ping, error reply, and UDP round-trip passed across all 3 modes");
    return 0;
}
