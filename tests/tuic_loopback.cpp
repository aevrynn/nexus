import std;
import crypto;
import tuic.wire;
import tuic.stream_output;
import tuic.application;
import tuic.early_data;
import tuic.client;
import tuic.udp_inbox;
import tuic.server;
import quic.cid_registry;
import quic.datagram_port;
import tls.fingerprint;
import tls.server_credential;
import capy;
import corosio;

namespace io = ::corosio;
using Clock = std::chrono::steady_clock;

namespace {
    auto test_datagram_ring() -> bool {
        tuic::detail::PacketQueue<3> queue;
        std::array<std::uint8_t,1> data{1};
        for (unsigned i=0;i<16;++i) {
            queue.emplace_back(data.begin(),data.end());
            queue.emplace_back(data.begin(),data.end());
            queue.pop_front();
            queue.push_front({2});
            queue.emplace_back(data.begin(),data.end());
            if (queue.size()!=3 || queue.front()[0]!=2) return false;
            queue.pop_front();
            if (queue.front()[0]!=1) return false;
            queue.pop_front();
            queue.pop_front();
        }
        std::array<std::uint8_t,2> header{5,2};
        tuic::UdpFragment fragment{header, data, 1, 0};
        queue.append_fragment(fragment);
        auto const* storage=queue.front().data();
        queue.pop_front();
        data[0]=42;
        queue.append_fragment(fragment);
        if (queue.front().data()!=storage || queue.front()!=std::vector<std::uint8_t>{5,2,42}) return false;
        queue.pop_front();
        queue.push_front({3});
        queue.clear();
        queue.push_front({4});
        return queue.size()==1 && queue.front()[0]==4;
    }
    auto test_udp_inbox() -> bool {
        tuic::detail::UdpInbox inbox;
        auto packet = [](std::uint16_t id, std::uint16_t tag, std::size_t length = 1) {
            tuic::IncomingUdpPacket p;
            p.assoc_id = id;
            p.destination.port = tag;
            p.payload.resize(length);
            return p;
        };
        if (inbox.push(packet(42, 0))) return false;
        inbox.open(42);
        for (unsigned i = 0; i < 1024; ++i) if (!inbox.push(packet(42, static_cast<std::uint16_t>(i)))) return false;
        if (inbox.push(packet(42, 0))) return false;
        inbox.open(7);
        for (unsigned i = 0; i < 512; ++i) {
            auto p = inbox.take();
            if (!p || p->destination.port != i) return false;
        }
        if (inbox.push(packet(42, 0)) || !inbox.push(packet(7, 1))) return false;
        inbox.close(42);
        if (inbox.contains(42) || inbox.peek(42) || !inbox.peek() || inbox.take()->assoc_id != 7) return false;
        for (unsigned i = 0; i < 32; ++i) if (!inbox.push(packet(7, static_cast<std::uint16_t>(i), 32768))) return false;
        if (inbox.push(packet(7, 0))) return false;
        inbox.open(65535);
        inbox.close(7);
        if (!inbox.push(packet(65535, 1, 1)) || !inbox.take(65535) || inbox.peek()) return false;
        inbox.clear();
        if (inbox.contains(65535) || inbox.take()) return false;

        // Compare indexed reads and removals against a single arrival-order FIFO.
        std::deque<std::pair<std::uint16_t, std::uint16_t>> expected;
        for (std::uint16_t i = 0; i < 256; ++i) inbox.open(i);
        std::minstd_rand random(47);
        for (std::uint16_t i = 0; i < 20000; ++i) {
            auto const id = static_cast<std::uint16_t>(random() % 256);
            if (i % 31 == 0) {
                inbox.close(id);
                std::erase_if(expected, [&](auto item) { return item.first == id; });
                inbox.open(id);
            }
            if (expected.size() < 900 && i % 5 != 0) {
                if (!inbox.push(packet(id, i))) return false;
                expected.emplace_back(id, i);
            } else {
                auto wanted = i % 3 ? std::optional{id} : std::nullopt;
                auto it = std::ranges::find_if(expected, [&](auto item) { return !wanted || item.first == id; });
                auto peek = inbox.peek(wanted);
                if (bool(peek) != (it != expected.end()) || (peek && peek->destination.port != it->second)) return false;
                auto p = inbox.take(wanted);
                if (bool(p) != (it != expected.end())) return false;
                if (p) {
                    if (p->assoc_id != it->first || p->destination.port != it->second) return false;
                    expected.erase(it);
                }
            }
        }
        for (auto [id, tag] : expected) {
            auto p = inbox.take();
            if (!p || p->assoc_id != id || p->destination.port != tag) return false;
        }
        return !inbox.peek() && !inbox.take();
    }

    struct TempDir {
        std::filesystem::path dir;
        std::string cert_file, key_file, uuid_file, pass_file, bad_pass_file;
        TempDir(std::filesystem::path d, std::string c, std::string k, std::string u, std::string p, std::string b)
            : dir(std::move(d)), cert_file(std::move(c)), key_file(std::move(k)),
              uuid_file(std::move(u)), pass_file(std::move(p)), bad_pass_file(std::move(b)) {}
        TempDir(TempDir&& o) noexcept
            : dir(std::exchange(o.dir, {})), cert_file(std::move(o.cert_file)), key_file(std::move(o.key_file)),
              uuid_file(std::move(o.uuid_file)), pass_file(std::move(o.pass_file)), bad_pass_file(std::move(o.bad_pass_file)) {}
        TempDir& operator=(TempDir&&) = delete;
        ~TempDir() { if (!dir.empty()) { std::error_code ec; std::filesystem::remove_all(dir, ec); } }
    };

    auto make_temp_files() -> std::optional<TempDir> {
        auto dir = std::filesystem::temp_directory_path() /
                   ("nexus-tuic-loopback-" + std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
        std::filesystem::create_directories(dir);
        TempDir out{dir, (dir / "cert.pem").string(), (dir / "key.pem").string(),
                    (dir / "uuid.txt").string(), (dir / "pass.txt").string(), (dir / "bad.txt").string()};
        auto cmd = std::format(
            "openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes "
            "-keyout '{}' -out '{}' -subj /CN=localhost -addext 'subjectAltName=DNS:localhost,IP:127.0.0.1' -days 1 >/dev/null 2>&1",
            out.key_file, out.cert_file);
        if (std::system(cmd.c_str()) != 0) return std::nullopt;
        std::ofstream(out.uuid_file) << "b7c2f3e8-1d44-4a5b-9e6c-0a1b2c3d4e5f\n";
        std::ofstream(out.pass_file) << "tuic-pass\n";
        std::ofstream(out.bad_pass_file) << "wrong-pass\n";
        auto priv = std::filesystem::perms::owner_read | std::filesystem::perms::owner_write;
        std::filesystem::permissions(out.uuid_file, priv, std::filesystem::perm_options::replace);
        std::filesystem::permissions(out.pass_file, priv, std::filesystem::perm_options::replace);
        std::filesystem::permissions(out.bad_pass_file, priv, std::filesystem::perm_options::replace);
        return out;
    }

    auto as_u8(std::string_view s) noexcept -> std::span<std::uint8_t const> {
        return {reinterpret_cast<std::uint8_t const*>(s.data()), s.size()};
    }

    auto read_bytes(std::string const& path) -> ::crypto::Bytes {
        std::ifstream f(path, std::ios::binary);
        return {std::istreambuf_iterator<char>(f), {}};
    }

    auto test_tuic_lazy_buffers() -> int {
        using Out = tuic::detail::StreamOutput<65536>;
        using Rx = tuic::detail::StreamRx<65536>;
        static_assert(sizeof(Out) < 512, "StreamOutput must lazily heap-allocate rather than embedding 64 KiB");
        static_assert(sizeof(Rx) < 128, "StreamRx must lazily heap-allocate rather than embedding 64 KiB");

        Out out;
        if (!out.empty() || out.pending()) return 40;
        std::vector<std::uint8_t> first(900);
        for (std::size_t i = 0; i < first.size(); ++i) first[i] = static_cast<std::uint8_t>(i * 3u + 1u);
        if (!out.append(first) || !out.pending()) return 41;
        auto v0 = out.view();
        if (v0[0].size() != 900 || !v0[1].empty()) return 42;
        auto const* retained_ptr = v0[0].data();
        if (!out.accept(900)) return 46;

        // Grow across 1K -> 4K -> 16K while first 900 bytes stay un-ACKed (must retire old ring at stable address).
        std::vector<std::uint8_t> second(5000);
        for (std::size_t i = 0; i < second.size(); ++i) second[i] = static_cast<std::uint8_t>(i * 5u + 9u);
        if (!out.append(second)) return 43;
        if (retained_ptr[0] != first[0] || retained_ptr[899] != first[899]) return 44;

        // 0-RTT rejection replays both allocations without copying the payload.
        auto const* second_ptr = out.view()[0].data();
        out.rewind_for_replay();
        auto va = out.view();
        if (va[0].data() != retained_ptr || va[1].data() != second_ptr) return 45;
        std::vector<std::uint8_t> seen(va[0].begin(), va[0].end());
        seen.insert(seen.end(), va[1].begin(), va[1].end());
        std::vector<std::uint8_t> expected(first.begin(), first.end());
        expected.insert(expected.end(), second.begin(), second.end());
        if (seen != expected) return 48;
        if (!out.accept(expected.size())) return 47;
        if (!out.acknowledge(0, 900) || !out.acknowledge(900, second.size()) || !out.empty()) return 49;

        // StreamRx wraparound + lazy growth + span linearization.
        Rx rx;
        if (!rx.empty() || rx.size() != 0) return 50;
        if (!rx.append(first) || rx.size() != 900) return 51;
        std::array<std::uint8_t, 500> pulled{};
        if (rx.pull(pulled) != 500 || rx.size() != 400) return 52;
        if (!rx.append(second) || rx.size() != 5400) return 53;
        auto sp = rx.span();
        if (sp.size() != 5400 || sp[0] != first[500] || sp[400] != second[0] || sp[5399] != second[4999]) return 54;
        rx.consume(400);
        if (rx.size() != 5000 || rx[0] != second[0]) return 55;
        rx.release_if_drained();
        if (!rx.allocated() || rx.size() != 5000) return 60;
        rx.consume(5000);
        rx.release_if_drained();
        if (rx.allocated() || !rx.append(first)) return 61;
        rx.clear();
        if (!rx.empty() || rx.size() != 0) return 56;
        tuic::detail::StreamRx<11> odd;
        odd.consume(1);
        if (!odd.append(std::span(first).first(9))) return 57;
        odd.consume(7);
        if (!odd.append(std::span(second).first(9)) || odd.size() != 11 ||
            odd[0] != first[7] || odd[4] != second[2] || odd[10] != second[8]) return 58;
        odd.consume(6);
        if (!std::ranges::equal(odd.span(), std::span(second).subspan(4, 5))) return 59;
        return 0;
    }

    struct ServerHooks {
        capy::async_event ev;
        std::deque<std::pair<quic::SessionHandle, tuic::StreamHandle>> tcp_accepts;
        std::deque<std::pair<quic::SessionHandle, tuic::IncomingUdpPacket>> udp_rx;
        std::vector<std::uint16_t> dissociations;
        bool auth_seen = false;
        void authenticated(quic::SessionHandle, std::size_t) { auth_seen = true; ev.set(); }
        void connect_stream(quic::SessionHandle owner, tuic::StreamHandle stream, tuic::TargetAddress const&) {
            tcp_accepts.emplace_back(owner, stream);
            ev.set();
        }
        void udp_packet(quic::SessionHandle owner, tuic::IncomingUdpPacket pkt) {
            udp_rx.emplace_back(owner, std::move(pkt));
            ev.set();
        }
        void udp_dissociate(quic::SessionHandle, std::uint16_t assoc) {
            dissociations.push_back(assoc);
            ev.set();
        }
        void transport_closed(quic::SessionHandle) noexcept { ev.set(); }
        bool session_drained(quic::SessionHandle) const noexcept { return true; }
        void session_destroyed(quic::SessionHandle) noexcept {}
    };
}

auto main() -> int {
    if (!test_datagram_ring()) return 91;
    if (!test_udp_inbox()) return 90;
    if (int rc = test_tuic_lazy_buffers(); rc != 0) return rc;
    auto tmp = make_temp_files();
    if (!tmp) return 1;
    auto cert = read_bytes(tmp->cert_file);
    auto key = read_bytes(tmp->key_file);
    auto cred = tls::ServerCredential::create_file_contents(cert, key);
    ::crypto::cleanse(key);
    if (!cred) return 2;

    auto uuid = tuic::parse_uuid("b7c2f3e8-1d44-4a5b-9e6c-0a1b2c3d4e5f");
    if (!uuid) return 3;
    std::array<tuic::UserCredential, 1> users{tuic::UserCredential{*uuid, "tuic-pass", "u1"}};
    tuic::ClientTransportOptions srv_opts{};
    io::io_context ctx;
    ServerHooks hooks;
    tuic::Listener<ServerHooks> listener(ctx, *cred, users, srv_opts, hooks);
    auto bound = listener.prepare(io::endpoint(io::ipv4_address::loopback(), 0));
    if (!bound) return 4;
    listener.start();

    bool stop_server = false;
    auto echo_stream = [&](quic::SessionHandle owner, tuic::StreamHandle s) -> capy::task<> {
        std::array<std::uint8_t, 512> buf{};
        for (;;) {
            auto* app = listener.app(owner);
            if (!app) co_return;
            auto n = app->read_stream(s, buf);
            if (!n) co_return;
            if (*n > 0) {
                (void)app->send_stream(s, std::span(buf).first(*n));
                listener.notify();
                continue;
            }
            if (app->stream_eof(s)) {
                (void)app->close_stream_write(s);
                listener.notify();
                co_return;
            }
            listener.changed().clear();
            auto [ec] = co_await io::timeout(listener.changed().wait(), Clock::now() + std::chrono::seconds(3));
            if (ec) co_return;
        }
    };

    auto dispatch_server = [&]() -> capy::task<> {
        while (!stop_server) {
            while (!hooks.tcp_accepts.empty()) {
                auto [owner, stream] = hooks.tcp_accepts.front();
                hooks.tcp_accepts.pop_front();
                capy::run_async(ctx.get_executor())(echo_stream(owner, stream));
            }
            while (!hooks.udp_rx.empty()) {
                auto [owner, pkt] = std::move(hooks.udp_rx.front());
                hooks.udp_rx.pop_front();
                if (auto* app = listener.app(owner)) {
                    (void)app->send_udp(pkt.assoc_id, pkt.destination, pkt.payload, false);
                    listener.notify();
                }
            }
            hooks.ev.clear();
            (void)co_await io::timeout(hooks.ev.wait(), Clock::now() + std::chrono::milliseconds(200));
        }
    };

    int result = 0;
    auto run_clients = [&]() -> capy::task<> {
        struct Shutdown { bool& s; ServerHooks& h; tuic::Listener<ServerHooks>& l;
            ~Shutdown() { s = true; h.ev.set(); l.stop(); } } shutdown{stop_server, hooks, listener};
        auto deadline = Clock::now() + std::chrono::seconds(6);

        // 1. Standard TUIC v5 + uTLS Chrome (TCP stream + QUIC Datagram UDP + dissociate)
        {
            auto prof = tuic::ClientProfile::load(
                "localhost", tmp->cert_file, tmp->uuid_file, tmp->pass_file, 0x001d, false,
                tuic::ClientTransportOptions{.cc = tuic::CongestionControl::bbr, .udp_over_stream = false},
                tls::Fingerprint::chrome);
            if (!prof) { result = 10; co_return; }
            tuic::Client<> client(ctx, **prof);
            if (!client.start(*bound)) { result = 11; co_return; }
            auto ops = [&]() -> capy::task<capy::results<>> {
                struct Fin { tuic::Client<>& c; ~Fin() { c.finish(); } } fin{client};
                if (!co_await client.ready(deadline)) { result = 12; co_return capy::results<>{}; }

                tuic::TargetAddress tgt{tuic::AddressType::domain, "echo.local", {}, 9000};
                auto ch = client.open_channel(tgt);
                if (!ch) { result = 13; co_return capy::results<>{}; }
                std::string_view tcp_msg = "hello-tuic-tcp";
                if (!co_await (*ch)->send(as_u8(tcp_msg))) { result = 14; co_return capy::results<>{}; }
                if (!co_await (*ch)->close_output()) { result = 15; co_return capy::results<>{}; }
                std::string tcp_rx;
                std::array<std::uint8_t, 64> tmp_buf{};
                for (;;) {
                    auto r = co_await (*ch)->read(tmp_buf);
                    if (!r) { result = 16; co_return capy::results<>{}; }
                    if (*r == 0) break;
                    tcp_rx.append(reinterpret_cast<char const*>(tmp_buf.data()), *r);
                }
                if (tcp_rx != tcp_msg) { result = 17; co_return capy::results<>{}; }

                // Exercise O(1) stream_user_data dispatch and slot reclamation across 8 concurrent + 4 reused streams.
                for (int wave = 0; wave < 2; ++wave) {
                    int const count = wave == 0 ? 8 : 4;
                    std::vector<std::shared_ptr<tuic::Client<>::Channel>> chans;
                    for (int i = 0; i < count; ++i) {
                        auto c = client.open_channel(tgt);
                        if (!c) { result = 26; co_return capy::results<>{}; }
                        chans.push_back(std::move(*c));
                    }
                    for (int i = 0; i < count; ++i) {
                        std::string payload = std::format("tuic-o1-w{}-s{}-{}", wave, i, std::string(64, static_cast<char>('a' + i)));
                        if (!co_await chans[i]->send(as_u8(payload)) || !co_await chans[i]->close_output()) {
                            result = 27; co_return capy::results<>{};
                        }
                    }
                    for (int i = 0; i < count; ++i) {
                        std::string expected = std::format("tuic-o1-w{}-s{}-{}", wave, i, std::string(64, static_cast<char>('a' + i)));
                        std::string got;
                        std::array<std::uint8_t, 128> rbuf{};
                        for (;;) {
                            auto r = co_await chans[i]->read(rbuf);
                            if (!r) { result = 28; co_return capy::results<>{}; }
                            if (*r == 0) break;
                            got.append(reinterpret_cast<char const*>(rbuf.data()), *r);
                        }
                        if (got != expected) { result = 29; co_return capy::results<>{}; }
                    }
                }

                std::string_view udp_msg = "hello-tuic-udp";
                if (!client.send_udp(7, tgt, as_u8(udp_msg))) { result = 18; co_return capy::results<>{}; }
                auto pkt = co_await client.wait_udp(deadline);
                if (!pkt || pkt->assoc_id != 7 ||
                    std::string_view(reinterpret_cast<char const*>(pkt->payload.data()), pkt->payload.size()) != udp_msg) {
                    result = 19; co_return capy::results<>{};
                }
                if (!client.dissociate(7)) { result = 20; co_return capy::results<>{}; }
                co_return capy::results<>{};
            };
            (void)co_await capy::when_all(client.run(), ops());
            if (result) co_return;
        }

        // 2. UDP-over-stream mode + uTLS Safari
        {
            auto prof = tuic::ClientProfile::load(
                "localhost", tmp->cert_file, tmp->uuid_file, tmp->pass_file, 0x001d, false,
                tuic::ClientTransportOptions{.udp_over_stream = true}, tls::Fingerprint::safari);
            if (!prof) { result = 21; co_return; }
            tuic::Client<> client(ctx, **prof);
            if (!client.start(*bound)) { result = 22; co_return; }
            auto ops = [&]() -> capy::task<capy::results<>> {
                struct Fin { tuic::Client<>& c; ~Fin() { c.finish(); } } fin{client};
                if (!co_await client.ready(deadline)) { result = 23; co_return capy::results<>{}; }
                tuic::TargetAddress tgt{tuic::AddressType::domain, "echo.local", {}, 9001};
                for (int round = 0; round < 70; ++round) {
                    std::string uos_msg = "hello-tuic-uos-" + std::to_string(round);
                    if (!client.send_udp(9, tgt, as_u8(uos_msg))) { result = 24; co_return capy::results<>{}; }
                    auto pkt = co_await client.wait_udp(deadline);
                    if (!pkt || pkt->assoc_id != 9 ||
                        std::string_view(reinterpret_cast<char const*>(pkt->payload.data()), pkt->payload.size()) != uos_msg) {
                        result = 25; co_return capy::results<>{};
                    }
                }
                co_return capy::results<>{};
            };
            (void)co_await capy::when_all(client.run(), ops());
            if (result) co_return;
        }

        // 3. Cold-connection multi-stream burst (> kTuicPreAuthMaxStreamsBidi = 4) using open_channel_wait.
        {
            auto prof = tuic::ClientProfile::load(
                "localhost", tmp->cert_file, tmp->uuid_file, tmp->pass_file, 0x001d, false,
                tuic::ClientTransportOptions{.cc = tuic::CongestionControl::bbr, .udp_over_stream = false},
                tls::Fingerprint::native);
            if (!prof) { result = 31; co_return; }
            tuic::Client<> client(ctx, **prof);
            if (!client.start(*bound)) { result = 32; co_return; }
            auto ops = [&]() -> capy::task<capy::results<>> {
                struct Fin { tuic::Client<>& c; ~Fin() { c.finish(); } } fin{client};
                if (!co_await client.ready(deadline)) { result = 33; co_return capy::results<>{}; }
                tuic::TargetAddress tgt{tuic::AddressType::domain, "echo.local", {}, 9002};
                constexpr int kBurst = 12;
                std::vector<std::unique_ptr<tuic::Client<>::Channel>> chans;
                chans.reserve(kBurst);
                for (int i = 0; i < kBurst; ++i) {
                    auto c = co_await client.open_channel_wait(tgt, deadline);
                    if (!c) { result = 34; co_return capy::results<>{}; }
                    chans.push_back(std::move(*c));
                }
                for (int i = 0; i < kBurst; ++i) {
                    std::string payload = std::format("tuic-cold-burst-stream-{}", i);
                    if (!co_await chans[i]->send(as_u8(payload)) || !co_await chans[i]->close_output()) {
                        result = 35; co_return capy::results<>{};
                    }
                }
                for (int i = 0; i < kBurst; ++i) {
                    std::string expected = std::format("tuic-cold-burst-stream-{}", i);
                    std::string got;
                    std::array<std::uint8_t, 64> rbuf{};
                    for (;;) {
                        auto r = co_await chans[i]->read(rbuf);
                        if (!r) { result = 36; co_return capy::results<>{}; }
                        if (*r == 0) break;
                        got.append(reinterpret_cast<char const*>(rbuf.data()), *r);
                    }
                    if (got != expected) { result = 37; co_return capy::results<>{}; }
                }
                co_return capy::results<>{};
            };
            (void)co_await capy::when_all(client.run(), ops());
            if (result) co_return;
        }

        stop_server = true;
        hooks.ev.set();
        listener.stop();
    };

    capy::run_async(ctx.get_executor())(listener.run());
    capy::run_async(ctx.get_executor())(dispatch_server());
    capy::run_async(ctx.get_executor())(run_clients());
    ctx.run_for(std::chrono::seconds(8));
    stop_server = true;
    hooks.ev.set();
    listener.stop();
    ctx.restart();
    ctx.run_for(std::chrono::milliseconds(200));
    if (result != 0) return result;
    if (!hooks.auth_seen) return 30;
    std::println("TUIC v5 loopback (uTLS Chrome/Safari, BBR TCP echo, QUIC Datagram UDP, UDP-over-stream, dissociate) passed");
}
