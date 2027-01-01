#include "../include/nexus/protocol_quic_profile.h"
#include <cstring>
import std;
import quic.stream_output;
import quic.native_memory;
import relay.quic_application_buffer;
import plugin.tuic.profile;
import plugin.tuic.wire;
import tls.schedule;
import config;
import relay;
import relay.quic_application_profile;
import relay.quic_application_gateway;
import relay.quic_application_routes;
import relay.quic_application_stream;
import relay.quic_application_client;
import relay.quic_application_channel;
import relay.quic_application_host;
import crypto;
import quic.cid_registry;
import quic.datagram_port;
import tls.fingerprint;
import tls.server_credential;
import capy;
import corosio;

#include "support/quic_application_fixture.hpp"
namespace io = ::corosio;
using Clock = std::chrono::steady_clock;

#include "support/quic_echo.hpp"
#include "support/tuic_port.hpp"
#include "support/tuic_buffers.hpp"

namespace {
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

}

auto main() -> int {
    if (!test_datagram_ring()) return 91;
    if (int rc = test_tuic_lazy_buffers(); rc != 0) return rc;
    auto tmp = make_temp_files();
    if (!tmp) return 1;
    auto cert = read_bytes(tmp->cert_file);
    auto key = read_bytes(tmp->key_file);
    auto cred = tls::ServerCredential::create_file_contents(cert, key);
    ::crypto::cleanse(key);
    if (!cred) return 2;

    if (!test_late_udp_replies(tmp->uuid_file,tmp->pass_file)) return 92;
    io::io_context ctx;
    qt::Echo echo(ctx);
    relay::Server parent;
    auto server = qt::server_profile(*cred,tmp->uuid_file,tmp->pass_file);
    qt::Signals events(*server->binding);
    qa::Host listener(parent,*server);
    auto bound = listener.start({io::ipv4_address::loopback(),0},1);
    if (!bound) return 4;
    io::endpoint peer{io::ipv4_address::loopback(),*bound};

    int result = 0;
    bool complete{};
    auto run_clients = [&]() -> capy::task<> {
        qt::Echo::Stop stop{echo};
        auto deadline = Clock::now() + std::chrono::seconds(15);

        // 1. Standard TUIC v5 + uTLS Chrome (TCP stream + QUIC Datagram UDP + dissociate)
        {
            auto prof = qt::client_profile(tmp->cert_file,tmp->uuid_file,tmp->pass_file,tls::Fingerprint::chrome, R"(congestion-control "bbr")");
            if (!prof) { result = 10; co_return; }
            InboxProbe inbox(**prof);
            qa::Client client(ctx, **prof);
            if (!qt::start(client,peer)) { result = 11; co_return; }
            auto ops = [&]() -> capy::task<capy::results<>> {
                qt::Finish fin{client};
                if (!co_await client.ready(deadline)) { result = 12; co_return capy::results<>{}; }

                auto tgt = echo.tcp_peer;
                auto ch = qt::tcp(client,tgt);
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
                    std::vector<std::shared_ptr<qa::Client::Channel>> chans;
                    for (int i = 0; i < count; ++i) {
                        auto c = qt::tcp(client,tgt);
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

                if (!inbox.test(client)) { result = 90; co_return capy::results<>{}; }
                auto flow = qt::udp(client);
                std::string_view udp_msg = "hello-tuic-udp";
                if (!flow || !co_await qt::send(client,*flow,echo.udp_peer,as_u8(udp_msg),deadline)) {
                    result = 18; co_return capy::results<>{};
                }
                auto pkt = co_await qt::receive(client,*flow,deadline);
                if (!pkt || !std::ranges::equal(pkt->bytes,as_u8(udp_msg))) { result = 19; co_return capy::results<>{}; }
                client.close_udp(*flow);
                if (client.active(*flow) || qt::try_send(client,*flow,echo.udp_peer,as_u8(udp_msg)) != NX_QUIC_ERROR) {
                    result = 20; co_return capy::results<>{};
                }
                auto one = qt::udp(client), two = qt::udp(client);
                if (!one || !two || one->id == two->id || one->id == flow->id) { result = 38; co_return capy::results<>{}; }
                for (auto id : {*one,*two})
                    if (!co_await qt::send(client,id,echo.udp_peer,as_u8(udp_msg),deadline)) {
                        result = 39; co_return capy::results<>{};
                    }
                for (auto id : {*two,*one}) {
                    auto reply = co_await qt::receive(client,id,deadline);
                    if (!reply || !std::ranges::equal(reply->bytes,as_u8(udp_msg))) {
                        result = 40; co_return capy::results<>{};
                    }
                }
                co_return capy::results<>{};
            };
            (void)co_await capy::when_all(client.run(), ops());
            if (result) co_return;
        }

        // 2. UDP-over-stream mode + uTLS Safari
        {
            auto prof = qt::client_profile(tmp->cert_file,tmp->uuid_file,tmp->pass_file,tls::Fingerprint::safari, "udp-over-stream #true");
            if (!prof) { result = 21; co_return; }
            qa::Client client(ctx, **prof);
            if (!qt::start(client,peer)) { result = 22; co_return; }
            auto ops = [&]() -> capy::task<capy::results<>> {
                qt::Finish fin{client};
                if (!co_await client.ready(deadline)) { result = 23; co_return capy::results<>{}; }
                auto tgt = echo.udp_peer;
                auto flow = qt::udp(client);
                if (!flow) { result = 23; co_return capy::results<>{}; }
                for (int round = 0; round < 70; ++round) {
                    std::string uos_msg = "hello-tuic-uos-" + std::to_string(round);
                    if (!co_await qt::send(client,*flow,tgt,as_u8(uos_msg),deadline)) { result = 24; co_return capy::results<>{}; }
                    auto pkt = co_await qt::receive(client,*flow,deadline);
                    if (!pkt || !tuic_test::same(pkt->peer,tgt) ||
                        std::string_view(reinterpret_cast<char const*>(pkt->bytes.data()), pkt->bytes.size()) != uos_msg) {
                        result = 25; co_return capy::results<>{};
                    }
                }
                constexpr std::size_t header = 10 + 7;
                std::array<std::size_t, 6> sizes{0, 1201, 8192 - header, 8193 - header, 32768, 65507};
                for (auto size : sizes) {
                    std::vector<std::uint8_t> payload(size);
                    std::iota(payload.begin(), payload.end(), std::uint8_t{0});
                    if (!co_await qt::send(client,*flow,tgt,payload,deadline)) { result = 62; co_return capy::results<>{}; }
                    auto pkt = co_await qt::receive(client,*flow,deadline);
                    if (!pkt || !tuic_test::same(pkt->peer,tgt) || pkt->bytes != payload) {
                        result = 63; co_return capy::results<>{};
                    }
                }
                co_return capy::results<>{};
            };
            (void)co_await capy::when_all(client.run(), ops());
            if (result) co_return;
        }

        // Open twelve parallel streams while waiting for post-authentication credit.
        {
            auto prof = qt::client_profile(tmp->cert_file,tmp->uuid_file,tmp->pass_file,tls::Fingerprint::native, R"(congestion-control "bbr")");
            if (!prof) { result = 31; co_return; }
            qa::Client client(ctx, **prof);
            if (!qt::start(client,peer)) { result = 32; co_return; }
            auto ops = [&]() -> capy::task<capy::results<>> {
                qt::Finish fin{client};
                if (!co_await client.ready(deadline)) { result = 33; co_return capy::results<>{}; }
                auto tgt = echo.tcp_peer;
                constexpr int kBurst = 12;
                std::vector<std::unique_ptr<qa::Client::Channel>> chans;
                chans.reserve(kBurst);
                for (int i = 0; i < kBurst; ++i) {
                    auto c = co_await qt::open_when_writable(client,tgt,deadline);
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

        complete = true;
    };
    capy::run_async(ctx.get_executor())(run_clients());
    ctx.run_for(std::chrono::seconds(20));
    listener.stop();
    if (result != 0) return result;
    if (!complete || events.authenticated != 3 || !listener.healthy()) return 30;
    std::println("TUIC v5 loopback (uTLS Chrome/Safari, BBR TCP echo, QUIC Datagram UDP, UDP-over-stream, dissociate) passed");
}
