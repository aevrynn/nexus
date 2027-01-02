#include "../include/nexus/protocol_multiplex.h"
#include <cerrno>
#include <cstdio>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
import std;
import crypto;
import http2.client_types;
import logging.sink;
import relay.plugin;
import relay.module_loader;
import encoding.base64;
import plugin.ssh.wire;
import plugin.ssh.keys;
import plugin.ssh.cipher;
import http.channel.client;
#include "support/ssh_rekey_mock.hpp"

namespace {
    using namespace ssh_rekey_test;
    int failures = 0;

    auto expect(bool cond, std::string_view msg) -> void {
        if (!cond) {
            std::cerr << "FAIL: " << msg << '\n';
            ++failures;
        }
    }

    auto test_ssh_peer_initiated_rekey() -> void {
        MockSshServer server;
        server.handshake();
        auto channel = server.open();
        server.upload(channel, "PING1");
        server.download(channel, "PONG1");
        require(server.read(channel) == "PONG1", "first response");
        require(server.exchange(aes256, false, false, true), "peer initiated cipher change");
        server.upload(channel, "AFTER-REKEY");
        server.download(channel, "PONG2");
        require(server.read(channel) == "PONG2", "response after cipher change");
        server.upload(channel, "POST-NEWKEYS");
        server.download(channel, "PONG3");
        require(server.read(channel) == "PONG3", "another packet after NEWKEYS");
        server.cancel(channel);
        (void)server.receive(Message::close);
    }

    auto test_ssh_local_rekey() -> void {
        MockSshServer server;
        server.handshake();
        auto channel = server.open();
        std::string sent, received;
        for (int i = 0; i < 6; ++i) {
            std::string chunk(150, static_cast<char>('A' + i));
            server.upload(channel, chunk);
            sent.append(chunk);
            if (i % 2 == 0) {
                server.tick();
                require(server.poll().length != 0, "local KEXINIT pending");
                server.upload(channel, "PAUSED", NX_WAIT);
                server.download(channel, "INFLIGHT");
                require(server.exchange(chacha), "repeated local rekey");
                require(server.read(channel) == "INFLIGHT", "preserve in-flight peer data");
            }
            server.download(channel, chunk);
            received.append(server.read(channel));
        }
        require(sent == received && received.size() == 900, "all application data survives repeated rekey");
        server.cancel(channel);
    }

    auto test_ssh_simultaneous_rx_and_security() -> void {
        {
            MockSshServer server;
            server.handshake();
            auto channel = server.open();
            server.upload(channel, std::string(180, 'S'));
            server.tick();
            require(server.poll().length != 0, "local exchange started");
            Writer request;
            server.send(request.message(Message::global_request).string("keepalive@openssh.com").byte(1));
            require(server.exchange(aes128), "simultaneous exchange");
            auto failure = server.receive(Message::failure);
            require(failure.size() == 1 && !server.poll().length, "one deferred GLOBAL_REQUEST failure");
            server.upload(channel, std::string(180, 'T'));
            server.download(channel, "SIMUL-OK");
            require(server.read(channel) == "SIMUL-OK", "simultaneous rekey completes");
            server.cancel(channel);
        }
        {
            MockSshServer server;
            server.handshake();
            auto channel = server.open();
            require(server.exchange(aes256), "start a fresh key epoch without data");
            require(server.poll().wake_ms == UINT64_MAX, "no rekey timer on unused keys");
            auto body = std::string(300, 'D');
            server.download(channel, body);
            server.tick();
            require(server.poll().length && server.exchange(chacha), "download-only rekey");
            server.download(channel, "AFTER-RX");
            require(server.read(channel) == body + "AFTER-RX", "queued bytes survive RX rekey");
            server.cancel(channel);
        }
        {
            MockSshServer server;
            server.handshake();
            auto channel = server.open();
            require(!server.exchange(chacha, false, true), "reject unpinned host key on rekey");
            server.cancel(channel);
        }
        {
            MockSshServer server;
            server.handshake();
            auto channel = server.open();
            server.tick();
            require(server.poll().length && server.timeout(), "abandon stalled rekey at its deadline");
            server.cancel(channel);
        }
    }

    auto test_ssh_channels() -> void {
        MockSshServer server(30000);
        server.handshake();
        auto first = server.open(7, 0);
        auto second = server.open(9);
        server.upload(first, "blocked", NX_WAIT);
        server.upload(second, "independent");
        std::array<Byte, 3> buffer;
        nx_multiplex_reader attached{buffer.data(), buffer.size(), 0};
        server.attach(second, &attached);
        server.download(second, "pending");
        server.attach(second, nullptr);
        require(attached.filled == buffer.size() && std::ranges::equal(buffer, ssh::bytes_of("pen")) &&
                server.read(second) == "ding", "deliver a direct prefix and queue the remainder");
        for (auto left = ssh::window_adjust - 7; left;) {
            auto size = std::min(left, ssh::max_chunk);
            std::string chunk(size, 'x');
            server.download(second, chunk);
            require(server.read(second, size) == chunk, "drain channel window");
            left -= size;
            if (left) require(!server.poll().length, "defer credit until enough bytes are consumed");
        }
        auto credit = server.receive(Message::adjust);
        Reader adjustment{Bytes(credit).subspan(1)};
        require(adjustment.u32() == second.peer && adjustment.u32() == ssh::window_adjust && adjustment.empty(),
                "direct and buffered reads return the exact window credit");
        Writer window;
        server.send(window.message(Message::adjust).u32(first.id).u32(7));
        server.upload(first, "resumed");
        server.finish(first);
        server.upload(first, "late", -1);
        server.download(first, "tail");
        Writer eof;
        server.send(eof.message(Message::eof).u32(first.id));
        require(server.read(first) == "tail" && server.read(first).empty(), "half-close preserves reads");
        (void)server.receive(Message::close);
        server.cancel(first);
        Writer close;
        server.send(close.message(Message::close).u32(first.id));
        require(!server.poll().length, "mutual close retires channel");
        auto replacement = server.open(10);
        require(first.id != replacement.id && first.id % ssh::max_channels == replacement.id % ssh::max_channels,
                "reuse storage but retire the original wire ID");
        server.download(first, "stale");
        server.download(replacement, "fresh");
        require(server.read(replacement) == "fresh", "drop stale channel fragments");
        server.tick();
        auto heartbeat = server.receive(Message::global_request);
        Reader request{Bytes(heartbeat).subspan(1)};
        require(request.text() == "keepalive@openssh.com" && request.byte() == 1, "periodic keepalive");
        server.cancel(second);
        server.cancel(replacement);
    }

    // R8 P2-1: XHTTP stream-up colliding upload/download stream IDs & tickets
    auto test_xhttp_stream_up_ticket_release() -> void {
        {
            http::channel::StreamTickets<std::int64_t> tickets;
            tickets.bind_download(0);
            tickets.bind_upload(0);
            int down_rel = 0, up_rel = 0;
            std::int64_t down_id = -1, up_id = -1;
            tickets.release_all([&](std::int64_t id) noexcept { ++down_rel; down_id = id; },
                                [&](std::int64_t id) noexcept { ++up_rel; up_id = id; });
            expect(down_rel == 1 && up_rel == 1 && down_id == 0 && up_id == 0,
                "R8 P2-1A: stream-up releases BOTH colliding HTTP/3 stream ID 0 tickets");
            tickets.release_all([&](std::int64_t) noexcept { ++down_rel; }, [&](std::int64_t) noexcept { ++up_rel; });
            expect(down_rel == 1 && up_rel == 1, "R8 P2-1A: second release_all is a no-op");
        }
        {
            http::channel::StreamTickets<http2::StreamTicket> tickets;
            http2::StreamTicket const colliding{.slot = 0, .generation = 1};
            tickets.bind_download(colliding);
            tickets.bind_upload(colliding);
            int down_rel = 0, up_rel = 0;
            tickets.release_all([&](http2::StreamTicket) noexcept { ++down_rel; },
                                [&](http2::StreamTicket) noexcept { ++up_rel; });
            expect(down_rel == 1 && up_rel == 1, "R8 P2-1B: stream-up releases BOTH colliding HTTP/2 StreamTickets");
        }
        {
            http::channel::StreamTickets<std::int64_t> tickets;
            tickets.bind_shared(0);
            int down_rel = 0, up_rel = 0;
            tickets.release_all([&](std::int64_t) noexcept { ++down_rel; }, [&](std::int64_t) noexcept { ++up_rel; });
            expect(down_rel == 1 && up_rel == 0, "R8 P2-1C: stream-one shared stream releases exactly once");
        }
        {
            http::channel::StreamTickets<std::int64_t> tickets;
            tickets.bind_download(4);
            int down_rel = 0, up_rel = 0;
            tickets.release_all([&](std::int64_t) noexcept { ++down_rel; }, [&](std::int64_t) noexcept { ++up_rel; });
            expect(down_rel == 1 && up_rel == 0, "R8 P2-1D: packet-up releases download ticket only");
        }
    }

    // R8 P2-2: Windows log rotation error path (keep==2 move cur->.1 failure preserves log + reopens)
    struct FdHandle {
        int fd = -1;
        explicit operator bool() const noexcept { return fd >= 0; }
    };

    struct FsRotateOps {
        std::filesystem::path fail_src, fail_dst;
        int fail_err = EACCES;

        static auto ok() noexcept -> int { return 0; }
        static auto invalid_arg() noexcept -> int { return EINVAL; }
        static auto is_not_found(int e) noexcept -> bool { return e == ENOENT; }
        static auto open_append(std::filesystem::path const& path, bool exclusive,
            std::uint64_t& size_out, int& err_out) noexcept -> FdHandle {
            int flags = O_WRONLY | O_APPEND | O_CREAT | O_CLOEXEC | (exclusive ? O_EXCL : 0);
            int fd = ::open(path.c_str(), flags, 0600);
            if (fd < 0) { err_out = errno; return {}; }
            struct stat st{};
            if (::fstat(fd, &st) < 0) { err_out = errno; ::close(fd); return {}; }
            size_out = static_cast<std::uint64_t>(st.st_size);
            err_out = 0;
            return FdHandle{fd};
        }
        static auto close(FdHandle h) noexcept -> void { if (h.fd >= 0) ::close(h.fd); }
        static auto remove(std::filesystem::path const& p) noexcept -> void { ::unlink(p.c_str()); }
        auto move_replace(std::filesystem::path const& src, std::filesystem::path const& dst, int& err_out) const noexcept -> bool {
            if (!fail_src.empty() && src == fail_src && dst == fail_dst) { err_out = fail_err; return false; }
            if (::rename(src.c_str(), dst.c_str()) == 0) { err_out = 0; return true; }
            err_out = errno;
            return false;
        }
    };

    auto read_all(std::filesystem::path const& p) -> std::string {
        std::ifstream in(p, std::ios::binary);
        return std::string(std::istreambuf_iterator<char>(in), {});
    }

    auto test_windows_log_rotation_safety() -> void {
        auto dir = std::filesystem::temp_directory_path() /
            ("nexus-r8-winlog-" + std::to_string(static_cast<unsigned long long>(::getpid())));
        std::error_code ec;
        std::filesystem::remove_all(dir, ec);
        std::filesystem::create_directories(dir);
        auto cur = dir / "app.log", bak1 = dir / "app.log.1", bak2 = dir / "app.log.2", tmp = dir / "app.log.rotate";
        auto write_fd = [](int fd, std::string_view s) { return ::write(fd, s.data(), s.size()) == static_cast<ssize_t>(s.size()); };

        // 1) keep == 2: moving cur -> .1 fails (locked .1); must NOT overwrite cur with empty temp!
        {
            { std::ofstream f(cur); f << "important-active-log-data\n"; }
            { std::ofstream f(bak1); f << "old-backup-1\n"; }
            std::uint64_t sz = 0; int oerr = 0;
            auto active = FsRotateOps::open_append(cur, false, sz, oerr);
            std::array<std::string, 2> names{"app.log", "app.log.1"};
            FsRotateOps ops{cur, bak1, EACCES};
            int rerr = logging::rotate_file_ops<FdHandle, int>(dir, names, "app.log.rotate", active, sz, ops);
            expect(rerr == EACCES && !std::filesystem::exists(tmp), "R8 P2-2A: returns error and deletes temp on cur -> .1 failure");
            expect(read_all(cur) == "important-active-log-data\n" && read_all(bak1) == "old-backup-1\n",
                "R8 P2-2A: preserves active log and .1 backup intact");
            expect(static_cast<bool>(active) && sz == 26 && write_fd(active.fd, "appended-after-fail\n"),
                "R8 P2-2A: reopens active log in append mode with original size");
            expect(read_all(cur) == "important-active-log-data\nappended-after-fail\n",
                "R8 P2-2A: zero bytes lost after failed rotation");
            FsRotateOps::close(active);
        }

        // 2) keep == 3: shifting .1 -> .2 fails; aborts before closing active handle
        {
            { std::ofstream f(bak2); f << "old-backup-2\n"; }
            std::uint64_t sz = 0; int oerr = 0;
            auto active = FsRotateOps::open_append(cur, false, sz, oerr);
            int const orig_fd = active.fd;
            std::array<std::string, 3> names{"app.log", "app.log.1", "app.log.2"};
            FsRotateOps ops{bak1, bak2, EACCES};
            int rerr = logging::rotate_file_ops<FdHandle, int>(dir, names, "app.log.rotate", active, sz, ops);
            expect(rerr == EACCES && active.fd == orig_fd && !std::filesystem::exists(tmp),
                "R8 P2-2B: aborts before closing active handle when shifting .1 -> .2 fails");
            FsRotateOps::close(active);
        }

        // 3) keep == 3 happy-path multi-generation rotation + empty names guard
        {
            std::filesystem::remove(bak1, ec); std::filesystem::remove(bak2, ec);
            { std::ofstream f(cur); f << "gen1\n"; }
            std::uint64_t sz = 0; int oerr = 0;
            auto active = FsRotateOps::open_append(cur, false, sz, oerr);
            std::array<std::string, 3> names{"app.log", "app.log.1", "app.log.2"};
            FsRotateOps ops{};
            expect(logging::rotate_file_ops<FdHandle, int>(dir, names, "app.log.rotate", active, sz, ops) == 0 &&
                   sz == 0 && read_all(bak1) == "gen1\n" && read_all(cur).empty(),
                "R8 P2-2C: first rotation moves cur -> .1 cleanly");
            expect(write_fd(active.fd, "gen2\n") &&
                   logging::rotate_file_ops<FdHandle, int>(dir, names, "app.log.rotate", active, sz, ops) == 0 &&
                   read_all(bak2) == "gen1\n" && read_all(bak1) == "gen2\n" && read_all(cur).empty(),
                "R8 P2-2C: second rotation shifts .1 -> .2 and cur -> .1");
            std::span<std::string const> empty_names{};
            expect(logging::rotate_file_ops<FdHandle, int>(dir, empty_names, "app.log.rotate", active, sz, ops) == EINVAL,
                "R8 P2-2D: empty names returns invalid_arg without underflow");
            FsRotateOps::close(active);
        }
        std::filesystem::remove_all(dir, ec);
    }
}

auto main() -> int {
    try {
        test_ssh_peer_initiated_rekey();
        test_ssh_local_rekey();
        test_ssh_simultaneous_rx_and_security();
        test_ssh_channels();
    } catch (std::exception const& error) {
        expect(false, error.what());
    }
    test_xhttp_stream_up_ticket_release();
    test_windows_log_rotation_safety();
    if (failures) {
        std::cerr << "ssh-rekey-xhttp-log-audit-unit FAILED (" << failures << " failures)\n";
        return 1;
    }
    std::cout << "ALL Wave 36 Round 8 Track A Core Audit regression tests PASSED (SSH rekey + XHTTP stream-up + Windows log rotation)\n";
    return 0;
}
