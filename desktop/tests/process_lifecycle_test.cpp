#include <cstdio>
#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#else
#include <cerrno>
#include <csignal>
#include <cstdlib>
#include <fcntl.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>
#endif

import std;
import desktop.core_supervisor;
import desktop.os;
#ifndef _WIN32
import desktop.tun_helper_socket;
#endif

namespace {
    auto expect(bool cond, std::string_view message) -> void {
        if (!cond) throw std::runtime_error(std::string(message));
    }

    auto test_capture(std::string const& self) -> void {
        using namespace std::chrono_literals;
        auto truncated = desktop::os::run_capture_bounded({self, "--large"}, 4, 5s, "timeout");
        expect(truncated.launched && truncated.output == "1234" && truncated.exit_code == 7,
               "capture must drain beyond the stdout cap and preserve exit status");

        auto combined = desktop::os::run_capture_bounded({self, "--both"}, 64, 5s, "timeout",
            desktop::os::CaptureOutput::combined);
        expect(combined.launched && combined.exit_code == 11 && combined.output == "stdoutstderr",
               "configuration checks must retain combined output");
        auto separate = desktop::os::run_capture_bounded({self, "--both"}, 64, 5s, "timeout");
        expect(separate.launched && separate.exit_code == 11 && separate.output == "stdout",
               "workspace JSON must exclude stderr");

        for (auto mode : {"--close-stdout", "--hold-stdout"}) {
            auto before = std::chrono::steady_clock::now();
            auto result = desktop::os::run_capture_bounded({self, mode}, 16, 150ms, "capture timeout");
            auto elapsed = std::chrono::steady_clock::now() - before;
            expect(!result.launched && result.output == "capture timeout" && elapsed >= 130ms && elapsed < 5s,
                   "the deadline covers both an outstanding read and exit after EOF");
        }
    }

#ifndef _WIN32
#ifdef __linux__
    auto test_clipboard_tools(std::filesystem::path const& self) -> void {
        auto dir = std::filesystem::temp_directory_path() / std::format("nexus-clipboard-{}", ::getpid());
        expect(std::filesystem::create_directory(dir), "create clipboard fixture");
        std::filesystem::create_symlink(self, dir / "wl-paste");
        std::filesystem::create_symlink(self, dir / "wl-copy");
        ::setenv("PATH", dir.c_str(), 1);
        ::setenv("WAYLAND_DISPLAY", "fixture", 1);
        ::unsetenv("DISPLAY");
        desktop::os::ignore_sigpipe();
        expect(desktop::os::read_text_from_clipboard() == "fixture", "read from PATH-resolved clipboard tool");
        ::setenv("NEXUS_TEST_OVERSIZE", "1", 1);
        expect(desktop::os::read_text_from_clipboard().empty(), "reject partial oversized clipboard input");
        expect(desktop::os::copy_text_to_clipboard(std::string(256 * 1024, 'x')), "drain clipboard writes");
        std::filesystem::remove_all(dir);
    }
#endif

    auto test_helper_socket() -> void {
        using namespace std::chrono_literals;
        using namespace desktop::helper_socket;
        int fds[2]{};
        expect(::socketpair(AF_UNIX, SOCK_STREAM, 0, fds) == 0, "helper socket pair");
        for (auto fd : fds) {
            expect(prepare(fd), "prepare helper socket");
            expect((::fcntl(fd, F_GETFL) & O_NONBLOCK) != 0 && (::fcntl(fd, F_GETFD) & FD_CLOEXEC) != 0,
                   "helper socket stays nonblocking and private");
        }
        auto deadline = std::chrono::steady_clock::now() + 5s;
        expect(finish_connect(fds[0], deadline), "connected socket");
        std::string chunk(256, 'x');
        expect(send_all(fds[0], chunk, deadline) && send_all(fds[0], "\r\n", deadline), "split helper frame");
        expect(read_line(fds[1], 256, deadline) == chunk, "accept exactly the payload limit plus CRLF");
        expect(send_all(fds[1], chunk + "x\n", deadline) && !read_line(fds[0], 256, deadline), "reject oversized frame");
        expect(send_all(fds[1], "OK PONG\n", deadline) && read_line(fds[0], 1024, deadline) == "OK PONG",
               "parse a framed reply");
        expect(send_all(fds[0], "STAR", deadline), "partial helper request");
        auto expired = std::chrono::steady_clock::now() + 10ms;
        expect(!read_line(fds[1], 256, expired), "partial input must not become a request after a timeout");
        expect(!send_all(fds[1], "late", expired), "a reply uses the same deadline as its request");
        ::close(fds[1]);
        expect(!read_line(fds[0], 256, deadline) && !send_all(fds[0], "test", deadline),
               "peer shutdown is reported without SIGPIPE");
        ::close(fds[0]);
    }

    auto test_supervisor(std::filesystem::path const& executable) -> void {
        auto dir = std::filesystem::temp_directory_path() / std::format("nexus-supervisor-{}", ::getpid());
        expect(std::filesystem::create_directory(dir), "unique supervisor fixture");
        auto config = dir / "config.kdl";
        std::ofstream(config) << "fail";
        desktop::CoreSupervisor supervisor(executable);
        expect(!supervisor.start(config) && supervisor.last_error().contains("startup-error"),
               "early exit must be reaped and reported");
        std::ofstream(config) << "run";
        expect(supervisor.start(config) && supervisor.running(), "core survives startup check");
        supervisor.stop();
        expect(!supervisor.running(), "core stopped");
        expect(std::filesystem::exists(dir / "clean-stop"), "supervisor must wait for SIGTERM cleanup");
        int status = 0;
        expect(::waitpid(-1, &status, WNOHANG) == -1 && errno == ECHILD, "no live or zombie child remains");
        std::filesystem::remove_all(dir);
    }
#endif
}

auto main(int argc, char** argv) -> int {
    try {
#ifdef __linux__
        if (std::string_view(argv[0]) == "wl-paste") {
            if (std::getenv("NEXUS_TEST_OVERSIZE")) std::cout << std::string(2 * 1024 * 1024 + 1, 'x');
            else std::cout << "fixture";
            return 0;
        }
        if (std::string_view(argv[0]) == "wl-copy") {
            std::string payload;
            std::getline(std::cin, payload);
            return payload == std::string(256 * 1024, 'x') ? 0 : 1;
        }
#endif
        // The fixture is its own child and does not need a shell or executable temp directory.
        if (argc == 2) {
            std::string_view mode(argv[1]);
            if (mode == "--large") {
                std::cout << "12345678" << std::string(256 * 1024, 'x') << std::flush;
                return 7;
            }
            if (mode == "--both") {
                std::cout << "stdout" << std::flush;
                std::cerr << "stderr";
                return 11;
            }
            if (mode == "--close-stdout" || mode == "--hold-stdout") {
                if (mode == "--close-stdout") std::fclose(stdout);
#ifdef _WIN32
                ::WaitForSingleObject(::GetCurrentProcess(), INFINITE);
#else
                for (;;) ::pause();
#endif
                return 1;
            }
        }
        auto executable = std::filesystem::absolute(argv[0]);
#ifndef _WIN32
        if (argc == 6 && std::string_view(argv[1]) == "-D" && std::string_view(argv[3]) == "run" &&
            std::string_view(argv[4]) == "--config") {
            std::string mode;
            std::ifstream(argv[5]) >> mode;
            if (mode != "run") {
                std::println(std::cerr, "startup-error");
                return 9;
            }
            sigset_t signals;
            ::sigemptyset(&signals);
            ::sigaddset(&signals, SIGTERM);
            if (::sigprocmask(SIG_BLOCK, &signals, nullptr) != 0) return 10;
            int sig = 0;
            if (::sigwait(&signals, &sig) != 0 || sig != SIGTERM) return 11;
            std::ofstream(std::filesystem::path(argv[2]) / "clean-stop") << "done";
            return 0;
        }
#endif
        test_capture(desktop::os::path_to_utf8(executable));
#ifndef _WIN32
        test_helper_socket();
        test_supervisor(executable);
#endif
#ifdef __linux__
        test_clipboard_tools(executable);
#endif
        std::println("nexus-desktop-process-tests: ALL PASSED");
        return 0;
    } catch (std::exception const& e) {
        std::println(std::cerr, "FAIL: {}", e.what());
        return 1;
    }
}
