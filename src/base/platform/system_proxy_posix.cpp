module;
#include <cerrno>
#include <fcntl.h>
#include <spawn.h>
#include <sys/wait.h>
#include <unistd.h>
extern char** environ;

module platform.system_proxy;
import std;

namespace platform::system_proxy_detail {
    namespace {
        auto trim_val(std::string& s, bool strip_quotes) -> void {
            while (!s.empty() && (s.back() == '\n' || s.back() == '\r' || s.back() == ' ')) s.pop_back();
            if (strip_quotes && s.size() >= 2 && s.front() == '\'' && s.back() == '\'')
                s = s.substr(1, s.size() - 2);
        }
    }

    auto run_proxy_cmd_capture(char const* program, char const* const argv[],
        std::string* out, bool strip_quotes) -> bool {
        int pipefd[2]{-1, -1};
        if (out) {
            if (::pipe(pipefd) != 0) return false;
            (void)::fcntl(pipefd[0], F_SETFD, FD_CLOEXEC);
            (void)::fcntl(pipefd[1], F_SETFD, FD_CLOEXEC);
        }
        posix_spawn_file_actions_t actions;
        if (::posix_spawn_file_actions_init(&actions) != 0) {
            if (out) { ::close(pipefd[0]); ::close(pipefd[1]); }
            return false;
        }
        bool ok = ::posix_spawn_file_actions_addopen(&actions, STDERR_FILENO, "/dev/null", O_WRONLY, 0) == 0;
        ok = ok && (out
            ? ((pipefd[0] == STDOUT_FILENO || ::posix_spawn_file_actions_addclose(&actions, pipefd[0]) == 0) &&
               (pipefd[1] == STDOUT_FILENO || ::posix_spawn_file_actions_adddup2(&actions, pipefd[1], STDOUT_FILENO) == 0) &&
               (pipefd[1] == STDOUT_FILENO || ::posix_spawn_file_actions_addclose(&actions, pipefd[1]) == 0))
            : ::posix_spawn_file_actions_addopen(&actions, STDOUT_FILENO, "/dev/null", O_WRONLY, 0) == 0);
        pid_t pid = -1;
        int rc = ok ? ::posix_spawnp(&pid, program, &actions, nullptr, const_cast<char* const*>(argv), environ) : -1;
        (void)::posix_spawn_file_actions_destroy(&actions);
        if (rc != 0) {
            if (out) { ::close(pipefd[0]); ::close(pipefd[1]); }
            return false;
        }
        if (out) {
            ::close(pipefd[1]);
            out->clear();
            char buf[256];
            for (;;) {
                auto n = ::read(pipefd[0], buf, sizeof(buf));
                if (n < 0 && errno == EINTR) continue;
                if (n <= 0) break;
                out->append(buf, static_cast<std::size_t>(n));
            }
            ::close(pipefd[0]);
            trim_val(*out, strip_quotes);
        }
        int status = 0;
        while (::waitpid(pid, &status, 0) < 0) {
            if (errno != EINTR) return false;
        }
        return WIFEXITED(status) && WEXITSTATUS(status) == 0;
    }
}
