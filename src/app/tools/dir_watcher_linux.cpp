module;
#include <sys/inotify.h>
#include <unistd.h>

module cli.dir_watcher;
import std;
import capy;
import corosio;
import platform.unique_fd;

namespace cli {
    auto DirWatcher::watch(std::span<std::string const> paths, std::stop_token stop,
                           Interval next, Check check, corosio::io_context& io) -> capy::task<> {
        platform::UniqueFd fd{::inotify_init1(IN_NONBLOCK | IN_CLOEXEC)};
        corosio::posix_stream_descriptor events(io);
        if (!fd || events.assign(fd.get())) {
            co_await fallback(stop, next, check);
            co_return;
        }
        int const native = fd.release();
        // The kernel coalesces duplicate watches for the same directory.
        bool watching = false;
        for (auto const& p : paths) {
            auto dir = std::filesystem::path(p).parent_path();
            auto wd = ::inotify_add_watch(native, dir.empty() ? "." : dir.c_str(),
                IN_CLOSE_WRITE | IN_MOVED_TO | IN_CREATE | IN_ATTRIB | IN_MODIFY | IN_DELETE | IN_MOVED_FROM);
            watching |= wd >= 0;
        }
        // Cover the gap between taking the initial snapshot and registering watches.
        if (!stop.stop_requested()) check();
        while (watching && !stop.stop_requested()) {
            auto [ec] = co_await corosio::timeout(events.wait(corosio::wait_type::read),
                                                 std::chrono::milliseconds(std::max(10LL, next())));
            if (stop.stop_requested()) co_return;
            if (ec && !capy::is_timeout(ec)) break;
            if (!ec) {
                alignas(inotify_event) std::array<char, 4096> buffer;
                while (!stop.stop_requested() && ::read(native, buffer.data(), buffer.size()) > 0) {}
            }
            if (!stop.stop_requested()) check();
        }
        events.close();
        if (!stop.stop_requested()) co_await fallback(stop, next, check);
    }
}
