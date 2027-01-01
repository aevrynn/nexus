module cli.dir_watcher;
import std;
import capy;
import corosio;

namespace cli {
    auto DirWatcher::watch(std::span<std::string const>, std::stop_token stop,
                           Interval next, Check check, corosio::io_context&) -> capy::task<> {
        return fallback(stop, next, check);
    }
}
