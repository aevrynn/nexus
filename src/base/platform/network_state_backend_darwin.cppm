export module platform.network_state:backend;
import std;

export namespace platform::network::detail {
    struct DarwinWatchSignal {
        std::atomic<bool> topology_dirty{false};
        std::atomic<bool> neighbor_dirty{false};
        void* sc_store = nullptr;
        void* sc_queue = nullptr;
        void (*cf_release)(void const*) = nullptr;
    };

    struct MonitorBackend {
        bool active = false;
        int route_fd = -1;
        std::unique_ptr<DarwinWatchSignal> signal;
    };

    auto open_darwin_route_watch() noexcept -> int;
    auto close_darwin_route_watch(int& fd) noexcept -> void;
    auto drain_darwin_route_watch(int fd, bool& saw_topology, bool& saw_neighbor) noexcept -> bool;
    auto start_darwin_sc_watch(DarwinWatchSignal& sig) noexcept -> void;
    auto stop_darwin_sc_watch(DarwinWatchSignal& sig) noexcept -> void;
}
