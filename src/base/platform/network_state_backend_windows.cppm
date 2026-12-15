export module platform.network_state:backend;
import std;

export namespace platform::network::detail {
    struct WindowsWatchSignal {
        std::atomic<bool> topology_dirty{false};
        void* iface_handle = nullptr;
        void* addr_handle = nullptr;
        void* route_handle = nullptr;
        void* wlan_dll = nullptr;
        void* wlan_client = nullptr;
        std::chrono::steady_clock::time_point last_neighbor_refresh{};
    };

    struct MonitorBackend {
        bool active = false;
        std::unique_ptr<WindowsWatchSignal> signal;
    };

    auto start_windows_watch(WindowsWatchSignal& sig) noexcept -> void;
    auto stop_windows_watch(WindowsWatchSignal& sig) noexcept -> void;
}
