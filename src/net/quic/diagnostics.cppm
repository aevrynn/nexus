export module quic.diagnostics;
import std;

namespace quic {
    // Shared by all connection template instantiations and worker threads.
    constinit std::atomic<std::uint64_t> excessive_load_count{0};
}

export namespace quic {
    inline auto record_excessive_load() noexcept -> void {
        excessive_load_count.fetch_add(1, std::memory_order_relaxed);
    }

    [[nodiscard]] inline auto excessive_load_total() noexcept -> std::uint64_t {
        return excessive_load_count.load(std::memory_order_relaxed);
    }
}
