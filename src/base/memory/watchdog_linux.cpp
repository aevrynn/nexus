module;
#include <unistd.h>

module memory.watchdog;
import std;

namespace memory {
    namespace {
        auto trim_crlf(std::string_view sv) noexcept -> std::string_view {
            while (!sv.empty() && (sv.back() == '\r' || sv.back() == '\n')) sv.remove_suffix(1);
            return sv;
        }

        auto read_text_small(char const* path, std::size_t max_bytes = 4096) noexcept -> std::optional<std::string> {
            std::FILE* fp = std::fopen(path, "r");
            if (!fp) return std::nullopt;
            std::string out;
            try {
                char buf[512];
                while (out.size() < max_bytes) {
                    auto want = std::min(sizeof(buf), max_bytes - out.size());
                    auto got = std::fread(buf, 1, want, fp);
                    if (got == 0) break;
                    out.append(buf, got);
                }
            } catch (...) {
                std::fclose(fp);
                return std::nullopt;
            }
            std::fclose(fp);
            return out;
        }

        auto read_u64_file(std::string const& path) noexcept -> std::optional<std::uint64_t> {
            std::FILE* fp = std::fopen(path.c_str(), "r");
            if (!fp) return std::nullopt;
            char buf[64]{};
            auto got = std::fread(buf, 1, sizeof(buf) - 1, fp);
            std::fclose(fp);
            if (got == 0) return std::nullopt;
            auto sv = trim_crlf(std::string_view(buf, got));
            if (sv.empty() || sv == "max") return std::nullopt;
            std::uint64_t value = 0;
            auto [ptr, ec] = std::from_chars(sv.data(), sv.data() + sv.size(), value);
            if (ec != std::errc{} || ptr != sv.data() + sv.size()) return std::nullopt;
            return value;
        }
    }

    auto sample_process_rss_bytes() noexcept -> std::uint64_t {
        std::uint64_t rss_bytes = 0;
        if (std::FILE* fp = std::fopen("/proc/self/statm", "r")) {
            unsigned long total = 0, resident = 0;
            if (std::fscanf(fp, "%lu %lu", &total, &resident) == 2) {
                long ps = ::sysconf(_SC_PAGESIZE);
                if (ps > 0) rss_bytes = static_cast<std::uint64_t>(resident) * static_cast<std::uint64_t>(ps);
            }
            std::fclose(fp);
        }
        return rss_bytes;
    }

    auto sample_memory_usage() noexcept -> MemorySample {
        MemorySample sample{};
        sample.process_rss_bytes = sample_process_rss_bytes();
        if (auto content = read_text_small("/proc/self/cgroup")) {
            try {
                if (auto rel = parse_cgroup_v2_path(*content)) {
                    std::string const root = "/sys/fs/cgroup";
                    std::string cur_dir = (*rel == "/") ? root : (root + *rel);
                    if (auto cur = read_u64_file(cur_dir + "/memory.current"))
                        sample.cgroup_bytes = *cur;
                    // Walk from current cgroup up to /sys/fs/cgroup (handles cgroupns=private 0::/ & parent limits).
                    std::uint64_t best_limit = 0;
                    for (std::string dir = cur_dir;;) {
                        if (auto lim = read_u64_file(dir + "/memory.max"); lim && *lim > 0)
                            best_limit = best_limit ? std::min(best_limit, *lim) : *lim;
                        if (dir == root || dir.size() <= root.size()) break;
                        auto slash = dir.rfind('/');
                        if (slash == std::string::npos || slash < root.size()) break;
                        dir.resize(slash);
                    }
                    sample.cgroup_limit_bytes = best_limit;
                    sample.cgroup_is_root = (*rel == "/" && best_limit == 0);
                }
            } catch (...) {}
        }
        return sample;
    }
}
