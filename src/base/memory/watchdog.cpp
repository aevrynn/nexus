module memory.watchdog;
import std;
import functional;

namespace memory {
    namespace {
        auto trim_crlf(std::string_view sv) noexcept -> std::string_view {
            while (!sv.empty() && (sv.back() == '\r' || sv.back() == '\n')) sv.remove_suffix(1);
            return sv;
        }

        auto safe_cgroup_rel_path(std::string_view rel) noexcept -> bool {
            if (rel.empty() || rel.front() != '/') return false;
            std::size_t pos = 1;
            while (pos <= rel.size()) {
                auto slash = rel.find('/', pos);
                auto seg = slash == std::string_view::npos ? rel.substr(pos) : rel.substr(pos, slash - pos);
                if (seg == "..") return false;
                if (slash == std::string_view::npos) break;
                pos = slash + 1;
            }
            return true;
        }

        auto pct_reached(std::uint64_t used, std::uint64_t limit, std::uint64_t pct) noexcept -> bool {
            if (limit == 0) return false;
            if (used >= limit) return true;
            auto const q = limit / 100u;
            auto const r = limit % 100u;
            auto const threshold = q * pct + (r * pct + 99u) / 100u;
            return used >= threshold;
        }
    }

    auto parse_cgroup_v2_path(std::string_view proc_cgroup_content) -> std::optional<std::string> {
        std::size_t pos = 0;
        while (pos < proc_cgroup_content.size()) {
            auto nl = proc_cgroup_content.find('\n', pos);
            auto line = trim_crlf(nl == std::string_view::npos
                ? proc_cgroup_content.substr(pos)
                : proc_cgroup_content.substr(pos, nl - pos));
            if (line.starts_with("0::")) {
                auto rel = line.substr(3);
                if (!safe_cgroup_rel_path(rel)) return std::nullopt;
                return std::string(rel);
            }
            if (nl == std::string_view::npos) break;
            pos = nl + 1;
        }
        return std::nullopt;
    }

    auto classify_pressure(MemorySample const& sample, WatchdogPolicy const& policy) noexcept -> PressureLevel {
        PressureLevel rss_level = PressureLevel::normal;
        if (sample.process_rss_bytes >= policy.emergency_bytes) rss_level = PressureLevel::emergency;
        else if (sample.process_rss_bytes >= policy.hard_bytes) rss_level = PressureLevel::hard;
        else if (sample.process_rss_bytes >= policy.soft_bytes) rss_level = PressureLevel::soft;

        PressureLevel cg_level = PressureLevel::normal;
        if (!sample.cgroup_is_root && sample.cgroup_limit_bytes > 0 && sample.cgroup_bytes > 0) {
            if (pct_reached(sample.cgroup_bytes, sample.cgroup_limit_bytes, 95)) cg_level = PressureLevel::emergency;
            else if (pct_reached(sample.cgroup_bytes, sample.cgroup_limit_bytes, 88)) cg_level = PressureLevel::hard;
            else if (pct_reached(sample.cgroup_bytes, sample.cgroup_limit_bytes, 75)) cg_level = PressureLevel::soft;
        }
        return static_cast<std::uint8_t>(cg_level) > static_cast<std::uint8_t>(rss_level) ? cg_level : rss_level;
    }

    auto MemoryWatchdog::evaluate(MemorySample const& sample, std::uint64_t now_ms,
                                  functional::function_ref<void(PressureLevel)> on_pressure) -> PressureLevel {
        ++stats_.evaluations;
        stats_.last_rss_bytes = sample.process_rss_bytes;
        stats_.peak_rss_bytes = std::max(stats_.peak_rss_bytes, sample.process_rss_bytes);
        stats_.last_cgroup_bytes = sample.cgroup_bytes;
        stats_.last_cgroup_limit_bytes = sample.cgroup_limit_bytes;

        auto const next = classify_pressure(sample, policy_);
        auto const prev = std::exchange(stats_.level, next);

        if (next == PressureLevel::normal) {
            if (prev != PressureLevel::normal) on_pressure(PressureLevel::normal);
            return next;
        }

        // A brief recovery restores admission without rearming the same reclaim.
        bool emergency = next == PressureLevel::emergency && prev != next;
        if (emergency || next > last_action_level_ || now_ms - last_action_ms_ >= policy_.cooldown_ms) {
            last_action_level_ = next;
            last_action_ms_ = now_ms;
            if (next == PressureLevel::soft) ++stats_.soft_reclaims;
            else if (next == PressureLevel::hard) ++stats_.hard_reclaims;
            else ++stats_.emergency_sheds;
            on_pressure(next);
        }
        return next;
    }

    auto MemoryWatchdog::evaluate(std::uint64_t rss_bytes, std::uint64_t now_ms,
                                  functional::function_ref<void(PressureLevel)> on_pressure) -> PressureLevel {
        return evaluate(MemorySample{.process_rss_bytes = rss_bytes}, now_ms, on_pressure);
    }

    auto MemoryWatchdog::sample_and_evaluate(std::uint64_t now_ms,
                                             functional::function_ref<void(PressureLevel)> on_pressure) -> PressureLevel {
        return evaluate(sample_memory_usage(), now_ms, on_pressure);
    }
}
