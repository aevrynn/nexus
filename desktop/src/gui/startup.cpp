module desktop.window;

import std;
import desktop.bridge;
import desktop.slint;
import :models;

namespace desktop_ui_helpers {
    auto tr(bool en, std::string_view zh, std::string_view en_s) -> std::string {
        return std::string(en ? en_s : zh);
    }

    auto format_bytes_human(std::uint64_t b) -> std::string {
        if (b >= 1024ULL * 1024 * 1024) {
            return std::format("{:.2f} GB", static_cast<double>(b) / (1024.0 * 1024.0 * 1024.0));
        }
        if (b >= 1024ULL * 1024) {
            return std::format("{:.1f} MB", static_cast<double>(b) / (1024.0 * 1024.0));
        }
        if (b >= 1024ULL) {
            return std::format("{} KB", b / 1024ULL);
        }
        return std::format("{} B", b);
    }

    auto format_uptime(std::chrono::seconds elapsed) -> std::string {
        auto total = std::max<long long>(0, elapsed.count());
        auto hrs = total / 3600;
        auto mins = (total % 3600) / 60;
        auto secs = total % 60;
        return std::format("{:02}:{:02}:{:02}", hrs, mins, secs);
    }

    auto RateTracker::reset() -> void {
        has_prev = false; prev_up = 0; prev_down = 0;
        down_kib_s.clear(); up_kib_s.clear();
    }

    auto RateTracker::record(std::uint64_t up_bytes, std::uint64_t down_bytes) -> Update {
        auto now = Clock::now();
        double up_kib = 0.0, down_kib = 0.0;
        if (has_prev && now > prev_ts) {
            double dt = std::chrono::duration<double>(now - prev_ts).count();
            if (dt > 0.05) {
                up_kib = up_bytes >= prev_up ? static_cast<double>(up_bytes - prev_up) / 1024.0 / dt : 0.0;
                down_kib = down_bytes >= prev_down ? static_cast<double>(down_bytes - prev_down) / 1024.0 / dt : 0.0;
            }
        }
        has_prev = true; prev_up = up_bytes; prev_down = down_bytes; prev_ts = now;
        down_kib_s.push_back(down_kib); up_kib_s.push_back(up_kib);
        if (down_kib_s.size() > kHistory) down_kib_s.erase(down_kib_s.begin());
        if (up_kib_s.size() > kHistory) up_kib_s.erase(up_kib_s.begin());

        return {split_rate_parts(up_kib), split_rate_parts(down_kib)};
    }

    auto format_logs_snapshot(std::deque<desktop::LogEntrySnapshot> const& entries) -> std::string {
        std::string out;
        for (auto const& e : entries)
            out += std::format("#{} [{}] ({}) {}\n", e.seq, e.level, e.domain, e.message);
        return out;
    }

    static auto check_launch_config(
        std::filesystem::path const& path, desktop::CoreSupervisor const& supervisor,
        std::string_view payload) -> std::expected<ControlConfigParsed, std::string> {
        auto check = supervisor.validate_config(path);
        if (!check.ok) return std::unexpected(std::move(check.message));
        return parse_launch_config(payload);
    }

    auto validate_draft_config(
        std::filesystem::path const& config_path,
        desktop::CoreSupervisor const& supervisor,
        std::string_view payload,
        bool is_en) -> std::expected<ControlConfigParsed, std::string> {
        // Keep relative paths anchored at the live configuration directory.
        std::random_device random;
        auto tmp = config_path.parent_path() / std::format(".validate-{:08x}{:08x}.kdl", random(), random());
        if (!desktop::write_private_file_exclusive(tmp, payload))
            return std::unexpected(tr(is_en, "写入校验文件失败", "Validation write failed"));
        struct Cleanup {
            std::filesystem::path const& path;
            ~Cleanup() { std::error_code ec; std::filesystem::remove(path, ec); }
        } cleanup{tmp};
        return check_launch_config(tmp, supervisor, payload);
    }

    auto sanitize_http_error(int status_code, std::string_view body, bool en) -> std::string {
        while (!body.empty() && (body.front() == ' ' || body.front() == '\t' || body.front() == '\r' || body.front() == '\n')) body.remove_prefix(1);
        while (!body.empty() && (body.back() == ' ' || body.back() == '\t' || body.back() == '\r' || body.back() == '\n')) body.remove_suffix(1);
        bool const raw_blob = body.empty() || body.front() == '{' || body.front() == '[' || body.front() == '<'
            || body.contains('\n') || body.size() > 96;
        if (raw_blob) {
            if (status_code > 0) return std::format("{} (HTTP {})", tr(en, "请求失败", "Request failed"), status_code);
            return tr(en, "服务无响应", "Service unavailable");
        }
        return std::string(body);
    }

    auto prepare_config_before_start(
        std::filesystem::path const& config_path,
        desktop::CoreSupervisor const& supervisor,
        std::string_view composed_text,
        bool is_en) -> std::expected<ControlConfigParsed, std::string> {
        auto current = read_file_text(config_path);
        // Even an unchanged file may refer to a missing plugin or rule set.
        if (composed_text.empty() || current == composed_text) {
            if (current.empty()) return std::unexpected(tr(is_en, "运行配置缺失", "Config missing"));
            return check_launch_config(config_path, supervisor, current);
        }
        auto settings = validate_draft_config(config_path, supervisor, composed_text, is_en);
        if (!settings) return settings;
        if (!desktop::os::write_file_atomic_0600(config_path, composed_text))
            return std::unexpected(tr(is_en, "保存配置失败", "Config write failed"));
        return settings;
    }

    static auto tun_status_to_ui_string(desktop::TunPrivilegeStatus st) noexcept -> std::string_view {
        switch (st) {
        case desktop::TunPrivilegeStatus::ready_root_or_admin: return "ready_root";
        case desktop::TunPrivilegeStatus::ready_persistent_cap: return "ready_persistent";
        case desktop::TunPrivilegeStatus::needs_elevation: return "needs_elevation";
        case desktop::TunPrivilegeStatus::unavailable: return "unavailable";
        }
        return "unavailable";
    }

    auto apply_tun_probe_to_ui(nexus_ui::AppWindow& ui, desktop::TunPrivilegeProbe const& p) -> void {
        ui.set_tun_privilege_status(slint::SharedString(tun_status_to_ui_string(p.status)));
        ui.set_tun_persistent_granted(p.has_persistent_grant);
        ui.set_tun_can_persist(p.supports_persistent);
    }

    auto resolve_tun_elevation_for_start(
        std::filesystem::path const& binary_path,
        std::filesystem::path const& config_path,
        std::filesystem::path const& workdir,
        bool prefer_persistent,
        bool en,
        desktop::CoreStartOptions& out_opts,
        desktop::TunPrivilegeProbe& out_probe) -> desktop::ElevationResult {
        out_opts.elevate_session = false;
        out_opts.use_persistent_helper = false;
        out_probe = desktop::probe_tun_privilege(binary_path);
        if (out_probe.status == desktop::TunPrivilegeStatus::ready_root_or_admin) {
            return {true, false, {}};
        }
        if (out_probe.status == desktop::TunPrivilegeStatus::ready_persistent_cap) {
            out_opts.use_persistent_helper = out_probe.helper_required_for_persistent;
            return {true, false, {}};
        }
        if (out_probe.status == desktop::TunPrivilegeStatus::unavailable) {
            return {false, false, out_probe.detail.empty()
                ? tr(en, "TUN 授权不可用", "TUN auth unavailable")
                : out_probe.detail};
        }
        if (prefer_persistent && out_probe.supports_persistent) {
            auto grant = desktop::grant_persistent_tun_privilege(binary_path, en, config_path, workdir);
            out_probe = desktop::probe_tun_privilege(binary_path);
            if (!grant.ok) return grant;
            if (out_probe.status == desktop::TunPrivilegeStatus::ready_persistent_cap) {
                out_opts.use_persistent_helper = out_probe.helper_required_for_persistent;
                return {true, false, grant.message};
            }
            if (out_probe.status == desktop::TunPrivilegeStatus::ready_root_or_admin) {
                return {true, false, grant.message};
            }
            if (out_probe.supports_session_only) {
                out_opts.elevate_session = true;
                return {true, false, grant.message};
            }
            return {false, false, grant.message};
        }
        if (out_probe.supports_session_only) {
            out_opts.elevate_session = true;
            return {true, false, {}};
        }
        return {false, false, out_probe.detail.empty()
            ? tr(en, "缺少 TUN 授权工具", "TUN auth tool missing")
            : out_probe.detail};
    }
}
