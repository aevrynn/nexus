export module desktop.ui_presentation;

import std;
import desktop.http_control;

// Values shared by the native UI and headless desktop tests.
export namespace desktop_ui_helpers {
    inline constexpr auto fold_ascii(unsigned char ch) noexcept -> unsigned char {
        return ch >= 'A' && ch <= 'Z' ? static_cast<unsigned char>(ch + ('a' - 'A')) : ch;
    }

    inline auto contains_folded(std::string_view text, std::string_view lower_query) noexcept -> bool {
        return lower_query.empty() || !std::ranges::search(text, lower_query, std::ranges::equal_to{}, fold_ascii,
            [](unsigned char c) { return c; }).empty();
    }

    inline auto label_before(std::string_view a, std::string_view b) noexcept -> bool {
        return std::ranges::lexicographical_compare(a, b, std::ranges::less{}, fold_ascii, fold_ascii);
    }

    struct GroupLatencySpectrum {
        float fast_ratio = 0.0f;    // < 80ms
        float good_ratio = 0.0f;    // 80..179ms
        float mid_ratio = 0.0f;     // 180..349ms
        float slow_ratio = 0.0f;    // >= 350ms
        float timeout_ratio = 0.0f; // failed/timeout
        int p50_ms = -1;
        int max_ms = 0;
        bool has_data = false;
    };

    struct LatencySample {
        int latency_ms = -1;
        bool timed_out = false;
    };

    struct ExplainSummary {
        std::string rule;
        std::string outbound;
        int rule_index = -1; // 0-based index when Core reports rule=<1-based> or rule:<1-based>
    };

    struct DualWavePaths {
        std::string rx_area;
        std::string rx_line;
        double scale_top_kib = 8.0;
        std::string tx_area;
        std::string tx_line;
        bool has_signal = false;
    };

    struct SplitRate {
        std::string value;
        std::string unit;
    };

    [[nodiscard]] auto is_timeout_member_state(std::string_view st) noexcept -> bool;
    [[nodiscard]] auto compute_latency_spectrum(std::span<LatencySample const> samples) -> GroupLatencySpectrum;
    [[nodiscard]] auto compute_group_latency_spectrum(std::span<const desktop::OutboundMemberSnapshot> members) -> GroupLatencySpectrum;
    [[nodiscard]] auto compute_traffic_scale(double bytes, double max_bytes) noexcept -> float;
    [[nodiscard]] auto trim_palette_ws(std::string_view s) -> std::string_view;
    [[nodiscard]] auto normalize_domain_candidate(std::string_view raw) -> std::string;
    [[nodiscard]] auto looks_like_domain_query(std::string_view raw) -> bool;
    [[nodiscard]] auto palette_fuzzy_score(std::string_view query_raw, std::string_view target_raw) -> int;
    [[nodiscard]] auto parse_explain_summary(std::string_view raw) -> ExplainSummary;
    [[nodiscard]] auto is_fakeip_address(std::string_view addr) noexcept -> bool;
    [[nodiscard]] auto format_restart_reasons(std::span<std::string const> reasons) -> std::string;
    [[nodiscard]] auto runtime_has_degraded_component(desktop::RuntimeComponentsSnapshot const& c) noexcept -> bool;
    [[nodiscard]] auto normalize_component_state(desktop::ComponentHealthSnapshot const& c) noexcept -> std::string_view;

    inline constexpr std::size_t kWaveRadius = 4;
    [[nodiscard]] auto split_rate_parts(double kib_s) -> SplitRate;
    [[nodiscard]] auto build_dual_speed_wave_paths(
        std::span<const double> rx_samples,
        std::span<const double> tx_samples,
        std::size_t capacity = 24,
        double min_scale_kib = 8.0,
        double width = 560.0,
        double height = 56.0) -> DualWavePaths;
}
