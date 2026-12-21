// Gaussian-blurred clamped Catmull-Rom Bezier dual-track SVG wave path generator.
#pragma once

namespace desktop_ui_helpers {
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

    inline auto split_rate_parts(double kib_s) -> SplitRate {
        double v = (std::isfinite(kib_s) && kib_s > 0.0) ? kib_s : 0.0;
        if (v >= 1024.0) return {std::format("{:.1f}", v / 1024.0), "MB/s"};
        return {std::format("{:.1f}", v), "KB/s"};
    }

    namespace wave_detail {
        inline constexpr std::size_t kRadius = 4;

        struct SmoothedSeries {
            std::vector<double> heights;
            std::vector<double> slopes;
            std::size_t start = 0;
            double max_h = 0.0;
        };

        inline auto smooth_series(std::span<const double> samples, std::size_t capacity) -> SmoothedSeries {
            static auto const kernel = [] {
                constexpr double sigma = 1.5;
                std::array<double, kRadius + 1> weights{};
                for (std::size_t d = 0; d <= kRadius; ++d) {
                    double fd = static_cast<double>(d);
                    weights[d] = std::exp(-(fd * fd) / (2.0 * sigma * sigma));
                }
                return weights;
            }();
            std::size_t const len = capacity + kRadius + 1;
            std::vector<double> padded(len, 0.0);
            std::size_t const take = std::min(samples.size(), len);
            for (std::size_t k = 0; k < take; ++k) {
                double v = samples[samples.size() - take + k];
                padded[len - take + k] = (std::isfinite(v) && v > 0.0) ? v : 0.0;
            }
            SmoothedSeries out;
            out.heights.assign(len, 0.0);
            for (std::size_t i = 0; i < len; ++i) {
                std::size_t const from = i > kRadius ? i - kRadius : 0;
                std::size_t const to = std::min(i + kRadius, len - 1);
                double sum = 0.0, weight = 0.0;
                for (std::size_t j = from; j <= to; ++j) {
                    double w = kernel[j > i ? j - i : i - j];
                    sum += w * padded[j];
                    weight += w;
                }
                out.heights[i] = weight > 0.0 ? sum / weight : 0.0;
            }
            out.slopes.assign(len, 0.0);
            for (std::size_t i = 1; i + 1 < len; ++i) {
                double raw = (out.heights[i + 1] - out.heights[i - 1]) * 0.5;
                double lim = 3.0 * out.heights[i];
                out.slopes[i] = std::clamp(raw, -lim, lim);
            }
            out.start = len - capacity;
            for (std::size_t i = out.start; i < len; ++i) {
                out.max_h = std::max(out.max_h, out.heights[i]);
                if (i > out.start) {
                    out.max_h = std::max(out.max_h, out.heights[i - 1] + out.slopes[i - 1] / 3.0);
                    out.max_h = std::max(out.max_h, out.heights[i] - out.slopes[i] / 3.0);
                }
            }
            return out;
        }

        inline auto emit_solid_bezier(
            SmoothedSeries const& s,
            std::size_t capacity,
            double width,
            double height,
            double y_scale) -> std::string {
            auto to_y = [&](double h) -> double { return std::clamp(height - h * y_scale, 0.0, height); };
            double const step = width / static_cast<double>(capacity - 1);
            std::string line;
            line.reserve(capacity * 42);
            auto coord = [&](double value) {
                char digits[std::numeric_limits<double>::max_exponent10 + 6];
                auto end = std::to_chars(std::begin(digits), std::end(digits), value, std::chars_format::fixed, 1).ptr;
                line.push_back(' ');
                line.append(digits, end);
            };
            line += "M 0.0";
            coord(to_y(s.heights[s.start]));
            for (std::size_t k = 1; k < capacity; ++k) {
                std::size_t const i = s.start + k;
                double const x0 = static_cast<double>(k - 1) * step;
                double const x1 = static_cast<double>(k) * step;
                double const cx1 = x0 + step / 3.0;
                double const cy1 = to_y(s.heights[i - 1] + s.slopes[i - 1] / 3.0);
                double const cx2 = x1 - step / 3.0;
                double const cy2 = to_y(s.heights[i] - s.slopes[i] / 3.0);
                double const y1 = to_y(s.heights[i]);
                line += " C";
                coord(cx1); coord(cy1);
                coord(cx2); coord(cy2);
                coord(x1); coord(y1);
            }
            return line;
        }
    }

    inline auto build_dual_speed_wave_paths(
        std::span<const double> rx_samples,
        std::span<const double> tx_samples,
        std::size_t capacity = 24,
        double min_scale_kib = 8.0,
        double width = 560.0,
        double height = 56.0) -> DualWavePaths {
        if (capacity < 2) capacity = 2;
        if (!(min_scale_kib > 0.0) || !std::isfinite(min_scale_kib)) min_scale_kib = 8.0;
        if (!(width > 0.0) || !std::isfinite(width)) width = 560.0;
        if (!(height > 4.0) || !std::isfinite(height)) height = 56.0;
        auto active = [capacity](std::span<const double> values) {
            auto window = std::min(values.size(), capacity + wave_detail::kRadius + 1);
            return std::ranges::any_of(values.last(window), [](double v) { return v > 0 && std::isfinite(v); });
        };
        if (!active(rx_samples) && !active(tx_samples)) return {{}, {}, min_scale_kib, {}, {}, false};
        auto rx = wave_detail::smooth_series(rx_samples, capacity);
        auto tx = wave_detail::smooth_series(tx_samples, capacity);
        double const top = std::max(min_scale_kib, std::max(rx.max_h, tx.max_h) * 1.08);
        if (rx.max_h <= 0.0 && tx.max_h <= 0.0) return {{}, {}, top, {}, {}, false};
        double const y_scale = (height - 2.0) / top;
        std::string rx_line = wave_detail::emit_solid_bezier(rx, capacity, width, height, y_scale);
        std::string rx_area = std::format("{} L {:.1f} {:.1f} L 0.0 {:.1f} Z", rx_line, width, height + 4.0, height + 4.0);
        std::string tx_line = wave_detail::emit_solid_bezier(tx, capacity, width, height, y_scale);
        std::string tx_area = std::format("{} L {:.1f} {:.1f} L 0.0 {:.1f} Z", tx_line, width, height + 4.0, height + 4.0);
        return {std::move(rx_area), std::move(rx_line), top, std::move(tx_area), std::move(tx_line), true};
    }
}
