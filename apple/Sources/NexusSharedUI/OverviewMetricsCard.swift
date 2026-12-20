#if canImport(SwiftUI)
import Foundation
import SwiftUI
import NexusCoreBridge

/// Unified Dual-Series Throughput & Waveform Card (`16pt` border-first continuous card):
/// dual Upload (`↑`) and Download (`↓`) rate counters with soft tinted icon badges above
/// a shared proportional dual-series smooth Bezier area & line chart.
public struct OverviewMetricsSection: View {
    public let isRunning: Bool
    public let rxHistory: [Double]
    public let txHistory: [Double]
    public let rxRateBytesPerSec: Double
    public let txRateBytesPerSec: Double
    public let compact: Bool

    @Environment(\.colorSchemeContrast) private var contrast
    @Environment(\.dynamicTypeSize) private var dynamicTypeSize
    @Environment(\.nexusTheme) private var theme
    @Environment(\.nexusIsEnglish) private var isEn

    public init(
        isRunning: Bool = true,
        rxHistory: [Double] = [],
        txHistory: [Double] = [],
        rxRateBytesPerSec: Double = 0,
        txRateBytesPerSec: Double = 0,
        compact: Bool = false
    ) {
        self.isRunning = isRunning
        self.rxHistory = rxHistory
        self.txHistory = txHistory
        self.rxRateBytesPerSec = rxRateBytesPerSec
        self.txRateBytesPerSec = txRateBytesPerSec
        self.compact = compact
    }

    private var activeRxHistory: [Double] { isRunning ? rxHistory : [] }
    private var activeTxHistory: [Double] { isRunning ? txHistory : [] }
    private var sharedPeak: Double {
        max(activeRxHistory.max() ?? 0, activeTxHistory.max() ?? 0)
    }

    public var body: some View {
        let shape = RoundedRectangle(cornerRadius: NexusCornerRadius.bento, style: .continuous)
        let increased = contrast == .increased
        let upParts = NexusByteFormat.splitRate(isRunning ? txRateBytesPerSec : 0)
        let downParts = NexusByteFormat.splitRate(isRunning ? rxRateBytesPerSec : 0)
        let stackHeader = dynamicTypeSize.isAccessibilitySize

        let upTitle = nxL("上传速率", "Upload", isEnglish: isEn)
        let downTitle = nxL("下载速率", "Download", isEnglish: isEn)

        VStack(alignment: .leading, spacing: 16) {
            if stackHeader {
                VStack(alignment: .leading, spacing: 10) {
                    rateHeader(arrow: "↑", title: upTitle, parts: upParts, tint: theme.txLine)
                    rateHeader(arrow: "↓", title: downTitle, parts: downParts, tint: theme.rxLine)
                }
            } else {
                HStack(alignment: .top, spacing: compact ? 16 : 26) {
                    rateHeader(arrow: "↑", title: upTitle, parts: upParts, tint: theme.txLine)
                    rateHeader(arrow: "↓", title: downTitle, parts: downParts, tint: theme.rxLine)
                    Spacer(minLength: 4)
                    if isRunning && sharedPeak > 0 {
                        Text(NexusByteFormat.rate(sharedPeak))
                            .font(.caption2.monospacedDigit())
                            .foregroundStyle(theme.secondaryInk)
                            .lineLimit(1)
                    }
                }
            }

            DualSeriesAreaSparkline(
                rxSamples: activeRxHistory,
                txSamples: activeTxHistory,
                rxColor: theme.rxWave,
                txColor: theme.txWave,
                guideColor: theme.hairlineBorder,
                height: compact ? 128 : 164
            )
            .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .bottom)
        }
        .padding(compact ? 16 : 20)
        .frame(
            maxWidth: .infinity,
            minHeight: compact ? nil : 256,
            maxHeight: compact ? nil : .infinity,
            alignment: .topLeading
        )
        .background(theme.cardSurface, in: shape)
        .overlay(
            shape.strokeBorder(
                increased ? theme.strongBorder : theme.hairlineBorder,
                lineWidth: increased ? 1.5 : 0.75
            )
        )
        .accessibilityElement(children: .combine)
        .accessibilityLabel(isEn
            ? "Upload \(upParts.value) \(upParts.unit), download \(downParts.value) \(downParts.unit)"
            : "上传 \(upParts.value) \(upParts.unit)，下载 \(downParts.value) \(downParts.unit)")
    }

    private func rateHeader(
        arrow: String,
        title: String,
        parts: (value: String, unit: String),
        tint: Color
    ) -> some View {
        HStack(spacing: 10) {
            Text(arrow)
                .font(.subheadline.weight(.bold))
                .foregroundStyle(tint)
                .frame(width: 34, height: 34)
                .background(
                    tint.opacity(theme.isDark ? 0.18 : 0.12),
                    in: RoundedRectangle(cornerRadius: 10, style: .continuous)
                )
                .accessibilityHidden(true)

            VStack(alignment: .leading, spacing: 2) {
                Text(title)
                    .font(.caption2.weight(.medium))
                    .foregroundStyle(theme.secondaryInk)
                    .lineLimit(1)

                HStack(alignment: .firstTextBaseline, spacing: 4) {
                    Text(parts.value)
                        .font(.title3.weight(.bold).monospacedDigit())
                        .foregroundStyle(Color.primary)
                        .lineLimit(1)
                        .minimumScaleFactor(0.8)
                    Text(parts.unit)
                        .font(.caption.weight(.semibold).monospacedDigit())
                        .foregroundStyle(theme.secondaryInk)
                        .lineLimit(1)
                }
            }
        }
    }
}

/// Shared proportional dual-series smooth cubic Bezier area & line chart with 3 whisper horizontal guides.
private struct DualSeriesAreaSparkline: View {
    let rxSamples: [Double]
    let txSamples: [Double]
    let rxColor: Color
    let txColor: Color
    let guideColor: Color
    let height: CGFloat
    @Environment(\.nexusTheme) private var theme

    var body: some View {
        Canvas { context, size in
            guard size.width > 4, size.height > 4 else { return }

            // 3 whisper horizontal guide lines + bottom baseline
            for ratio in [0.25, 0.50, 0.75, 1.0] {
                let y = max(0.5, size.height * CGFloat(ratio) - 0.5)
                var g = Path()
                g.move(to: CGPoint(x: 0, y: y))
                g.addLine(to: CGPoint(x: size.width, y: y))
                context.stroke(g, with: .color(guideColor), style: StrokeStyle(lineWidth: 0.75))
            }

            let rxMax = rxSamples.max() ?? 0
            let txMax = txSamples.max() ?? 0
            let peak = max(rxMax, txMax)
            guard peak > 0, (rxSamples.count >= 2 || txSamples.count >= 2) else {
                let y = size.height - 2
                var flat = Path()
                flat.move(to: CGPoint(x: 0, y: y))
                flat.addLine(to: CGPoint(x: size.width, y: y))
                context.stroke(
                    flat,
                    with: .color(theme.strongBorder.opacity(0.45)),
                    style: StrokeStyle(lineWidth: 1.5, lineCap: .round)
                )
                return
            }

            let scalePeak = max(1024.0, peak * 1.08)
            drawSeries(samples: rxSamples, scalePeak: scalePeak, color: rxColor, lineWidth: 2.0, size: size, in: &context)
            drawSeries(samples: txSamples, scalePeak: scalePeak, color: txColor, lineWidth: 1.8, size: size, in: &context)
        }
        .frame(height: height)
        .accessibilityHidden(true)
    }

    private func drawSeries(
        samples: [Double],
        scalePeak: Double,
        color: Color,
        lineWidth: CGFloat,
        size: CGSize,
        in context: inout GraphicsContext
    ) {
        guard samples.count >= 2, (samples.max() ?? 0) > 0 else { return }
        let topPad: CGFloat = 6
        let bottomY = size.height - 1
        let usableH = max(2, bottomY - topPad)
        let stepX = size.width / CGFloat(samples.count - 1)

        var points: [CGPoint] = []
        points.reserveCapacity(samples.count)
        for (idx, sample) in samples.enumerated() {
            let ratio = min(1.0, max(0.0, sample / scalePeak))
            let x = CGFloat(idx) * stepX
            let y = bottomY - CGFloat(ratio) * usableH
            points.append(CGPoint(x: x, y: y))
        }

        var linePath = Path()
        linePath.move(to: points[0])
        for idx in 1..<points.count {
            let prev = points[idx - 1]
            let curr = points[idx]
            let midX = (prev.x + curr.x) * 0.5
            linePath.addCurve(
                to: curr,
                control1: CGPoint(x: midX, y: prev.y),
                control2: CGPoint(x: midX, y: curr.y)
            )
        }

        var areaPath = linePath
        areaPath.addLine(to: CGPoint(x: size.width, y: bottomY))
        areaPath.addLine(to: CGPoint(x: 0, y: bottomY))
        areaPath.closeSubpath()

        let topAlpha = theme.isDark ? 0.18 : 0.13
        let gradient = Gradient(colors: [color.opacity(topAlpha), color.opacity(0.02)])
        context.fill(
            areaPath,
            with: .linearGradient(
                gradient,
                startPoint: CGPoint(x: 0, y: topPad),
                endPoint: CGPoint(x: 0, y: bottomY)
            )
        )
        context.stroke(
            linePath,
            with: .color(color),
            style: StrokeStyle(lineWidth: lineWidth, lineCap: .round, lineJoin: .round)
        )
    }
}
#endif
