#if canImport(SwiftUI)
import Foundation
import SwiftUI

/// A finite transition on identity changes. Traffic updates never drive the ribbon.
struct ConnectionRibbon: View {
    let running: Bool
    let switching: Bool
    let outbound: String

    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @Environment(\.accessibilityReduceTransparency) private var reduceTransparency
    @Environment(\.nexusTheme) private var theme
    @State private var alternate = false

    var body: some View {
        if !reduceTransparency {
            let level = switching ? 0.55 : running ? 1.0 : 0.18
            RibbonSlices(level: level, phase: alternate ? 1 : 0, accent: theme.accentText)
                .frame(height: 60)
                .accessibilityHidden(true)
                .allowsHitTesting(false)
                .animation(reduceMotion ? nil : .easeInOut(duration: 0.42), value: level)
                .onChange(of: outbound) {
                    guard running, !switching, !reduceMotion else { return }
                    withAnimation(.easeInOut(duration: 0.56)) { alternate.toggle() }
                }
        }
    }
}

private struct RibbonSlices: Animatable {
    var level: Double
    var phase: Double
    let accent: Color

    var animatableData: AnimatablePair<Double, Double> {
        get { AnimatablePair(level, phase) }
        set { level = newValue.first; phase = newValue.second }
    }
}

extension RibbonSlices: View {
    var body: some View {
        Canvas { context, size in
            let width = size.width / 12
            guard width > 0 else { return }
            for index in 0..<12 {
                let t = Double(index) / 11
                let progress = min(1, max(0, phase * 1.6 - t * 0.6))
                let pulse = 4 * progress * (1 - progress)
                let angle = t * 6.28 + 0.3
                let center = size.height * CGFloat(0.51 + 0.17 * sin(angle) - 0.12 * pulse)
                let slope = size.height * CGFloat(0.17 * 6.28 * cos(angle)) / (11 * width)
                let tilt = slope * size.height * 0.30
                let tint: Color = index < 4 ? accent : index < 8 ? .indigo : .cyan
                let stops = Gradient(stops: [
                    .init(color: tint.opacity(0), location: 0),
                    .init(color: tint.opacity(0.38 * level), location: 0.37),
                    .init(color: tint.opacity(level), location: 0.48),
                    .init(color: .primary.opacity(0.68 * level), location: 0.5),
                    .init(color: tint.opacity(0.23 * level), location: 0.54),
                    .init(color: tint.opacity(0.67 * level), location: 0.63),
                    .init(color: tint.opacity(0), location: 1)
                ])
                let x = CGFloat(index) * width
                let rect = CGRect(x: x, y: 0, width: width, height: size.height)
                context.fill(Path(rect), with: .linearGradient(stops,
                    startPoint: CGPoint(x: x + width / 2 + tilt, y: center - 21),
                    endPoint: CGPoint(x: x + width / 2 - tilt, y: center + 21)))
            }
        }
    }
}
#endif
