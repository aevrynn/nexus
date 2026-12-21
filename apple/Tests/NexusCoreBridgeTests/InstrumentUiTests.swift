import Foundation
import XCTest
@testable import NexusCoreBridge

final class InstrumentUiTests: XCTestCase {
    private static func assertSendable<T: Sendable>(_: T.Type) {}

    func testSelectorProbeScopePreservesFilteredOrderAndLimit() {
        let members = (0..<30).map { OutboundMemberSnapshot(name: "node-\($0)", state: "up", latencyMs: 36) }
        let manual = OutboundGroupSnapshot(tag: "g", mode: "select", active: "", members: members)
        XCTAssertEqual(manual.probeTargets(visible: []), [])
        XCTAssertEqual(manual.probeTargets(visible: [members[29], members[1]]), ["node-29", "node-1"])
        XCTAssertEqual(manual.probeTargets(visible: members)?.count, 24)
        let auto = OutboundGroupSnapshot(tag: "g", mode: "url-test", active: "", members: members)
        XCTAssertNil(auto.probeTargets(visible: members))
    }

    func testInstrumentTypesAreSendable() {
        Self.assertSendable(NexusThemePreset.self)
        Self.assertSendable(NexusThemeRGB.self)
        Self.assertSendable(NexusThemePaletteSpec.self)
        Self.assertSendable(GroupLatencySummary.self)
        Self.assertSendable(SparklineOnsetMarker.self)
        Self.assertSendable(SparklineOnsetTracker.self)
        Self.assertSendable(DomainRouteExplanation.self)
    }

    func testInstrumentThemeTokensPassWcagAAContrastAndIncreasedContrastBorders() {
        let paper = NexusThemePaletteSpec.paper(increasedContrast: false)
        XCTAssertEqual(paper.canvasBackground, NexusThemeRGB(0xF5F6F5))
        XCTAssertEqual(paper.cardSurface, NexusThemeRGB(0xFFFFFF))
        XCTAssertEqual(paper.wellSurface, NexusThemeRGB(0xF0F2F1))
        XCTAssertEqual(paper.insetSurface, NexusThemeRGB(0xE6E9E8))
        XCTAssertEqual(paper.hairlineBorder, NexusThemeRGB(0xE4E7E6))
        XCTAssertEqual(paper.rxWave, NexusThemeRGB(0x2563EB))
        XCTAssertEqual(paper.txWave, NexusThemeRGB(0x16A34A))
        XCTAssertEqual(paper.signalEmeraldFill, NexusThemeRGB(0x15803D))
        XCTAssertEqual(paper.dangerFill, NexusThemeRGB(0xDC2626))
        XCTAssertEqual(paper.strongBorder, NexusThemeRGB(0x606E6A))

        let obsidian = NexusThemePaletteSpec.obsidian(increasedContrast: false)
        XCTAssertEqual(obsidian.canvasBackground, NexusThemeRGB(0x111413))
        XCTAssertEqual(obsidian.cardSurface, NexusThemeRGB(0x181C1B))
        XCTAssertEqual(obsidian.wellSurface, NexusThemeRGB(0x202524))
        XCTAssertEqual(obsidian.insetSurface, NexusThemeRGB(0x272D2B))
        XCTAssertEqual(obsidian.hairlineBorder, NexusThemeRGB(0x2A302E))
        XCTAssertEqual(obsidian.accentFill, NexusThemeRGB(0x3F6A62))
        XCTAssertEqual(obsidian.accentText, NexusThemeRGB(0x82B5AB))
        XCTAssertEqual(obsidian.txLine, NexusThemeRGB(0x34D399))

        let amber = NexusThemePaletteSpec.studioAmber(increasedContrast: false)
        XCTAssertEqual(amber.canvasBackground, NexusThemeRGB(0x141210))
        XCTAssertEqual(amber.cardSurface, NexusThemeRGB(0x1C1916))
        XCTAssertEqual(amber.wellSurface, NexusThemeRGB(0x25201B))
        XCTAssertEqual(amber.insetSurface, NexusThemeRGB(0x302A23))
        XCTAssertEqual(amber.hairlineBorder, NexusThemeRGB(0x2F2922))
        XCTAssertEqual(amber.accentFill, NexusThemeRGB(0xF59E0B))

        let obsidianHC = NexusThemePaletteSpec.obsidian(increasedContrast: true)
        let paperHC = NexusThemePaletteSpec.paper(increasedContrast: true)
        let amberHC = NexusThemePaletteSpec.studioAmber(increasedContrast: true)
        XCTAssertEqual(obsidianHC.hairlineBorder, NexusThemeRGB(0x73807C))
        XCTAssertEqual(paperHC.hairlineBorder, NexusThemeRGB(0x606E6A))
        XCTAssertEqual(amberHC.hairlineBorder, NexusThemeRGB(0x807260))

        for (label, spec) in [("obsidian", obsidianHC), ("paper", paperHC), ("studioAmber", amberHC)] {
            // Prominent button ink over accent fill must pass WCAG AA (>= 4.5:1)
            XCTAssertGreaterThanOrEqual(
                spec.accentFillInk.contrastRatio(against: spec.accentFill),
                4.5,
                "\(label) accentFillInk vs accentFill failed WCAG AA"
            )
            // Increased-contrast borders must pass WCAG non-text UI contrast (>= 3.0:1)
            XCTAssertGreaterThanOrEqual(
                spec.hairlineBorder.contrastRatio(against: spec.cardSurface),
                3.0,
                "\(label) increased-contrast hairlineBorder vs cardSurface < 3.0:1"
            )
            XCTAssertGreaterThanOrEqual(
                spec.strongBorder.contrastRatio(against: spec.wellSurface),
                3.0,
                "\(label) strongBorder vs wellSurface < 3.0:1"
            )
            // All semantic foregrounds must pass WCAG AA (>= 4.5:1) on card, well, and tinted pills
            let foregrounds: [(String, NexusThemeRGB)] = [
                ("secondaryInk", spec.secondaryInk),
                ("accentText", spec.accentText),
                ("signalEmerald", spec.signalEmerald),
                ("warning", spec.warning),
                ("slowLatency", spec.slowLatency),
                ("danger", spec.danger),
                ("rxLine", spec.rxLine),
                ("txLine", spec.txLine),
            ]
            for (name, fg) in foregrounds {
                XCTAssertGreaterThanOrEqual(
                    fg.contrastRatio(against: spec.cardSurface),
                    4.5,
                    "\(label).\(name) vs cardSurface < 4.5:1"
                )
                XCTAssertGreaterThanOrEqual(
                    fg.contrastRatio(against: spec.wellSurface),
                    4.5,
                    "\(label).\(name) vs wellSurface < 4.5:1"
                )
                let cardPillBg = fg.blended(over: spec.cardSurface, alpha: spec.pillFillOpacity)
                XCTAssertGreaterThanOrEqual(
                    fg.contrastRatio(against: cardPillBg),
                    4.5,
                    "\(label).\(name) inside card pill < 4.5:1"
                )
                let wellPillBg = fg.blended(over: spec.wellSurface, alpha: spec.pillFillOpacity)
                XCTAssertGreaterThanOrEqual(
                    fg.contrastRatio(against: wellPillBg),
                    4.5,
                    "\(label).\(name) inside well pill < 4.5:1"
                )
            }
        }
        // Studio Amber dark ink over amber fill must stay high contrast (> 8:1)
        XCTAssertGreaterThanOrEqual(amberHC.accentFillInk.contrastRatio(against: amberHC.accentFill), 8.0)
    }

    func testFakeIpHitDetectionCoversV4V6AndConfiguredPools() {
        XCTAssertTrue(DomainRouteExplainer.isFakeIpAddress("198.18.0.1"))
        XCTAssertTrue(DomainRouteExplainer.isFakeIpAddress("198.19.255.254"))
        XCTAssertFalse(DomainRouteExplainer.isFakeIpAddress("198.17.255.254"))
        XCTAssertFalse(DomainRouteExplainer.isFakeIpAddress("198.20.0.1"))
        XCTAssertFalse(DomainRouteExplainer.isFakeIpAddress("1.1.1.1"))
        XCTAssertFalse(DomainRouteExplainer.isFakeIpAddress("10.0.0.1"))

        XCTAssertTrue(DomainRouteExplainer.isFakeIpAddress("fc00::1"))
        XCTAssertTrue(DomainRouteExplainer.isFakeIpAddress("fd12:3456::1"))
        XCTAssertTrue(DomainRouteExplainer.isFakeIpAddress("100::1"))
        XCTAssertFalse(DomainRouteExplainer.isFakeIpAddress("2606:4700:4700::1111"))
        XCTAssertFalse(DomainRouteExplainer.isFakeIpAddress("fe80::1"))
        XCTAssertFalse(DomainRouteExplainer.isFakeIpAddress("::1"))

        XCTAssertTrue(DomainRouteExplainer.isFakeIpAddress("100.64.1.2", v4Pool: "100.64.0.0/10"))
        XCTAssertFalse(DomainRouteExplainer.isFakeIpAddress("100.128.0.1", v4Pool: "100.64.0.0/10"))

        let fakeAnswers = [
            DnsQueryAnswer(name: "example.com", type: "CNAME", ttl: 60, data: "cdn.example.com"),
            DnsQueryAnswer(name: "cdn.example.com", type: "A", ttl: 5, data: "198.18.0.42"),
        ]
        XCTAssertTrue(DomainRouteExplainer.containsFakeIpAnswer(in: fakeAnswers))

        let fakeV6Answers = [
            DnsQueryAnswer(name: "example.com", type: "AAAA", ttl: 5, data: "fc00::dead:beef"),
        ]
        XCTAssertTrue(DomainRouteExplainer.containsFakeIpAnswer(in: fakeV6Answers))

        let realAnswers = [
            DnsQueryAnswer(name: "example.com", type: "A", ttl: 300, data: "93.184.216.34"),
            DnsQueryAnswer(name: "example.com", type: "AAAA", ttl: 300, data: "2606:2800:220:1:248:1893:25c8:1946"),
        ]
        XCTAssertFalse(DomainRouteExplainer.containsFakeIpAnswer(in: realAnswers))
    }

    func testThemePresetSqlitePersistence() async throws {
        XCTAssertEqual(NexusThemePreset.allCases, [.system, .paper, .obsidian, .studioAmber])
        XCTAssertEqual(NexusThemePreset.system.displayTitle, "跟随系统")
        XCTAssertEqual(NexusThemePreset.obsidian.displayTitle, "深色")
        XCTAssertEqual(NexusThemePreset.paper.displayTitle, "浅色")
        XCTAssertEqual(NexusThemePreset.studioAmber.displayTitle, "琥珀")

        XCTAssertEqual(NexusThemePreset.fromStored("obsidian"), .obsidian)
        XCTAssertEqual(NexusThemePreset.fromStored("paper"), .paper)
        XCTAssertEqual(NexusThemePreset.fromStored("studio_amber"), .studioAmber)
        XCTAssertEqual(NexusThemePreset.fromStored("unknown"), .system)

        let tmpDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("nexus-theme-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: tmpDir) }
        let db = NexusClientDatabase(rootDirectory: tmpDir)

        let initial = await ThemePreferenceStore.load(from: db)
        XCTAssertEqual(initial, .system)

        try await ThemePreferenceStore.save(.studioAmber, to: db)
        let loaded = await ThemePreferenceStore.load(from: db)
        XCTAssertEqual(loaded, .studioAmber)

        try await ThemePreferenceStore.save(.paper, to: db)
        let loadedPaper = await ThemePreferenceStore.load(from: db)
        XCTAssertEqual(loadedPaper, .paper)
    }

    func testGroupLatencySummaryComputesP50FiveTiersAndRelativeMeter() {
        let empty = GroupLatencySummary.compute(members: [])
        XCTAssertEqual(empty.totalCount, 0)
        XCTAssertNil(empty.p50Ms)
        XCTAssertNil(empty.maxHealthyMs)

        let members: [OutboundMemberSnapshot] = [
            OutboundMemberSnapshot(name: "hk-1", state: "up", latencyMs: 40),
            OutboundMemberSnapshot(name: "sg-1", state: "up", latencyMs: 120),
            OutboundMemberSnapshot(name: "jp-1", state: "up", latencyMs: 220),
            OutboundMemberSnapshot(name: "us-1", state: "up", latencyMs: 400),
            OutboundMemberSnapshot(name: "eu-down", state: "timeout", latencyMs: -1),
            OutboundMemberSnapshot(name: "tw-idle", state: "idle", latencyMs: -1),
        ]
        let summary = GroupLatencySummary.compute(members: members)
        XCTAssertEqual(summary.totalCount, 6)
        XCTAssertEqual(summary.healthyCount, 4)
        XCTAssertEqual(summary.fastCount, 1)
        XCTAssertEqual(summary.goodCount, 1)
        XCTAssertEqual(summary.midCount, 1)
        XCTAssertEqual(summary.slowCount, 1)
        XCTAssertEqual(summary.timeoutCount, 1)
        XCTAssertEqual(summary.unprobedCount, 1)
        XCTAssertEqual(summary.p50Ms, 170) // (120 + 220) / 2
        XCTAssertEqual(summary.maxHealthyMs, 400)

        XCTAssertEqual(summary.relativeRatio(for: 400), 1.0)
        XCTAssertEqual(summary.relativeRatio(for: 200), 0.5)
        XCTAssertEqual(summary.relativeRatio(for: 10), 0.08) // clamped floor
        XCTAssertNil(summary.relativeRatio(for: nil))
        XCTAssertNil(summary.relativeRatio(for: -1))
    }

    func testSparklineOnsetTrackerShiftsAndEvictsExpiredMarkers() {
        var tracker = SparklineOnsetTracker(capacity: 4)
        tracker.record(label: "HK-01")
        XCTAssertEqual(tracker.markers.count, 1)
        XCTAssertEqual(tracker.markers[0].sampleIndex, 3)

        tracker.shiftLeft()
        XCTAssertEqual(tracker.markers[0].sampleIndex, 2)
        tracker.record(label: "全局")
        XCTAssertEqual(tracker.markers.count, 2)
        XCTAssertEqual(tracker.markers[1].sampleIndex, 3)

        tracker.shiftLeft()
        tracker.shiftLeft()
        tracker.shiftLeft()
        // First marker evicted (< 0), second marker shifted from 3 -> 0
        XCTAssertEqual(tracker.markers.count, 1)
        XCTAssertEqual(tracker.markers[0].label, "全局")
        XCTAssertEqual(tracker.markers[0].sampleIndex, 0)

        tracker.shiftLeft()
        XCTAssertTrue(tracker.markers.isEmpty)
    }

    func testDomainRouteExplainerHandlesModesRulesOpaqueWarningAndResolution() {
        XCTAssertTrue(DomainRouteExplainer.looksLikeDomainQuery("example.com"))
        XCTAssertTrue(DomainRouteExplainer.looksLikeDomainQuery("https://Sub.Example.COM:443/a"))
        XCTAssertFalse(DomainRouteExplainer.looksLikeDomainQuery(">reload"))
        XCTAssertFalse(DomainRouteExplainer.looksLikeDomainQuery("hk node"))
        XCTAssertFalse(DomainRouteExplainer.looksLikeDomainQuery("localhost"))
        XCTAssertEqual(DomainRouteExplainer.normalizeHost("https://API.GitHub.com:443/v1"), "api.github.com")

        let groups = [
            OutboundGroupSnapshot(
                tag: "proxy",
                mode: "selector",
                active: "HK-01",
                members: [OutboundMemberSnapshot(name: "HK-01", state: "up", latencyMs: 36)]
            ),
        ]
        let rules = [
            RuleMetric(index: 1, type: "rule-set", action: "outbound", target: "direct", summary: "cn-domains"),
            RuleMetric(index: 2, type: "domain-suffix", action: "outbound", target: "proxy", summary: "github.com"),
            RuleMetric(index: 3, type: "domain-keyword", action: "outbound", target: "direct", summary: "localcorp"),
            RuleMetric(index: 4, type: "final", action: "outbound", target: "proxy", summary: "match"),
        ]

        let directExp = DomainRouteExplainer.explain(domain: "github.com", outboundMode: "direct", rules: rules, groups: groups)
        XCTAssertEqual(directExp.targetTag, "direct")
        XCTAssertFalse(directExp.isEstimate)

        let globalExp = DomainRouteExplainer.explain(domain: "github.com", outboundMode: "global", rules: rules, groups: groups)
        XCTAssertEqual(globalExp.resolvedOutbound, "HK-01")
        XCTAssertEqual(globalExp.activeLatencyMs, 36)
        XCTAssertFalse(globalExp.isEstimate)

        let suffixExp = DomainRouteExplainer.explain(domain: "api.github.com", outboundMode: "rule", rules: rules, groups: groups)
        XCTAssertEqual(suffixExp.matchedRuleIndex, 2)
        XCTAssertEqual(suffixExp.resolvedOutbound, "HK-01")
        XCTAssertEqual(suffixExp.activeLatencyMs, 36)
        XCTAssertTrue(suffixExp.isEstimate)
        XCTAssertTrue(suffixExp.estimateNote.contains("规则预估"))

        let kwExp = DomainRouteExplainer.explain(domain: "git.localcorp.net", outboundMode: "rule", rules: rules, groups: groups)
        XCTAssertEqual(kwExp.matchedRuleIndex, 3)
        XCTAssertEqual(kwExp.targetTag, "direct")
    }

    func testFirstQueryableDomainExtractsPrefixedAndCommaPatterns() {
        XCTAssertEqual(DomainRouteExplainer.firstQueryableDomain(in: "domain-suffix: github.com"), "github.com")
        XCTAssertEqual(DomainRouteExplainer.firstQueryableDomain(in: "domain-suffix: .Example.COM, google.com"), "example.com")
        XCTAssertEqual(DomainRouteExplainer.firstQueryableDomain(in: "a.example.org, b.example.org"), "a.example.org")
        XCTAssertNil(DomainRouteExplainer.firstQueryableDomain(in: "10.0.0.0/8"))
        XCTAssertNil(DomainRouteExplainer.firstQueryableDomain(in: "192.168.1.1"))
        XCTAssertNil(DomainRouteExplainer.firstQueryableDomain(in: "domain-regex: ^foo\\.bar$"))
        XCTAssertNil(DomainRouteExplainer.firstQueryableDomain(in: "cn-domains"))
    }
}
