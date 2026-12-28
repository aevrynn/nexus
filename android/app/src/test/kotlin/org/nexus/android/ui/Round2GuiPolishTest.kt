package org.nexus.android.ui

import org.nexus.android.bridge.workspace.RouteExplanation

import androidx.compose.ui.graphics.Color
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.nexus.android.bridge.ipc.ActiveConnectionSnapshot
import org.nexus.android.bridge.ipc.ControlToolsJsonParser
import org.nexus.android.bridge.ipc.LiveRuleSnapshot
import org.nexus.android.bridge.ipc.OutboundJsonParser
import org.nexus.android.bridge.workspace.AndroidAppLanguage
import org.nexus.android.bridge.workspace.AndroidHostConfig
import org.nexus.android.bridge.workspace.AndroidHostSection
import org.nexus.android.bridge.workspace.RoutingRuleItem
import org.nexus.android.bridge.workspace.WorkspaceDefaults
import org.nexus.android.bridge.workspace.WorkspaceDocument
import org.nexus.android.bridge.workspace.WorkspaceGroup
import org.nexus.android.bridge.workspace.WorkspaceOutbound
import org.nexus.android.ui.theme.ObsidianDarkColorScheme
import org.nexus.android.ui.theme.ObsidianExtendedBase
import org.nexus.android.ui.theme.PaperExtendedBase
import org.nexus.android.ui.theme.PaperLightColorScheme
import org.nexus.android.ui.theme.StudioAmberDarkColorScheme
import org.nexus.android.ui.theme.StudioAmberExtendedBase
import kotlin.math.pow

class Round2GuiPolishTest {
    @Test
    fun onlyTheCurrentExitAcceptsLatencyResults() {
        val target = ActiveExitSummary(groupTag = "auto", memberName = "edge")
        assertTrue(target.sameProbeTarget(target.copy(memberDisplayName = "Renamed", latencyMs = 42L)))
        assertFalse(target.sameProbeTarget(target.copy(groupTag = "manual")))
        assertFalse(target.sameProbeTarget(target.copy(memberName = "other")))
        assertFalse(ActiveExitSummary().sameProbeTarget(ActiveExitSummary()))
    }


    private fun linearChannel(v: Float): Double =
        if (v <= 0.03928f) v / 12.92 else ((v + 0.055) / 1.055).pow(2.4)

    private fun relativeLuminance(c: Color): Double =
        0.2126 * linearChannel(c.red) +
            0.7152 * linearChannel(c.green) +
            0.0722 * linearChannel(c.blue)

    private fun contrastRatio(a: Color, b: Color): Double {
        val la = relativeLuminance(a)
        val lb = relativeLuminance(b)
        val lighter = maxOf(la, lb)
        val darker = minOf(la, lb)
        return (lighter + 0.05) / (darker + 0.05)
    }

    private fun assertWcagAa(label: String, fg: Color, bg: Color, minRatio: Double = 4.5) {
        val actual = contrastRatio(fg, bg)
        assertTrue(
            "$label contrast must be >= $minRatio:1, actual=${"%.2f".format(actual)}:1",
            actual >= minRatio,
        )
    }

    @Test
    fun paperLightExtendedAndHeroCtaMeetWcagAa() {
        val ext = PaperExtendedBase
        val card = ext.cardSurface
        val well = ext.wellSurface
        val scheme = PaperLightColorScheme

        assertWcagAa("Paper success on card", ext.success, card)
        assertWcagAa("Paper success on well", ext.success, well)
        assertWcagAa("Paper success on successContainer", ext.success, ext.successContainer)
        assertWcagAa("Paper warning on card", ext.warning, card)
        assertWcagAa("Paper warning on well", ext.warning, well)
        assertWcagAa("Paper warning on warningContainer", ext.warning, ext.warningContainer)
        assertWcagAa("Paper slow on card", ext.slow, card)
        assertWcagAa("Paper slow on slowContainer", ext.slow, ext.slowContainer)
        assertWcagAa("Paper danger on card", ext.danger, card)
        assertWcagAa("Paper danger on dangerContainer", ext.danger, ext.dangerContainer)
        assertWcagAa("Paper muted on card", ext.muted, card)
        assertWcagAa("Paper muted on well", ext.muted, well)
        assertWcagAa("Paper muted on inset", ext.muted, ext.insetSurface)
        assertWcagAa("Paper telemetryDownload on card", ext.telemetryDownload, card)
        assertWcagAa("Paper telemetryDownload on container", ext.telemetryDownload, ext.telemetryDownloadContainer)
        assertWcagAa("Paper protocolQuic on container", ext.protocolQuic, ext.protocolQuicContainer)
        assertWcagAa("Paper protocolTls on container", ext.protocolTls, ext.protocolTlsContainer)
        assertWcagAa("Paper ruleVermilion on container", ext.ruleVermilion, ext.ruleVermilionContainer)
        assertWcagAa("Paper EditorChoiceChip selected", scheme.onPrimaryContainer, scheme.primaryContainer)

        // Hero CTA pairings (Material 3 semantic roles across Standby / Starting / Connected / Error)
        assertWcagAa("Paper Hero Standby onPrimary", scheme.onPrimary, scheme.primary)
        assertWcagAa("Paper Hero Starting onPrimaryContainer", scheme.onPrimaryContainer, scheme.primaryContainer)
        assertWcagAa("Paper Hero Connected onSurface on well", scheme.onSurface, well)
        assertWcagAa("Paper Hero Error onError on error", scheme.onError, scheme.error)
        assertWcagAa("Paper Hero Error danger on container", ext.danger, ext.dangerContainer)
    }

    @Test
    fun obsidianAndStudioAmberSelectedChipsAndSemanticColorsMeetWcagAa() {
        assertWcagAa("Obsidian EditorChoiceChip selected", ObsidianDarkColorScheme.onPrimaryContainer, ObsidianDarkColorScheme.primaryContainer)
        assertWcagAa("Obsidian Hero Standby onPrimary", ObsidianDarkColorScheme.onPrimary, ObsidianDarkColorScheme.primary)
        assertWcagAa("Obsidian Hero Connected onSurface on well", ObsidianDarkColorScheme.onSurface, ObsidianExtendedBase.wellSurface)
        assertWcagAa("Obsidian Hero Error onError on error", ObsidianDarkColorScheme.onError, ObsidianDarkColorScheme.error)
        assertWcagAa("Obsidian Hero Error danger on container", ObsidianExtendedBase.danger, ObsidianExtendedBase.dangerContainer)
        assertWcagAa("Obsidian muted on inset", ObsidianExtendedBase.muted, ObsidianExtendedBase.insetSurface)
        assertWcagAa("Obsidian success on container", ObsidianExtendedBase.success, ObsidianExtendedBase.successContainer)
        assertWcagAa("Obsidian protocolTls on container", ObsidianExtendedBase.protocolTls, ObsidianExtendedBase.protocolTlsContainer)

        assertWcagAa("Amber EditorChoiceChip selected", StudioAmberDarkColorScheme.onPrimaryContainer, StudioAmberDarkColorScheme.primaryContainer)
        assertWcagAa("Amber onPrimary on primary", StudioAmberDarkColorScheme.onPrimary, StudioAmberDarkColorScheme.primary)
        assertWcagAa("Amber Hero Connected onSurface on well", StudioAmberDarkColorScheme.onSurface, StudioAmberExtendedBase.wellSurface)
        assertWcagAa("Amber Hero Error onError on error", StudioAmberDarkColorScheme.onError, StudioAmberDarkColorScheme.error)
        assertWcagAa("Amber Hero Error danger on container", StudioAmberExtendedBase.danger, StudioAmberExtendedBase.dangerContainer)
        assertWcagAa("Amber protocolTls on container", StudioAmberExtendedBase.protocolTls, StudioAmberExtendedBase.protocolTlsContainer)
    }

    @Test
    fun unifiedLatencyFailureAndFiveTierClassification() {
        assertTrue(isLatencyFailed(0L, "healthy"))
        assertTrue(isLatencyFailed(120L, "timeout"))
        assertTrue(isLatencyFailed(120L, "UNREACHABLE"))
        assertTrue(isLatencyFailed(120L, "error"))
        assertTrue(isLatencyFailed(120L, "circuit_open"))
        assertFalse(isLatencyFailed(-1L, "unknown"))
        assertFalse(isLatencyFailed(42L, "healthy"))

        assertEquals(LatencyTier.UNPROBED, classifyLatencyTier(-1L, "unknown"))
        assertEquals(LatencyTier.FAILED, classifyLatencyTier(0L, "healthy"))
        assertEquals(LatencyTier.FAILED, classifyLatencyTier(99L, "error"))
        assertEquals(LatencyTier.FAILED, classifyLatencyTier(99L, "unreachable"))
        assertEquals(LatencyTier.FAST, classifyLatencyTier(79L, "healthy"))
        assertEquals(LatencyTier.GOOD, classifyLatencyTier(80L, "healthy"))
        assertEquals(LatencyTier.GOOD, classifyLatencyTier(179L, "healthy"))
        assertEquals(LatencyTier.MEDIUM, classifyLatencyTier(180L, "healthy"))
        assertEquals(LatencyTier.MEDIUM, classifyLatencyTier(349L, "healthy"))
        assertEquals(LatencyTier.SLOW, classifyLatencyTier(350L, "healthy"))
        assertEquals(LatencyTier.SLOW, classifyLatencyTier(950L, "degraded"))
    }

    @Test
    fun minimalistHeroStackingAndCanonicalProxyDisplayName() {
        assertFalse(shouldStackHeroHeader(1.0f, isError = false))
        assertFalse(shouldStackHeroHeader(1.3f, isError = false))
        assertTrue(shouldStackHeroHeader(1.4f, isError = false))
        assertTrue(shouldStackHeroHeader(2.0f, isError = false))
        assertTrue(shouldStackHeroHeader(1.0f, isError = true))

        assertEquals("默认", formatCanonicalGroupLabel("proxy", "Proxy"))
        assertEquals("默认", formatCanonicalGroupLabel("proxy", ""))
        assertEquals("默认", formatCanonicalGroupLabel("PROXY", "Proxy"))
        assertEquals("默认", formatCanonicalGroupLabel("grp_proxy", "Proxy"))
        assertEquals("默认", formatCanonicalGroupLabel("custom", "Proxy"))
        assertEquals("流媒体", formatCanonicalGroupLabel("grp_stream", "流媒体"))
        assertEquals("默认", WorkspaceDefaults.canonicalProxyGroup().displayName)
        assertEquals("默认", ActiveExitSummary(groupTag = "proxy", groupDisplayName = "Proxy").groupLabel)
    }

    @Test
    fun internalIdResolutionMaskingCyclicNavAndRuleDomainProbe() {
        val doc = WorkspaceDocument(
            outbounds = listOf(
                WorkspaceOutbound(id = "ob_hk_01", tag = "ob_hk_01_deadbeef", name = "HK-01 香港"),
                WorkspaceOutbound(id = "ob_sg_02", tag = "ob_sg_02_cafebabe", name = "SG-02 狮城"),
            ),
            groups = listOf(
                WorkspaceDefaults.canonicalProxyGroup(),
                WorkspaceGroup(id = "grp_stream", tag = "grp_stream_12345678", name = "流媒体"),
            ),
        )

        assertEquals("HK-01 香港", resolveDisplayTargetTag("ob_hk_01_deadbeef", doc))
        assertEquals("默认", resolveDisplayTargetTag("proxy", doc))
        assertEquals("流媒体/SG-02 狮城", resolveDisplayTargetTag("grp_stream_12345678/ob_sg_02_cafebabe", doc))
        assertEquals("未命名出站", resolveDisplayTargetTag("ob_orphan_999", doc))
        assertEquals("未命名策略组", resolveDisplayTargetTag("grp_orphan_999", doc))
        assertEquals("直连", resolveDisplayTargetTag("direct", doc))
        assertEquals("拦截", resolveDisplayTargetTag("block", doc))

        val parsed = summarizeRoute(
            route = RouteExplanation("remote", "route", "grp_stream_12345678/ob_sg_02_cafebabe", 1),
            running = true,
            resolveOutbound = { raw -> resolveDisplayTargetTag(raw, doc) },
        )
        assertNotNull(parsed)
        assertEquals("流媒体/SG-02 狮城", parsed.outbound)

        val unmappedParsed = summarizeRoute(
            route = RouteExplanation("remote", "route", "ob_raw_leaked"),
            running = false,
        )
        assertEquals("未命名出站", unmappedParsed.outbound)

        val maskedLiveRule = LiveRuleSnapshot(index = 1, type = "domain", action = "route", target = "ob_raw_id", summary = "a.com")
        assertEquals("未命名出站", maskedLiveRule.targetLabel)
        val maskedGroupRule = LiveRuleSnapshot(index = 2, type = "domain", action = "route", target = "grp_raw_id", summary = "b.com")
        assertEquals("未命名策略组", maskedGroupRule.targetLabel)

        // Cyclic ↑/↓ navigation
        assertEquals(-1, stepCyclicIndex(0, 1, 0))
        assertEquals(1, stepCyclicIndex(0, 1, 4))
        assertEquals(0, stepCyclicIndex(3, 1, 4))
        assertEquals(3, stepCyclicIndex(0, -1, 4))
        assertEquals(2, stepCyclicIndex(3, -1, 4))

        // Rule domain extraction for live DNS probe
        assertEquals(
            "openai.com",
            extractProbeDomainFromRule(RoutingRuleItem(id = "r1", domains = listOf("domain:openai.com"))),
        )
        assertEquals(
            "api.github.com",
            extractProbeDomainFromRule(RoutingRuleItem(id = "r2", domains = listOf("full:api.github.com"))),
        )
        assertNull(
            extractProbeDomainFromRule(RoutingRuleItem(id = "r3", domains = listOf("regexp:.*\\.google\\.com"))),
        )
        assertNull(
            extractProbeDomainFromRule(RoutingRuleItem(id = "r4", ips = listOf("10.0.0.0/8"))),
        )

        // 3-tier subscription quota classification
        assertEquals(QuotaTier.NORMAL, classifyQuotaTier(74L, 100L))
        assertEquals(QuotaTier.WARNING, classifyQuotaTier(75L, 100L))
        assertEquals(QuotaTier.WARNING, classifyQuotaTier(89L, 100L))
        assertEquals(QuotaTier.CRITICAL, classifyQuotaTier(90L, 100L))
    }

    @Test
    fun round3ContrastEndpointsHostAndLogsCompliance() {
        // WCAG 1.4.11 non-text contrast >= 3.0:1 for outline/hairlineStrong on card surfaces
        assertWcagAa("Paper outline on card", PaperLightColorScheme.outline, PaperExtendedBase.cardSurface, minRatio = 3.0)
        assertWcagAa("Obsidian outline on card", ObsidianDarkColorScheme.outline, ObsidianExtendedBase.cardSurface, minRatio = 3.0)
        assertWcagAa("Amber outline on card", StudioAmberDarkColorScheme.outline, StudioAmberExtendedBase.cardSurface, minRatio = 3.0)

        // Probe "up"/"down"/"failed" and threshold log filtering
        assertTrue(isLatencyFailed(50L, "down"))
        assertTrue(isLatencyFailed(50L, "failed"))
        assertFalse(isLatencyFailed(42L, "up"))
        assertTrue(logLineMatchesThreshold("[fatal] core: crash", "error"))
        assertTrue(logLineMatchesThreshold("[error] net: timeout", "warn"))
        assertFalse(logLineMatchesThreshold("[info] route: match", "warn"))
        assertTrue(logLineMatchesThreshold("[debug] tls: ok", "debug"))

        // Endpoints parsing, component health, and connection label normalization
        val eps = OutboundJsonParser.parseEndpoints(
            """{"endpoints":[{"name":"wg0","display_name":"Office WG","kind":"wireguard","state":"ready","addresses":["10.0.0.2/32"]}]}""",
        )
        assertEquals(1, eps.size)
        assertEquals("Office WG", eps[0].label)
        assertEquals(listOf("10.0.0.2/32"), eps[0].addresses)
        val status = ControlToolsJsonParser.parseStatus(
            """{"running":true,"components":{"listeners":{"state":"ok"},"dns":{"state":"ok"},"tun":{"state":"ok"},"endpoints":{"state":"error","detail":"handshake failed"}}}""",
        )
        assertNotNull(status)
        assertFalse(status!!.components.allHealthy)
        assertTrue(status.components.degradedSummaries().any { it.contains("端点") })

        val conn = ActiveConnectionSnapshot(id = 1, listener = 0, protocol = "tcp", path = "proxy", destinationPort = 443, uploadBytes = 0, downloadBytes = 0, outbound = "grp_proxy")
        assertEquals("默认", conn.outboundLabel)

        // AndroidHostSection new fields roundtrip + M-6 explicit per-inbound auth credential isolation
        val host = applyExplicitInboundCredentials(
            AndroidHostConfig(
                android = AndroidHostSection(
                    appLanguage = AndroidAppLanguage.EN,
                    routeExcludeCidrs = listOf("192.168.0.0/16", "10.0.0.0/8"),
                    udpMapping = "address-dependent",
                    udpFiltering = "endpoint-independent",
                    allowLan = true,
                ),
            ),
            username = "alice",
            password = "secret-lan-password",
        )
        val sqliteJson = host.toJson(includeSecrets = false)
        assertFalse(sqliteJson.contains("secret-lan-password"))
        val decoded = AndroidHostConfig.fromJson(sqliteJson)
        assertEquals(AndroidAppLanguage.EN, decoded.android.appLanguage)
        assertEquals(listOf("192.168.0.0/16", "10.0.0.0/8"), decoded.android.routeExcludeCidrs)
        assertEquals("address-dependent", decoded.android.udpMapping)
        assertEquals("endpoint-independent", decoded.android.udpFiltering)
        val coreJson = host.toCoreJson()
        assertTrue(coreJson.contains("secret-lan-password"))
        assertTrue(coreJson.contains("address-dependent"))
    }

    @Test
    fun connectionStatsUseTransportAndIncludeAllFilteredRows() {
        val row = ActiveConnectionSnapshot(1, 0, "socks5", "direct", 443, 4, 7, source = "127.0.0.1:99", processPath = "Browser")
        val rows = List(25) { row } + listOf("tun-udp", "xudp", "ss2022-uot", "udp/quic", "socks5-udp").map {
            row.copy(protocol = it, path = "tunnel")
        }
        assertEquals(ConnectionStats(120, 210, 11, 5, 16), connectionStats(rows))
        assertEquals(ConnectionStats(0, 0, 0, 0, 0), connectionStats(emptyList()))
        assertTrue(row.matchesConnectionQuery("BROWSER"))
        assertTrue(row.matchesConnectionQuery("127.0.0.1"))
        assertFalse(row.matchesConnectionQuery("tun-udp"))
    }

    @Test
    fun ruleDraftAcceptsBothCommaStylesAndKeepsFirstOccurrence() {
        assertEquals(listOf("443", "80"), parseRuleValues(" 443，80, ,443，"))
        assertTrue(parseRuleValues(" ，, ").isEmpty())
    }
}
