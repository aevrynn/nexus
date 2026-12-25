package org.nexus.android.ui

import android.content.res.Configuration
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.ui.Modifier
import androidx.compose.ui.tooling.preview.Preview
import androidx.compose.ui.unit.dp
import com.android.tools.screenshot.PreviewTest
import org.nexus.android.bridge.ipc.DnsAnswerRecord
import org.nexus.android.bridge.ipc.DnsQueryResult
import org.nexus.android.bridge.ipc.OutboundProbeResult
import org.nexus.android.bridge.workspace.AndroidPerAppMode
import org.nexus.android.bridge.workspace.AndroidThemePreset

@PreviewTest
@Preview(name = "OverviewPhoneDark", showBackground = true, widthDp = 412, heightDp = 915, uiMode = Configuration.UI_MODE_NIGHT_YES)
@Composable
fun OverviewPhoneDarkScreenshot() = SampleRootPreview(dark = true, running = true)

@PreviewTest
@Preview(name = "OverviewPhoneLight", showBackground = true, widthDp = 412, heightDp = 915)
@Composable
fun OverviewPhoneLightScreenshot() = SampleRootPreview(dark = false, running = true)

@PreviewTest
@Preview(name = "OverviewPhoneLightStandby", showBackground = true, widthDp = 412, heightDp = 915)
@Composable
fun OverviewPhoneLightStandbyScreenshot() = SampleRootPreview(dark = false, running = false)

@PreviewTest
@Preview(name = "FirstOutbound", showBackground = true, widthDp = 360, heightDp = 780, locale = "en")
@Composable
fun FirstOutboundScreenshot() {
    CompositionLocalProvider(LocalNexusLang provides true) {
        SampleRootPreview(dark = false, running = false, workspace = WorkspaceUiState())
    }
}

@PreviewTest
@Preview(name = "FirstOutboundLargeText", showBackground = true, widthDp = 360, heightDp = 800, fontScale = 1.7f, locale = "zh-rCN")
@Composable
fun FirstOutboundLargeTextScreenshot() = SampleRootPreview(dark = true, running = false, workspace = WorkspaceUiState())

@PreviewTest
@Preview(name = "OverviewPhoneStudioAmber", showBackground = true, widthDp = 412, heightDp = 915, uiMode = Configuration.UI_MODE_NIGHT_YES)
@Composable
fun OverviewPhoneStudioAmberScreenshot() = SampleRootPreview(
    dark = true,
    running = true,
    themePreset = AndroidThemePreset.STUDIO_AMBER,
)

@PreviewTest
@Preview(name = "OverviewLandscape", showBackground = true, widthDp = 880, heightDp = 390)
@Composable
fun OverviewLandscapeScreenshot() = SampleRootPreview(dark = false, running = true)

@PreviewTest
@Preview(name = "OverviewTabletLargeText", showBackground = true, widthDp = 900, heightDp = 720, fontScale = 1.6f)
@Composable
fun OverviewTabletLargeTextScreenshot() = SampleRootPreview(dark = true, running = false)

@PreviewTest
@Preview(name = "OverviewTabletDark", showBackground = true, widthDp = 1024, heightDp = 768, uiMode = Configuration.UI_MODE_NIGHT_YES)
@Composable
fun OverviewTabletDarkScreenshot() = SampleRootPreview(dark = true, running = true)

@PreviewTest
@Preview(name = "OverviewPhone200FontScale", showBackground = true, widthDp = 412, heightDp = 915, fontScale = 2.0f)
@Composable
fun OverviewPhone200FontScaleScreenshot() = SampleRootPreview(dark = false, running = true)

@PreviewTest
@Preview(name = "QuickCommandDiagnostic", showBackground = true, widthDp = 412, heightDp = 640, uiMode = Configuration.UI_MODE_NIGHT_YES)
@Composable
fun QuickCommandDiagnosticScreenshot() {
    PreviewFrame(dark = true, themePreset = AndroidThemePreset.OBSIDIAN) {
        QuickCommandContent(
            initialQuery = "api.github.com",
            running = true,
            outboundMode = "rule",
            groups = PREVIEW_SAMPLE_GROUPS,
            onDismiss = {},
            onSwitchMode = {},
            onSelectNode = { _, _ -> },
            onProbeAll = {},
            onFlushFakeIp = {},
            onClearCache = {},
            onOpenSplitTunnel = {},
            onCreateRuleForHost = { _, _, _ -> },
            previewExplain = RuleExplainSummary(
                dnsPolicy = "remote-doh",
                routeRule = "geosite-dev",
                action = "代理分流",
                outbound = "默认/HK-01",
            ),
            previewDns = DnsQueryResult(
                ok = true,
                name = "api.github.com",
                type = "A",
                rcode = 0,
                rcodeName = "NOERROR",
                ttl = 60L,
                answers = listOf(DnsAnswerRecord("api.github.com", "A", 60L, "198.18.0.42")),
                elapsedMs = 4L,
            ),
        )
    }
}

@PreviewTest
@Preview(name = "GroupsPhoneLight", showBackground = true, widthDp = 412, heightDp = 915)
@Composable
fun GroupsPhoneLightScreenshot() {
    PreviewFrame(dark = false) {
        GroupsScreen(
            onFetchGroups = { PREVIEW_SAMPLE_GROUPS },
            onSelectMember = { _, _ -> true },
            onResetAuto = { true },
            onProbeGroup = { true },
            onProbeOutbound = { tag -> OutboundProbeResult(ok = true, outbound = tag, state = "healthy", latencyMs = 45L) },
            windowSizeClass = NexusWindowSizeClass.COMPACT,
            contentPadding = PaddingValues(16.dp),
        )
    }
}

@PreviewTest
@Preview(name = "ConnectionsPhoneDark", showBackground = true, widthDp = 412, heightDp = 915, uiMode = Configuration.UI_MODE_NIGHT_YES)
@Composable
fun ConnectionsPhoneDarkScreenshot() {
    PreviewFrame(dark = true) {
        ConnectionsScreen(
            running = true,
            excludedPackages = setOf("com.android.chrome"),
            perAppMode = AndroidPerAppMode.INCLUDE,
            onFetchConnections = { PREVIEW_SAMPLE_CONNECTIONS },
            onInspectConnection = { PREVIEW_SAMPLE_CONNECTIONS.firstOrNull() },
            onResolveOwnerPackage = { "com.android.chrome (UID 10214)" },
            onCloseMatching = { emptySet() },
            onCloseAllConnections = { true },
            onCreateRuleFromConnection = { host, _, _ -> "已添加 $host" },
            onBypassPackage = {},
            windowSizeClass = NexusWindowSizeClass.COMPACT,
            contentPadding = PaddingValues(16.dp),
            downloadRateBps = 5_557_452L,
            uploadRateBps = 480_051L,
        )
    }
}

@PreviewTest
@Preview(name = "RoutingAndHostLight", showBackground = true, widthDp = 412, heightDp = 1200)
@Composable
fun RoutingAndHostLightScreenshot() {
    PreviewFrame(dark = false) {
        Column(
            modifier = Modifier
                .verticalScroll(rememberScrollState())
                .padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            RoutingSchemesPane(
                state = PREVIEW_SAMPLE_WORKSPACE,
                actions = WorkspaceUiActions(),
                onFeedback = {},
            )
            RoutingRulesPane(
                state = PREVIEW_SAMPLE_WORKSPACE,
                actions = WorkspaceUiActions(),
                onOpenAddRuleModal = {},
                onOpenDiagnostics = {},
                onFeedback = {},
            )
            HostSettingsCard(
                host = PREVIEW_SAMPLE_WORKSPACE.host,
                onUpdateHost = {},
                onOpenSplitTunnel = {},
            )
        }
    }
}

@PreviewTest
@Preview(name = "LogsPhoneLight", showBackground = true, widthDp = 412, heightDp = 915)
@Composable
fun LogsPhoneLightScreenshot() {
    PreviewFrame(dark = false) {
        LogsScreen(
            logs = PREVIEW_SAMPLE_LOGS,
            logSearch = "",
            onLogSearchChange = {},
            logLevel = "trace",
            onLogLevelChange = {},
            onRefreshLogs = {},
            onShareLogs = {},
            contentPadding = PaddingValues(16.dp),
            running = true,
            wsStreaming = true,
            onSetCoreLogLevel = { true },
        )
    }
}

@PreviewTest
@Preview(name = "SettingsPhoneDark", showBackground = true, widthDp = 412, heightDp = 915, uiMode = Configuration.UI_MODE_NIGHT_YES)
@Composable
fun SettingsPhoneDarkScreenshot() {
    PreviewFrame(dark = true) {
        ConfigScreen(
            diagnostic = "",
            onDiagnosticChange = {},
            windowSizeClass = NexusWindowSizeClass.COMPACT,
            contentPadding = PaddingValues(16.dp),
            onOpenSplitTunnel = {},
            onOpenDiagnostics = {},
            workspaceState = PREVIEW_SAMPLE_WORKSPACE,
        )
    }
}
