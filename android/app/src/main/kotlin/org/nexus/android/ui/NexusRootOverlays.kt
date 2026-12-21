package org.nexus.android.ui

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.PermanentNavigationDrawer
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.hapticfeedback.HapticFeedbackType
import androidx.compose.ui.input.key.Key
import androidx.compose.ui.input.key.KeyEventType
import androidx.compose.ui.input.key.isCtrlPressed
import androidx.compose.ui.input.key.isMetaPressed
import androidx.compose.ui.input.key.key
import androidx.compose.ui.input.key.onPreviewKeyEvent
import androidx.compose.ui.input.key.type
import androidx.compose.ui.platform.LocalHapticFeedback
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.launch
import org.nexus.android.bridge.ipc.DnsQueryResult
import org.nexus.android.bridge.ipc.FakeIpFlushResult
import org.nexus.android.bridge.ipc.LiveRuleSnapshot
import org.nexus.android.bridge.ipc.OutboundGroupSnapshot
import org.nexus.android.ui.theme.NexusTheme

@Composable
internal fun NexusAdaptiveShell(
    windowSizeClass: NexusWindowSizeClass,
    tabs: List<NexusTab>,
    selectedTab: Int,
    currentTab: NexusTab,
    showSplitTunnel: Boolean,
    running: Boolean,
    heroState: HeroConnectionState,
    downloadRateProvider: () -> Long,
    uploadRateProvider: () -> Long,
    onSelectTab: (Int) -> Unit,
    onStartStop: () -> Unit,
    onOpenQuickCommand: () -> Unit,
    scaffoldContent: @Composable () -> Unit,
) {
    val haptic = LocalHapticFeedback.current
    Box(
        modifier = Modifier
            .fillMaxSize()
            .onPreviewKeyEvent { ev ->
                if (ev.type == KeyEventType.KeyDown && ev.key == Key.K && (ev.isCtrlPressed || ev.isMetaPressed)) {
                    onOpenQuickCommand()
                    true
                } else false
            },
    ) {
        when (windowSizeClass) {
            NexusWindowSizeClass.EXPANDED -> PermanentNavigationDrawer(
                drawerContent = {
                    ExpandedDrawerContent(
                        tabs = tabs,
                        selectedTab = selectedTab,
                        showSplitTunnel = showSplitTunnel,
                        heroState = heroState,
                        downloadRateProvider = downloadRateProvider,
                        uploadRateProvider = uploadRateProvider,
                        showQuickPower = showSplitTunnel || currentTab != NexusTab.OVERVIEW,
                        onSelectTab = { idx -> haptic.performHapticFeedback(HapticFeedbackType.TextHandleMove); onSelectTab(idx) },
                        onStartStop = { haptic.performHapticFeedback(HapticFeedbackType.LongPress); onStartStop() },
                    )
                },
                content = scaffoldContent,
            )

            NexusWindowSizeClass.MEDIUM -> Row(modifier = Modifier.fillMaxSize()) {
                MediumNavigationRail(
                    tabs = tabs,
                    selectedTab = selectedTab,
                    showSplitTunnel = showSplitTunnel,
                    running = running,
                    heroState = heroState,
                    showQuickPower = showSplitTunnel || currentTab != NexusTab.OVERVIEW,
                    onSelectTab = onSelectTab,
                    onStartStop = onStartStop,
                )
                Box(modifier = Modifier.weight(1f).fillMaxHeight()) { scaffoldContent() }
            }

            NexusWindowSizeClass.COMPACT -> scaffoldContent()
        }

        StatusBarProtection(modifier = Modifier.align(Alignment.TopCenter))
    }
}

/**
 * Compact top-level error bar rendered when SQLite client DB schema validation fails.
 */
@Composable
internal fun StorageErrorTopBar(message: String) {
    Surface(
        color = MaterialTheme.colorScheme.errorContainer,
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.error.copy(alpha = 0.45f)),
        modifier = Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 4.dp),
        shape = RoundedCornerShape(10.dp),
    ) {
        Text(
            text = "存储锁定 · $message",
            style = MaterialTheme.typography.labelLarge,
            fontWeight = FontWeight.Bold,
            color = MaterialTheme.colorScheme.onErrorContainer,
            maxLines = 2,
            overflow = TextOverflow.Ellipsis,
            modifier = Modifier.fillMaxWidth().padding(horizontal = 12.dp, vertical = 8.dp),
        )
    }
}

/**
 * Compact top-level Raw Config bar rendered ONLY when `active_config_mode == "raw_config:<id>"`.
 * Zero trace in normal Workspace mode.
 */
@Composable
internal fun ActiveRawConfigTopBar(
    name: String,
    onExit: () -> Unit,
) {
    val ext = NexusTheme.colors
    Surface(
        color = ext.warningContainer,
        border = BorderStroke(1.dp, ext.warning.copy(alpha = 0.45f)),
        modifier = Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 4.dp),
        shape = RoundedCornerShape(10.dp),
    ) {
        Row(
            modifier = Modifier.fillMaxWidth().padding(horizontal = 12.dp, vertical = 6.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            Text(
                text = "原始配置 · $name",
                style = MaterialTheme.typography.labelLarge,
                fontWeight = FontWeight.Bold,
                color = ext.warning,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
                modifier = Modifier.weight(1f),
            )
            OutlinedButton(
                onClick = onExit,
                shape = RoundedCornerShape(10.dp),
                contentPadding = PaddingValues(horizontal = 12.dp, vertical = 4.dp),
            ) {
                Text("退出", style = MaterialTheme.typography.labelMedium)
            }
        }
    }
}

@Composable
internal fun NexusRootModals(
    showDiagnostics: Boolean,
    onDismissDiagnostics: () -> Unit,
    showQuickCommand: Boolean,
    quickCommandInitialQuery: String,
    onDismissQuickCommand: () -> Unit,
    running: Boolean,
    outboundMode: String,
    workspaceState: WorkspaceUiState,
    workspaceActions: WorkspaceUiActions,
    telemetry: NexusTelemetryState,
    windowSizeClass: NexusWindowSizeClass,
    scope: CoroutineScope,
    onDiagnostic: (String) -> Unit,
    onFetchLiveRules: suspend () -> List<LiveRuleSnapshot>,
    onQueryDns: suspend (String, String, String) -> DnsQueryResult,
    onFlushFakeIp: suspend () -> FakeIpFlushResult,
    onClearCache: suspend () -> Boolean,
    onClearCacheTarget: (suspend (String) -> Boolean)?,
    onSwitchOutboundMode: suspend (String) -> String,
    onSelectMember: suspend (String, String) -> Boolean,
    onFetchGroups: suspend () -> List<OutboundGroupSnapshot>?,
    onProbeGroup: suspend (String) -> Boolean,
    onOpenSplitTunnel: () -> Unit,
    onCreateRuleFromConnection: suspend (String, String, String) -> String,
    onExplainRule: (suspend (String, String) -> RuleExplainSummary?)?,
) {
    if (showDiagnostics) {
        DiagnosticsSheet(
            running = running,
            workspaceState = workspaceState,
            workspaceActions = workspaceActions,
            onFetchLiveRules = onFetchLiveRules,
            onQueryDns = onQueryDns,
            onFlushFakeIp = onFlushFakeIp,
            onClearCacheTarget = { target -> onClearCacheTarget?.invoke(target) ?: onClearCache() },
            onFeedback = onDiagnostic,
            onDismiss = onDismissDiagnostics,
        )
    }

    if (showQuickCommand) {
        QuickCommandSheet(
            initialQuery = quickCommandInitialQuery,
            running = running,
            outboundMode = outboundMode,
            groups = telemetry.cachedGroups,
            windowSizeClass = windowSizeClass,
            onDismiss = onDismissQuickCommand,
            onSwitchMode = { m ->
                scope.launch {
                    onDiagnostic(onSwitchOutboundMode(m))
                    if (running) telemetry.recordOnset(if (m == "global") "全局" else if (m == "direct") "直连" else "规则")
                }
            },
            onSelectNode = { g, m ->
                val label = telemetry.cachedGroups.firstOrNull { it.tag == g }?.members?.firstOrNull { it.name == m }?.label ?: m
                scope.launch {
                    if (onSelectMember(g, m)) {
                        telemetry.recordOnset(label)
                        telemetry.applyPrimaryGroups(onFetchGroups(), g)
                        onDiagnostic("已切换 $label")
                    }
                }
            },
            onProbeAll = {
                findProbeableGroupTag(telemetry.cachedGroups, telemetry.activeExit.groupTag)?.let { t ->
                    scope.launch {
                        if (onProbeGroup(t)) telemetry.applyPrimaryGroups(onFetchGroups(), t)
                        else onDiagnostic("未能确认测速结果")
                    }
                } ?: run { onDiagnostic("无可测速组") }
            },
            onFlushFakeIp = { scope.launch { onDiagnostic(onFlushFakeIp().message.ifBlank { "FakeIP 已刷新" }) } },
            onClearCache = { scope.launch { onDiagnostic(if (onClearCache()) "缓存已清理" else "清理失败") } },
            onOpenSplitTunnel = onOpenSplitTunnel,
            onCreateRuleForHost = { h, a, o -> scope.launch { onDiagnostic(onCreateRuleFromConnection(h, a, o)) } },
            onExplainRule = onExplainRule,
            onQueryDns = { host -> onQueryDns(host, "A", "") },
        )
    }
}
