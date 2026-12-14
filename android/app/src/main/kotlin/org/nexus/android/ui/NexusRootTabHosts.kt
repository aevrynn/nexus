package org.nexus.android.ui

import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.launch
import org.nexus.android.bridge.ipc.ActiveConnectionSnapshot
import org.nexus.android.bridge.ipc.OutboundProbeResult
import org.nexus.android.bridge.workspace.AndroidPerAppMode

/**
 * Leaf host scoping 1Hz Overview telemetry reads (`uptimeMs`, `metrics`, `downloadRateBps`,
 * `uploadRateBps`, `downloadSamples`, `uploadSamples`, `onsetMarkers`) strictly to Overview
 * so switching to Proxies / Routing / Settings / SplitTunnel incurs zero 1Hz recompositions.
 */
@Composable
internal fun OverviewTabHost(
    heroState: HeroConnectionState,
    running: Boolean,
    powerSave: Boolean,
    activeTargetTitle: String,
    outboundMode: String,
    workspaceState: WorkspaceUiState,
    workspaceActions: WorkspaceUiActions,
    telemetry: NexusTelemetryState,
    liveRuntimeHealth: RuntimeHealthUi,
    diagnostic: String,
    errorDetail: String,
    windowSizeClass: NexusWindowSizeClass,
    contentPadding: PaddingValues,
    scope: CoroutineScope,
    onSetDiagnostic: (String) -> Unit,
    onStartStop: () -> Unit,
    onSwitchOutboundMode: suspend (String) -> String,
    onImportRawConfig: suspend (String) -> String,
    onImportSubscription: suspend (String, String) -> String,
    onImportShareLink: suspend (String) -> String,
    onProbeOutbound: (suspend (String) -> OutboundProbeResult)? = null,
    onRestartCore: () -> Unit,
    onOpenProxies: () -> Unit,
    onOpenRouting: () -> Unit,
    onOpenTraffic: () -> Unit,
    onOpenSettings: () -> Unit,
    onOpenTunSettings: () -> Unit = onOpenSettings,
    onOpenInboundSettings: () -> Unit = onOpenSettings,
) {
    var probingExit by remember { mutableStateOf(false) }
    val isEn = LocalNexusLang.current
    OverviewScreen(
        heroState = heroState,
        powerSave = powerSave,
        uptimeMs = telemetry.uptimeMs,
        activeTargetTitle = activeTargetTitle,
        outboundMode = outboundMode,
        hasAnyOutbound = workspaceState.hasAnyOutbound,
        activeExit = telemetry.activeExit,
        workspaceState = workspaceState,
        metrics = telemetry.metrics,
        downloadRateBps = telemetry.downloadRateBps,
        uploadRateBps = telemetry.uploadRateBps,
        downloadSamples = telemetry.downloadSamples,
        uploadSamples = telemetry.uploadSamples,
        diagnostic = diagnostic,
        errorDetail = errorDetail,
        windowSizeClass = windowSizeClass,
        contentPadding = contentPadding,
        onStartStop = onStartStop,
        onSwitchOutboundMode = { m ->
            scope.launch {
                onSetDiagnostic(onSwitchOutboundMode(m))
                if (running) telemetry.recordOnset(if (m == "global") "全局" else if (m == "direct") "直连" else "规则")
            }
        },
        onSelectRoutingScheme = { schemeId ->
            scope.launch {
                onSetDiagnostic(workspaceActions.onSelectRoutingScheme(schemeId))
                if (running) telemetry.recordOnset("规则")
            }
        },
        onQuickPasteImport = { raw ->
            scope.launch {
                onSetDiagnostic(
                    importClipboardPayload(
                        raw = raw,
                        onImportWorkspaceShare = workspaceActions.onImportShareUri,
                        onImportWorkspaceBackup = workspaceActions.onImportWorkspaceJson,
                        onImportRawConfig = onImportRawConfig,
                        onImportSubscription = onImportSubscription,
                        onImportShareLink = onImportShareLink,
                    ),
                )
                onOpenProxies()
            }
        },
        onOpenProxies = onOpenProxies,
        onOpenRouting = onOpenRouting,
        onOpenTraffic = onOpenTraffic,
        onOpenSettings = onOpenSettings,
        onOpenTunSettings = onOpenTunSettings,
        onOpenInboundSettings = onOpenInboundSettings,
        onsetMarkers = telemetry.onsetMarkers,
        runtimeHealth = liveRuntimeHealth,
        isProbingExit = probingExit,
        onProbeActiveExit = if (running && onProbeOutbound != null && telemetry.activeExit.memberName.isNotBlank()) {
            {
                if (!probingExit) {
                    scope.launch {
                        probingExit = true
                        try {
                            val exit = telemetry.activeExit
                            val res = onProbeOutbound(exit.memberName)
                            if (res.ok) {
                                val fail = res.state.equals("timeout", true) || res.state.equals("unreachable", true) || res.state.equals("down", true) || res.state.equals("failed", true)
                                val nextLat = if (fail) 0L else res.latencyMs
                                telemetry.activeExit = exit.copy(latencyMs = nextLat, state = res.state)
                                onSetDiagnostic(if (nextLat > 0L) "${exit.displayLabel} · ${nextLat} ms" else "${exit.displayLabel} · ${if (isEn) "Unavailable" else "不可用"}")
                            } else {
                                onSetDiagnostic(if (isEn) "Probe failed" else "测速失败")
                            }
                        } finally {
                            probingExit = false
                        }
                    }
                }
            }
        } else null,
        onCopyListen = { addr -> onSetDiagnostic(if (isEn) "Copied $addr" else "已复制 $addr") },
        onRestartCore = onRestartCore,
    )
}

/**
 * Leaf host scoping Traffic telemetry reads (`wsLiveConnections`, `downloadRateBps`,
 * `uploadRateBps`, `ringLogs`, `logsSseActive`) strictly to the Traffic tab.
 */
@Composable
internal fun TrafficTabHost(
    subTab: Int,
    onSelectSubTab: (Int) -> Unit,
    running: Boolean,
    powerSave: Boolean,
    excludedPackages: Set<String>,
    perAppMode: AndroidPerAppMode,
    telemetry: NexusTelemetryState,
    localLogs: List<UiLogLine>,
    logSearch: String,
    onLogSearchChange: (String) -> Unit,
    logLevel: String,
    onLogLevelChange: (String) -> Unit,
    coreLogLevel: String,
    windowSizeClass: NexusWindowSizeClass,
    contentPadding: PaddingValues,
    scope: CoroutineScope,
    onFetchConnections: suspend () -> List<ActiveConnectionSnapshot>,
    onInspectConnection: suspend (Long) -> ActiveConnectionSnapshot?,
    onResolveOwnerPackage: suspend (ActiveConnectionSnapshot) -> String?,
    onCloseConnection: suspend (Long) -> Boolean,
    onCloseAllConnections: suspend () -> Boolean,
    onCreateRuleFromConnection: suspend (String, String, String) -> String,
    onBypassPackage: (String) -> Unit,
    onDiagnoseHost: (String) -> Unit,
    onFetchLogs: suspend (String, String) -> List<UiLogLine>,
    onShareLogs: (String) -> Unit,
    onSetCoreLogLevel: (suspend (String) -> Boolean)?,
) {
    TrafficScreen(
        subTab = subTab,
        onSelectSubTab = onSelectSubTab,
        running = running,
        powerSave = powerSave,
        excludedPackages = excludedPackages,
        perAppMode = perAppMode,
        onFetchConnections = onFetchConnections,
        wsActive = telemetry.wsActive && !powerSave,
        wsConnections = telemetry.wsLiveConnections,
        onInspectConnection = onInspectConnection,
        onResolveOwnerPackage = onResolveOwnerPackage,
        onCloseConnection = onCloseConnection,
        onCloseAllConnections = onCloseAllConnections,
        onCreateRuleFromConnection = onCreateRuleFromConnection,
        onBypassPackage = onBypassPackage,
        onDiagnoseHost = onDiagnoseHost,
        downloadRateBps = telemetry.downloadRateBps,
        uploadRateBps = telemetry.uploadRateBps,
        logs = if (telemetry.ringLogs.isNotEmpty()) telemetry.ringLogs else localLogs,
        logSearch = logSearch,
        onLogSearchChange = onLogSearchChange,
        logLevel = logLevel,
        onLogLevelChange = onLogLevelChange,
        onRefreshLogs = { scope.launch { telemetry.ringLogs = onFetchLogs(logLevel, logSearch) } },
        onShareLogs = onShareLogs,
        sseStreaming = telemetry.logsSseActive,
        coreLogLevel = coreLogLevel,
        onSetCoreLogLevel = onSetCoreLogLevel,
        windowSizeClass = windowSizeClass,
        contentPadding = contentPadding,
    )
}
