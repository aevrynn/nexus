package org.nexus.android.ui

import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.runtime.Composable
import androidx.compose.runtime.key
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.platform.LocalContext
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.launch
import kotlinx.coroutines.ensureActive
import org.nexus.android.bridge.ipc.EndpointStatusSnapshot
import org.nexus.android.bridge.ipc.ActiveConnectionSnapshot
import org.nexus.android.bridge.ipc.OutboundProbeResult
import org.nexus.android.bridge.workspace.AndroidPerAppMode

internal fun ActiveExitSummary.sameProbeTarget(other: ActiveExitSummary): Boolean =
    memberName.isNotBlank() && groupTag == other.groupTag && memberName == other.memberName

/**
 * Leaf host scoping 1Hz Overview telemetry reads (`uptimeMs`, `metrics`, `downloadRateBps`,
 * `uploadRateBps`, `downloadSamples`, `uploadSamples`, `onsetMarkers`) strictly to Overview
 * so switching to Proxies / Routing / Settings / SplitTunnel incurs zero 1Hz recompositions.
 */
@Composable
internal fun OverviewTabHost(
    onFetchEndpoints: (suspend () -> List<EndpointStatusSnapshot>)? = null,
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
    onSwitchOutboundMode: (String) -> Unit,
    onImportRawConfig: suspend (String) -> String,
    onImportSubscription: suspend (String, String) -> String,
    onImportShareLink: suspend (String) -> String,
    onProbeOutbound: (suspend (String) -> OutboundProbeResult)? = null,
    onRestartCore: () -> Unit,
    onSelectExit: suspend (String, String) -> Boolean,
    onOpenProxies: () -> Unit,
    onOpenTraffic: () -> Unit,
    onOpenSettings: () -> Unit,
    onOpenTunSettings: () -> Unit = onOpenSettings,
    onOpenInboundSettings: () -> Unit = onOpenSettings,
) {
    val target = telemetry.activeExit
    val group = if (running) telemetry.cachedGroups.firstOrNull {
        it.tag == target.groupTag && it.members.isNotEmpty() &&
            (it.mode.equals("select", true) || it.mode.equals("selector", true) || it.mode.equals("url-test", true))
    } else null
    var picking by remember(group?.tag, outboundMode) { mutableStateOf(false) }
    if (picking && group != null) {
        QuickOutboundSheet(
            group, onSelectExit,
            onManage = { picking = false; onOpenProxies() },
            onDismiss = { picking = false },
        )
    }
    val probeScope = key(running, outboundMode, target.groupTag, target.memberName) { rememberCoroutineScope() }
    var probingExit by remember(probeScope) { mutableStateOf(false) }
    val isEn = LocalNexusLang.current
    val setup = !running && heroState != HeroConnectionState.STARTING && workspaceState.needsOutboundSetup
    var adding by rememberSaveable(setup) { mutableStateOf(false) }
    if (adding) {
        ProfileEditorSheet(
            editingOutbound = null,
            defaultSubId = "manual",
            workspaceState = workspaceState,
            workspaceActions = workspaceActions,
            onFeedback = onSetDiagnostic,
            onDismiss = { adding = false },
        )
    }
    val context = LocalContext.current
    val clipboardEmpty = nxT("剪贴板为空", "Clipboard is empty")
    fun pasteOutbound() {
        scope.launch {
            val raw = context.readClipboardText()
            if (raw.isEmpty()) {
                onSetDiagnostic(clipboardEmpty)
                return@launch
            }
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
    }
    val endpoints = rememberPendingLogins(
        running, powerSave, workspaceState.document, telemetry, onFetchEndpoints,
    )
    OverviewScreen(
        pendingLogins = endpoints,
        heroState = heroState,
        powerSave = powerSave,
        uptimeMs = telemetry.uptimeMs,
        activeTargetTitle = activeTargetTitle,
        outboundMode = outboundMode,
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
        onStartStop = { if (setup) adding = true else onStartStop() },
        onSwitchOutboundMode = onSwitchOutboundMode,
        onSelectRoutingScheme = { schemeId ->
            scope.launch {
                onSetDiagnostic(workspaceActions.onSelectRoutingScheme(schemeId))
                if (running) telemetry.recordOnset("规则")
            }
        },
        onQuickPasteImport = if (setup) ::pasteOutbound else null,
        onOpenProxies = { if (group != null) picking = true else onOpenProxies() },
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
                    probingExit = true
                    probeScope.launch {
                        try {
                            val res = onProbeOutbound(target.memberName)
                            ensureActive()
                            val exit = telemetry.activeExit
                            if (!exit.sameProbeTarget(target)) return@launch
                            if (res.ok) {
                                val nextLat = if (isLatencyFailed(res.latencyMs, res.state)) 0L else res.latencyMs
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
 * `uploadRateBps`, `ringLogs`, `logsWsActive`) strictly to the Traffic tab.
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
    onFetchConnections: suspend () -> List<ActiveConnectionSnapshot>?,
    onInspectConnection: suspend (Long) -> ActiveConnectionSnapshot?,
    onResolveOwnerPackage: suspend (ActiveConnectionSnapshot) -> String?,
    onCloseMatching: suspend (List<Long>) -> Set<Long>,
    onCloseAllConnections: suspend () -> Boolean,
    onCreateRuleFromConnection: suspend (String, String, String) -> String,
    onBypassPackage: (String) -> Unit,
    onDiagnoseHost: (String) -> Unit,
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
        onCloseMatching = onCloseMatching,
        onCloseAllConnections = onCloseAllConnections,
        onCreateRuleFromConnection = onCreateRuleFromConnection,
        onBypassPackage = onBypassPackage,
        onDiagnoseHost = onDiagnoseHost,
        downloadRateBps = telemetry.downloadRateBps,
        uploadRateBps = telemetry.uploadRateBps,
        logs = telemetry.ringLogs ?: localLogs,
        logSearch = logSearch,
        onLogSearchChange = onLogSearchChange,
        logLevel = logLevel,
        onLogLevelChange = onLogLevelChange,
        onRefreshLogs = { telemetry.logRefreshVersion++ },
        logsUnavailable = telemetry.logsUnavailable,
        onShareLogs = onShareLogs,
        wsStreaming = telemetry.logsWsActive,
        coreLogLevel = coreLogLevel,
        onSetCoreLogLevel = onSetCoreLogLevel,
        windowSizeClass = windowSizeClass,
        contentPadding = contentPadding,
    )
}
