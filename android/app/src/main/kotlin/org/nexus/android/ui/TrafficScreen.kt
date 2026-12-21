package org.nexus.android.ui

import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.calculateEndPadding
import androidx.compose.foundation.layout.calculateStartPadding
import androidx.compose.foundation.layout.consumeWindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.unit.dp
import org.nexus.android.bridge.ipc.ActiveConnectionSnapshot
import org.nexus.android.bridge.workspace.AndroidPerAppMode

/**
 * Tab 4 — Monitor (`监控`): segmented switcher hosting `连接 | 日志`.
 */
@Composable
fun TrafficScreen(
    subTab: Int,
    onSelectSubTab: (Int) -> Unit,
    running: Boolean,
    powerSave: Boolean,
    excludedPackages: Set<String>,
    perAppMode: AndroidPerAppMode,
    onFetchConnections: suspend () -> List<ActiveConnectionSnapshot>?,
    wsActive: Boolean,
    wsConnections: List<ActiveConnectionSnapshot>?,
    onInspectConnection: suspend (Long) -> ActiveConnectionSnapshot?,
    onResolveOwnerPackage: suspend (ActiveConnectionSnapshot) -> String?,
    onCloseMatching: suspend (List<Long>) -> Set<Long>,
    onCloseAllConnections: suspend () -> Boolean,
    onCreateRuleFromConnection: suspend (targetHost: String, action: String, outbound: String) -> String,
    onBypassPackage: (packageName: String) -> Unit,
    onDiagnoseHost: ((host: String) -> Unit)?,
    downloadRateBps: Long,
    uploadRateBps: Long,
    logs: List<UiLogLine>,
    logSearch: String,
    onLogSearchChange: (String) -> Unit,
    logLevel: String,
    onLogLevelChange: (String) -> Unit,
    logsUnavailable: Boolean = false,
    onRefreshLogs: () -> Unit,
    onShareLogs: (String) -> Unit,
    wsStreaming: Boolean,
    coreLogLevel: String,
    onSetCoreLogLevel: (suspend (String) -> Boolean)?,
    windowSizeClass: NexusWindowSizeClass,
    contentPadding: PaddingValues,
    modifier: Modifier = Modifier,
) {
    val layoutDirection = LocalLayoutDirection.current
    val insetStart = contentPadding.calculateStartPadding(layoutDirection)
    val insetEnd = contentPadding.calculateEndPadding(layoutDirection)
    val startPad = insetStart + 16.dp
    val endPad = insetEnd + 16.dp
    val topPad = contentPadding.calculateTopPadding() + 8.dp
    val bottomPad = contentPadding.calculateBottomPadding()
    val childPadding = PaddingValues(start = insetStart, end = insetEnd, top = 4.dp, bottom = bottomPad)

    Column(
        modifier = modifier
            .fillMaxSize()
            .consumeWindowInsets(contentPadding)
            .imePadding(),
    ) {
        SegmentedSubTabBar(
            tabs = listOf(nxT("连接", "Connections"), nxT("日志", "Logs")),
            selectedIndex = subTab,
            onSelect = onSelectSubTab,
            modifier = Modifier.padding(start = startPad, end = endPad, top = topPad, bottom = 6.dp),
        )

        if (subTab == 0) {
            ConnectionsScreen(
                running = running,
                powerSave = powerSave,
                excludedPackages = excludedPackages,
                perAppMode = perAppMode,
                onFetchConnections = onFetchConnections,
                wsActive = wsActive,
                wsConnections = wsConnections,
                onInspectConnection = onInspectConnection,
                onResolveOwnerPackage = onResolveOwnerPackage,
                onCloseMatching = onCloseMatching,
                onCloseAllConnections = onCloseAllConnections,
                onCreateRuleFromConnection = onCreateRuleFromConnection,
                onBypassPackage = onBypassPackage,
                onDiagnoseHost = onDiagnoseHost,
                windowSizeClass = windowSizeClass,
                contentPadding = childPadding,
                downloadRateBps = downloadRateBps,
                uploadRateBps = uploadRateBps,
                modifier = Modifier.weight(1f),
            )
        } else {
            LogsScreen(
                logs = logs,
                logSearch = logSearch,
                onLogSearchChange = onLogSearchChange,
                logLevel = logLevel,
                onLogLevelChange = onLogLevelChange,
                logsUnavailable = logsUnavailable,
                onRefreshLogs = onRefreshLogs,
                onShareLogs = onShareLogs,
                contentPadding = childPadding,
                running = running,
                wsStreaming = wsStreaming,
                coreLogLevel = coreLogLevel,
                onSetCoreLogLevel = onSetCoreLogLevel,
                modifier = Modifier.weight(1f),
            )
        }
    }
}
