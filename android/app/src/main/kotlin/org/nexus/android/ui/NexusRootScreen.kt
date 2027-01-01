package org.nexus.android.ui

import androidx.activity.compose.BackHandler
import androidx.compose.animation.AnimatedContent
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.WindowInsetsSides
import androidx.compose.foundation.layout.calculateEndPadding
import androidx.compose.foundation.layout.calculateStartPadding
import androidx.compose.foundation.layout.displayCutout
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.only
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.layout.windowInsetsPadding
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.derivedStateOf
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.input.nestedscroll.nestedScroll
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.LocalLifecycleOwner
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.launch
import org.nexus.android.apps.InstalledAppEntry
import org.nexus.android.bridge.ipc.EndpointStatusSnapshot
import org.nexus.android.bridge.ipc.ActiveConnectionSnapshot
import org.nexus.android.bridge.ipc.DnsQueryResult
import org.nexus.android.bridge.ipc.FakeIpFlushResult
import org.nexus.android.bridge.ipc.LiveRuleSnapshot
import org.nexus.android.bridge.ipc.LiveStatusSnapshot
import org.nexus.android.bridge.ipc.LogRingEntry
import org.nexus.android.bridge.ipc.MetricsSummary
import org.nexus.android.bridge.ipc.OutboundGroupSnapshot
import org.nexus.android.bridge.ipc.OutboundProbeResult
import org.nexus.android.bridge.ipc.WsEvent
import org.nexus.android.bridge.vpn.VpnTunnelState

@OptIn(ExperimentalMaterial3Api::class)
@Composable
internal fun NexusRootScreen(
    running: Boolean,
    tunnelState: VpnTunnelState = if (running) VpnTunnelState.RUNNING else VpnTunnelState.STOPPED,
    startedAtMs: Long = 0L,
    lastError: String = "",
    powerSave: Boolean,
    localLogs: List<UiLogLine>,
    activeTargetTitle: String = "",
    excludedPackages: Set<String>,
    workspaceState: WorkspaceUiState = WorkspaceUiState(),
    workspaceActions: WorkspaceUiActions = WorkspaceUiActions(),
    externalToast: String = "",
    onConsumeExternalToast: () -> Unit = {},
    onToggleExcluded: (String, Boolean) -> Unit,
    onBypassFromConnection: ((String) -> Unit)? = null,
    onAddExcludedBatch: ((Set<String>) -> Unit)? = null,
    onStartStop: (Boolean) -> Unit,
    onRestartVpn: () -> Unit = {},
    onSwitchOutboundMode: suspend (mode: String) -> Boolean = { false },
    onCreateRuleFromConnection: suspend (host: String, action: String, outbound: String) -> String = { _, _, _ -> "" },
    onImportRawConfig: suspend (String) -> String = { "" },
    onImportShareLink: suspend (String) -> String = { "" },
    onImportSubscription: suspend (String, String) -> String = { _, _ -> "" },
    onRefreshMetrics: suspend () -> MetricsSummary,
    onFetchStatus: (suspend () -> LiveStatusSnapshot?)? = null,
    onFetchEndpoints: (suspend () -> List<EndpointStatusSnapshot>)? = null,
    onClearCache: suspend () -> Boolean,
    onClearCacheTarget: (suspend (String) -> Boolean)? = null,
    onFetchGroups: suspend () -> List<OutboundGroupSnapshot>?,
    onFetchConnections: suspend () -> List<ActiveConnectionSnapshot>?,
    onInspectConnection: suspend (Long) -> ActiveConnectionSnapshot?,
    onResolveOwnerPackage: suspend (ActiveConnectionSnapshot) -> String?,
    onCloseMatching: suspend (List<Long>) -> Set<Long>,
    onCloseAllConnections: suspend () -> Boolean,
    onSelectMember: suspend (String, String) -> Boolean,
    onResetAuto: suspend (String) -> Boolean,
    onProbeGroup: suspend (String) -> Boolean,
    onProbeOutbound: (suspend (String) -> OutboundProbeResult)? = null,
    onFetchLiveRules: suspend () -> List<LiveRuleSnapshot> = { emptyList() },
    onQueryDns: suspend (String, String, String) -> DnsQueryResult = { _, _, _ -> DnsQueryResult(false, errorMessage = "未连接") },
    onFlushFakeIp: suspend () -> FakeIpFlushResult = { FakeIpFlushResult(false, message = "未连接") },
    onExplainRule: (suspend (target: String, routeMode: String) -> RuleExplainSummary?)? = null,
    onSetCoreLogLevel: (suspend (String) -> Boolean)? = null,
    commandShortcutNonce: Int = 0,
    wsStream: ((channels: List<String>, since: Long, intervalMs: Int) -> Flow<WsEvent>)? = null,
    onFetchLogs: suspend () -> List<UiLogLine>?,
    onShareLogs: (String) -> Unit,
    previewMetrics: MetricsSummary? = null,
    previewApps: List<InstalledAppEntry>? = null,
    previewDownloadSamples: List<Long>? = null,
    previewUploadSamples: List<Long>? = null,
    previewActiveExit: ActiveExitSummary? = null,
    previewOnsetMarkers: List<SparklineOnset>? = null,
    previewCachedGroups: List<OutboundGroupSnapshot>? = null,
) {
    val scope = rememberCoroutineScope()
    val lifecycleOwner = LocalLifecycleOwner.current
    val layoutDirection = LocalLayoutDirection.current
    val windowSizeClass = rememberWindowSizeClass()
    val tabs = NexusTab.entries

    var logSearch by rememberSaveable { mutableStateOf("") }
    var logLevel by rememberSaveable { mutableStateOf("trace") }
    var selectedTab by rememberSaveable { mutableIntStateOf(0) }
    var trafficSubTab by rememberSaveable { mutableIntStateOf(0) }
    var showSplitTunnel by rememberSaveable { mutableStateOf(false) }
    var showDiagnostics by rememberSaveable { mutableStateOf(false) }
    var showQuickCommand by rememberSaveable { mutableStateOf(false) }
    var quickCommandInitialQuery by rememberSaveable { mutableStateOf("") }
    var settingsFocusTarget by rememberSaveable { mutableStateOf<SettingsSectionTarget?>(null) }
    var settingsFocusNonce by rememberSaveable { mutableIntStateOf(0) }
    var diagnostic by remember { mutableStateOf("") }

    LaunchedEffect(externalToast) {
        if (externalToast.isNotBlank()) {
            diagnostic = externalToast
            onConsumeExternalToast()
        }
    }

    LaunchedEffect(commandShortcutNonce) {
        if (commandShortcutNonce > 0) {
            quickCommandInitialQuery = ""
            showQuickCommand = true
        }
    }

    val currentTab = tabs[selectedTab.coerceIn(0, tabs.lastIndex)]
    val outboundMode = workspaceState.outboundMode.ifBlank { "rule" }
    val perAppMode = workspaceState.host.android.perAppMode
    val activeRaw = workspaceState.document.activeRawConfig()

    val telemetry = rememberNexusTelemetryState(
        running = running,
        powerSave = powerSave,
        startedAtMs = startedAtMs,
        currentTab = currentTab,
        trafficSubTab = if (trafficSubTab == 0) "connections" else "logs",
        lifecycleOwner = lifecycleOwner,
        onRefreshMetrics = onRefreshMetrics,
        onFetchStatus = onFetchStatus,
        onFetchGroups = onFetchGroups,
        onFetchLogs = onFetchLogs,
        wsStream = wsStream,
        previewMetrics = previewMetrics,
        previewDownloadSamples = previewDownloadSamples,
        previewUploadSamples = previewUploadSamples,
        previewActiveExit = previewActiveExit,
        previewOnsetMarkers = previewOnsetMarkers,
        previewCachedGroups = previewCachedGroups,
    )

    val english = LocalNexusLang.current
    var changingMode by remember { mutableStateOf(false) }
    val switchMode: (String) -> Unit = { mode ->
        if (!changingMode && mode != outboundMode) {
            changingMode = true
            scope.launch {
                try {
                    val changed = onSwitchOutboundMode(mode)
                    diagnostic = if (changed) "" else if (english) "Could not switch routing mode" else "模式切换失败"
                    if (changed && running) telemetry.recordOnset(modeLabel(mode, english))
                } finally {
                    changingMode = false
                }
            }
        }
    }

    BackHandler(enabled = showSplitTunnel) { showSplitTunnel = false }

    val liveRuntimeHealth by remember(running, telemetry, workspaceState.runtimeHealth) {
        derivedStateOf {
            resolveRuntimeHealthUi(running, telemetry.liveStatus, workspaceState.runtimeHealth)
        }
    }
    val heroState by remember(running, tunnelState, telemetry, workspaceState.runtimeHealth) {
        derivedStateOf {
            val exit = telemetry.activeExit
            val exitTimedOut = running && exit.memberName.isNotEmpty() && isLatencyFailed(exit.latencyMs, exit.state)
            when {
                tunnelState == VpnTunnelState.STARTING -> HeroConnectionState.STARTING
                tunnelState == VpnTunnelState.ERROR -> HeroConnectionState.ERROR
                running && (exitTimedOut || liveRuntimeHealth.hasDegradedComponents) -> HeroConnectionState.DEGRADED
                running -> HeroConnectionState.CONNECTED
                else -> HeroConnectionState.STANDBY
            }
        }
    }

    val scrollBehavior = TopAppBarDefaults.pinnedScrollBehavior()
    LaunchedEffect(selectedTab, showSplitTunnel) { scrollBehavior.state.contentOffset = 0f }

    val scaffoldContent: @Composable () -> Unit = {
        Scaffold(
            modifier = Modifier.fillMaxSize().nestedScroll(scrollBehavior.nestedScrollConnection),
            containerColor = MaterialTheme.colorScheme.surface,
            topBar = {
                Column(modifier = Modifier.fillMaxWidth()) {
                    NexusTopAppBar(
                        showSplitTunnel = showSplitTunnel,
                        perAppMode = perAppMode,
                        currentTab = currentTab,
                        windowSizeClass = windowSizeClass,
                        heroState = heroState,
                        scrollBehavior = scrollBehavior,
                        onCloseSplitTunnel = { showSplitTunnel = false },
                        onOpenQuickCommand = {
                            quickCommandInitialQuery = ""
                            showQuickCommand = true
                        },
                    )
                    if (workspaceState.isStorageBlocked && !showSplitTunnel) {
                        StorageErrorTopBar(message = workspaceState.storageError)
                    }
                    if (activeRaw != null && !showSplitTunnel) {
                        ActiveRawConfigTopBar(
                            name = activeRaw.displayName,
                            onExit = { scope.launch { diagnostic = workspaceActions.onExitRawConfig() } },
                        )
                    }
                    if (running && liveRuntimeHealth.restartRequired && currentTab != NexusTab.OVERVIEW && !showSplitTunnel) {
                        RuntimeHealthNoticeCard(
                            health = liveRuntimeHealth,
                            onRestartCore = onRestartVpn,
                            modifier = Modifier.padding(horizontal = 16.dp, vertical = 4.dp),
                        )
                    }
                }
            },
            bottomBar = {
                if (windowSizeClass == NexusWindowSizeClass.COMPACT && !showSplitTunnel) {
                    CompactBottomChrome(
                        tabs = tabs,
                        selectedTab = selectedTab,
                        onSelectTab = { idx ->
                            settingsFocusTarget = null
                            selectedTab = idx
                        },
                    )
                }
            },
        ) { innerPadding ->
            val screenPadding = PaddingValues(
                start = innerPadding.calculateStartPadding(layoutDirection) + 16.dp,
                end = innerPadding.calculateEndPadding(layoutDirection) + 16.dp,
                top = innerPadding.calculateTopPadding() + 8.dp,
                bottom = innerPadding.calculateBottomPadding() + 16.dp,
            )

            Box(
                modifier = Modifier
                    .fillMaxSize()
                    .windowInsetsPadding(WindowInsets.displayCutout.only(WindowInsetsSides.Horizontal)),
                contentAlignment = Alignment.TopCenter,
            ) {
                Box(modifier = Modifier.widthIn(max = 1120.dp).fillMaxSize()) {
                    if (showSplitTunnel) {
                        val h = workspaceState.host
                        SplitTunnelScreen(
                            running = running,
                            excludedPackages = excludedPackages,
                            onToggleExcluded = onToggleExcluded,
                            onRestartVpn = onRestartVpn,
                            windowSizeClass = windowSizeClass,
                            contentPadding = innerPadding,
                            previewApps = previewApps,
                            perAppMode = h.android.perAppMode,
                            onPerAppModeChange = { m -> scope.launch { val _ = workspaceActions.onUpdateHost(h.copy(android = h.android.copy(perAppMode = m))) } },
                            excludeSelfFromVpn = h.android.excludeSelfFromVpn,
                            onToggleExcludeSelf = { v -> scope.launch { val _ = workspaceActions.onUpdateHost(h.copy(android = h.android.copy(excludeSelfFromVpn = v))) } },
                            allowBypass = h.android.allowBypass,
                            onToggleAllowBypass = { v -> scope.launch { val _ = workspaceActions.onUpdateHost(h.copy(android = h.android.copy(allowBypass = v))) } },
                            onAddExcludedBatch = onAddExcludedBatch,
                        )
                    } else {
                        val reducedMotion = isReducedMotionEnabled()
                        AnimatedContent(
                            targetState = currentTab,
                            transitionSpec = { nexusPageTransition(reducedMotion) },
                            label = "nexusTabTransition",
                        ) { tab ->
                            when (tab) {
                                NexusTab.OVERVIEW -> OverviewTabHost(
                                    onFetchEndpoints = onFetchEndpoints,
                                    heroState = heroState,
                                    running = running,
                                    powerSave = powerSave,
                                    activeTargetTitle = activeTargetTitle,
                                    outboundMode = outboundMode,
                                    workspaceState = workspaceState,
                                    workspaceActions = workspaceActions,
                                    telemetry = telemetry,
                                    liveRuntimeHealth = liveRuntimeHealth,
                                    diagnostic = diagnostic,
                                    errorDetail = lastError,
                                    windowSizeClass = windowSizeClass,
                                    contentPadding = screenPadding,
                                    scope = scope,
                                    onSetDiagnostic = { diagnostic = it },
                                    onStartStop = { onStartStop(running) },
                                    onSwitchOutboundMode = switchMode,
                                    onImportRawConfig = onImportRawConfig,
                                    onImportSubscription = onImportSubscription,
                                    onImportShareLink = onImportShareLink,
                                    onProbeOutbound = onProbeOutbound,
                                    onRestartCore = onRestartVpn,
                                    onSelectExit = { group, member ->
                                        onSelectMember(group, member).also { ok ->
                                            if (ok) telemetry.applyPrimaryGroups(onFetchGroups(), group)
                                        }
                                    },
                                    onOpenProxies = { selectedTab = NexusTab.PROXIES.ordinal },
                                    onOpenTraffic = { selectedTab = NexusTab.TRAFFIC.ordinal },
                                    onOpenSettings = {
                                        settingsFocusTarget = null
                                        selectedTab = NexusTab.SETTINGS.ordinal
                                    },
                                    onOpenTunSettings = {
                                        settingsFocusTarget = SettingsSectionTarget.TUN
                                        settingsFocusNonce++
                                        selectedTab = NexusTab.SETTINGS.ordinal
                                    },
                                    onOpenInboundSettings = {
                                        settingsFocusTarget = SettingsSectionTarget.LOCAL_INBOUNDS
                                        settingsFocusNonce++
                                        selectedTab = NexusTab.SETTINGS.ordinal
                                    },
                                )

                                NexusTab.PROXIES -> ProxiesScreen(
                                    running = running,
                                    workspaceState = workspaceState,
                                    workspaceActions = workspaceActions,
                                    onFetchGroups = onFetchGroups,
                                    onSelectMember = { g, m ->
                                        val label = telemetry.cachedGroups
                                            .firstOrNull { it.tag == g }
                                            ?.members?.firstOrNull { it.name == m }?.label ?: m
                                        onSelectMember(g, m).also { ok -> if (ok && running) telemetry.recordOnset(label) }
                                    },
                                    onResetAuto = { g -> onResetAuto(g).also { ok -> if (ok && running) telemetry.recordOnset("自动") } },
                                    onProbeGroup = onProbeGroup,
                                    onProbeOutbound = onProbeOutbound,
                                    windowSizeClass = windowSizeClass,
                                    contentPadding = innerPadding,
                                    onOpenOverview = { selectedTab = NexusTab.OVERVIEW.ordinal },
                                )

                                NexusTab.ROUTING -> RoutingScreen(
                                    workspaceState = workspaceState,
                                    workspaceActions = workspaceActions,
                                    contentPadding = innerPadding,
                                    onOpenDiagnostics = { showDiagnostics = true },
                                    onProbeDomain = { domain -> quickCommandInitialQuery = domain; showQuickCommand = true },
                                )

                                NexusTab.TRAFFIC -> TrafficTabHost(
                                    subTab = trafficSubTab,
                                    onSelectSubTab = { trafficSubTab = it },
                                    running = running,
                                    powerSave = powerSave,
                                    excludedPackages = excludedPackages,
                                    perAppMode = perAppMode,
                                    telemetry = telemetry,
                                    localLogs = localLogs,
                                    logSearch = logSearch,
                                    onLogSearchChange = { logSearch = it },
                                    logLevel = logLevel,
                                    onLogLevelChange = { logLevel = it },
                                    coreLogLevel = workspaceState.host.common.logLevel,
                                    windowSizeClass = windowSizeClass,
                                    contentPadding = innerPadding,
                                    onFetchConnections = onFetchConnections,
                                    onInspectConnection = onInspectConnection,
                                    onResolveOwnerPackage = onResolveOwnerPackage,
                                    onCloseMatching = onCloseMatching,
                                    onCloseAllConnections = onCloseAllConnections,
                                    onCreateRuleFromConnection = onCreateRuleFromConnection,
                                    onBypassPackage = { pkg -> onBypassFromConnection?.invoke(pkg) ?: onToggleExcluded(pkg, true) },
                                    onDiagnoseHost = { host -> quickCommandInitialQuery = host; showQuickCommand = true },
                                    onShareLogs = onShareLogs,
                                    onSetCoreLogLevel = onSetCoreLogLevel,
                                )

                                NexusTab.SETTINGS -> ConfigScreen(
                                    running = running,
                                    diagnostic = diagnostic,
                                    onDiagnosticChange = { diagnostic = it },
                                    windowSizeClass = windowSizeClass,
                                    contentPadding = innerPadding,
                                    onOpenSplitTunnel = { showSplitTunnel = true },
                                    onOpenDiagnostics = { showDiagnostics = true },
                                    workspaceState = workspaceState,
                                    workspaceActions = workspaceActions,
                                    focusTarget = settingsFocusTarget,
                                    focusNonce = settingsFocusNonce,
                                    onConsumeFocus = { settingsFocusTarget = null },
                                )
                            }
                        }
                    }
                }
            }
        }
    }

    NexusAdaptiveShell(
        windowSizeClass = windowSizeClass,
        tabs = tabs,
        selectedTab = selectedTab,
        showSplitTunnel = showSplitTunnel,
        showQuickPower = (showSplitTunnel || currentTab != NexusTab.OVERVIEW) &&
            (running || !workspaceState.needsOutboundSetup),
        running = running,
        heroState = heroState,
        downloadRateProvider = { telemetry.downloadRateBps },
        uploadRateProvider = { telemetry.uploadRateBps },
        onSelectTab = { idx ->
            showSplitTunnel = false
            settingsFocusTarget = null
            selectedTab = idx
        },
        onStartStop = { onStartStop(running) },
        onOpenQuickCommand = { quickCommandInitialQuery = ""; showQuickCommand = true },
        scaffoldContent = scaffoldContent,
    )

    NexusRootModals(
        showDiagnostics = showDiagnostics,
        onDismissDiagnostics = { showDiagnostics = false },
        showQuickCommand = showQuickCommand,
        quickCommandInitialQuery = quickCommandInitialQuery,
        onDismissQuickCommand = { showQuickCommand = false },
        running = running,
        outboundMode = outboundMode,
        workspaceState = workspaceState,
        workspaceActions = workspaceActions,
        telemetry = telemetry,
        windowSizeClass = windowSizeClass,
        scope = scope,
        onDiagnostic = { diagnostic = it },
        onFetchLiveRules = onFetchLiveRules,
        onQueryDns = onQueryDns,
        onFlushFakeIp = onFlushFakeIp,
        onClearCache = onClearCache,
        onClearCacheTarget = onClearCacheTarget,
        onSwitchOutboundMode = switchMode,
        onSelectMember = onSelectMember,
        onFetchGroups = onFetchGroups,
        onProbeGroup = onProbeGroup,
        onOpenSplitTunnel = { showSplitTunnel = true },
        onCreateRuleFromConnection = onCreateRuleFromConnection,
        onExplainRule = onExplainRule,
    )
}
