package org.nexus.android.ui

import android.Manifest
import android.content.Intent
import android.content.pm.PackageManager
import android.graphics.Color as AndroidColor
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.view.KeyEvent
import androidx.activity.ComponentActivity
import androidx.activity.SystemBarStyle
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.core.content.ContextCompat
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.nexus.android.bridge.core.CoreProcessSupervisor
import org.nexus.android.bridge.ipc.CachedTokenReader
import org.nexus.android.bridge.ipc.NexusControlClient
import org.nexus.android.bridge.ipc.NexusWsClient
import org.nexus.android.bridge.ipc.OutboundJsonParser
import org.nexus.android.bridge.model.AndroidStoragePaths
import org.nexus.android.bridge.model.RuntimeSocketPaths
import org.nexus.android.bridge.owner.ConnectionOwnerResolver
import org.nexus.android.bridge.profile.SecretFileIO
import org.nexus.android.bridge.vpn.LaunchProblem
import org.nexus.android.bridge.vpn.NexusVpnService
import org.nexus.android.bridge.vpn.VpnTunnelState
import org.nexus.android.bridge.workspace.NexusClientDatabase
import org.nexus.android.bridge.workspace.RawConfigItem
import org.nexus.android.ui.theme.NexusTheme
import org.nexus.android.ui.theme.resolveEffectiveDarkTheme
import java.util.concurrent.atomic.AtomicBoolean
import org.nexus.android.bridge.ignoreFailure

class MainActivity : ComponentActivity() {
    private lateinit var storagePaths: AndroidStoragePaths
    private lateinit var socketPaths: RuntimeSocketPaths
    private lateinit var db: NexusClientDatabase
    private lateinit var supervisor: CoreProcessSupervisor
    private lateinit var controlClient: NexusControlClient
    private lateinit var wsClient: NexusWsClient
    private val tunnelCoordinator = MainTunnelCoordinator()
    private lateinit var workspaceCoordinator: WorkspaceCoordinator
    private lateinit var syncCoordinator: WorkspaceSyncCoordinator
    private val ioScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val trimInFlight = AtomicBoolean(false)
    private val backupFeedback = MutableSharedFlow<Pair<WorkspaceUiState?, String>>(extraBufferCapacity = 4)
    @Volatile private var controlHttpBaseUrl: String = "http://127.0.0.1:9090"
    private var ownerResolver: ConnectionOwnerResolver? = null
    private var askedNotificationPermission = false
    private var pendingLaunch: TunnelLaunch? = null
    private var launchProblem by mutableStateOf<LaunchProblem?>(null)
    private var commandShortcutNonce by mutableIntStateOf(0)

    override fun dispatchKeyEvent(event: KeyEvent): Boolean {
        if (event.action == KeyEvent.ACTION_DOWN &&
            event.keyCode == KeyEvent.KEYCODE_K &&
            (event.isCtrlPressed || event.isMetaPressed)
        ) {
            commandShortcutNonce++
            return true
        }
        return super.dispatchKeyEvent(event)
    }

    private val vpnPermissionLauncher =
        registerForActivityResult(ActivityResultContracts.StartActivityForResult()) { result ->
            if (result.resultCode == RESULT_OK) dispatchPendingLaunch()
            else if (pendingLaunch != null) {
                pendingLaunch = null
                launchProblem = LaunchProblem.consentDenied
            }
        }

    private val notificationPermissionLauncher =
        registerForActivityResult(ActivityResultContracts.RequestPermission()) { _ ->
            launchVpnConsentOrStart()
        }

    private val exportBackupLauncher =
        registerForActivityResult(ActivityResultContracts.CreateDocument("application/json")) { uri ->
            if (uri == null) return@registerForActivityResult
            ioScope.launch {
                if (workspaceCoordinator.isStorageBlocked) {
                    backupFeedback.tryEmit(null to "存储已锁定 · ${workspaceCoordinator.storageBlockReason}")
                    return@launch
                }
                val msg = runCatching {
                    val json = workspaceCoordinator.workspaceStore.exportPortableJson()
                    contentResolver.openOutputStream(uri)?.use { out ->
                        out.write(json.toByteArray(Charsets.UTF_8))
                    } ?: error("无法写入文件")
                    "备份已导出"
                }.getOrElse { err -> "导出失败: ${err.message}" }
                backupFeedback.tryEmit(null to msg)
            }
        }

    private val importBackupLauncher =
        registerForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
            if (uri == null) return@registerForActivityResult
            ioScope.launch {
                if (workspaceCoordinator.isStorageBlocked) {
                    backupFeedback.tryEmit(null to "存储已锁定 · ${workspaceCoordinator.storageBlockReason}")
                    return@launch
                }
                val res = runCatching {
                    val raw = contentResolver.openInputStream(uri)?.use { input ->
                        String(SecretFileIO.readBoundedBytes(input, 8 * 1024 * 1024), Charsets.UTF_8)
                    } ?: error("无法读取文件")
                    workspaceCoordinator.importPortableWorkspaceJson(raw, running = NexusVpnService.runningState.value)
                }.getOrElse { err -> null to "导入失败: ${err.message}" }
                backupFeedback.tryEmit(res)
            }
        }

    override fun onCreate(savedInstanceState: Bundle?) {
        enableEdgeToEdge()
        window.isNavigationBarContrastEnforced = false
        super.onCreate(savedInstanceState)
        askedNotificationPermission = savedInstanceState?.getBoolean("notificationAsked") == true
        pendingLaunch = savedInstanceState?.getBundle("tunnelLaunch")?.let { TunnelLaunch.restore(it) }

        storagePaths = AndroidStoragePaths.fromContext(this)
        db = NexusClientDatabase.open(this)
        socketPaths = storagePaths.runtimeSockets()
        supervisor = CoreProcessSupervisor(this)
        val tokenReader = CachedTokenReader(socketPaths.controlTokenFile)
        controlClient = NexusControlClient(
            unixSocketPath = socketPaths.controlSocket.absolutePath,
            httpBaseUrlProvider = { controlHttpBaseUrl },
            bearerTokenProvider = { tokenReader.read() },
            onTokenInvalidated = { tokenReader.invalidate() },
        )
        wsClient = controlClient.createWsClient()
        ownerResolver = ConnectionOwnerResolver(applicationContext).apply { start() }
        workspaceCoordinator = WorkspaceCoordinator(
            dataDir = storagePaths.dataDir,
            socketPaths = socketPaths,
            db = db,
            supervisor = supervisor,
            controlClient = controlClient,
            storagePaths = storagePaths,
        )
        syncCoordinator = WorkspaceSyncCoordinator(workspaceCoordinator, socketPaths, supervisor)

        setContent {
            val scope = rememberCoroutineScope()
            var workspaceState by remember { mutableStateOf(WorkspaceUiState()) }
            var externalToast by remember { mutableStateOf("") }

            fun applyWorkspace(
                next: WorkspaceUiState,
                syncConflict: SyncConflictUi? = workspaceState.syncConflict,
            ) {
                controlHttpBaseUrl = NexusControlClient.httpUrlFromListen(next.host.common.controlHttpListen)
                workspaceState = next.copy(
                    isRefreshingSub = workspaceState.isRefreshingSub,
                    isSyncing = workspaceState.isSyncing,
                    syncConflict = syncConflict,
                    isProbingUdp = workspaceState.isProbingUdp,
                    udpProbeResult = workspaceState.udpProbeResult,
                )
            }

            LaunchedEffect(Unit) {
                launch {
                    val initial = workspaceCoordinator.loadInitialState()
                    applyWorkspace(initial)
                    if (initial.isStorageBlocked) {
                        externalToast = initial.storageError
                    } else if (!socketPaths.composedConfigFile.isFile && initial.hasAnyOutbound) {
                        workspaceCoordinator.composeForLaunch()
                    }
                }
                launch {
                    backupFeedback.collect { (nextState, msg) ->
                        if (nextState != null) applyWorkspace(nextState)
                        if (msg.isNotBlank()) externalToast = msg
                    }
                }
            }

            val isEn = isEnglishLanguage(workspaceState.host.android.appLanguage)
            val composeLaunchError = launchProblem?.text(isEn).orEmpty()
            LaunchedEffect(composeLaunchError) {
                if (composeLaunchError.isNotBlank() && NexusVpnService.runningState.value) {
                    externalToast = composeLaunchError
                }
            }

            val themePreset = workspaceState.host.android.themePreset
            val effectiveDark = resolveEffectiveDarkTheme(themePreset, isSystemInDarkTheme())
            LaunchedEffect(effectiveDark) {
                val barStyle = if (effectiveDark) SystemBarStyle.dark(AndroidColor.TRANSPARENT)
                else SystemBarStyle.light(AndroidColor.TRANSPARENT, AndroidColor.TRANSPARENT)
                enableEdgeToEdge(statusBarStyle = barStyle, navigationBarStyle = barStyle)
                window.isNavigationBarContrastEnforced = false
            }

            CompositionLocalProvider(LocalNexusLang provides isEn) {
                NexusTheme(
                    themePreset = themePreset,
                    dynamicColor = workspaceState.host.android.dynamicColor,
                    surfaceAlpha = workspaceState.host.android.surfaceAlpha,
                ) {
                val running by NexusVpnService.runningState.collectAsStateWithLifecycle()
                val tunnelState by NexusVpnService.tunnelState.collectAsStateWithLifecycle()
                val startedAtMs by NexusVpnService.startedAtMs.collectAsStateWithLifecycle()
                LaunchedEffect(running, startedAtMs) {
                    if (running) workspaceCoordinator.observeReload(startedAtMs) { state, message ->
                        applyWorkspace(state)
                        externalToast = message
                    } else workspaceCoordinator.pendingReload.value = null
                }
                val lastError by NexusVpnService.lastError.collectAsStateWithLifecycle()
                val powerSave by NexusVpnService.powerSaveMode.collectAsStateWithLifecycle()
                val rawLocalLogs by NexusVpnService.recentLogs.collectAsStateWithLifecycle()
                val localLogs = remember(rawLocalLogs) { rawLocalLogs.map { UiLogLine(seq = -it.seq, text = it.text) } }
                val effectiveTunnelState = if (!running && composeLaunchError.isNotEmpty()) VpnTunnelState.ERROR else tunnelState
                val effectiveError = composeLaunchError.ifBlank { lastError?.text(isEn).orEmpty() }
                val perAppPackages = remember(workspaceState.host.android.perAppPackages) {
                    workspaceState.host.android.perAppPackages.toSet()
                }

                fun launchRestartAsync() {
                    scope.launch {
                        launchProblem = null
                        workspaceCoordinator.clearPendingRestart()
                        val state = workspaceCoordinator.loadInitialState()
                        applyWorkspace(state)
                        if (state.isStorageBlocked) {
                            launchProblem = LaunchProblem(state.storageError)
                            return@launch
                        }
                        val composed = workspaceCoordinator.composeForLaunch()
                        if (!composed.ok || !socketPaths.composedConfigFile.isFile) {
                            launchProblem = LaunchProblem.config(composed.errors.firstOrNull())
                            return@launch
                        }
                        requestLaunch(state, restart = true)
                    }
                }

                val workspaceActions = remember(running, isEn) {
                    buildMainWorkspaceActions(
                        running = running,
                        english = isEn,
                        workspaceCoordinator = workspaceCoordinator,
                        syncCoordinator = syncCoordinator,
                        applyWorkspace = { next, conflict ->
                            applyWorkspace(next, syncConflict = conflict ?: workspaceState.syncConflict)
                        },
                        updateState = { transform -> workspaceState = transform(workspaceState) },
                        clearLaunchError = { launchProblem = null },
                        onRestartNeeded = { launchRestartAsync() },
                        onRequestExportBackup = { exportBackupLauncher.launch("nexus-workspace-v2.json") },
                        onRequestImportBackup = { importBackupLauncher.launch(arrayOf("application/json", "text/plain", "*/*")) },
                    )
                }

                NexusRootScreen(
                    running = running,
                    tunnelState = effectiveTunnelState,
                    startedAtMs = startedAtMs,
                    lastError = effectiveError,
                    powerSave = powerSave,
                    localLogs = localLogs,
                    activeTargetTitle = workspaceState.activeTargetTitle,
                    excludedPackages = perAppPackages,
                    workspaceState = workspaceState,
                    workspaceActions = workspaceActions,
                    externalToast = externalToast,
                    onConsumeExternalToast = { externalToast = "" },
                    onShareLogs = { text ->
                        val shareIntent = Intent(Intent.ACTION_SEND).apply {
                            type = "text/plain"
                            putExtra(Intent.EXTRA_SUBJECT, "Nexus 日志")
                            putExtra(Intent.EXTRA_TEXT, text)
                        }
                        startActivity(Intent.createChooser(shareIntent, "导出日志"))
                    },
                    onToggleExcluded = { pkg, checked ->
                        scope.launch {
                            applyWorkspace(workspaceCoordinator.mutateHost { cur ->
                                val updated = if (checked) (cur.android.perAppPackages + pkg).distinct()
                                else cur.android.perAppPackages.filterNot { it == pkg }
                                cur.copy(android = cur.android.copy(perAppPackages = updated))
                            }.first)
                        }
                    },
                    onBypassFromConnection = { pkg ->
                        scope.launch {
                            applyWorkspace(workspaceCoordinator.mutateHost(running = running, onRestartNeeded = { launchRestartAsync() }) { cur ->
                                MainTunnelCoordinator.applyBypassFromConnection(cur, pkg)
                            }.first)
                        }
                    },
                    onAddExcludedBatch = { pkgs ->
                        scope.launch {
                            applyWorkspace(workspaceCoordinator.mutateHost { cur ->
                                cur.copy(android = cur.android.copy(perAppPackages = (cur.android.perAppPackages + pkgs).distinct()))
                            }.first)
                        }
                    },
                    onStartStop = { isRunning ->
                        if (isRunning) {
                            launchProblem = null
                            workspaceCoordinator.clearPendingRestart()
                            stopVpnService()
                        } else {
                            scope.launch {
                                launchProblem = null
                                workspaceCoordinator.clearPendingRestart()
                                val latest = workspaceCoordinator.loadInitialState()
                                applyWorkspace(latest)
                                if (latest.isStorageBlocked) {
                                    launchProblem = LaunchProblem(latest.storageError)
                                    return@launch
                                }
                                withContext(Dispatchers.IO) { runCatching { workspaceCoordinator.telemetryStore.clearUnexpectedCrash() } }
                                val composed = workspaceCoordinator.composeForLaunch()
                                if (!composed.ok || !socketPaths.composedConfigFile.isFile) {
                                    launchProblem = LaunchProblem.config(composed.errors.firstOrNull())
                                    return@launch
                                }
                                applyWorkspace(workspaceCoordinator.loadInitialState())
                                requestLaunch(latest, restart = false)
                            }
                        }
                    },
                    onRestartVpn = { launchRestartAsync() },
                    onSwitchOutboundMode = { mode ->
                        val changed = workspaceCoordinator.switchOutboundMode(mode, running)
                        if (changed) workspaceState = workspaceState.copy(outboundMode = mode)
                        else if (workspaceCoordinator.isStorageBlocked) applyWorkspace(workspaceCoordinator.blockedState())
                        changed
                    },
                    onCreateRuleFromConnection = { host, action, outbound ->
                        val rule = WorkspaceCoordinator.buildRuleFromConnection(host, action, outbound)
                        val (next, msg) = workspaceCoordinator.addRoutingRule(rule, running)
                        applyWorkspace(next)
                        msg
                    },
                    onImportRawConfig = { raw ->
                        val (next, msg) = workspaceCoordinator.saveRawConfig(
                            RawConfigItem(id = "", name = "原始配置", untrusted = true, kdl = raw),
                            isEdit = false,
                            running = running,
                        )
                        applyWorkspace(next)
                        msg
                    },
                    onImportShareLink = { uri ->
                        val (next, msg) = syncCoordinator.importShareUri(uri, running, isEn)
                        applyWorkspace(next)
                        msg
                    },
                    onImportSubscription = { name, url ->
                        val (next, msg) = workspaceCoordinator.addAndRefreshSubscription(name, url, running = running)
                        applyWorkspace(next)
                        msg
                    },
                    onRefreshMetrics = { controlClient.fetchMetrics() },
                    onFetchStatus = { controlClient.fetchStatus() },
                    onClearCache = { controlClient.clearCache("all").ok },
                    onClearCacheTarget = { target -> controlClient.clearCache(target).ok },
                    onFetchGroups = {
                        val reply = controlClient.fetchOutboundsJson()
                        if (reply.ok) OutboundJsonParser.parseGroups(reply.body) else null
                    },
                    onFetchConnections = {
                        val reply = controlClient.fetchConnectionsJson()
                        if (reply.ok) OutboundJsonParser.parseConnections(reply.body) else null
                    },
                    onInspectConnection = { id ->
                        val reply = controlClient.fetchConnectionDetailJson(id)
                        if (reply.ok) OutboundJsonParser.parseConnectionDetail(reply.body) else null
                    },
                    onResolveOwnerPackage = { conn -> tunnelCoordinator.resolveOwnerPackage(ownerResolver, conn) },
                    onCloseMatching = { ids -> disconnectMatching(ids, controlClient::closeBatch) },
                    onCloseAllConnections = { controlClient.closeAllConnections().ok },
                    onSelectMember = { g, m ->
                        workspaceCoordinator.selectLive(g, m)?.also { applyWorkspace(it) } != null
                    },
                    onResetAuto = { g ->
                        workspaceCoordinator.selectLive(g, "--auto")?.also { applyWorkspace(it) } != null
                    },
                    onProbeGroup = { g -> controlClient.probeGroup(g).ok },
                    onProbeOutbound = { tag -> controlClient.probeOutbound(tag) },
                    onFetchLiveRules = { controlClient.fetchRules() },
                    onQueryDns = { name, type, server -> controlClient.queryDns(name, type, server) },
                    onFlushFakeIp = { controlClient.flushFakeIp() },
                    onExplainRule = { target, routeMode ->
                        workspaceCoordinator.explainRule(target, routeMode, running = running)
                            ?.takeIf { it.ok }
                            ?.let {
                                parseExplainOneline(
                                    rawOutput = it.output,
                                    running = running,
                                    resolveOutbound = { raw -> resolveDisplayTargetTag(raw, workspaceState.document) },
                                )
                            }
                    },
                    onSetCoreLogLevel = { level -> controlClient.setLogLevel(level).ok },
                    commandShortcutNonce = commandShortcutNonce,
                    wsStream = { channels, since, intervalMs -> wsClient.stream(channels = channels, since = since, intervalMs = intervalMs) },
                    onFetchLogs = {
                        val reply = controlClient.fetchLogsJson(limit = MAX_RING_LOGS)
                        if (reply.ok) OutboundJsonParser.parseLogs(reply.body)?.entries?.map { it.toUiLine() } else null
                    },
                )
                }
            }
        }
    }

    override fun onSaveInstanceState(outState: Bundle) {
        super.onSaveInstanceState(outState)
        outState.putBoolean("notificationAsked", askedNotificationPermission)
        pendingLaunch?.let { outState.putBundle("tunnelLaunch", it.save()) }
    }

    private fun requestLaunch(state: WorkspaceUiState, restart: Boolean) {
        if (pendingLaunch != null) return
        pendingLaunch = TunnelLaunch.from(state, restart)
        if (!restart && Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU && !askedNotificationPermission &&
            ContextCompat.checkSelfPermission(this, Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED
        ) {
            askedNotificationPermission = true
            notificationPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
            return
        }
        launchVpnConsentOrStart()
    }

    private fun launchVpnConsentOrStart() {
        val launch = pendingLaunch ?: return
        try {
            val prep = if (launch.needsVpn) VpnService.prepare(this) else null
            if (prep != null) vpnPermissionLauncher.launch(prep) else dispatchPendingLaunch()
        } catch (_: SecurityException) {
            pendingLaunch = null
            launchProblem = LaunchProblem.permission
        }
    }

    private fun stopVpnService() {
        pendingLaunch = null
        startService(Intent(this, NexusVpnService::class.java).setAction(NexusVpnService.ACTION_STOP))
    }

    private fun dispatchPendingLaunch() {
        val launch = pendingLaunch ?: return
        pendingLaunch = null
        try {
            startForegroundService(
                Intent(this, NexusVpnService::class.java)
                    .setAction(launch.action)
                    .putExtra(NexusVpnService.EXTRA_CONFIG_PATH, socketPaths.composedConfigFile.absolutePath)
                    .putExtra(NexusVpnService.EXTRA_FAKE_IPV6_POOL, launch.fakeIpv6Pool),
            )
        } catch (_: IllegalStateException) {
            launchProblem = LaunchProblem.background
        } catch (_: SecurityException) {
            launchProblem = LaunchProblem.permission
        }
    }

    override fun onTrimMemory(level: Int) {
        super.onTrimMemory(level)
        if (::db.isInitialized && trimInFlight.compareAndSet(false, true)) {
            ioScope.launch { try { ignoreFailure { db.shrinkMemory() } } finally { trimInFlight.set(false) } }
        }
    }

    override fun onDestroy() {
        ioScope.cancel()
        ownerResolver?.close(); ownerResolver = null
        super.onDestroy()
    }
}
