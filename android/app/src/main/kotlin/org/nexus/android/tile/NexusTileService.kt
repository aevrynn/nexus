package org.nexus.android.tile

import android.app.PendingIntent
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.nexus.android.bridge.model.AndroidStoragePaths
import org.nexus.android.bridge.vpn.NexusVpnService
import org.nexus.android.bridge.vpn.VpnTunnelState
import org.nexus.android.bridge.workspace.AndroidHostConfigStore
import org.nexus.android.bridge.workspace.AndroidRunMode
import org.nexus.android.bridge.workspace.NexusClientDatabase
import org.nexus.android.bridge.workspace.TelemetryStore
import org.nexus.android.bridge.workspace.WorkspaceStore
import org.nexus.android.ui.MainActivity
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Job
import org.nexus.android.boot.backgroundStarts
import org.nexus.android.boot.startFromWorkspace

private data class TileDiskMeta(
    val configured: Boolean,
    val targetLabel: String,
    val runMode: AndroidRunMode,
    val outboundMode: String,
)

class NexusTileService : TileService() {
    private var startJob: Job? = null
    private var listenScope: CoroutineScope? = null
    private var cachedConfigReady: Boolean = false
    private var cachedTargetLabel: String = "默认"
    private var cachedRunMode: AndroidRunMode = AndroidRunMode.VPN
    private var cachedOutboundMode: String = "rule"

    override fun onStartListening() {
        super.onStartListening()
        listenScope?.cancel()
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)
        listenScope = scope
        scope.launch {
            combine(
                NexusVpnService.tunnelState,
                NexusVpnService.powerSaveMode,
            ) { tunnelState, powerSave -> tunnelState to powerSave }
                .collect { (tunnelState, powerSave) ->
                    val meta = withContext(Dispatchers.IO) { readTileDiskMeta() }
                    cachedConfigReady = meta.configured
                    cachedTargetLabel = meta.targetLabel
                    cachedRunMode = meta.runMode
                    cachedOutboundMode = meta.outboundMode
                    applyTileState(tunnelState, powerSave, meta.configured, meta.targetLabel, meta.outboundMode)
                }
        }
    }

    override fun onStopListening() {
        listenScope?.cancel()
        listenScope = null
        super.onStopListening()
    }

    override fun onClick() {
        super.onClick()
        if (startJob?.isActive == true) return
        val state = NexusVpnService.tunnelState.value
        val activeOrStarting = state == VpnTunnelState.RUNNING ||
            state == VpnTunnelState.STARTING ||
            NexusVpnService.runningState.value
        if (activeOrStarting) {
            startService(Intent(this, NexusVpnService::class.java).setAction(NexusVpnService.ACTION_STOP))
            applyTileState(VpnTunnelState.STOPPED, false, cachedConfigReady, cachedTargetLabel, cachedOutboundMode)
            return
        }

        val configReady = cachedConfigReady
        val needsConsent = cachedRunMode == AndroidRunMode.VPN && VpnService.prepare(this) != null
        if (needsConsent || !configReady) {
            openDashboard()
            return
        }
        applyTileState(VpnTunnelState.STARTING, false, true, cachedTargetLabel, cachedOutboundMode)
        val app = applicationContext
        startJob = backgroundStarts.launch {
            val started = try {
                startFromWorkspace(app, boot = false)
            } catch (cancelled: CancellationException) {
                throw cancelled
            } catch (_: Exception) {
                false
            }
            if (!started) withContext(Dispatchers.Main.immediate) {
                if (listenScope != null) {
                    applyTileState(VpnTunnelState.ERROR, false, true, cachedTargetLabel, cachedOutboundMode)
                    openDashboard()
                }
            }
        }
    }

    private fun openDashboard() {
        val launch = Intent(this, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            val pending = PendingIntent.getActivity(
                this,
                0,
                launch,
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
            )
            startActivityAndCollapse(pending)
        } else {
            @Suppress("DEPRECATION")
            startActivityAndCollapse(launch)
        }
    }

    private fun readTileDiskMeta(): TileDiskMeta {
        val storage = AndroidStoragePaths.fromContext(this)
        val db = NexusClientDatabase.open(this)
        val runMode = runCatching {
            AndroidHostConfigStore(storage.hostConfigFile, db, storage.syncSecretsFile).load().android.runMode
        }.getOrDefault(AndroidRunMode.VPN)
        val outboundMode = runCatching { TelemetryStore(db).load().outboundMode }.getOrDefault("rule").ifBlank { "rule" }
        val doc = runCatching { WorkspaceStore(storage.dataDir, db).loadOrInit() }.getOrNull()
        val targetLabel = doc?.run {
            doc.activeRawConfig()?.displayName
                ?: doc.canonicalProxyGroup().selectedTarget.takeIf { it.isNotBlank() }?.let { doc.resolveTargetName(it) }
                ?: doc.outbounds.firstOrNull()?.displayName
                ?: "默认"
        }
        val ready = doc != null && (doc.activeRawConfig() != null || doc.outbounds.isNotEmpty())
        return TileDiskMeta(ready, targetLabel ?: "默认", runMode, outboundMode)
    }

    private fun applyTileState(
        state: VpnTunnelState,
        powerSave: Boolean,
        configured: Boolean,
        label: String,
        outboundMode: String,
    ) {
        val modeTag = when (outboundMode) {
            "global" -> "全局"
            "direct" -> "直连"
            else -> "规则"
        }
        qsTile?.apply {
            this.state = when {
                state == VpnTunnelState.RUNNING || state == VpnTunnelState.STARTING -> Tile.STATE_ACTIVE
                else -> Tile.STATE_INACTIVE
            }
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                subtitle = when {
                    !configured && state == VpnTunnelState.STOPPED -> "待配置"
                    state == VpnTunnelState.STARTING -> "启动中…"
                    state == VpnTunnelState.RUNNING && powerSave -> "省电 · $label"
                    state == VpnTunnelState.RUNNING -> "$modeTag · $label"
                    state == VpnTunnelState.ERROR -> "启动异常"
                    else -> "已断开 · $label"
                }
            }
            updateTile()
        }
    }
}
