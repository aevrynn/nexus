package org.nexus.android.tile

import android.app.PendingIntent
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.os.UserManager
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.nexus.android.bridge.vpn.NexusVpnService
import org.nexus.android.bridge.vpn.VpnTunnelState
import org.nexus.android.bridge.workspace.AndroidHostConfig
import org.nexus.android.bridge.workspace.AndroidRunMode
import org.nexus.android.bridge.workspace.NexusClientDatabase
import org.nexus.android.ui.MainActivity
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Job
import org.nexus.android.boot.backgroundStarts
import org.nexus.android.boot.startFromWorkspace

internal data class TileDiskMeta(
    val configured: Boolean = false,
    val targetLabel: String = "默认",
    val runMode: AndroidRunMode = AndroidRunMode.VPN,
    val outboundMode: String = "rule",
)

// Listening is read-only. Never create a default workspace or load sync secrets here.
internal fun readTileMeta(unlocked: Boolean, open: () -> NexusClientDatabase): TileDiskMeta {
    if (!unlocked) return TileDiskMeta()
    return try {
        val db = open()
        val doc = db.loadWorkspace() ?: return TileDiskMeta()
        val raw = doc.activeRawConfig()
        val target = raw?.displayName
            ?: doc.canonicalProxyGroup().selectedTarget.takeIf { it.isNotBlank() }?.let { doc.resolveTargetName(it) }
            ?: doc.outbounds.firstOrNull()?.displayName
            ?: "默认"
        val mode = db.getHostKv(NexusClientDatabase.KV_ANDROID_HOST_CONFIG)
            ?.let { AndroidHostConfig.fromJson(it).android.runMode } ?: AndroidRunMode.VPN
        TileDiskMeta(raw != null || doc.outbounds.isNotEmpty(), target, mode, db.loadTelemetry().outboundMode.ifBlank { "rule" })
    } catch (cancelled: CancellationException) {
        throw cancelled
    } catch (_: Exception) {
        // Opening the app can surface storage diagnostics even if the tile cannot read them.
        TileDiskMeta()
    }
}

class NexusTileService : TileService() {
    private var startJob: Job? = null
    private var listenScope: CoroutineScope? = null
    private var meta = TileDiskMeta()

    override fun onStartListening() {
        super.onStartListening()
        listenScope?.cancel()
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)
        listenScope = scope
        meta = TileDiskMeta()
        scope.launch {
            meta = withContext(Dispatchers.IO) {
                val unlocked = getSystemService(UserManager::class.java)?.isUserUnlocked == true
                readTileMeta(unlocked) { NexusClientDatabase.open(applicationContext) }
            }
            combine(
                NexusVpnService.tunnelState,
                NexusVpnService.powerSaveMode,
            ) { tunnelState, powerSave -> tunnelState to powerSave }
                .collect { (tunnelState, powerSave) ->
                    applyTileState(tunnelState, powerSave)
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
        if (getSystemService(UserManager::class.java)?.isUserUnlocked != true) {
            unlockAndRun { openDashboard() }
            return
        }
        if (startJob?.isActive == true) return
        val state = NexusVpnService.tunnelState.value
        val activeOrStarting = state == VpnTunnelState.RUNNING ||
            state == VpnTunnelState.STARTING ||
            NexusVpnService.runningState.value
        if (activeOrStarting) {
            startService(Intent(this, NexusVpnService::class.java).setAction(NexusVpnService.ACTION_STOP))
            applyTileState(VpnTunnelState.STOPPED, false)
            return
        }

        val configReady = meta.configured
        val needsConsent = meta.runMode == AndroidRunMode.VPN && VpnService.prepare(this) != null
        if (needsConsent || !configReady) {
            openDashboard()
            return
        }
        applyTileState(VpnTunnelState.STARTING, false)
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
                    applyTileState(VpnTunnelState.ERROR, false)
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

    private fun applyTileState(state: VpnTunnelState, powerSave: Boolean) {
        val label = meta.targetLabel
        val modeTag = when (meta.outboundMode) {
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
                    !meta.configured && state == VpnTunnelState.STOPPED -> "待配置"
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
